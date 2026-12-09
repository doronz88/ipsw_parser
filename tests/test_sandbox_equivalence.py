"""
Prove that decompiled SBPL decides exactly what the compiled graph does, for every operation of every profile.

Nothing here uses the rule recovery of the decompiler: the SBPL text is parsed back, each operation becomes a
function from the truth of its filters to a decision, and so does the compiled graph. A filter is a variable named
after its SBPL source, each being independent of the others: two functions which are equal here are equal whatever
the filters mean. Most are compared as BDDs. A graph which tests the same filters over and over does not fit one:
an SMT solver (z3) is asked whether it may ever decide otherwise.

What is shared with the decompiler: reading the header of the blob, how a test of the graph is spelled as filters
(_Blob._filter), and the tables of tables.py.
"""

import os
import re
import shutil
import struct
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Optional

import pytest

from ipsw_parser.sandbox import decompile as D
from ipsw_parser.sandbox.kernel import find_sandbox_data

TOKEN = re.compile(r'\s+|;[^\n]*|(\()|(\))|(#?"(?:[^"\\]|\\.)*"|[^\s()"]+)', re.S)
ACTIONS = {"allow": 0, "deny": 5, "delegate": 0x400, "autobox": 0x1000}
FLAG, INTEGER, STRING, MESSAGE_FILTER = 1, 2, 3, 4
INLINE = 0x800000
LEAF = 1 << 60
# How many nodes a BDD may grow by for a graph, or for a function which is compared with it
LIMIT = 300_000


def parse(text: str) -> list[Any]:
    stack: list[list[Any]] = [[]]
    position = 0
    for match in TOKEN.finditer(text):
        assert match.start() == position, f"cannot read the source at {position}: {text[position : position + 40]!r}"
        position = match.end()
        if match.group(1):
            stack.append([])
        elif match.group(2):
            done = stack.pop()
            stack[-1].append(done)
        elif match.group(3):
            stack[-1].append(match.group(3))
    assert position == len(text) and len(stack) == 1, "unbalanced source"
    return stack[0]


class TooLarge(Exception):
    """A function does not fit a BDD: its graph tests the same filters over and over."""


class Algebra:
    """Functions from the truth of filters to a decision: 0 and 1 are false and true."""

    def ite(self, c: int, a: int, b: int) -> int:
        raise NotImplementedError

    def variable(self, name: str) -> int:
        raise NotImplementedError

    def terminal(self, key: tuple[Any, ...]) -> int:
        raise NotImplementedError

    def any(self, parts: list[int]) -> int:
        result = 0
        for part in reversed(parts):
            result = self.ite(part, 1, result)
        return result

    def all(self, parts: list[int]) -> int:
        result = 1
        for part in reversed(parts):
            result = self.ite(part, result, 0)
        return result


class BDD(Algebra):
    """Multi-terminal BDDs, a decision being a terminal: two functions are the same if they are the same node."""

    def __init__(self) -> None:
        self.var = [LEAF, LEAF]
        self.lo = [0, 1]
        self.hi = [0, 1]
        self.unique: dict[tuple[Any, ...], int] = {}
        self.memo: dict[tuple[int, int, int], int] = {}
        self.order: dict[str, int] = {}
        self.names: list[str] = []
        self.limit = LEAF

    def terminal(self, key: tuple[Any, ...]) -> int:
        return self._node(("terminal", key), LEAF, 0, 0)

    def _node(self, key: tuple[Any, ...], var: int, lo: int, hi: int) -> int:
        node = self.unique.get(key)
        if node is None:
            if len(self.var) > self.limit:
                raise TooLarge
            node = self.unique[key] = len(self.var)
            self.var.append(var)
            self.lo.append(lo if var != LEAF else node)
            self.hi.append(hi if var != LEAF else node)
        return node

    def variable(self, name: str) -> int:
        if name not in self.order:
            self.order[name] = len(self.names)
            self.names.append(name)
        return self._node((self.order[name], 0, 1), self.order[name], 0, 1)

    def ite(self, c: int, a: int, b: int) -> int:
        if c == 1 or a == b:
            return a
        if c == 0:
            return b
        key = (c, a, b)
        result = self.memo.get(key)
        if result is None:
            var = min(self.var[c], self.var[a], self.var[b])
            c0, c1 = (self.lo[c], self.hi[c]) if self.var[c] == var else (c, c)
            a0, a1 = (self.lo[a], self.hi[a]) if self.var[a] == var else (a, a)
            b0, b1 = (self.lo[b], self.hi[b]) if self.var[b] == var else (b, b)
            lo, hi = self.ite(c0, a0, b0), self.ite(c1, a1, b1)
            result = self.memo[key] = lo if lo == hi else self._node((var, lo, hi), var, lo, hi)
        return result

    def differ(self, a: int, b: int) -> Optional[list[str]]:
        """Return the filters which are true where two functions disagree, or None if they are the same."""
        if a == b:
            return None
        true: list[str] = []
        while self.var[a] != LEAF or self.var[b] != LEAF:
            var = min(self.var[a], self.var[b])
            a0, a1 = (self.lo[a], self.hi[a]) if self.var[a] == var else (a, a)
            b0, b1 = (self.lo[b], self.hi[b]) if self.var[b] == var else (b, b)
            if a0 == b0:
                true.append(self.names[var])
            a, b = (a1, b1) if a0 == b0 else (a0, b0)
        return true


class SMT(Algebra):
    """The same functions as terms for an SMT solver, which is asked whether two of them may ever differ."""

    def __init__(self) -> None:
        self.lines: list[str] = []
        self.unique: dict[str, int] = {}
        self.boolean = [True, True]
        self.names: list[str] = []
        self.terminals: dict[tuple[Any, ...], int] = {}

    def _term(self, node: int) -> str:
        return ("false", "true")[node] if node < 2 else f"n{node}"

    def _define(self, key: str, expression: str, boolean: bool) -> int:
        node = self.unique.get(key)
        if node is None:
            node = self.unique[key] = len(self.boolean)
            self.boolean.append(boolean)
            self.lines.append(f"(define-fun n{node} () {'Bool' if boolean else 'Int'} {expression})")
        return node

    def variable(self, name: str) -> int:
        if "v " + name not in self.unique:
            self.lines.append(f"(declare-const v{len(self.names)} Bool)")
            self.names.append(name)
        return self._define("v " + name, f"v{len(self.names) - 1}", True)

    def terminal(self, key: tuple[Any, ...]) -> int:
        return self._define(f"t {key!r}", str(self.terminals.setdefault(key, len(self.terminals))), False)

    def ite(self, c: int, a: int, b: int) -> int:
        if c == 1 or a == b:
            return a
        if c == 0:
            return b
        expression = f"(ite {self._term(c)} {self._term(a)} {self._term(b)})"
        return self._define(expression, expression, self.boolean[a] and self.boolean[b])

    def differ(self, a: int, b: int) -> Optional[list[str]]:
        if a == b:
            return None
        if self.boolean[a] != self.boolean[b]:
            return []
        script = "\n".join([
            *self.lines,
            f"(assert (not (= {self._term(a)} {self._term(b)})))",
            "(check-sat)",
            "(get-model)",
        ])
        solver = shutil.which("z3")
        if solver is None:
            raise FileNotFoundError("z3 is needed to compare the graphs which do not fit a BDD")
        output = subprocess.run([solver, "-in", "-T:600"], input=script, capture_output=True, text=True).stdout
        if output.startswith("unsat"):
            return None
        assert output.startswith("sat"), output[:300]
        true = set(re.findall(r"\(define-fun v(\d+) \(\) Bool\s+true\)", output))
        return [name for index, name in enumerate(self.names) if str(index) in true]


class Compiled:
    """The functions of the graphs of a blob, read from its nodes: each in a BDD whose filters are ordered its way."""

    def __init__(self, blob: bytes, operations: list[str]) -> None:
        self.parsed = D._Blob(blob, operations)
        self.functions: dict[int, Optional[tuple[BDD, int]]] = {}
        # How many comparisons needed the solver
        self.solved = 0
        self.tests: dict[tuple[int, int], list[str]] = {}
        # The roots of the message filters of each operation
        self.message_filters: dict[str, set[int]] = {}

    def node(self, index: int) -> bytes:
        parsed = self.parsed
        return parsed.blob[parsed.nodes + 8 * index : parsed.nodes + 8 * index + 8]

    def filters(self, filter_id: int, argument: int) -> list[str]:
        """Return the filters a test matches any of, as the decompiler spells them."""
        key = (filter_id, argument)
        if key not in self.tests:
            parsed = self.parsed
            kind, value = parsed.forms[parsed._filter(filter_id, argument)]
            forms = [parsed.forms[item] for item in value] if kind == "any" else [(kind, value)]
            assert all(kind in ("leaf", "load") for kind, _ in forms), forms
            self.tests[key] = [
                leaf(parse(value)[0]) if kind == "leaf" else "load " + D._quote(value) for kind, value in forms
            ]
        return self.tests[key]

    def modifiers(self, decision: bytes) -> list[tuple[int, int, int]]:
        flags = int.from_bytes(decision[:3], "little")
        identifier, operation, argument = struct.unpack_from("<BBH", decision, 3)
        if flags & INLINE:
            return [(identifier, operation, argument)]
        start = self.parsed.base + 8 * argument
        return [struct.unpack_from("<BBH", self.parsed.blob, start + 4 * index) for index in range(identifier)]

    def decision(self, decision: bytes) -> tuple[Any, ...]:
        parsed = self.parsed
        flags = int.from_bytes(decision[:3], "little") & ~INLINE
        modifiers: list[tuple[str, Any]] = []
        filters: list[tuple[str, int]] = []
        for identifier, operation, argument in self.modifiers(decision):
            modifier = self.parsed.tables.modifiers[identifier]
            assert modifier is not None
            if modifier[2] == MESSAGE_FILTER:
                filters.append((parsed.operations[operation], parsed.message_filters[argument]))
                self.message_filters.setdefault(parsed.operations[operation], set()).add(filters[-1][1])
            else:
                modifiers.append((modifier[0], parsed._text(argument) if modifier[2] == STRING else argument))
        return (flags, tuple(sorted(modifiers)), tuple(sorted(filters)))

    def build(self, root: int, algebra: Algebra) -> int:
        """Return the function of the graph of a node."""
        seen: set[int] = set()
        post: list[int] = []
        stack = [(root, False)]
        while stack:
            index, done = stack.pop()
            if done:
                post.append(index)
            elif index not in seen:
                seen.add(index)
                stack.append((index, True))
                if self.node(index)[0] == 0:
                    stack += [(child, False) for child in struct.unpack_from("<HH", self.node(index), 4)]
        # The filters are ordered as the graph tests them: it is then about as small as a BDD
        for index in reversed(post):
            node = self.node(index)
            if node[0] == 0:
                for name in self.filters(node[1], struct.unpack_from("<H", node, 2)[0]):
                    algebra.variable(name)
        functions: dict[int, int] = {}
        for index in post:
            node = self.node(index)
            if node[0] == 1:
                functions[index] = algebra.terminal(self.decision(node[1:]))
            else:
                _, filter_id, argument, match, unmatch = struct.unpack("<BBHHH", node)
                condition = algebra.any([algebra.variable(name) for name in self.filters(filter_id, argument)])
                functions[index] = algebra.ite(condition, functions[match], functions[unmatch])
        return functions[root]

    def function(self, root: int) -> Optional[tuple[BDD, int]]:
        """Return the function of the graph of a node and the BDD it is in, unless it does not fit one."""
        if root not in self.functions:
            bdd = BDD()
            bdd.limit = LIMIT
            try:
                self.functions[root] = (bdd, self.build(root, bdd))
            except TooLarge:
                self.functions[root] = None
        return self.functions[root]

    def differ(self, root: int, source: Callable[[Algebra], int]) -> Optional[list[str]]:
        """Return the filters which are true where the graph of a node and a function disagree, or None."""
        function = self.function(root)
        if function is not None:
            bdd, expected = function
            bdd.limit = len(bdd.var) + LIMIT
            try:
                return bdd.differ(expected, source(bdd))
            except TooLarge:
                pass
        self.solved += 1
        smt = SMT()
        return smt.differ(self.build(root, smt), source(smt))


def leaf(form: list[Any]) -> str:
    assert all(isinstance(item, str) for item in form), form
    return " ".join(form)


def unquote(token: str) -> str:
    assert token[0] == token[-1] == '"', token
    return re.sub(r"\\(.)", r"\1", token[1:-1], flags=re.S)


# The rules of an operation: those with a filter as (decision, filters), and the one without as a decision.
# A decision is its flags, its modifiers, and the rules of its message filters by operation.
Rules = tuple[list[tuple[Any, list[Any]]], Optional[Any]]


class Source:
    """The functions of the operations of a decompiled profile."""

    def __init__(self, text: str, compiled: Compiled) -> None:
        self.compiled = compiled
        self.tables = compiled.parsed.tables
        self.operations = compiled.parsed.operations[: compiled.parsed.op_count]
        self.version = 1
        self.defines: dict[str, Any] = {}
        self.header: list[str] = []
        self.rules: dict[str, Rules] = {}
        # By algebra, which is kept for its identity not to be reused
        self.cache: dict[tuple[int, Any], tuple[Algebra, int]] = {}
        self.resolved: dict[tuple[str, int], Any] = {}
        for form in parse(text):
            if form[0] == "version":
                self.version = int(form[1])
            elif form[0] == "define":
                self.defines[form[1]] = form[2]
            elif form[0] in ACTIONS:
                self._rule(form, self.rules)
            else:
                self.header.append(leaf(form))

    def _rule(self, form: list[Any], rules: dict[str, Rules]) -> None:
        action, operation, *items = form
        assert isinstance(operation, str), form
        flags = ACTIONS[action]
        modifiers: list[tuple[str, Any]] = []
        message: dict[str, Rules] = {}
        filters: list[Any] = []
        for item in items:
            if isinstance(item, list) and item[0] == "with":
                modifier = next(entry for entry in self.tables.modifiers if entry is not None and entry[0] == item[1])
                if modifier[2] == FLAG:
                    assert len(item) == 2, item
                    flags = flags & ~modifier[3] | modifier[4]
                elif modifier[2] == INTEGER:
                    values = dict(modifier[5])
                    modifiers.append((item[1], values[item[2]] if item[2] in values else int(item[2])))
                else:
                    modifiers.append((item[1], unquote(item[2])))
            elif isinstance(item, list) and item[0] == "apply-message-filter":
                for rule in item[1:]:
                    self._rule(rule, message)
            else:
                filters.append(item)
        decision = (flags, tuple(sorted(modifiers)), message)
        filtered, _ = rules.setdefault(operation, ([], None))
        if filters:
            filtered.append((decision, filters))
        else:
            rules[operation] = (filtered, decision)

    def filter(self, form: Any, bdd: Algebra) -> int:
        if isinstance(form, str):
            key = (id(bdd), form)
            if key not in self.cache:
                self.cache[key] = (bdd, self.filter(self.defines[form], bdd))
            return self.cache[key][1]
        head, *arguments = form
        if head == "require-all":
            return bdd.all([self.filter(item, bdd) for item in arguments])
        if head == "require-any":
            return bdd.any([self.filter(item, bdd) for item in arguments])
        if head == "require-not":
            (argument,) = arguments
            return bdd.ite(self.filter(argument, bdd), 0, 1)
        if head == "%entitlement-load":
            return bdd.variable("load " + leaf(arguments))
        if head == "require-entitlement" and len(arguments) > 1:
            return bdd.all([bdd.variable("load " + arguments[0]), *(self.filter(item, bdd) for item in arguments[1:])])
        return bdd.variable(leaf(form))

    def _terminal(self, decision: Any, bdd: Algebra) -> int:
        flags, modifiers, message = decision
        return bdd.terminal((
            flags,
            modifiers,
            tuple(sorted((name, self._resolve(name, rules)) for name, rules in message.items())),
        ))

    def _resolve(self, operation: str, rules: Rules) -> Any:
        """Return the root of the compiled message filter of an operation which does what these rules do."""
        key = (operation, id(rules))
        if key not in self.resolved:
            self.resolved[key] = ("no such message filter", id(rules))
            for root in sorted(self.compiled.message_filters.get(operation, ())):
                if self.compiled.differ(root, lambda algebra: self._function(rules, None, algebra)) is None:
                    self.resolved[key] = root
                    break
        return self.resolved[key]

    def _function(self, rules: Rules, fallback: Optional[int], bdd: Algebra) -> int:
        filtered, default = rules
        function = self._terminal(default, bdd) if default is not None else fallback
        assert function is not None, "an operation of a message filter has no default"
        # A rule wins over the ones before it
        for decision, filters in filtered:
            function = bdd.ite(
                bdd.any([self.filter(item, bdd) for item in filters]), self._terminal(decision, bdd), function
            )
        return function

    def fallback(self, operation: str, bdd: Algebra) -> int:
        """Return what an operation does when no rule of its own applies."""
        if operation in self.tables.preludes[self.version]:
            return bdd.terminal((0, (), ()))
        fallback = self.tables.fallbacks.get(operation)
        if fallback is None:
            base = operation.rstrip("*")
            groups = [
                name
                for name in self.operations
                if name.endswith("*") and name != operation and base.startswith(name[:-1] + "-")
            ]
            fallback = max(groups, key=len, default="default")
        if isinstance(fallback, str):
            return self.function(fallback if fallback in self.operations else "default", bdd)
        return bdd.terminal((ACTIONS["allow" if fallback else "deny"], (), ()))

    def function(self, operation: str, bdd: Algebra) -> int:
        key = (id(bdd), "operation " + operation)
        if key not in self.cache:
            rules = self.rules.get(operation, ([], None))
            fallback = None if rules[1] is not None else self.fallback(operation, bdd)
            self.cache[key] = (bdd, self._function(rules, fallback, bdd))
        return self.cache[key][1]


def check(compiled: Compiled, roots: tuple[int, ...], text: str) -> dict[str, list[str]]:
    """
    Compare what a decompiled profile and its compiled graphs decide, for each operation.

    :returns: the operations they differ for, each with the filters which are true in a case they differ in.
    """
    source = Source(text, compiled)
    assert set(source.rules) <= set(source.operations), set(source.rules) - set(source.operations)
    wrong: dict[str, list[str]] = {}
    for name, root in zip(source.operations, roots):
        # A function which is cut short by a BDD being too large must not be reused
        true = compiled.differ(root, lambda algebra, name=name: source.function(name, algebra))
        if true is not None:
            wrong[name] = true
    return wrong


def _deep(function: Callable[[], Any]) -> Any:
    """Call a function which recurses as deep as a BDD has filters."""
    result: list[Any] = []

    def run() -> None:
        limit = sys.getrecursionlimit()
        sys.setrecursionlimit(1_000_000)
        try:
            result.append(function())
        except BaseException as e:
            result.append(e)
        finally:
            sys.setrecursionlimit(limit)

    size = threading.stack_size(1 << 29)
    thread = threading.Thread(target=run)
    thread.start()
    thread.join()
    threading.stack_size(size)
    if isinstance(result[0], BaseException):
        raise result[0]
    return result[0]


def test_functions_are_compared() -> None:
    for algebra in (BDD(), *([SMT()] if shutil.which("z3") else [])):
        a, b, c = (algebra.variable(name) for name in "abc")
        allow, deny = algebra.terminal(("allow",)), algebra.terminal(("deny",))
        # (a or b) and c, written both ways
        first = algebra.ite(algebra.all([algebra.any([a, b]), c]), allow, deny)
        second = algebra.ite(c, algebra.ite(a, allow, algebra.ite(b, allow, deny)), deny)
        assert algebra.differ(first, second) is None
        assert algebra.differ(first, algebra.ite(algebra.any([a, b]), allow, deny)) in (["a"], ["b"])


def test_source_is_read() -> None:
    assert parse('(allow x (literal "a\\"b ;c") ; comment\n\t(regex #"^/a b$"))') == [
        ["allow", "x", ["literal", '"a\\"b ;c"'], ["regex", '#"^/a b$"']]
    ]


def test_filters_are_spelled_as_the_compiler_names_them() -> None:
    # Apple's compiler has entitlement-value and entitlement-value-regex, but no entitlement-value-prefix
    spell = D._Blob._pattern_name
    assert spell("%entitlement-string", "literal") == "entitlement-value"
    assert spell("%entitlement-string", "regex") == "entitlement-value-regex"
    assert spell("%entitlement-string", "prefix") == "%entitlement-string-prefix"


@pytest.fixture
def kernelcache() -> Path:
    path: Optional[str] = os.environ.get("IPSW_PARSER_TEST_KERNELCACHE")
    if path is None:
        pytest.skip("IPSW_PARSER_TEST_KERNELCACHE is not the path of a decompressed kernelcache")
    return Path(path)


def test_decompiled_profiles_decide_what_their_graphs_do(kernelcache: Path) -> None:
    """
    The profiles of the collection and of the protobox, in about 20 seconds. Those of their graphs which do not
    fit a BDD need z3. The platform profile has many of them, which take 10 minutes: it is checked as well if
    IPSW_PARSER_TEST_PLATFORM_PROFILE is set.
    """
    data = find_sandbox_data(kernelcache.read_bytes())
    blobs = [data.collection, data.protobox]
    if os.environ.get("IPSW_PARSER_TEST_PLATFORM_PROFILE"):
        blobs.append(data.platform_profile)

    def differences() -> dict[str, dict[str, list[str]]]:
        wrong: dict[str, dict[str, list[str]]] = {}
        for blob in blobs:
            compiled = Compiled(blob, data.operations)
            for profile in compiled.parsed.profiles:
                different = check(compiled, profile.roots, compiled.parsed.source(profile))
                if different:
                    wrong[profile.name] = different
        return wrong

    try:
        assert _deep(differences) == {}
    except FileNotFoundError as e:
        pytest.skip(str(e))


def test_a_profile_which_decides_otherwise_is_told(kernelcache: Path) -> None:
    data = find_sandbox_data(kernelcache.read_bytes())
    compiled = Compiled(data.collection, data.operations)
    profile = next(profile for profile in compiled.parsed.profiles if profile.name == "nointernet")
    source = compiled.parsed.source(profile)
    assert "(deny network*\n" in source and '(control-name "com.apple.flow-divert")' in source

    def changed(old: str, new: str) -> list[str]:
        assert old in source
        return sorted(_deep(lambda: check(compiled, profile.roots, source.replace(old, new, 1))))

    assert _deep(lambda: check(compiled, profile.roots, source)) == {}
    # A decision, a filter, a rule which is missing, and one which is not of the profile
    assert "network-outbound" in changed("(deny network*\n", "(allow network*\n")
    assert changed("com.apple.flow-divert", "com.apple.flow-diverT") == ["network-outbound"]
    assert changed("(allow default)", "(deny default)")
    assert changed("(allow default)", "(allow default)\n(deny file-read-data (with no-report))") == ["file-read-data"]
