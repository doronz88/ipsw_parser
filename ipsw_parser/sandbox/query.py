"""
Answer what a compiled sandbox profile decides, by walking its decision graph.

A test of the graph is decided when the query tells what it needs: the value a filter is matched against, an
assumption about one of its arguments, or the entitlements of the process. Any other test is not guessed: the
answer then holds every decision which can be reached, each with the tests it depends on.
"""

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Optional

from ipsw_parser.sandbox.decompile import Graph, GraphNode, GraphProfile

# The filters which test a single value of the operation, hence which a value of the query decides.
# The others test one of several facts at once (the attributes of a process, the extensions it holds...).
VALUE_FILTERS = frozenset({
    "asr-parser-domain",
    "asr-parser-name",
    "control-name",
    "fcntl-command",
    "fsctl-command",
    "global-name",
    "info-type",
    "ioctl-command",
    "iokit-connection",
    "iokit-method-number",
    "iokit-property",
    "iokit-registry-entry-class",
    "iokit-trap-number",
    "ipc-posix-name",
    "isp-command",
    "kas-info-selector",
    "kernel-mig-routine",
    "kext-bundle-id",
    "local-name",
    "mac-policy-name",
    "mac-syscall-number",
    "machtrap-number",
    "memorystatus-control-command",
    "message-number",
    "mount-relative-path",
    "notification-name",
    "nvram-variable",
    "path",
    "preference-domain",
    "privilege-id",
    "process-path",
    "semaphore-owner",
    "signing-identifier",
    "socket-domain",
    "socket-option-level",
    "socket-option-name",
    "socket-protocol",
    "syscall-number",
    "sysctl-name",
    "target",
    "target-signing-identifier",
    "task-special-port",
    "uid",
    "vnode-type",
    "xattr",
    "xpc-service-name",
})
# The filters testing something which has several names at once: an IOKit class, and those it inherits from
SEVERAL_NAMES = frozenset({"iokit-registry-entry-class"})
# How many ways of reaching its decisions an answer holds at most
LIMIT = 64

_TOKEN = re.compile(r'\s*(?:(#?)"((?:\\.|[^"\\])*)"|([^\s()"]+))')
_VARIABLE = re.compile(r"\$\{[^}]*\}")
# What a regex of a profile and one of Python do not write the same way
_REGEX_UNSUPPORTED = re.compile(r"\[\[|\(\?|\\[A-Za-z0-9]|[{}]")


@dataclass(frozen=True)
class Condition:
    """A test the query does not decide, and whether it has to match: any of its arguments, or none of them."""

    filter: str
    arguments: tuple[str, ...]
    matches: bool


@dataclass
class Outcome:
    """
    A decision a query leads to.

    Each of the ``conditions`` is a way of reaching it: the tests which have to turn out as told, in their
    order. A single empty one means it is reached whatever the tests which are not decided.
    """

    decision: str
    modifiers: list[str]
    #: The profile whose rule decides: an ancestor of the one which is asked about, when that one delegates
    profile: str
    conditions: list[list[Condition]]
    #: What the message filters of the decision decide, by the operation they filter
    message_filters: dict[str, list["Outcome"]] = field(default_factory=lambda: {})


@dataclass
class Result:
    """The answer to a query: ``verdict`` is allow, deny, or conditional when it depends on the conditions."""

    profile: str
    operation: str
    outcomes: list[Outcome]
    #: Whether some ways of reaching the decisions were left out, there being more than the limit
    truncated: bool = False
    #: What the query could tell to settle the conditions: ``FILTER=``, ``${NAME}``, or an argument
    unsettled: list[str] = field(default_factory=lambda: [])

    @property
    def verdict(self) -> str:
        decisions = {outcome.decision for outcome in self.outcomes}
        return decisions.pop() if len(decisions) == 1 and not self.truncated else "conditional"


def read_argument(source: str) -> tuple[str, list[tuple[str, str]]]:
    """Return the head of the SBPL source of an argument, and its items as (string, regex or symbol, text)."""
    if not source.startswith("("):
        return "", [("symbol", source)]
    items: list[tuple[str, str]] = []
    for match in _TOKEN.finditer(source[1:-1]):
        marker, text, symbol = match.groups()
        if symbol is not None:
            items.append(("symbol", symbol))
        elif marker:
            items.append(("regex", text.replace('\\"', '"')))
        else:
            items.append(("string", re.sub(r"\\(.)", r"\1", text)))
    return (items.pop(0)[1] if items else ""), items


def match_text(kind: str, pattern: str, value: str, variables: Mapping[str, str]) -> Optional[bool]:
    """
    Return whether a value matches a pattern, or None if it cannot be told.

    :param kind: literal, prefix, subpath or regex.
    :param variables: The value of the ``${NAME}`` variables of the pattern.
    """
    pattern = _VARIABLE.sub(lambda name: variables.get(name.group()[2:-1], name.group()), pattern)
    variable = _VARIABLE.search(pattern)
    if kind == "regex":
        # shortcut: a construct Python may read otherwise is not evaluated, translate it once profiles use one
        if variable or _REGEX_UNSUPPORTED.search(pattern) or "\n" in value:
            return None
        try:
            return re.search(pattern, value, re.DOTALL) is not None
        except re.error:
            return None
    if variable:
        # Whatever the variable is, the value has to start like the pattern does
        return None if value.startswith(pattern[: variable.start()]) else False
    if kind == "literal":
        return value == pattern
    if kind == "prefix":
        return value.startswith(pattern)
    if kind == "subpath":
        return value == pattern or value.startswith(pattern.rstrip("/") + "/")
    return None


def _start(kind: str, text: str) -> str:
    """Return what every value a pattern matches starts with."""
    if kind != "regex":
        return text.rstrip("/") if kind == "subpath" else text
    if not text.startswith("^"):
        return ""
    start, i, depth, escaped, bracket = "", 1, 0, False, False
    # An alternative at the top of the regex is another start
    for char in text:
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif bracket or char == "[":
            bracket = char != "]"
        elif char in "()":
            depth += 1 if char == "(" else -1
        elif char == "|" and depth == 0:
            return ""
    while i < len(text):
        char = text[i]
        if char == "\\" and i + 1 < len(text) and not text[i + 1].isalnum():
            char, i = text[i + 1], i + 1
        elif char in ".[]()*+?{}|$^\\":
            return start
        if i + 1 < len(text) and text[i + 1] in "*?{":
            # The character may be missing
            return start
        start, i = start + char, i + 1
    return start


def _region(filter_name: str, argument: str, variables: Mapping[str, str]) -> Optional[tuple[str, str]]:
    """Return the kind (literal, prefix, subpath or regex) and the text of the pattern of an argument, if it has one."""
    head, items = read_argument(argument)
    kind = head if filter_name == "path" else {filter_name: "literal", f"{filter_name}-prefix": "prefix"}.get(head)
    kind = "regex" if head == f"{filter_name}-regex" else kind
    if kind not in ("literal", "prefix", "subpath", "regex") or len(items) != 1:
        return None
    return kind, _VARIABLE.sub(lambda name: variables.get(name.group()[2:-1], name.group()), items[0][1])


def _known_start(kind: str, text: str) -> str:
    variable = _VARIABLE.search(text)
    return _start(kind, text[: variable.start()] if variable else text)


def disjoint(filter_name: str, first: str, second: str, variables: Mapping[str, str]) -> bool:
    """Return whether no value can match two arguments of a filter, when it can be told (False otherwise)."""
    if filter_name in SEVERAL_NAMES:
        return False
    region, other = _region(filter_name, first, variables), _region(filter_name, second, variables)
    if region is None or other is None:
        return False
    for (kind, text), (other_kind, other_text) in ((region, other), (other, region)):
        if kind == "literal" and not _VARIABLE.search(text):
            return match_text(other_kind, other_text, text, {}) is False
    starts = [_known_start(*region), _known_start(*other)]
    return not (starts[0].startswith(starts[1]) or starts[1].startswith(starts[0]))


def contains(filter_name: str, outer: str, inner: str, variables: Mapping[str, str]) -> bool:
    """Return whether every value matching an argument of a filter matches another, when it can be told."""
    region, inner_region = _region(filter_name, outer, variables), _region(filter_name, inner, variables)
    if region is None or inner_region is None or _VARIABLE.search(region[1]):
        return False
    (kind, text), (inner_kind, inner_text) = region, inner_region
    if inner_kind == "literal" and not _VARIABLE.search(inner_text):
        return match_text(kind, text, inner_text, {}) is True
    start = _known_start(inner_kind, inner_text)
    if kind == "prefix":
        return start.startswith(text)
    return kind == "subpath" and start.startswith(text.rstrip("/") + "/")


def _match_symbol(symbol: str, value: str) -> Optional[bool]:
    if symbol == value:
        return True
    # A constant may be named by the profile and numbered by the query, or the other way around
    return False if symbol.isdigit() == value.isdigit() else None


def _any(results: Iterable[Optional[bool]]) -> Optional[bool]:
    results = list(results)
    return True if True in results else None if None in results else False


def merge(ways: list[list[Condition]]) -> list[list[Condition]]:
    """
    Merge the ways which differ by a single test, which must match in both: the merged one matches either argument.
    Two rules allowing two paths under the same other tests are a single way, for instance.
    """
    merged: list[list[Condition]] = []
    for way in ways:
        for i, other in enumerate(merged):
            if len(other) != len(way):
                continue
            differing = [j for j, (a, b) in enumerate(zip(other, way)) if a != b]
            if len(differing) != 1:
                continue
            j = differing[0]
            a, b = other[j], way[j]
            if a.filter == b.filter and a.matches and b.matches:
                arguments = (*a.arguments, *(x for x in b.arguments if x not in a.arguments))
                merged[i] = [*other[:j], Condition(a.filter, arguments, True), *other[j + 1 :]]
                break
        else:
            merged.append(list(way))
    return merged


Alternative = tuple[Condition, ...]
# The ways of reaching each decision, by (the profile it belongs to, the index of its node)
Reached = dict[tuple[str, int], list[Alternative]]


class Query:
    """
    What is known about an operation, to ask the profiles of a graph about it.

    :param values: The values a filter is matched against, by the name of the filter (one of VALUE_FILTERS).
        Several values are several names of the same thing (an IOKit class and those it inherits from).
    :param assumptions: Whether an argument matches, by its SBPL source: ``(system-attribute internal-build)``.
    :param filters: Whether the filters whose name starts with a prefix match, by this prefix.
    :param variables: The value of the ``${NAME}`` variables of the patterns.
    :param entitlements: The entitlements of the process, if they are known.
    :param extensions: The classes of the sandbox extensions the process holds, if they are known: it holds no other.
    :param compact: Leave out of a way of reaching a decision the tests which must not match, when another test of
        it rules out that they do.
    """

    def __init__(
        self,
        graph: Graph,
        values: Optional[Mapping[str, Iterable[str]]] = None,
        assumptions: Optional[Mapping[str, bool]] = None,
        filters: Optional[Mapping[str, bool]] = None,
        variables: Optional[Mapping[str, str]] = None,
        entitlements: Optional[Mapping[str, Any]] = None,
        limit: int = LIMIT,
        extensions: Optional[Iterable[str]] = None,
        compact: bool = False,
    ) -> None:
        self.graph = graph
        self.values = {name: list(items) for name, items in (values or {}).items()}
        unknown = sorted(set(self.values) - VALUE_FILTERS)
        if unknown:
            raise ValueError(
                f"{', '.join(unknown)}: not a filter which tests a single value. Assume its argument instead."
            )
        self.assumptions = dict(assumptions or {})
        self.filters = dict(filters or {})
        self.variables = dict(variables or {})
        self.entitlements = entitlements
        self.limit = limit
        self.extensions = None if extensions is None else frozenset(extensions)
        self.compact = compact
        self.truncated = False
        self._profiles = {profile.name: profile for profile in graph.profiles}
        # The flags a profile may enable, and those the profile which is asked about does (itself, an ancestor)
        self._flags = {flag for profile in graph.profiles for flag in profile.enabled_flags}
        self._enabled: tuple[set[str], set[str]] = (set(), set())
        self._memo: dict[tuple[str, int, Optional[str]], Reached] = {}
        self._relations: dict[tuple[Any, str, str, str], bool] = {}

    # Deciding a test

    def _entitlement(self, name: str, head: str, items: list[tuple[str, str]], loaded: Optional[str]) -> Optional[bool]:
        entitlements = self.entitlements
        if entitlements is None or not items:
            return None
        text = items[0][1]
        if name in ("%entitlement-is-present", "%entitlement-load"):
            return text in entitlements
        if name == "%entitlement-is-bool-true":
            return entitlements.get(text) is True
        if loaded is None:
            return None
        value = entitlements.get(loaded)
        if name == "%entitlement-boolean":
            return value is (text == "#t") if text in ("#t", "#f") else None
        if name == "%entitlement-string":
            if not isinstance(value, str):
                # shortcut: an array of strings is not matched, find out how the kernel does before
                return None if isinstance(value, list) else False
            kind = {"entitlement-value": "literal", "entitlement-value-prefix": "prefix"}.get(head)
            kind = "regex" if head == "entitlement-value-regex" else kind
            return None if kind is None else match_text(kind, text, value, self.variables)
        return None

    def _argument(self, name: str, source: str, loaded: Optional[str]) -> Optional[bool]:
        if source in self.assumptions:
            return self.assumptions[source]
        head, items = read_argument(source)
        if name == "profile-flag" and items:
            # A flag no profile enables is set some other way, and whether a profile gets those of its
            # ancestors is not known
            flag, (own, inherited) = items[0][1], self._enabled
            return True if flag in own else None if flag in inherited or flag not in self._flags else False
        if "entitlement" in name:
            return self._entitlement(name, head, items, loaded)
        if self.extensions is not None and name in ("extension", "extension-class") and items:
            kind = "prefix" if head.endswith("-prefix") else "literal"
            held = _any(match_text(kind, text, e, {}) for _, text in items for e in self.extensions)
            # Which of the extensions which are held a class is tested on is not known
            return held if name == "extension" or held is False else None
        values = self.values.get(name)
        if values is None or not items:
            return None
        if all(kind == "symbol" for kind, _ in items):
            if head != name:
                return None
            return _any(_match_symbol(symbol, value) for _, symbol in items for value in values)
        if name == "path" and head in ("literal", "prefix", "subpath", "regex"):
            kind = head
        elif head in (name, f"{name}-prefix", f"{name}-regex"):
            kind = {name: "literal", f"{name}-prefix": "prefix"}.get(head, "regex")
        else:
            return None
        if (kind == "regex") != all(item == "regex" for item, _ in items):
            return None
        return _any(match_text(kind, text, value, self.variables) for _, text in items for value in values)

    def _test(self, node: GraphNode, loaded: Optional[str]) -> tuple[Optional[bool], tuple[str, ...]]:
        """Return whether a test matches, and the arguments it depends on when this is not known."""
        assert node.filter is not None
        for prefix, matches in self.filters.items():
            if node.filter.startswith(prefix):
                return matches, ()
        results = [self._argument(node.filter, argument, loaded) for argument in node.arguments]
        # The arguments which do not match are out of the question
        return _any(results), tuple(a for a, result in zip(node.arguments, results) if result is None)

    # Walking the graph

    def _cap(self, reached: Reached) -> Reached:
        count = 0
        for key, alternatives in reached.items():
            alternatives = list(dict.fromkeys(alternatives))
            if count + len(alternatives) > self.limit:
                self.truncated = True
                alternatives = alternatives[: max(0, self.limit - count)]
            count += len(alternatives)
            reached[key] = alternatives
        return {key: alternatives for key, alternatives in reached.items() if alternatives}

    def _relation(self, relation: Any, filter_name: str, first: str, second: str) -> bool:
        key = (relation, filter_name, first, second)
        if key not in self._relations:
            self._relations[key] = relation(filter_name, first, second, self.variables)
        return self._relations[key]

    def _contradicts(self, condition: Condition, other: Condition) -> bool:
        """Return whether no value can pass two tests of the same filter as they are told to."""
        if condition.filter != other.filter or condition.filter not in VALUE_FILTERS:
            return False
        if condition.matches and other.matches:
            return all(
                self._relation(disjoint, condition.filter, a, b) for a in condition.arguments for b in other.arguments
            )
        if condition.matches == other.matches:
            return False
        inner, outer = (condition, other) if condition.matches else (other, condition)
        # Every value the one which must match matches is one the other must not match
        return all(any(self._relation(contains, inner.filter, a, b) for a in outer.arguments) for b in inner.arguments)

    def _branch(
        self, condition: Condition, alternatives: list[Alternative], other: list[Alternative]
    ) -> list[Alternative]:
        """Return the ways of reaching a decision through a test which is not decided."""
        opposite = Condition(condition.filter, condition.arguments, not condition.matches)
        result: list[Alternative] = []
        for alternative in alternatives:
            if alternative in other or condition in alternative:
                # Reached whether the test matches or not, or it was already told to
                result.append(alternative)
            elif opposite not in alternative and not any(self._contradicts(condition, c) for c in alternative):
                result.append((condition, *alternative))
        return result

    def _walk(self, profile: str, root: int) -> Reached:
        """Return the decisions which are reached from a node, without recursing: a graph may be deep."""
        nodes, memo = self.graph.nodes, self._memo
        stack: list[tuple[str, int, Optional[str]]] = [(profile, root, None)]
        while stack:
            key = stack[-1]
            _, index, loaded = key
            node = nodes[index]
            if key in memo:
                stack.pop()
            elif node.filter is None:
                memo[key] = {(profile, index): [()]}
            else:
                assert node.match is not None and node.unmatch is not None
                result, arguments = self._test(node, loaded)
                # An entitlement which is loaded is the one the tests which follow are about
                after = node.arguments[0] if node.filter == "%entitlement-load" and node.arguments else loaded
                match, unmatch = (profile, node.match, after), (profile, node.unmatch, loaded)
                followed = [match] if result else [unmatch] if result is False else [match, unmatch]
                missing = [child for child in followed if child not in memo]
                if missing:
                    stack += missing
                elif len(followed) == 1:
                    memo[key] = memo[followed[0]]
                else:
                    condition = Condition(node.filter, arguments, True)
                    opposite = Condition(node.filter, arguments, False)
                    reached: Reached = {}
                    for decision in dict.fromkeys([*memo[match], *memo[unmatch]]):
                        matching, others = memo[match].get(decision, []), memo[unmatch].get(decision, [])
                        reached[decision] = [
                            *self._branch(condition, matching, others),
                            *(way for way in self._branch(opposite, others, matching) if way not in matching),
                        ]
                    memo[key] = self._cap(reached)
        return memo[profile, root, None]

    def _resolve(self, profile: GraphProfile, operation: str, root: int) -> Reached:
        """Return the decisions which are reached, following those which are delegated to the parent profile."""
        reached: Reached = {}
        for (owner, index), alternatives in self._walk(profile.name, root).items():
            parent = self._profiles.get(profile.parent or "")
            if self.graph.nodes[index].decision != "delegate" or parent is None or operation not in parent.operations:
                reached.setdefault((owner, index), []).extend(alternatives)
                continue
            for decision, ways in self._resolve(parent, operation, parent.operations[operation]).items():
                reached.setdefault(decision, []).extend(
                    (*alternative, *(condition for condition in way if condition not in alternative))
                    for alternative in alternatives
                    for way in ways
                    # The parent cannot be told the opposite of what led to it
                    if not any(Condition(c.filter, c.arguments, not c.matches) in alternative for c in way)
                )
        return self._cap(reached)

    def _outcomes(self, profile: GraphProfile, reached: Reached) -> list[Outcome]:
        outcomes: dict[tuple[Any, ...], Outcome] = {}
        for (owner, index), alternatives in reached.items():
            node = self.graph.nodes[index]
            assert node.decision is not None
            key = (owner, node.decision, tuple(node.modifiers), tuple(node.message_filters))
            if key not in outcomes:
                filters = {
                    operation: self._outcomes(profile, self._walk(owner, root))
                    for operation, root in node.message_filters
                }
                outcomes[key] = Outcome(node.decision, list(node.modifiers), owner, [], filters)
            ways = [self._simplify(list(way)) if self.compact else list(way) for way in alternatives]
            outcomes[key].conditions += [
                list(way) for way in dict.fromkeys(map(tuple, ways)) if list(way) not in outcomes[key].conditions
            ]
        if self.compact:
            for outcome in outcomes.values():
                outcome.conditions = merge(outcome.conditions)
        return list(outcomes.values())

    def _simplify(self, way: list[Condition]) -> list[Condition]:
        """
        Leave out the arguments of a test which must match that another test which must match rules out, the tests
        which must not match, when one which must match rules out that they do, and those which must match, when
        another which must match tells they do.
        """

        def related(first: Condition, second: Condition, relation: Any) -> bool:
            # A condition matches when any of its arguments does
            return first.filter == second.filter and all(
                any(relation(first.filter, a, b, self.variables) for a in first.arguments) for b in second.arguments
            )

        def disjoint_conditions(first: Condition, second: Condition) -> bool:
            return all(disjoint(first.filter, a, b, self.variables) for a in first.arguments for b in second.arguments)

        def narrowed(condition: Condition) -> Optional[Condition]:
            # An argument no value of another test which must match can match: it is not the one which matches,
            # nor one which has to be ruled out
            others = [o for o in way if o.matches and o is not condition and o.filter == condition.filter]
            arguments = tuple(
                a
                for a in condition.arguments
                if not any(all(disjoint(o.filter, a, b, self.variables) for b in o.arguments) for o in others)
            )
            if not arguments:
                # A test which must match always keeps one: the way would be impossible, which is not told here
                return None if not condition.matches else condition
            return Condition(condition.filter, arguments, condition.matches)

        way = [c for c in map(narrowed, way) if c is not None]
        kept = list(way)
        for condition in way:
            others = [other for other in kept if other.matches and other is not condition]
            if condition.matches:
                # Every value the other matches matches this one
                implied = any(related(condition, other, contains) for other in others)
            else:
                implied = any(disjoint_conditions(condition, other) for other in others)
            if implied:
                kept.remove(condition)
        return kept

    def _unsettled(self, outcomes: list[Outcome]) -> list[str]:
        found: dict[str, None] = {}
        for outcome in outcomes:
            for way in outcome.conditions:
                for condition in way:
                    given = condition.filter not in VALUE_FILTERS or condition.filter in self.values
                    if not given:
                        found[f"{condition.filter}="] = None
                    for argument in condition.arguments:
                        names = [n for n in _VARIABLE.findall(argument) if n[2:-1] not in self.variables]
                        found.update(dict.fromkeys(names or ([argument] if given else [])))
            for filtered in outcome.message_filters.values():
                found.update(dict.fromkeys(self._unsettled(filtered)))
        return list(found)

    def check(self, profile: str, operation: str, decision: Optional[str] = None) -> Result:
        """
        Return what a profile decides about an operation.

        :param decision: Keep only the ways of reaching this decision (allow, deny...).

        :raises KeyError: if the graph has no such profile, or the profile no such operation.
        """
        self.truncated = False
        subject = self._profiles[profile]
        # What is reached depends on the flags of the profile, down to the rules of its ancestors
        self._memo.clear()
        inherited: set[str] = set()
        seen = {subject.name}
        ancestor = self._profiles.get(subject.parent or "")
        while ancestor is not None and ancestor.name not in seen:
            seen.add(ancestor.name)
            inherited.update(ancestor.enabled_flags)
            ancestor = self._profiles.get(ancestor.parent or "")
        self._enabled = (set(subject.enabled_flags), inherited)
        outcomes = self._outcomes(subject, self._resolve(subject, operation, subject.operations[operation]))
        outcomes = [outcome for outcome in outcomes if decision in (None, outcome.decision)]
        return Result(profile, operation, outcomes, self.truncated, self._unsettled(outcomes))

    def who_can(self, operation: str) -> list[Result]:
        """Return the answer of each profile which may allow an operation."""
        results = [self.check(profile.name, operation) for profile in self.graph.profiles]
        return [result for result in results if any(outcome.decision == "allow" for outcome in result.outcomes)]
