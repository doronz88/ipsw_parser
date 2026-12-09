"""
Decompile the sandbox profiles compiled into a kernelcache back into SBPL.

A compiled profile gives each operation the root of a decision graph: a node tests a filter and leads to another
node whether it matches or not, down to a decision. The graphs of every profile of a collection share their
nodes. The rules they were compiled from are recovered the way the compiler lays them out: an operation tries its
own rules, the latest one first, then goes on with the graph of the operation it falls back to.

Supported: the releases of tables.py, which are told by the names of the operations of the kernel. A profile has
a 16 bytes header, followed by the regex, variable, state flag, profile flag and message filter tables; until
iOS 17, a 14 bytes one and no profile flag; until iOS 16.3, a table of entitlement names as well. Anything else
is refused rather than guessed.
"""

import logging
import struct
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Optional, cast

from ipsw_parser.sandbox.pattern import PatternError, String, decode_pattern, decode_regex
from ipsw_parser.sandbox.tables import SUPPORTED, find_release

logger = logging.getLogger(__name__)

# The header of each layout (see tables.Release), and how many words a profile of a collection has before its nodes
HEADERS = (struct.Struct("<HHBBBBBBHHH"), struct.Struct("<HHBBBxHHH"), struct.Struct("<HHBBHHHHH"))
ENTRIES = (4, 2, 3)
COLLECTION = 0x8000
# Flags of a profile
DISABLE_CALLOUTS, DISABLE_FULL_SYMBOLICATION, EXTENDS, ACCEPT_PROFILE_EXTENSION, ENABLES_FLAGS = 1, 2, 4, 8, 0x800
# Flags of a decision
DENY, DELEGATE, AUTOBOX, INLINE_MODIFIER = 1, 0x400, 0x1000, 0x800000
ALLOW_DECISION = bytes(7)
DENY_DECISION = b"\x05" + bytes(6)
# Kinds of modifiers
FLAG, INTEGER, STRING, MESSAGE_FILTER = 1, 2, 3, 4
# Types of filter arguments
BOOLEAN, BITFIELD, NUMBER, TEXT, NETWORK_ADDRESS, ENTITLEMENT = 1, 2, 3, 4, 8, 9
PATTERNS = (5, 6, 7)
SINK = -1
DEAD = -2
# How the rules of a node are laid out: see _Blob._resolve()
RULE, JOIN, TREE = range(3)
# The filter expressions which always and never apply
TRUE, FALSE = 0, 1
# A filter expression which is shared is given a name from this many leaves on
SHARED = 4
# Rules which take more nodes than this are not told apart by how many they take
REGION = 256
# How many times the rules of a profile may be copied to tell entangled rules apart
BUDGET = 2_000_000
WRAP = 100


class SandboxFormatError(ValueError):
    """The compiled sandbox profiles are not in a supported format: none of them can be read."""


class SandboxDecompileError(ValueError):
    """A profile cannot be decompiled, whatever the others."""


def _quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _regex(source: str) -> str:
    return '#"' + source.replace('"', '\\"') + '"'


class _Profile:
    def __init__(self, name: str, flags: int, parent: Optional[str], enabled: list[str], roots: tuple[int, ...]):
        self.name = name
        self.flags = flags
        self.parent = parent
        self.enabled = enabled
        self.roots = roots


# The rules of an operation, by decreasing priority, as (decision, filter expression)
Rules = list[tuple[int, int]]


class _Blob:
    """A compiled profile, or a collection of them, and the rules of its decision graphs."""

    def __init__(self, blob: bytes, operations: list[str]) -> None:
        self.blob = blob
        # The tables and the layout are those of a release of libsandbox: nothing in the blob tells which one
        release = find_release(operations)
        if release is None:
            raise SandboxFormatError(
                f"unsupported sandbox profile format: its {len(operations)} operations are those of no supported "
                f"release ({SUPPORTED})"
            )
        self.tables = release
        header = HEADERS[release.layout]
        if len(blob) < header.size:
            raise SandboxFormatError("sandbox profile is too short")
        self.flags, node_count, op_count, variable_count, state_count, *counts = header.unpack_from(blob)
        flag_count = policy_count = entitlement_count = 0
        if release.layout == 0:
            flag_count, policy_count, _, profile_count, regex_count, filter_count = counts
        elif release.layout == 1:
            profile_count, regex_count, filter_count = counts
        else:
            profile_count, regex_count, entitlement_count, filter_count = counts
        self.is_collection = self.flags == COLLECTION
        if self.is_collection and not profile_count:
            raise SandboxFormatError("unsupported sandbox profile format: a collection without a profile")
        if len(operations) < op_count:
            raise SandboxFormatError(f"sandbox profile has {op_count} operations, but only {len(operations)} names")
        self.operations = operations
        self.op_count = op_count

        offset = header.size
        tables: list[tuple[int, ...]] = []
        sizes = (regex_count, variable_count, state_count, flag_count, policy_count, entitlement_count, filter_count)
        for count in sizes:
            tables.append(self._words(offset, count))
            offset += 2 * count
        regexes, variables, states, flags, tested_flags, entitlements, self.message_filters = tables
        entries: list[tuple[tuple[int, int, int, int], tuple[int, ...]]] = []
        for _ in range(profile_count if self.is_collection else 1):
            entry = (0, self.flags, 0, 0)
            if self.is_collection:
                # Only the current layout has a parent and enabled flags. What comes third until iOS 16.3 is the
                # message filter the profile registers for mach-kernel-endpoint, which a rule of it applies.
                words = self._words(offset, ENTRIES[release.layout])
                entry = words if release.layout == 0 else (*words[:2], 0, 0)
                offset += 2 * len(words)
            entries.append((cast(tuple[int, int, int, int], entry), self._words(offset, op_count)))
            offset += 2 * op_count
        self.nodes = (offset + 7) & ~7
        self.node_count = node_count
        self.base = self.nodes + 8 * node_count
        if self.base > len(blob):
            raise SandboxFormatError("unsupported sandbox profile format: its nodes do not fit")
        if any(root >= node_count for _, roots in entries for root in roots) or any(
            root >= node_count for root in self.message_filters
        ):
            raise SandboxFormatError("unsupported sandbox profile format: an operation has no node")

        self.variables = [self._text(offset) for offset in variables]
        self.entitlements = [self._text(offset) for offset in entitlements]
        self.regexes = regexes
        # The names a state-flag or a profile-flag filter refers to by index
        self.indexed = {
            "state-flag": [self._text(offset) for offset in states],
            "profile-flag": [self._text(offset) for offset in tested_flags],
        }
        profile_flags = [self._text(offset) for offset in flags]
        self.profiles: list[_Profile] = []
        for (name, profile_flags_, parent, enabled), roots in entries:
            names: list[str] = []
            if self.is_collection and profile_flags_ & ENABLES_FLAGS:
                names = [profile_flags[bit] for bit in self._bits(enabled) if bit < len(profile_flags)]
            # A profile on its own has no header to tell where the name of the profile it extends is: it comes first.
            # Until iOS 17 there is no such name: the only profile to extend is the protobox one.
            extends = profile_flags_ & EXTENDS and (parent or not self.is_collection) and release.layout == 0
            self.profiles.append(
                _Profile(
                    self._text(name) if self.is_collection else "",
                    profile_flags_,
                    self._text(parent) if extends else None,
                    names,
                    roots,
                )
            )

        # The graph, whose equivalent nodes are merged: an identifier is given to a node after those it leads to
        self.raw: dict[int, int] = {}
        self.interned: dict[tuple[Any, ...], int] = {}
        self.decisions: list[Optional[bytes]] = []
        self.tests: list[tuple[int, int]] = []
        self.match: list[int] = []
        self.unmatch: list[int] = []
        # The decisions a node may lead to, as a set of bits
        self.reach: list[int] = []
        self.decision_bits: dict[int, int] = {}
        self.dominators: dict[tuple[int, ...], list[int]] = {}
        # How the rules of each node are laid out, and the node the rules which follow them start at
        self.layouts: list[tuple[int, ...]] = []
        self.following: list[int] = []
        # The decision of each node when none of its tests matches
        self.unmatched: list[int] = []
        self.chains: dict[tuple[int, Optional[int]], tuple[Rules, int]] = {}
        self.splits = 0
        # How many rules the entangled ones of a profile may still be copied into
        self.budget = BUDGET
        # The filter expressions, which are shared: ("leaf", source), ("load", entitlement), ("not", expression),
        # or ("all" | "any", expressions)
        self.forms: list[tuple[str, Any]] = [("all", ()), ("any", ())]
        self.form_ids: dict[tuple[str, Any], int] = {form: index for index, form in enumerate(self.forms)}
        self.conditions: dict[tuple[int, int], int] = {}
        self.formulas: dict[tuple[int, int, tuple[int, ...]], int] = {}

    # Reading the blob

    def _words(self, offset: int, count: int) -> tuple[int, ...]:
        if offset + 2 * count > len(self.blob):
            raise SandboxFormatError("unsupported sandbox profile format: its tables do not fit")
        return struct.unpack_from(f"<{count}H", self.blob, offset)

    def _data(self, offset: int) -> bytes:
        """Return the length-prefixed data at an offset, which is counted in 8 bytes from the end of the nodes."""
        start = self.base + 8 * offset
        if start + 2 > len(self.blob):
            raise SandboxFormatError(f"data offset {offset:#x} is out of the sandbox profile")
        (length,) = struct.unpack_from("<H", self.blob, start)
        return self.blob[start + 2 : start + 2 + length]

    def _text(self, offset: int) -> str:
        return self._data(offset).rstrip(b"\0").decode("utf-8", "replace")

    def _bits(self, offset: int) -> list[int]:
        """Return the bits which are set in the bitmap at an offset."""
        start = self.base + 8 * offset
        if start + 4 > len(self.blob):
            raise SandboxFormatError(f"data offset {offset:#x} is out of the sandbox profile")
        (length,) = struct.unpack_from("<H", self.blob, start + 2)
        bitmap = self.blob[start + 4 : start + 4 + length]
        return [8 * index + bit for index, byte in enumerate(bitmap) for bit in range(8) if byte >> bit & 1]

    # Building the graph

    def _intern(self, key: tuple[Any, ...]) -> int:
        identifier = self.interned.get(key)
        if identifier is not None:
            return identifier
        identifier = self.interned[key] = len(self.decisions)
        if len(key) == 1:
            self.decisions.append(key[0])
            self.tests.append((0, 0))
            self.match.append(SINK)
            self.unmatch.append(SINK)
            self.decision_bits[identifier] = 1 << len(self.decision_bits)
            self.reach.append(self.decision_bits[identifier])
        else:
            filter_id, argument, match, unmatch = cast(tuple[int, int, int, int], key)
            self.decisions.append(None)
            self.tests.append((filter_id, argument))
            self.match.append(match)
            self.unmatch.append(unmatch)
            self.reach.append(self.reach[match] | self.reach[unmatch])
        return identifier

    def _graph(self, root: int) -> int:
        """Return the identifier of the node at an index of the blob."""
        stack = [root]
        visiting: set[int] = set()
        while stack:
            index = stack[-1]
            if index in self.raw:
                stack.pop()
                continue
            node = self.blob[self.nodes + 8 * index : self.nodes + 8 * index + 8]
            if node[0] == 1:
                self.raw[index] = self._intern((node[1:],))
            elif node[0] == 0:
                filter_id, argument, match, unmatch = struct.unpack("<xBHHH", node)
                filters = self.tables.filters
                if max(match, unmatch) >= self.node_count or filters[filter_id & 0x7F : (filter_id & 0x7F) + 1] in (
                    [],
                    [None],
                ):
                    raise SandboxFormatError(f"unsupported sandbox profile format: node {index} is {node.hex()}")
                missing = [child for child in (match, unmatch) if child not in self.raw]
                if missing:
                    if index in visiting:
                        raise SandboxFormatError(f"unsupported sandbox profile format: node {index} leads to itself")
                    visiting.add(index)
                    stack += missing
                    continue
                match, unmatch = self.raw[match], self.raw[unmatch]
                # A test leading to the same node either way decides nothing
                self.raw[index] = match if match == unmatch else self._intern((filter_id, argument, match, unmatch))
            else:
                raise SandboxFormatError(f"unsupported sandbox profile format: node {index} is {node.hex()}")
            stack.pop()
        return self.raw[root]

    def _dominators(self, removed: tuple[int, ...]) -> list[int]:
        """
        Return, for each node, the nearest node every path which does not end on a ``removed`` decision goes through.

        That is where the rules which follow the ones leading to these decisions start. It is SINK when these
        paths have no node in common, and DEAD when all of the paths end on these decisions.
        """
        dominators = self.dominators.setdefault(removed, [])
        for node in range(len(dominators), len(self.decisions)):
            if self.decisions[node] is not None:
                dominators.append(SINK)
                continue
            first, second = (
                DEAD if child in removed or dominators[child] == DEAD else child
                for child in (self.match[node], self.unmatch[node])
            )
            if DEAD in (first, second):
                dominators.append(second if first == DEAD else first)
                continue
            while first != second and SINK not in (first, second):
                if first > second:
                    first = dominators[first]
                else:
                    second = dominators[second]
            dominators.append(first if first == second else SINK)
        return dominators

    def _resolve(self, node: int) -> tuple[int, ...]:
        """
        Tell how the rules of the highest priority of a node are laid out.

        The compiler lays rules out as a chain: the filter of a rule leads to its decision, or else to the next rule.
        It also makes rules which share a test, or which exclude each other, depend on a test they start with.

        :returns: one of
            (RULE, decision): rules of a same decision,
            (JOIN,): rules which depend on the first test, up to the first rule its outcomes have in common,
            (TREE, whether the test matches): all the rules of one outcome of the first test.
        """
        for current in range(len(self.layouts), len(self.decisions)):
            if self.decisions[current] is not None:
                self.layouts.append((TREE,))
                self.following.append(SINK)
                self.unmatched.append(current)
                continue
            match, unmatch = self.match[current], self.unmatch[current]
            unmatched = self.unmatched[unmatch]
            self.unmatched.append(unmatched)
            # The rules of a decision end where every path which does not lead to it goes through. Several
            # decisions may do: the one whose rules take the fewest nodes is the one they were compiled from,
            # the others take the rules which follow as a part of their filter.
            best: Optional[tuple[tuple[bool, int, bool, int], int, int]] = None
            for decision, bit in self.decision_bits.items():
                following = self._dominators((decision,))[current] if self.reach[current] & bit else SINK
                if following in (SINK, DEAD):
                    continue
                size, matched = self._size(current, decision, following)
                # A decision which no test has to match for is what is left by rules, rather than one of theirs.
                # Then, the decision when no test matches is most likely the one of no rule.
                key = (not matched, size, following != unmatched, -following)
                if best is None or key < best[0]:
                    best = (key, decision, following)
            if best is not None:
                self.layouts.append((RULE, best[1]))
                following = best[2]
            else:
                # Both outcomes of the test have rules of their own, up to the first rule they have in common
                following, other = match, unmatch
                while following != other and SINK not in (following, other):
                    if following > other:
                        following = self.following[following]
                    else:
                        other = self.following[other]
                if following == other:
                    self.layouts.append((JOIN,))
                else:
                    # Or else the smallest one is decided first, and the rules go on with the other one
                    first = self._count(match) <= self._count(unmatch)
                    self.layouts.append((TREE, first))
                    following = unmatch if first else match
            self.following.append(following)
        return self.layouts[node]

    def _size(self, node: int, decision: int, following: int) -> tuple[int, bool]:
        """
        Measure the rules which lead from ``node`` to ``decision``, or else to ``following``.

        :returns: how many nodes they take, up to REGION, and whether a test of theirs matches for ``decision``.
        """
        seen = {node}
        stack = [node]
        matched = False
        while stack and len(seen) < REGION:
            current = stack.pop()
            matched = matched or self.match[current] == decision
            for child in (self.match[current], self.unmatch[current]):
                if child not in seen and child not in (decision, following):
                    seen.add(child)
                    stack.append(child)
        return len(seen), matched or bool(stack)

    def _count(self, node: int) -> int:
        """Return how many nodes are reached from ``node``, up to REGION."""
        return self._size(node, SINK, SINK)[0]

    def rules(self, node: int, stop: Optional[int] = None) -> tuple[Rules, int]:
        """
        Return the rules of a graph, by decreasing priority.

        :returns: the rules, and the node which is left: ``stop``, or else the decision when no rule applies.
        """
        key = (node, stop)
        if key in self.chains:
            return self.chains[key]
        rules: Rules = []
        while node != stop and self.decisions[node] is None:
            layout = self._resolve(node)
            following = self.following[node]
            if layout[0] == RULE:
                rules.append((layout[1], self._formula(node, layout[1], (following,))))
                node = following
                continue
            self.splits += 1
            condition = self._condition(node)
            guard = self._negate(condition)
            if layout[0] == TREE and not layout[1]:
                condition, guard = guard, condition
            end = stop if layout[0] == TREE else following
            first, first_end = self.rules(self.unmatch[node] if layout == (TREE, False) else self.match[node], end)
            self._spend(len(first))
            rules += [(decision, self._join("all", (condition, formula))) for decision, formula in first]
            if first_end != end:
                # What this outcome of the test leads to is all decided: the rules which follow need not exclude it
                rules.append((first_end, condition))
                if layout[0] == TREE:
                    node = following
                    continue
            second, second_end = self.rules(self.match[node] if layout == (TREE, False) else self.unmatch[node], end)
            self._spend(len(second))
            if first_end != end:
                rules += second
                node = second_end
            else:
                rules += [(decision, self._join("all", (guard, formula))) for decision, formula in second]
                if second_end != end:
                    rules.append((second_end, guard))
                node = first_end
            if layout[0] == TREE:
                break
        self.chains[key] = (rules, node)
        return rules, node

    def _spend(self, count: int) -> None:
        self.budget -= count
        if self.budget < 0:
            raise SandboxDecompileError("the rules of the profile are too entangled")

    def _region(self, node: int, exits: tuple[int, ...]) -> list[int]:
        """Return the nodes reached from ``node`` before any of ``exits``, those they lead to first."""
        seen = {node}
        stack = [node]
        while stack:
            current = stack.pop()
            for child in (self.match[current], self.unmatch[current]):
                if child not in seen and child not in exits:
                    seen.add(child)
                    stack.append(child)
        return sorted(seen)

    def _cut(self, node: int, targets: tuple[int, ...], others: tuple[int, ...]) -> int:
        """
        Return the nearest node every path from ``node`` to ``targets`` goes through, none of them reaching ``others``.

        :returns: SINK if these paths have no node in common.
        """
        # A node which only leads to the others is on none of these paths: it has no entry
        cuts: dict[int, int] = dict.fromkeys(targets, SINK)
        for current in self._region(node, targets + others):
            children = [child for child in (self.match[current], self.unmatch[current]) if child in cuts]
            if len(children) < 2:
                cuts.update(dict.fromkeys(children[:1] and [current], children[0] if children else SINK))
                continue
            first, second = children
            while first != second and SINK not in (first, second):
                if first > second:
                    first = cuts[first]
                else:
                    second = cuts[second]
            cuts[current] = first if first == second else SINK
        return cuts.get(node, SINK)

    # Building the filter expressions

    def _form(self, kind: str, value: Any) -> int:
        form = (kind, value)
        identifier = self.form_ids.get(form)
        if identifier is None:
            identifier = self.form_ids[form] = len(self.forms)
            self.forms.append(form)
        return identifier

    def _join(self, kind: str, parts: Iterable[int]) -> int:
        """Return the conjunction ("all") or the disjunction ("any") of expressions."""
        absorbing, neutral = (FALSE, TRUE) if kind == "all" else (TRUE, FALSE)
        distinct: dict[int, None] = {}
        for part in parts:
            if part == absorbing:
                return absorbing
            if part != neutral:
                distinct[part] = None
        if len(distinct) < 2:
            return next(iter(distinct), neutral)
        return self._form(kind, tuple(distinct))

    def _negate(self, form: int) -> int:
        if form in (TRUE, FALSE):
            return TRUE + FALSE - form
        kind, value = self.forms[form]
        return value if kind == "not" else self._form("not", form)

    def _formula(self, node: int, accept: int, rejects: tuple[int, ...]) -> int:
        """Return the filter which leads from ``node`` to ``accept``, in a graph which leads to ``rejects`` otherwise."""
        key = (node, accept, rejects)
        if key in self.formulas:
            return self.formulas[key]
        # The filter is a chain of terms, each of which is combined with all of those after it
        chain: list[tuple[str, int]] = []
        while True:
            if node == accept or node in rejects:
                result = TRUE if node == accept else FALSE
                break
            match, unmatch = self.match[node], self.unmatch[node]
            if match == accept:
                chain.append(("any", self._condition(node)))
                node = unmatch
            elif unmatch in rejects:
                chain.append(("all", self._condition(node)))
                node = match
            elif match in rejects:
                chain.append(("all", self._negate(self._condition(node))))
                node = unmatch
            elif unmatch == accept:
                chain.append(("any", self._negate(self._condition(node))))
                node = match
            elif (cut := self._cut(node, (accept,), rejects)) == SINK:
                # Whatever the tests which follow, the filter does not apply
                result = FALSE
                break
            elif cut != accept:
                chain.append(("all", self._formula(node, cut, rejects)))
                node = cut
            elif (cut := self._cut(node, rejects, (accept,))) not in (SINK, *rejects):
                chain.append(("any", self._formula(node, accept, (cut,))))
                node = cut
            else:
                condition = self._condition(node)
                result = self._join(
                    "any",
                    (
                        self._join("all", (condition, self._formula(match, accept, rejects))),
                        self._join("all", (self._negate(condition), self._formula(unmatch, accept, rejects))),
                    ),
                )
                break
        # Terms of a same kind which follow each other are a single expression
        while chain:
            kind = chain[-1][0]
            terms: list[int] = []
            while chain and chain[-1][0] == kind:
                terms.append(chain.pop()[1])
            result = self._join(kind, (*reversed(terms), result))
        self.formulas[key] = result
        return result

    # Rendering the filters

    def _condition(self, node: int) -> int:
        test = self.tests[node]
        if test not in self.conditions:
            self.conditions[test] = self._filter(*test)
        return self.conditions[test]

    def _filter(self, filter_id: int, argument: int) -> int:
        alternate = filter_id & 0x80
        entry = self.tables.filters[filter_id & 0x7F]
        assert entry is not None
        name, kind, aliases = entry
        if kind in PATTERNS:
            if alternate:
                if argument >= len(self.regexes):
                    raise SandboxFormatError(f"filter refers to regex {argument}, out of {len(self.regexes)}")
                source = decode_regex(self._data(self.regexes[argument]))
                return self._form("leaf", f"({self._pattern_name(name, 'regex')} {_regex(source)})")
            strings = decode_pattern(self._data(argument), self.variables)
            return self._join("any", [self._form("leaf", source) for source in self._strings(name, strings)])
        if kind == ENTITLEMENT and argument >= len(self.entitlements):
            raise SandboxFormatError(f"filter refers to entitlement {argument}, out of {len(self.entitlements)}")
        if kind in (TEXT, ENTITLEMENT):
            # Until iOS 16.3, the entitlements are named by their index in a table of their own
            text = self.entitlements[argument] if kind == ENTITLEMENT else self._text(argument)
            if name == "%entitlement-load":
                return self._form("load", text)
            if name in self.indexed:
                if argument >= len(self.indexed[name]):
                    raise SandboxFormatError(f"filter refers to {name} {argument}, out of {len(self.indexed[name])}")
                return self._form("leaf", f"({name} {_quote(self.indexed[name][argument])})")
            if name == "%entitlement-is-bool-true":
                return self._form("leaf", f"(require-entitlement {_quote(text)})")
            return self._form("leaf", f"({name} {_quote(text)})")
        if kind == NETWORK_ADDRESS:
            start = self.base + 8 * argument
            protocol, host, port = struct.unpack_from("<BBH", self.blob, start)
            protocols = {value: alias for alias, value in self.tables.network}
            if protocol not in protocols or host > 1:
                raise SandboxFormatError(f"unknown network filter {self.blob[start : start + 4].hex()}")
            address = f"{'localhost' if host else '*'}:{port or '*'}"
            return self._form("leaf", f"({name} {protocols[protocol]} {_quote(address)})")
        if kind == BOOLEAN:
            if name == "%entitlement-boolean":
                return self._form("leaf", f"(entitlement-value {'#t' if argument else '#f'})")
            return self._form("leaf", f"({name})")
        names: dict[int, str] = {}
        for alias, value in aliases:
            names.setdefault(value, alias)
        if kind == NUMBER and alternate:
            values = " ".join(names.get(value, str(value)) for value in self._bits(argument))
            return self._form("leaf", f"({name} {values})")
        if kind in (NUMBER, BITFIELD):
            value = f"#o{argument:04o}" if name == "file-mode" else names.get(argument, str(argument))
            return self._form("leaf", f"({name} {value})")
        raise SandboxFormatError(f"filter {name} has an argument of unknown type {kind}")

    @staticmethod
    def _pattern_name(name: str, kind: str) -> str:
        if name == "path":
            return kind
        # The compiler has no entitlement-value-prefix
        if name == "%entitlement-string" and kind != "prefix":
            name = "entitlement-value"
        return name if kind == "literal" else f"{name}-{kind}"

    def _strings(self, name: str, strings: list[String]) -> list[str]:
        """Return the filters matching the strings of a pattern."""
        present = {(string.text, string.regex, string.prefix) for string in strings}
        sources: list[str] = []
        for string in strings:
            text = string.text
            # A path and everything below it are a pattern of their own
            below = (text + "/", string.regex, True) in present and not string.prefix
            above = string.prefix and text.endswith("/") and (text[:-1], string.regex, False) in present
            if string.regex:
                if above:
                    continue
                anchored = not text.startswith(".*")
                source = ("^" if anchored else "") + text[0 if anchored else 2 :]
                source += "(/|$)" if below else "" if string.prefix else "$"
                sources.append(f"({self._pattern_name(name, 'regex')} {_regex(source)})")
            elif name == "path" and (below or (string.prefix and text == "/")):
                sources.append(f"(subpath {_quote(text)})")
            elif name == "path" and above:
                continue
            else:
                kind = "prefix" if string.prefix else "literal"
                sources.append(f"({self._pattern_name(name, kind)} {_quote(text)})")
        return sources

    # Rendering the decisions

    def _decision(self, node: int) -> tuple[str, list[str], list[tuple[int, int]]]:
        """Return the action of a decision, its modifiers, and its message filters as (operation, index)."""
        decision = self.decisions[node]
        assert decision is not None
        flags = int.from_bytes(decision[:3], "little")
        if flags & AUTOBOX:
            action, applies = "autobox", 8
        elif flags & DELEGATE:
            action, applies = "delegate", 4
        elif flags & DENY:
            action, applies = "deny", 1
        else:
            action, applies = "allow", 2
        known = AUTOBOX | DELEGATE | INLINE_MODIFIER | (0 if flags & AUTOBOX else DENY)
        matching: list[tuple[str, int]] = []
        table = self.tables.modifiers
        for modifier in table:
            if modifier is not None and modifier[2] == FLAG and modifier[1] & applies:
                known |= modifier[3]
                if flags & modifier[3] == modifier[4]:
                    matching.append((modifier[0], modifier[3]))
        if flags & ~known:
            raise SandboxFormatError(f"decision {decision.hex()} has unknown flags")
        # A modifier whose flag is part of the flag of another one is implied by it
        modifiers = [
            f"(with {name})"
            for name, mask in matching
            if not any(other != mask and other & mask == mask for _, other in matching)
        ]

        identifier, operation, argument = struct.unpack_from("<BBH", decision, 3)
        inline = [(identifier, operation, argument)] if flags & INLINE_MODIFIER else []
        if not flags & INLINE_MODIFIER and identifier:
            # A decision with several of them has their count, and where their list is
            start = self.base + 8 * argument
            inline = [struct.unpack_from("<BBH", self.blob, start + 4 * index) for index in range(identifier)]
        message_filters: list[tuple[int, int]] = []
        for identifier, operation, argument in inline:
            modifier = table[int(identifier)] if identifier < len(table) else None
            if modifier is None:
                raise SandboxFormatError(f"decision {decision.hex()} has unknown modifier {identifier}")
            if modifier[2] == MESSAGE_FILTER:
                if argument >= len(self.message_filters) or operation >= len(self.operations):
                    raise SandboxFormatError(f"decision {decision.hex()} has an unknown message filter")
                message_filters.append((operation, argument))
            elif modifier[2] == STRING:
                modifiers.append(f"(with {modifier[0]} {_quote(self._text(argument))})")
            else:
                names = {value: alias for alias, value in reversed(modifier[5])}
                modifiers.append(f"(with {modifier[0]} {names.get(argument, argument)})")
        return action, modifiers, message_filters

    def _rule(self, decision: int, operation: str, formula: Optional[int], names: dict[int, str]) -> list[str]:
        action, modifiers, message_filters = self._decision(decision)
        body = [*modifiers, *([] if formula is None else self._lines(formula, names))]
        if message_filters:
            body.append("(apply-message-filter")
            for filtered, index in message_filters:
                rules, default = self.rules(self._graph(self.message_filters[index]))
                body += ["\t" + line for line in self._operation(self.operations[filtered], rules, default, names)]
            body.append(")")
        if not body:
            return [f"({action} {operation})"]
        return [f"({action} {operation}", *("\t" + line for line in body), ")"]

    def _operation(self, operation: str, rules: Rules, default: Optional[int], names: dict[int, str]) -> list[str]:
        """Return the rules of an operation: what it does by default, then its rules by increasing priority."""
        lines = [] if default is None else self._rule(default, operation, None, names)
        for decision, formula in reversed(rules):
            lines += self._rule(decision, operation, formula, names)
        return lines

    def _lines(self, form: int, names: dict[int, str], define: bool = False) -> list[str]:
        """Return the lines of a filter expression, the ones it shares with others being referred to by name."""
        if form in names and not define:
            return [names[form]]
        kind, value = self.forms[form]
        if kind == "leaf":
            if len(value) <= WRAP or value.count(" ") < 2 or '"' in value:
                return [value]
            # A long list of values: one per line
            head, *values = value[:-1].split(" ")
            return [head, *("\t" + item for item in values[:-1]), "\t" + values[-1] + ")"]
        if kind == "load":
            return [f"(%entitlement-load {_quote(value)})"]
        if kind == "not":
            inner = self._lines(value, names)
            if len(inner) == 1:
                return [f"(require-not {inner[0]})"]
            return [f"(require-not {inner[0]}", *inner[1:-1], inner[-1] + ")"]
        children: list[str] = []
        for index, child in enumerate(value):
            if self.forms[child][0] == "load" and kind == "all" and index + 1 < len(value):
                # The value of an entitlement is tested by the filters which follow its loading
                rest = self._lines(self._join("all", value[index + 1 :]), names)
                head = f"(require-entitlement {_quote(cast(str, self.forms[child][1]))}"
                children += [f"{head} {rest[0]})"] if len(rest) == 1 else [head, *("\t" + line for line in rest), ")"]
                if index == 0:
                    return children
                break
            lines = self._lines(child, names)
            if self.forms[child][0] == kind and child not in names:
                # An expression of the same kind which is not shared is part of this one
                lines = [line[1:] for line in lines[1:-1]]
            children += lines
        return [f"(require-{kind}", *("\t" + line for line in children), ")"]

    def _shared(self, roots: Iterable[int]) -> dict[int, str]:
        """Name the filter expressions which are used more than once by those of ``roots``, the nested ones first."""
        uses: dict[int, int] = {}
        stack = list(roots)
        while stack:
            form = stack.pop()
            uses[form] = uses.get(form, 0) + 1
            if uses[form] == 1:
                kind, value = self.forms[form]
                stack += [value] if kind == "not" else value if kind in ("all", "any") else []
        leaves: dict[int, int] = {}
        names: dict[int, str] = {}
        for form in sorted(uses):
            kind, value = self.forms[form]
            if kind in ("all", "any"):
                leaves[form] = sum(1 if child in names else leaves[child] for child in value)
            else:
                leaves[form] = leaves[value] if kind == "not" else 1
            if uses[form] > 1 and kind in ("all", "any") and leaves[form] >= SHARED:
                names[form] = f"_filter{len(names)}"
        return names

    def _message_filter_rules(self, rules: Rules, default: Optional[int]) -> list[int]:
        """Return the filter expressions of rules, and of the message filters of their decisions."""
        forms = [formula for _, formula in rules]
        decisions = {decision for decision, _ in rules}
        if default is not None:
            decisions.add(default)
        for decision in decisions:
            for _, index in self._decision(decision)[2]:
                forms += self._message_filter_rules(*self.rules(self._graph(self.message_filters[index])))
        return forms

    # Rendering the profiles

    def _fallback(self, operation: str, graphs: dict[str, int], version: int) -> int:
        """Return the graph of an operation which has no rule of its own."""
        if operation in self.tables.preludes[version]:
            return self._intern((ALLOW_DECISION,))
        fallback = self.tables.fallbacks.get(operation)
        if fallback is None:
            # An operation which is not known falls back to the nearest one it is named after
            base = operation.rstrip("*")
            groups = [
                name for name in graphs if name.endswith("*") and name != operation and base.startswith(name[:-1] + "-")
            ]
            fallback = max(groups, key=len, default="default")
        if isinstance(fallback, str):
            return graphs.get(fallback, graphs["default"])
        return self._intern((ALLOW_DECISION if fallback else DENY_DECISION,))

    def source(self, profile: _Profile) -> str:
        """Return the SBPL source of a profile."""
        names = self.operations[: self.op_count]
        if not names or names[0] != "default":
            raise SandboxFormatError("the first operation is not default")
        self.budget = BUDGET
        graphs = {name: self._graph(root) for name, root in zip(names, profile.roots)}

        # The version of the language is not kept: the one whose prelude explains the most of the profile is it
        def explicit(version: int) -> int:
            return sum(graphs[name] != self._fallback(name, graphs, version) for name in names[1:])

        preludes, fallbacks = self.tables.preludes, self.tables.fallbacks
        version = min(sorted(preludes), key=explicit)
        header = [f"(version {version})"]
        if profile.parent is not None:
            header.append(f"(%extends-builtin {_quote(profile.parent)})")
        elif self.tables.layout and profile.flags & EXTENDS:
            header.append("(extends protobox)")
        header += [f"(enable-profile-flag {_quote(flag)})" for flag in profile.enabled]
        for flag, directive in (
            (DISABLE_CALLOUTS, "disable-callouts"),
            (DISABLE_FULL_SYMBOLICATION, "disable-full-symbolication"),
            (ACCEPT_PROFILE_EXTENSION, "accept-profile-extension"),
        ):
            if profile.flags & flag:
                header.append(f"({directive})")

        # An operation has the rules which are not those of the operation it falls back to
        operations: list[tuple[str, Rules, Optional[int]]] = [("default", *self.rules(graphs["default"]))]
        # A reader cannot tell what the compiler decides by itself, whatever the default of the profile is
        implicit: list[str] = []
        for name in names[1:]:
            fallback = self._fallback(name, graphs, version)
            if graphs[name] != fallback:
                rules, end = self.rules(graphs[name], fallback)
                operations.append((name, rules, None if end == fallback else end))
            elif fallback != graphs["default"] and (name in preludes[version] or fallbacks.get(name) is False):
                implicit.append(f";; ({'allow' if name in preludes[version] else 'deny'} {name})")

        shared = self._shared(
            form for _, rules, default in operations for form in self._message_filter_rules(rules, default)
        )
        blocks = [header]
        if implicit:
            blocks.append([
                ";; implicit: the profile has no rule for the operations below. The compiler decides them by",
                f";; itself, whatever the default of the profile is: (version {version}) allows some of them, and the",
                ";; others are denied unless a rule allows them. They are listed for the reader only.",
                *implicit,
            ])
        if shared:
            blocks.append([])
            for form, name in shared.items():
                lines = self._lines(form, shared, define=True)
                blocks[-1] += [f"(define {name}", *("\t" + line for line in lines), ")"]
        blocks += [self._operation(name, rules, default, shared) for name, rules, default in operations]
        return "\n\n".join("\n".join(block) for block in blocks) + "\n"


def _decompile(blob: _Blob, profile: _Profile) -> str:
    try:
        return blob.source(profile)
    except (SandboxFormatError, PatternError, struct.error, IndexError, UnicodeDecodeError, RecursionError) as e:
        raise SandboxDecompileError(str(e) or type(e).__name__) from e


def decompile_collection(
    blob: bytes, operations: list[str], errors: Optional[dict[str, SandboxDecompileError]] = None
) -> dict[str, str]:
    """
    Decompile each profile of a compiled collection into SBPL.

    :param operations: The names of the sandbox operations of the kernel the collection is from, in their order.
    :param errors: Filled with the error of each profile which cannot be decompiled, by its name.
    :returns: The source of each profile by its name, in the order of the collection. A profile which cannot be
        decompiled is left out, with a warning.
    :raises SandboxFormatError: if the collection is not in a supported format.
    """
    collection = _Blob(blob, operations)
    if not collection.is_collection:
        raise SandboxFormatError("not a collection of sandbox profiles")
    sources: dict[str, str] = {}
    for profile in collection.profiles:
        try:
            sources[profile.name] = _decompile(collection, profile)
        except SandboxDecompileError as e:
            logger.warning(f"failed to decompile sandbox profile {profile.name}: {e}")
            if errors is not None:
                errors[profile.name] = e
    return sources


def decompile_profile(blob: bytes, operations: list[str]) -> str:
    """
    Decompile a single compiled profile, such as the platform profile, into SBPL.

    :param operations: The names of the sandbox operations of the kernel the profile is from, in their order.
    :raises SandboxFormatError: if the profile is not in a supported format.
    :raises SandboxDecompileError: if the profile cannot be decompiled.
    """
    profile = _Blob(blob, operations)
    if profile.is_collection:
        raise SandboxFormatError("a collection of sandbox profiles, not a single one")
    return _decompile(profile, profile.profiles[0])


@dataclass
class GraphNode:
    """
    A node of the decision graph of compiled profiles: either a test or a decision.

    A test has the name of its ``filter``, the SBPL source of each of the ``arguments`` it matches any of, and
    the index of the node it leads to whether it matches (``match``) or not (``unmatch``).
    A decision has its ``decision`` (allow, deny, delegate or autobox), the SBPL source of its ``modifiers``, and
    its ``message_filters`` as (operation, index of the node its rules start at).
    """

    index: int
    filter: Optional[str] = None
    arguments: list[str] = field(default_factory=lambda: [])
    match: Optional[int] = None
    unmatch: Optional[int] = None
    decision: Optional[str] = None
    modifiers: list[str] = field(default_factory=lambda: [])
    message_filters: list[tuple[str, int]] = field(default_factory=lambda: [])


@dataclass
class GraphProfile:
    """A compiled profile: the index of the node each of its operations starts at, by the name of the operation."""

    name: str
    parent: Optional[str]
    enabled_flags: list[str]
    operations: dict[str, int]


@dataclass
class Graph:
    """The decision graph of a compiled profile or collection: its nodes are shared by its profiles."""

    profiles: list[GraphProfile]
    nodes: dict[int, GraphNode]


def parse_graph(blob: bytes, operations: list[str]) -> Graph:
    """
    Return the decision graph of a compiled profile, or of a collection of them, as it is compiled.

    The nodes are the ones which are reached from an operation or a message filter, by their index in the blob.

    :param operations: The names of the sandbox operations of the kernel the blob is from, in their order.
    :raises SandboxFormatError: if the blob is not in a supported format.
    """
    parsed = _Blob(blob, operations)
    profiles = [
        GraphProfile(profile.name, profile.parent, profile.enabled, dict(zip(operations, profile.roots)))
        for profile in parsed.profiles
    ]
    nodes: dict[int, GraphNode] = {}
    pending = [root for profile in parsed.profiles for root in profile.roots]
    try:
        while pending:
            index = pending.pop()
            if index in nodes:
                continue
            identifier = parsed._graph(index)  # pyright: ignore[reportPrivateUsage]
            raw = parsed.blob[parsed.nodes + 8 * index : parsed.nodes + 8 * index + 8]
            if raw[0] == 1:
                action, modifiers, filters = parsed._decision(identifier)  # pyright: ignore[reportPrivateUsage]
                roots = [(parsed.operations[operation], parsed.message_filters[root]) for operation, root in filters]
                nodes[index] = GraphNode(index, decision=action, modifiers=modifiers, message_filters=roots)
                pending += [root for _, root in roots]
            else:
                filter_id, argument, match, unmatch = struct.unpack("<xBHHH", raw)
                entry = parsed.tables.filters[int(filter_id) & 0x7F]
                assert entry is not None
                form = parsed._filter(filter_id, argument)  # pyright: ignore[reportPrivateUsage]
                kind, value = parsed.forms[form]
                arguments = cast(list[str], [parsed.forms[item][1] for item in value] if kind == "any" else [value])
                nodes[index] = GraphNode(index, entry[0], arguments, match, unmatch)
                pending += [match, unmatch]
    except (PatternError, struct.error, IndexError, UnicodeDecodeError) as e:
        raise SandboxFormatError(str(e)) from e
    return Graph(profiles, nodes)
