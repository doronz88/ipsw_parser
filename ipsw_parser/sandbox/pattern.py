"""
Decoders of the two string matching programs of a compiled sandbox profile.

A pattern is a trie of literals, variables and byte sets, shared by every string a filter node matches.
A regex is an NFA, kept for the expressions a pattern cannot hold (nested repetitions, mostly).
"""

from dataclasses import dataclass
from typing import Any, Union

REGEX_SPECIAL = frozenset(b".[]()*+?|^$\\{}")


class PatternError(ValueError):
    """A string matching program does not have the expected layout."""


def _escape(byte: int) -> str:
    if byte in REGEX_SPECIAL:
        return "\\" + chr(byte)
    if 0x20 <= byte < 0x7F:
        return chr(byte)
    return f"\\x{byte:02x}"


def _byte_set(ranges: list[tuple[int, int]]) -> str:
    """Render the bytes of inclusive ``ranges`` as a regex atom."""
    members = {byte for low, high in ranges for byte in range(low, high + 1)}
    if len(members) == 256:
        return "."
    negated = len(members) > 128
    if negated:
        members = set(range(256)) - members
    if not negated and len(members) == 1:
        return _escape(min(members))
    # A bracket expression has no escape: its special characters are told by where they are
    first = "]" if ord("]") in members else ""
    last = ("^" if ord("^") in members else "") + ("-" if ord("-") in members else "")
    ordered = sorted(members - set(b"]^-"))
    out = ""
    index = 0
    while index < len(ordered):
        end = index
        while end + 1 < len(ordered) and ordered[end + 1] == ordered[end] + 1:
            end += 1
        out += _class_char(ordered[index])
        if end > index:
            out += ("-" if end > index + 1 else "") + _class_char(ordered[end])
        index = end + 1
    if not first and not out and last.startswith("^") and not negated:
        last = last[::-1]
    return f"[{'^' if negated else ''}{first}{out}{last}]"


def _class_char(byte: int) -> str:
    return chr(byte) if 0x20 <= byte < 0x7F else f"\\x{byte:02x}"


@dataclass(frozen=True)
class String:
    """
    One of the strings a pattern matches.

    ``text`` is plain text unless ``regex``, in which case it is a regular expression which is anchored at
    both ends unless ``prefix`` leaves its end open. ``${NAME}`` stands for a variable in both forms.
    """

    text: str
    regex: bool = False
    prefix: bool = False


def decode_pattern(program: bytes, variables: list[str]) -> list[String]:
    """Return the strings matched by a pattern, in the order of the program."""
    return [_string(parts) for parts in _alternatives(program, variables)]


# A part is the plain text of a literal, or a tuple holding the regex which stands for anything else
Part = Union[str, tuple[str]]
END: Part = ("$",)


def _alternatives(program: bytes, variables: list[str]) -> list[tuple[Part, ...]]:
    """
    Walk every way through a pattern which ends on an accept.

    Each instruction is followed by a link: either to the next instruction, or to both the next one and
    the one to resume from, at the same input position, when it does not match. The matcher also has a
    register to save its input position into and to restore it from, for alternatives which overlap.
    """
    cache: dict[tuple[int, tuple[Part, ...], tuple[Part, ...]], list[tuple[Part, ...]]] = {}

    def walk(position: int, prefix: tuple[Part, ...], mark: tuple[Part, ...]) -> list[tuple[Part, ...]]:
        key = (position, prefix, mark)
        if key in cache:
            return cache[key]
        results: dict[tuple[Part, ...], None] = {}
        while position < len(program):
            opcode = program[position]
            position += 1
            part: Part
            if opcode == 0x06:
                mark = prefix
                continue
            if opcode == 0x05:
                prefix = mark
                continue
            if opcode == 0x07:
                break
            if opcode == 0x0A:
                results[prefix] = None
                break
            if opcode == 0x00:
                part = END
            elif opcode == 0x01:
                index = int.from_bytes(program[position : position + 2], "little")
                position += 2
                part = _variable(index, variables)
            elif opcode == 0x02:
                # Skips to the next occurrence of a byte
                part = (f"[^{_class_char(program[position])}]*{_escape(program[position])}",)
                position += 1
            elif opcode == 0x03:
                # Only at the start of an unanchored regex
                part = (f".*{_escape(program[position])}",)
                position += 1
            elif opcode == 0x04 or 0x40 <= opcode < 0x80:
                length = opcode - 0x3F
                if opcode == 0x04:
                    length = program[position] + 0x41
                    position += 1
                part = program[position : position + length].decode("utf-8", "surrogateescape")
                position += length
            elif opcode == 0x0B:
                count = (program[position] & 0x7F) + 1
                repeated = program[position] & 0x80
                ranges = [(program[position + 1 + 2 * i], program[position + 2 + 2 * i]) for i in range(count)]
                position += 1 + 2 * count
                if repeated:
                    # A repeated set has no link: it carries on with what follows it
                    prefix = (*prefix, (_byte_set(ranges) + "*",))
                    continue
                part = (_byte_set(ranges),)
            elif 0x10 <= opcode < 0x40:
                part = _variable(opcode - 0x10, variables)
            else:
                raise PatternError(f"unknown pattern opcode {opcode:#x} at {position - 1}: {program.hex()}")

            if position >= len(program):
                raise PatternError(f"pattern ends after an instruction: {program.hex()}")
            link = program[position]
            position += 1
            if link == 0x0F:
                prefix = (*prefix, part)
                continue
            if link == 0x08:
                length = int.from_bytes(program[position : position + 2], "little") + 0x81
                position += 2
            elif link >= 0x80:
                length = link - 0x7F
            else:
                raise PatternError(f"unknown pattern link {link:#x} at {position - 1}: {program.hex()}")
            results.update(dict.fromkeys(walk(position, (*prefix, part), mark)))
            position += length
        cache[key] = list(results)
        return cache[key]

    return walk(0, (), ())


def _variable(index: int, variables: list[str]) -> Part:
    if index >= len(variables):
        raise PatternError(f"pattern refers to variable {index}, out of {len(variables)}")
    return ("${" + variables[index] + "}",)


def _string(parts: tuple[Part, ...]) -> String:
    prefix = not parts or parts[-1] is not END
    if not prefix:
        parts = parts[:-1]
    if any(part is END for part in parts):
        raise PatternError("pattern goes on after the end of its input")
    if all(isinstance(part, str) or part[0].startswith("${") for part in parts):
        return String("".join(part if isinstance(part, str) else part[0] for part in parts), prefix=prefix)
    text = ""
    previous = ""
    for part in parts:
        source = part[0] if isinstance(part, tuple) else "".join(map(_escape, part.encode("utf-8", "surrogateescape")))
        if isinstance(part, tuple) and previous and source.startswith(previous + "*"):
            # One of a set followed by any count of them
            source = "+" + source[len(previous) + 1 :]
        text += source
        previous = part[0] if isinstance(part, tuple) and not part[0].startswith("${") else ""
    return String(text, regex=True, prefix=prefix)


def decode_regex(blob: bytes) -> str:
    """Return the source of a compiled regular expression."""
    if blob[:4] != b"\x00\x00\x00\x03":
        raise PatternError(f"unsupported regex version: {blob[:4].hex()}")
    length = int.from_bytes(blob[4:6], "little")
    return _Regex(blob[6 : 6 + length]).source()


# opcode -> length of the instruction, for those which are not a byte set
_REGEX_LENGTHS = {0x02: 2, 0x09: 1, 0x19: 1, 0x29: 1, 0x2F: 3, 0x0A: 3, 0x15: 2}
SPLIT, JUMP, ACCEPT = 0x2F, 0x0A, 0x15

# The syntax tree of a regex: the source of an atom, or ("seq" | "alt", children), or ("*" | "+" | "?", child)
Tree = Union[str, tuple[str, Any]]


class _Regex:
    """
    The NFA of a regular expression: an instruction per atom, plus the splits and jumps of its repetitions
    and alternations. Its source is rebuilt from the shape of the graph, whatever order it is laid out in.
    """

    def __init__(self, program: bytes) -> None:
        self.program = program
        self.end = len(program)
        # position -> (opcode, operand, position of the next instruction)
        self.instructions: dict[int, tuple[int, int, int]] = {}
        position = 0
        while position < self.end:
            opcode = program[position]
            if opcode & 0xF == 0xB and opcode >> 4:
                length = 1 + 2 * (opcode >> 4)
            elif opcode in _REGEX_LENGTHS:
                length = _REGEX_LENGTHS[opcode]
            else:
                raise PatternError(f"unknown regex opcode {opcode:#x} at {position}: {program.hex()}")
            operand = int.from_bytes(program[position + 1 : position + 3], "little") if length == 3 else 0
            self.instructions[position] = (opcode, operand, position + length)
            position += length
        for position, (opcode, operand, _) in self.instructions.items():
            if opcode in (SPLIT, JUMP) and operand not in self.instructions:
                raise PatternError(f"regex jumps into an instruction at {position}: {program.hex()}")

        # A repetition is a jump back to an instruction which is still being walked through:
        # to the split it started at (zero or more), or right after a split, to its body (one or more)
        self.stars: dict[int, tuple[int, int]] = {}  # split -> (first instruction of the body, where it leaves to)
        self.pluses: dict[int, int] = {}  # first instruction of the body -> split after the body
        self.exits: dict[int, int] = {}  # jump back -> where the repetition leaves to
        self._find_loops()
        self.joins = self._post_dominators()

    def _successors(self, position: int) -> list[int]:
        """Where control goes next, a jump back leading to where its repetition leaves to."""
        if position in self.exits:
            return [self.exits[position]]
        opcode, operand, following = self.instructions[position]
        if opcode == ACCEPT:
            return [self.end]
        if opcode == JUMP:
            return [operand]
        if opcode == SPLIT:
            return [following, operand]
        return [following]

    def _find_loops(self) -> None:
        before = {following: position for position, (_, _, following) in self.instructions.items()}
        state: dict[int, int] = {}  # 1 while walked through, 2 once done
        stack: list[tuple[int, int]] = [(0, 0)]
        while stack:
            position, index = stack.pop()
            if position == self.end:
                continue
            state[position] = 1
            opcode, operand, following = self.instructions[position]
            successors = {ACCEPT: [], JUMP: [operand], SPLIT: [following, operand]}.get(opcode, [following])
            if index == len(successors):
                state[position] = 2
                continue
            stack.append((position, index + 1))
            successor = successors[index]
            if state.get(successor) == 1:
                split = before.get(position, -1)
                if opcode != JUMP:
                    raise PatternError(f"unstructured loop at {position}: {self.program.hex()}")
                if self.instructions[successor][0] == SPLIT and self.instructions[successor][2] != position:
                    # The body is the branch the jump back belongs to: the other one for a search of the
                    # start of an unanchored regex, which is laid out after it
                    _, target, fallthrough = self.instructions[successor]
                    body, leave = (fallthrough, target) if position < target else (target, fallthrough)
                    self.stars[successor] = (body, leave)
                    self.exits[position] = leave
                elif self.instructions.get(split, (0, 0, 0))[0] == SPLIT:
                    self.pluses[successor] = split
                    self.exits[position] = self.instructions[split][1]
                else:
                    raise PatternError(f"unstructured loop at {position}: {self.program.hex()}")
            elif successor not in state:
                stack.append((successor, 0))

    def _post_dominators(self) -> dict[int, int]:
        """Return where the branches of each instruction join again, once its repetitions are cut open."""
        order: list[int] = []
        seen = {self.end}
        stack = [(0, iter(self._successors(0)))]
        seen.add(0)
        while stack:
            position, successors = stack[-1]
            for successor in successors:
                if successor not in seen:
                    seen.add(successor)
                    stack.append((successor, iter(self._successors(successor))))
                    break
            else:
                order.append(position)
                stack.pop()
        # Post-order: the successors of an instruction come before it, and get a smaller rank
        rank = {self.end: -1, **{position: index for index, position in enumerate(order)}}
        joins: dict[int, int] = {self.end: self.end}
        for position in order:
            join = -1
            for successor in self._successors(position):
                if join == -1:
                    join = successor
                    continue
                other = successor
                while join != other:
                    while rank[join] > rank[other]:
                        join = joins[join]
                    while rank[other] > rank[join]:
                        other = joins[other]
            joins[position] = join
        return joins

    def source(self) -> str:
        items = self._items(0, self.end, set())
        if items and items[0] == ("*", ("seq", ["."])):
            # What an unanchored regex starts with: the search of where it matches
            del items[0]
        return _render(("seq", items))

    def _atom(self, position: int) -> str:
        opcode = self.program[position]
        if opcode == 0x02:
            return _escape(self.program[position + 1])
        if opcode == 0x09:
            return "."
        if opcode == 0x19:
            return "^"
        if opcode == 0x29:
            return "$"
        ranges: list[tuple[int, int]] = []
        for index in range(opcode >> 4):
            low, high = self.program[position + 1 + 2 * index], self.program[position + 2 + 2 * index]
            # A range which wraps around is the complement of what lies between its bounds
            ranges += [(low, high)] if low <= high else [(low, 255), (0, high)]
        return _byte_set(ranges)

    def _tree(self, position: int, stop: int, entered: set[int]) -> Tree:
        return ("seq", self._items(position, stop, entered))

    def _items(self, position: int, stop: int, entered: set[int]) -> list[Tree]:
        """Return the trees of what is matched from ``position`` until control reaches ``stop``."""
        items: list[Tree] = []
        while position != stop:
            if position == self.end:
                raise PatternError(f"regex does not join at {stop}: {self.program.hex()}")
            opcode, operand, following = self.instructions[position]
            if position in self.pluses and position not in entered:
                split = self.pluses[position]
                items.append(("+", self._tree(position, split, entered | {position})))
                position = self.instructions[split][1]
            elif opcode == SPLIT and position in self.stars:
                body, leave = self.stars[position]
                items.append(("*", self._tree(body, position, entered)))
                position = leave
            elif opcode == SPLIT:
                join = self.joins[position]
                branches = [self._tree(following, join, entered), self._tree(operand, join, entered)]
                items.append(("alt", branches))
                position = join
            elif opcode == JUMP:
                position = operand
            elif opcode == ACCEPT:
                position = self.end
            else:
                items.append(self._atom(position))
                position = following
        return items


def _render(tree: Tree, nested: bool = False) -> str:
    """Return the source of a tree, in parentheses if ``nested`` and it is not a single atom or group."""
    if isinstance(tree, str):
        return tree
    kind, value = tree
    if kind == "seq":
        if len(value) == 1:
            return _render(value[0], nested)
        source = "".join(_render(item) for item in value)
        return f"({source})" if nested else source
    if kind == "alt":
        branches: list[str] = []
        optional = False
        pending = list(value)
        while pending:
            branch = pending.pop(0)
            # An alternation in a branch of its own is one of more than two branches
            while not isinstance(branch, str) and branch[0] == "seq" and len(branch[1]) == 1:
                branch = branch[1][0]
            if not isinstance(branch, str) and branch[0] == "alt":
                pending[:0] = branch[1]
            elif branch == ("seq", []):
                optional = True
            else:
                branches.append(_render(branch))
        if not branches:
            return ""
        if optional and len(branches) == 1:
            return _render(("?", value[0] if value[0] != ("seq", []) else value[1]))
        return f"({'|'.join(branches)}){'?' if optional else ''}"
    return _render(value, nested=True) + kind
