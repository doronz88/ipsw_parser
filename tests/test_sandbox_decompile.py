import logging
import os
import struct
from pathlib import Path
from typing import Optional

import pytest

from ipsw_parser.sandbox import (
    SandboxDecompileError,
    SandboxFormatError,
    decompile,
    decompile_collection,
    decompile_profile,
    parse_graph,
    tables,
)
from ipsw_parser.sandbox.pattern import String, decode_pattern, decode_regex

PATH, GLOBAL_NAME, TARGET, EXTENSION, VNODE_TYPE, MESSAGE_NUMBER, PROFILE_FLAG = 1, 6, 0x0E, 0x17, 0x1D, 0x47, 0x5D
ALLOW, DENY, DENY_NO_REPORT, DELEGATE = 0, 5, 1, 0x400
MESSAGE_FILTER = 0x15
EXTENDS, ENABLES_FLAGS = 4, 0x800


def _literal(text: str) -> bytes:
    return bytes([0x3F + len(text)]) + text.encode() + b"\x0f\x00\x0f\x0a"


def _subpath(text: str) -> bytes:
    return bytes([0x3F + len(text)]) + text.encode() + b"\x0f\x40/\x80\x0a\x00\x0f\x0a"


class Blob:
    """Builds a compiled profile, or a collection of them, out of its nodes and of the data they refer to."""

    def __init__(self) -> None:
        self.nodes: list[bytes] = []
        self.data = b""

    def add(self, payload: bytes, prefixed: bool = True) -> int:
        """Add data, and return the offset the nodes refer to it by."""
        offset = len(self.data) // 8
        self.data += (struct.pack("<H", len(payload)) if prefixed else b"") + payload
        self.data += bytes(-len(self.data) % 8)
        return offset

    def string(self, text: str) -> int:
        return self.add(text.encode() + b"\0")

    def test(self, filter_id: int, argument: int, match: int, unmatch: int) -> int:
        self.nodes.append(struct.pack("<BBHHH", 0, filter_id, argument, match, unmatch))
        return len(self.nodes) - 1

    def decision(self, flags: int, modifier: bytes = bytes(4)) -> int:
        self.nodes.append(b"\x01" + flags.to_bytes(3, "little") + modifier)
        return len(self.nodes) - 1

    def build(
        self,
        profiles: list[tuple[int, int, int, int, list[int]]],
        collection: bool = True,
        variables: tuple[int, ...] = (),
        enabled_flags: tuple[int, ...] = (),
        tested_flags: tuple[int, ...] = (),
        message_filters: tuple[int, ...] = (),
        regexes: tuple[int, ...] = (),
        entitlements: tuple[int, ...] = (),
        layout: int = 0,
    ) -> bytes:
        """
        Each profile is its name, flags, parent, enabled flags and the node of each operation.

        Only the layout 0 has profile flags: their tables, and the parent and the enabled flags of a profile.
        Only the layout 2 has a table of entitlements.
        """
        tables = (regexes, variables, (), enabled_flags, tested_flags, entitlements, message_filters)
        start = (0x8000 if collection else profiles[0][1], len(self.nodes), len(profiles[0][4]), len(variables))
        end = (len(profiles), len(regexes), len(message_filters))
        if layout == 0:
            blob = struct.pack("<HHB5BHHH", *start, 0, len(enabled_flags), len(tested_flags), 0, *end)
        elif layout == 1:
            blob = struct.pack("<HHB3BHHH", *start, 0, 0, *end)
        else:
            blob = struct.pack("<HHBBH4H", *start, 0, *end[:2], len(entitlements), end[2])
        blob += b"".join(struct.pack(f"<{len(table)}H", *table) for table in tables)
        for name, flags, parent, enabled, roots in profiles:
            if collection:
                blob += struct.pack(("<4H", "<2H", "<3H")[layout], *(name, flags, parent, enabled)[: (4, 2, 3)[layout]])
            blob += struct.pack(f"<{len(roots)}H", *roots)
        blob += bytes(-len(blob) % 8)
        return blob + b"".join(self.nodes) + self.data


LATEST = next(reversed(tables.RELEASES.values()))


@pytest.fixture(autouse=True)
def release(monkeypatch: pytest.MonkeyPatch) -> None:
    """The profiles of these tests have a few operations only: they are those of the latest release."""
    monkeypatch.setattr(decompile, "find_release", lambda operations: tables.find_release(operations) or LATEST)


def test_pattern_strings() -> None:
    variables = ["HOME", "TMP"]
    assert decode_pattern(_literal("/a/b"), variables) == [String("/a/b")]
    assert decode_pattern(_subpath("/a/b"), variables) == [String("/a/b/", prefix=True), String("/a/b")]
    # A shared start, followed by what tells the strings apart
    assert decode_pattern(b"\x43com.\x0f\x40a\x82\x00\x0f\x0a\x40b\x0f\x00\x0f\x0a", variables) == [
        String("com.a"),
        String("com.b"),
    ]
    assert decode_pattern(b"\x42/a/\x0f\x10\x0f\x41/b\x0f\x0a", variables) == [String("/a/${HOME}/b", prefix=True)]
    long_literal = "/" + "a" * 70
    assert decode_pattern(b"\x04\x06" + long_literal.encode() + b"\x0f\x00\x0f\x0a", variables) == [
        String(long_literal)
    ]


def test_pattern_regex_constructs() -> None:
    # ^/a/[^/]+/b$: a byte set, then a skip to the next slash
    assert decode_pattern(b"\x42/a/\x0f\x0b\x01\x30\xff\x00\x2e\x0f\x02/\x0f\x40b\x0f\x00\x0f\x0a", []) == [
        String("/a/[^/]+/b", regex=True)
    ]
    # ^/a/b+c$: a repeated set has no link to what follows it
    assert decode_pattern(b"\x43/a/b\x0f\x0b\x80bb\x40c\x0f\x00\x0f\x0a", []) == [String("/a/bb*c", regex=True)]
    # An unanchored regex starts by searching for its first byte
    assert decode_pattern(b"\x03.\x0f\x42txt\x0f\x00\x0f\x0a", []) == [String(".*\\.txt", regex=True)]


def test_pattern_alternatives_which_overlap() -> None:
    # ^/a/[^/]+/c | ^/a/[^/]+$ | /a/x/d: the input position is saved (06) and restored (05), and 07 gives up
    program = bytes.fromhex("422f612f0f0642782f648200800a050b0130ff002e0f06022f834063800a050b8130ff002e00800a05070f")
    assert decode_pattern(program, []) == [
        String("/a/x/d"),
        String("/a/[^/]+/c", regex=True, prefix=True),
        String("/a/[^/]+", regex=True),
    ]


def test_pattern_long_block() -> None:
    names = [letter * 40 for letter in "abcdefgh"]
    # The last string of a block has nothing to resume from when it does not match
    block = b"".join(b"\x67" + name.encode() + b"\x82\x00\x0f\x0a" for name in names[:-1])
    block += b"\x67" + names[-1].encode() + b"\x0f\x00\x0f\x0a"
    program = b"\x40/\x0f\x41a/\x08" + struct.pack("<H", len(block) - 0x81) + block + b"\x41b/\x0f\x40x\x0f\x00\x0f\x0a"
    assert decode_pattern(program, []) == [*(String(f"/a/{name}") for name in names), String("/b/x")]


@pytest.mark.parametrize(
    ("program", "source"),
    [
        ("19022f0261022f2f0e00090a07000262291500", "^/a/.*b$"),
        ("19022f0261022f1b302e2f10000a07002f1700022f1500290a1500", "^/a/[^/]+(/|$)"),
        ("19022f0261022f027802792f11000a0700291500", "^/a/(xy)+$"),
        ("19022f026d026e02741b31392f15001b30390a0c002f1c00022f1500290a1a00", "^/mnt[1-9][0-9]*(/|$)"),
        # The search an unanchored regex starts with is not part of its source
        ("2f07000261150009" + "0a0000", "a"),
    ],
)
def test_regex(program: str, source: str) -> None:
    code = bytes.fromhex(program)
    assert decode_regex(b"\x00\x00\x00\x03" + struct.pack("<H", len(code)) + code) == source


# The last one is not an operation of a profile: it is one of its message filters
OPERATIONS = ["default", "file-read*", "file-read-data", "mach-lookup", "mach-message-send"]


def test_rules_are_ordered_by_priority() -> None:
    blob = Blob()
    allow, deny, quiet = blob.decision(ALLOW), blob.decision(DENY), blob.decision(DENY_NO_REPORT)
    below = blob.test(PATH, blob.add(_subpath("/a")), allow, deny)
    read = blob.test(PATH, blob.add(_literal("/a/b")), quiet, below)
    lookup = blob.test(GLOBAL_NAME, blob.add(_literal("com.apple.a")), deny, allow)
    compiled = blob.build([(0, 0, 0, 0, [deny, read, read, lookup])], collection=False)

    # The rule which is tried first comes last. file-read-data has the rules of file-read*, which it falls back to.
    assert decompile_profile(compiled, OPERATIONS) == (
        "(version 1)\n"
        "\n"
        "(deny default)\n"
        "\n"
        "(allow file-read*\n"
        '\t(subpath "/a")\n'
        ")\n"
        "(deny file-read*\n"
        "\t(with no-report)\n"
        '\t(literal "/a/b")\n'
        ")\n"
        "\n"
        "(allow mach-lookup)\n"
        "(deny mach-lookup\n"
        '\t(global-name "com.apple.a")\n'
        ")\n"
    )


def test_what_the_compiler_decides_by_itself_is_a_comment() -> None:
    blob = Blob()
    allow, deny = blob.decision(ALLOW), blob.decision(DENY)
    compiled = blob.build([(0, 0, 0, 0, [allow, deny, allow])], collection=False)

    # file-write-setugid is denied unless a rule allows it, whereas job-creation got such a rule
    source = decompile_profile(compiled, ["default", "file-write-setugid", "job-creation"])
    assert source.splitlines()[-5:] == [
        ";; (deny file-write-setugid)",
        "",
        "(allow default)",
        "",
        "(allow job-creation)",
    ]
    assert all(line.startswith(";; ") for line in source.split("\n\n")[1].splitlines())


def test_filters_are_combined() -> None:
    blob = Blob()
    allow, deny = blob.decision(ALLOW), blob.decision(DENY)
    directory = blob.test(VNODE_TYPE, 2, allow, deny)
    extension = blob.test(EXTENSION, blob.string("com.apple.read"), directory, deny)
    either = blob.test(PATH, blob.add(_literal("/b")), extension, deny)
    read = blob.test(GLOBAL_NAME, blob.add(_literal("x")), extension, either)
    compiled = blob.build([(0, 0, 0, 0, [deny, read, deny, deny])], collection=False)

    assert decompile_profile(compiled, OPERATIONS) == (
        "(version 1)\n"
        "\n"
        "(deny default)\n"
        "\n"
        "(allow file-read*\n"
        "\t(require-all\n"
        "\t\t(require-any\n"
        '\t\t\t(global-name "x")\n'
        '\t\t\t(literal "/b")\n'
        "\t\t)\n"
        '\t\t(extension "com.apple.read")\n'
        "\t\t(vnode-type DIRECTORY)\n"
        "\t)\n"
        ")\n"
        "\n"
        "(deny file-read-data)\n"
    )


def _collection(broken: bool = False) -> bytes:
    blob = Blob()
    allow, deny, delegate = blob.decision(ALLOW), blob.decision(DENY), blob.decision(DELEGATE)
    numbers = blob.test(MESSAGE_NUMBER, 7, allow, deny)
    filtered = blob.decision(ALLOW | 0x800000, bytes([MESSAGE_FILTER, OPERATIONS.index("mach-message-send")]) + b"\0\0")
    lookup = blob.test(GLOBAL_NAME, blob.add(b"\x7e" if broken else _literal("com.apple.a")), filtered, delegate)
    flagged = blob.test(PROFILE_FLAG, 0, allow, deny)
    base, child, flag = blob.string("base"), blob.string("child"), blob.string("some-rules")
    enabled = blob.add(struct.pack("<HHB", 1, 1, 1), prefixed=False)
    return blob.build(
        [
            (base, 0, 0, 0, [flagged, flagged, flagged, flagged]),
            (child, EXTENDS | ENABLES_FLAGS, base, enabled, [delegate, delegate, delegate, lookup]),
        ],
        enabled_flags=(flag,),
        tested_flags=(flag,),
        message_filters=(numbers,),
    )


def test_collection() -> None:
    assert decompile_collection(_collection(), OPERATIONS) == {
        "base": '(version 1)\n\n(deny default)\n(allow default\n\t(profile-flag "some-rules")\n)\n',
        "child": (
            "(version 1)\n"
            '(%extends-builtin "base")\n'
            '(enable-profile-flag "some-rules")\n'
            "\n"
            "(delegate default)\n"
            "\n"
            "(allow mach-lookup\n"
            '\t(global-name "com.apple.a")\n'
            "\t(apply-message-filter\n"
            "\t\t(deny mach-message-send)\n"
            "\t\t(allow mach-message-send\n"
            "\t\t\t(message-number 7)\n"
            "\t\t)\n"
            "\t)\n"
            ")\n"
        ),
    }


def test_a_profile_which_fails_is_left_out(caplog: pytest.LogCaptureFixture) -> None:
    errors: dict[str, SandboxDecompileError] = {}
    with caplog.at_level(logging.WARNING):
        sources = decompile_collection(_collection(broken=True), OPERATIONS, errors)

    assert list(sources) == ["base"]
    assert list(errors) == ["child"]
    assert "child" in caplog.text


@pytest.mark.parametrize("blob", [b"", b"\x00" * 64, b"\xff" * 64, _collection()[:40]])
def test_unsupported_format(blob: bytes) -> None:
    with pytest.raises(SandboxFormatError):
        decompile_collection(blob, OPERATIONS)


def test_operations_of_an_unknown_release_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(decompile, "find_release", tables.find_release)

    with pytest.raises(SandboxFormatError, match="no supported release"):
        decompile_collection(_collection(), OPERATIONS)


def test_collection_of_a_release_without_profile_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    blob = Blob()
    deny, delegate = blob.decision(DENY), blob.decision(DELEGATE)
    profiles = [(blob.string("base"), 0, 0, 0, [deny, deny]), (blob.string("child"), EXTENDS, 0, 0, [delegate, deny])]
    legacy, current = blob.build(profiles, layout=1), blob.build(profiles)
    monkeypatch.setattr(decompile, "find_release", lambda operations: LATEST._replace(layout=1))

    # The only profile which could be extended had no name
    assert decompile_collection(legacy, OPERATIONS[:2]) == {
        "base": "(version 1)\n\n(deny default)\n",
        "child": "(version 1)\n(extends protobox)\n\n(delegate default)\n\n(deny file-read*)\n",
    }
    # The layout is the one of the release, whatever the blob looks like
    with pytest.raises(SandboxFormatError):
        decompile_collection(current, OPERATIONS[:2])


def test_collection_of_a_release_with_a_table_of_entitlements(monkeypatch: pytest.MonkeyPatch) -> None:
    filters = [entry and (entry[0], 9 if "entitlement" in entry[0] else entry[1], entry[2]) for entry in LATEST.filters]
    monkeypatch.setattr(decompile, "find_release", lambda operations: LATEST._replace(layout=2, filters=filters))
    present = next(index for index, entry in enumerate(filters) if entry and entry[0] == "%entitlement-is-present")
    blob = Blob()
    allow, deny = blob.decision(ALLOW), blob.decision(DENY)
    # The entitlement is the second one of the table, rather than where its name is
    entitled = blob.test(present, 1, allow, deny)
    names = (blob.string("com.apple.a"), blob.string("com.apple.b"))
    compiled = blob.build([(blob.string("only"), 0, 0, 0, [deny, entitled])], entitlements=names, layout=2)

    assert decompile_collection(compiled, OPERATIONS[:2]) == {
        "only": '(version 1)\n\n(deny default)\n\n(allow file-read*\n\t(%entitlement-is-present "com.apple.b")\n)\n'
    }
    out_of_table = Blob()
    out_of_table.test(present, 2, out_of_table.decision(ALLOW), out_of_table.decision(DENY))
    compiled = out_of_table.build([(out_of_table.string("only"), 0, 0, 0, [2, 2])], layout=2)
    assert decompile_collection(compiled, OPERATIONS[:2]) == {}


def test_single_profile_is_not_a_collection() -> None:
    with pytest.raises(SandboxFormatError):
        decompile_profile(_collection(), OPERATIONS)


def test_graph() -> None:
    graph = parse_graph(_collection(), OPERATIONS)

    child = graph.profiles[1]
    assert (child.name, child.parent, child.enabled_flags) == ("child", "base", ["some-rules"])
    lookup = graph.nodes[child.operations["mach-lookup"]]
    assert (lookup.filter, lookup.arguments) == ("global-name", ['(global-name "com.apple.a")'])
    assert lookup.match is not None and lookup.unmatch is not None
    matched = graph.nodes[lookup.match]
    assert (matched.decision, graph.nodes[lookup.unmatch].decision) == ("allow", "delegate")
    ((operation, start),) = matched.message_filters
    assert (operation, graph.nodes[start].arguments) == ("mach-message-send", ["(message-number 7)"])


@pytest.fixture
def kernelcache() -> Path:
    path: Optional[str] = os.environ.get("IPSW_PARSER_TEST_KERNELCACHE")
    if path is None:
        pytest.skip("IPSW_PARSER_TEST_KERNELCACHE is not the path of a decompressed kernelcache")
    return Path(path)


def test_every_profile_of_a_kernelcache_is_decompiled(kernelcache: Path) -> None:
    from ipsw_parser.sandbox.kernel import find_sandbox_data

    data = find_sandbox_data(kernelcache.read_bytes())
    for collection in (data.collection, data.protobox):
        errors: dict[str, SandboxDecompileError] = {}
        sources = decompile_collection(collection, data.operations, errors)
        assert not errors
        assert len(sources) == len(parse_graph(collection, data.operations).profiles)
        assert all(source.startswith("(version ") for source in sources.values())
    assert decompile_profile(data.platform_profile, data.operations).startswith("(version ")
