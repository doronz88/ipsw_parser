import os
import struct
from pathlib import Path

import pytest

from ipsw_parser.sandbox.kernel import find_sandbox_data

BASE = 0xFFFFFE0007004000
KEXT = 0x1000
TEXT, CONST, CSTRING, DATA_CONST = 0x2000, 0x3000, 0x24000, 0x25000
COLLECTION = bytes(range(256)) * 0x101  # Larger than 16 bits, for its size to take two instructions
PLATFORM_PROFILE = b"platform profile"
OPERATIONS = ["default", "file-read*", "mach-lookup"]


def _adrp_add(register: int, pc: int, target: int) -> list[int]:
    page = (target >> 12) - (pc >> 12)
    return [
        0x90000000 | (page & 3) << 29 | ((page >> 2) & 0x7FFFF) << 5 | register,
        0x91000000 | (target & 0xFFF) << 10 | register << 5 | register,
    ]


def _segment(name: bytes, sections: list[tuple[bytes, int, int]]) -> bytes:
    command = struct.pack("<II16s4Q4I", 0x19, 72 + 80 * len(sections), name, 0, 0, 0, 0, 0, 0, len(sections), 0)
    for section, offset, size in sections:
        command += struct.pack("<16s16sQQI", section, name, BASE + offset, size, offset).ljust(80, b"\0")
    return command


def _kernelcache(layout: str = "fileset", protobox_panic: bool = False) -> bytes:
    """
    Build a kernelcache of one of the layouts: a ``fileset`` (since iOS 16), a kernel the kexts are ``merged``
    into (iOS 13 to 15), or a ``prelinked`` one whose kexts are each a Mach-O (until iOS 12).
    """
    strings = b"\0".join([
        b"",
        {
            "fileset": b'"failed to initialize builtin collection: %d" @%s:%d',
            "merged": b'"failed to initialize collection"',
            "prelinked": b"a collection which fails to load is not a panic",
        }[layout],
        b'"failed to initialize platform sandbox: %d" @%s:%d',
        *(name.encode() for name in OPERATIONS),
        b'"failed to initialize autobox collection: %d" @%s:%d' if protobox_panic else b"",
        b"",
    ])
    collection_panic = BASE + CSTRING + 1
    platform_panic = BASE + CSTRING + strings.index(b'"failed to initialize platform')
    collection = BASE + CONST + 0x10
    platform_profile = collection + len(COLLECTION)

    def pc(index: int) -> int:
        return BASE + TEXT + index * 4

    prelinked_code = [
        # profile_create(x0, collection, NULL, sizeof(collection)), whose failure is no panic
        *_adrp_add(1, pc(0), collection),
        0x52800003 | (len(COLLECTION) & 0xFFFF) << 5,  # mov w3, #low
        0x72A00003 | (len(COLLECTION) >> 16) << 5,  # movk w3, #high, lsl #16
        0xD2800002,  # mov x2, #0
        0x94000000,  # bl
        0x35000000 | (13 - 6) << 5,  # cbnz w0, ret
        *_adrp_add(1, pc(7), platform_profile),
        0x52800003 | len(PLATFORM_PROFILE) << 5,  # mov w3, #size
        0xD2800002,  # mov x2, #0
        0x94000000,  # bl
        0x35000000 | (14 - 12) << 5,  # cbnz w0, platform profile panic
        0xD65F03C0,  # ret
        *_adrp_add(0, pc(14), platform_panic),
        0x94000000,  # bl panic
    ]
    code = (
        prelinked_code
        if layout == "prelinked"
        else [
            # collection_init(x0, x1, collection, sizeof(collection)), which panics on failure
            *_adrp_add(2, pc(0), collection),
            0x52800003 | (len(COLLECTION) & 0xFFFF) << 5,  # mov w3, #low
            0x72A00003 | (len(COLLECTION) >> 16) << 5,  # movk w3, #high, lsl #16
            0x94000000,  # bl
            0x35000000 | (13 - 5) << 5,  # cbnz w0, collection panic
            # An inlined profile_init(), storing the profile and its size
            *_adrp_add(8, pc(6), platform_profile),
            0x52800009 | len(PLATFORM_PROFILE) << 5,  # mov w9, #size
            0xA9002408,  # stp x8, x9, [x0]
            0x94000000,  # bl
            0x35000000 | (16 - 11) << 5,  # cbnz w0, platform profile panic
            0xD65F03C0,  # ret
            *_adrp_add(0, pc(13), collection_panic),
            0x94000000,  # bl panic
            *_adrp_add(0, pc(16), platform_panic),
            0x94000000,  # bl panic
        ]
    )

    # The pointers of a fileset are offsets from its base. The array ends at an authenticated one.
    pointers = [CSTRING + strings.index(b"\0" + name.encode() + b"\0") + 1 for name in OPERATIONS] + [1 << 63]
    if layout == "merged":
        # Those of a chain have the top byte of their target above its 43 low bits
        pointers = [(BASE + p) & 0x7FFFFFFFFFF | 0xFF << 43 for p in pointers[:-1]] + [1 << 63]
    elif layout == "prelinked":
        # Plain ones, which the names of the variables follow
        pointers = [BASE + p for p in pointers[:-1]] + [BASE + CSTRING + len(strings) + 1]
        strings += b"\0HOME\0"

    kext_commands = [
        _segment(b"__TEXT", [(b"__const", CONST, CSTRING - CONST), (b"__cstring", CSTRING, len(strings))]),
        _segment(b"__TEXT_EXEC", [(b"__text", TEXT, len(code) * 4)]),
        _segment(b"__DATA_CONST", [(b"__const", DATA_CONST, len(pointers) * 8)]),
    ]
    kext = struct.pack("<8I", 0xFEEDFACF, 0x100000C, 2, 0xB, len(kext_commands), 0, 0, 0) + b"".join(kext_commands)

    name = b"com.apple.security.sandbox\0".ljust(32, b"\0")
    size = DATA_CONST + len(pointers) * 8
    commands = [
        struct.pack("<II16s4Q4I", 0x19, 72, b"__TEXT", BASE, 0x4000, 0, 0x4000, 0, 0, 0, 0),
        struct.pack("<IIQQII", 0x80000035, 32 + len(name), BASE + KEXT, KEXT, 32, 0) + name,
    ]
    if layout == "merged":
        commands = kext_commands
    elif layout == "prelinked":
        # The sections of the kext have the file offsets it had on its own: those of the kernelcache are
        # the ones of its segments
        kext = kext.replace(struct.pack("<I", CONST), struct.pack("<I", 0x40)).replace(
            struct.pack("<I", TEXT), struct.pack("<I", 0x80)
        )
        prelink_text = struct.pack("<16s16sQQI", b"__text", b"__PRELINK_TEXT", BASE + KEXT, 0x1000, KEXT)
        commands = [
            struct.pack("<II16s4Q4I", 0x19, 72, b"__TEXT", BASE, size, 0, size, 0, 0, 0, 0),
            struct.pack("<II16s4Q4I", 0x19, 152, b"__PRELINK_TEXT", BASE + KEXT, 0, 0, 0, 0, 0, 1, 0)
            + prelink_text.ljust(80, b"\0"),
        ]
    kernel = bytearray(size)
    filetype = 0xC if layout == "fileset" else 2
    header = struct.pack("<8I", 0xFEEDFACF, 0x100000C, 2, filetype, len(commands), 0, 0, 0) + b"".join(commands)
    kernel[: len(header)] = header
    kernel[KEXT : KEXT + len(kext)] = kext
    kernel[TEXT : TEXT + len(code) * 4] = struct.pack(f"<{len(code)}I", *code)
    kernel[CONST + 0x10 : CONST + 0x10 + len(COLLECTION) + len(PLATFORM_PROFILE)] = COLLECTION + PLATFORM_PROFILE
    kernel[CSTRING : CSTRING + len(strings)] = strings
    kernel[DATA_CONST:] = struct.pack(f"<{len(pointers)}Q", *pointers)
    return bytes(kernel)


@pytest.mark.parametrize("layout", ["fileset", "merged", "prelinked"])
def test_blobs_and_operations_are_found(layout: str) -> None:
    data = find_sandbox_data(_kernelcache(layout))

    assert data.collection == COLLECTION
    assert data.platform_profile == PLATFORM_PROFILE
    assert data.protobox == b""
    assert data.operations == OPERATIONS


def test_a_kernelcache_without_the_sandbox_kext_is_refused() -> None:
    kernel = _kernelcache("prelinked").replace(b"platform sandbox", b"platform sandbag")

    with pytest.raises(ValueError, match="has no com"):
        find_sandbox_data(kernel)


def test_a_blob_which_is_not_found_is_reported() -> None:
    kernel = _kernelcache().replace(b"platform sandbox", b"platform sandbag")

    with pytest.raises(ValueError, match="not found"):
        find_sandbox_data(kernel)


@pytest.mark.skipif("IPSW_PARSER_TEST_KERNELCACHE" not in os.environ, reason="needs a decompressed kernelcache")
def test_real_kernelcache() -> None:
    data = find_sandbox_data(Path(os.environ["IPSW_PARSER_TEST_KERNELCACHE"]).read_bytes())

    assert data.operations[0] == "default"
    assert len(data.operations) > 100
    # A collection starts with its 0x8000 flags, and the platform profile is a profile on its own
    assert data.collection[:2] == b"\x00\x80"
    # There is no protobox collection before iOS 15
    assert data.protobox[:2] in (b"", b"\x00\x80")
    assert data.platform_profile[:2] == b"\x00\x00"
