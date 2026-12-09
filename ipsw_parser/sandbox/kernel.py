"""Find the sandbox profiles and operation names which are compiled into a kernelcache."""

import re
import struct
from dataclasses import dataclass
from typing import Callable, Optional

MH_MAGIC_64 = 0xFEEDFACF
MH_KEXT_BUNDLE = 0xB
MH_FILESET = 0xC
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
SANDBOX_KEXT = "com.apple.security.sandbox"

# The sandbox kext panics with one of these when a blob fails to load, right after loading it
COLLECTION_PANIC = b'"failed to initialize builtin collection'
# iOS 13 and 14 have a single collection. Before them, a collection which fails to load is not a panic.
COLLECTION_PANICS = (COLLECTION_PANIC, b'"failed to initialize collection')
# It is the protobox collection before iOS 18, and the autobox collection since
PROTOBOX_PANICS = (b'"failed to initialize autobox collection', b'"failed to initialize protobox collection')
PLATFORM_PROFILE_PANIC = b'"failed to initialize platform sandbox'

OPERATION_NAME = re.compile(r"[a-z0-9*-]+")

# How many instructions before the check of a blob are looked at for its address and size
WINDOW = 96

# (address, size, file offset)
Section = tuple[int, int, int]
# Returns the address a pointer of the kernelcache leads to, unless it is an authenticated one (which leads to code)
Pointer = Callable[[int], Optional[int]]


@dataclass
class SandboxData:
    """The sandbox blobs of a kernelcache."""

    collection: bytes
    protobox: bytes
    platform_profile: bytes
    operations: list[str]


def _load_commands(data: bytes, offset: int) -> list[tuple[int, int, int]]:
    """Return the (cmd, offset, size) of each load command of the Mach-O at ``offset``."""
    magic, _, _, _, ncmds = struct.unpack_from("<5I", data, offset)
    if magic != MH_MAGIC_64:
        raise ValueError("not a 64-bit Mach-O")
    commands: list[tuple[int, int, int]] = []
    offset += 32
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", data, offset)
        commands.append((cmd, offset, size))
        offset += size
    return commands


def _sections(data: bytes, offset: int) -> dict[str, Section]:
    """Return the sections of the Mach-O at ``offset``, by their ``segment,section`` name."""
    sections: dict[str, Section] = {}
    for cmd, command, _ in _load_commands(data, offset):
        if cmd != LC_SEGMENT_64:
            continue
        (nsects,) = struct.unpack_from("<I", data, command + 64)
        for section in range(command + 72, command + 72 + nsects * 80, 80):
            name, segment, address, size, file_offset = struct.unpack_from("<16s16sQQI", data, section)
            sections[(segment.rstrip(b"\0") + b"," + name.rstrip(b"\0")).decode()] = (address, size, file_offset)
    return sections


def _segments(kernel: bytes) -> list[Section]:
    """Return the (address, size in the file, file offset) of each segment of the kernelcache."""
    segments: list[Section] = []
    for cmd, command, _ in _load_commands(kernel, 0):
        if cmd == LC_SEGMENT_64:
            address, _, offset, size = struct.unpack_from("<4Q", kernel, command + 24)
            segments.append((address, size, offset))
    return segments


def _threaded(pointer: int) -> Optional[int]:
    """Decode a pointer of a kernelcache which is not a fileset: either a plain one, or one of a chain."""
    if pointer >> 48 == 0xFFFF:
        return pointer
    if pointer >> 63:
        return None
    # Its top byte, and its 43 low bits which are sign extended
    low = pointer & 0x7FFFFFFFFFF
    return (pointer >> 43 & 0xFF) << 56 | (low | (0xFFF80000000000 if low >> 42 else 0))


def _sandbox_kext(kernel: bytes) -> tuple[dict[str, Section], Pointer]:
    """Return the sections having the sandbox kext, and what decodes the pointers of the kernelcache."""
    commands = _load_commands(kernel, 0)
    segments = _segments(kernel)
    if struct.unpack_from("<I", kernel, 12)[0] == MH_FILESET:
        base = segments[0][0]
        for cmd, command, size in commands:
            if cmd == LC_FILESET_ENTRY:
                _, file_offset, name = struct.unpack_from("<QQI", kernel, command + 8)
                if kernel[command + name : command + size].rstrip(b"\0").decode() == SANDBOX_KEXT:
                    # A pointer of a fileset is the offset of its target from the base of the kernelcache.
                    # One having its top bit set is an authenticated one.
                    return _sections(kernel, file_offset), lambda p: None if p >> 63 else base + (p & 0x3FFFFFFF)
        raise ValueError(f"the kernelcache has no {SANDBOX_KEXT}")

    sections = _sections(kernel, 0)
    if not sections.get("__PRELINK_TEXT,__text", (0, 0, 0))[1]:
        # The kexts are merged into the kernel (iOS 13 to 15): the sections of the kernel have the sandbox kext
        return sections, _threaded

    # Each kext is a Mach-O of its own (until iOS 12, and the devices which kept it this way until iOS 16):
    # the sandbox kext is the one having the panic of the platform profile
    panic = kernel.find(b"\0" + PLATFORM_PROFILE_PANIC) + 1
    address = next((a + panic - o for a, size, o in segments if o <= panic < o + size), None)
    _, size, offset = sections["__PRELINK_TEXT,__text"]
    header = offset - 4
    while panic and (header := kernel.find(struct.pack("<I", MH_MAGIC_64), header + 4, offset + size)) != -1:
        if header % 4 or struct.unpack_from("<I", kernel, header + 12)[0] != MH_KEXT_BUNDLE:
            continue
        kext = _sections(kernel, header)
        cstring = kext.get("__TEXT,__cstring", (0, 0, 0))
        if address is not None and cstring[0] <= address < cstring[0] + cstring[1]:
            # The file offsets of its sections are those of the kext before it was linked into the kernelcache
            return {
                name: (a, s, next((a - sa + so for sa, ss, so in segments if sa <= a < sa + ss), 0))
                for name, (a, s, _) in kext.items()
            }, _threaded
    raise ValueError(f"the kernelcache has no {SANDBOX_KEXT}")


def _branch_target(index: int, instruction: int) -> Optional[int]:
    """Return the index of the instruction a conditional branch leads to."""
    if instruction & 0x7E000000 == 0x34000000 or instruction & 0xFF000010 == 0x54000000:  # cbz/cbnz, b.cond
        offset = (instruction >> 5) & 0x7FFFF
        return index + offset - ((offset & 0x40000) << 1)
    if instruction & 0x7E000000 == 0x36000000:  # tbz/tbnz
        offset = (instruction >> 5) & 0x3FFF
        return index + offset - ((offset & 0x2000) << 1)
    return None


def _is_block_end(instruction: int) -> bool:
    return (
        instruction & 0x7C000000 == 0x14000000  # b, bl
        or instruction & 0xFFFFF000 == 0xD65F0000  # ret, retab
        or instruction & 0xFFE0001F == 0xD4200000  # brk
    )


def _blobs_before(text: Section, words: tuple[int, ...], end: int, const: Section) -> list[tuple[int, int]]:
    """
    Return the (address, size) of the blobs of ``const`` which are passed on, in the instructions before ``end``.

    The registers are followed through the few instructions which build an address or a constant. A
    blob is an address and its size in two consecutive registers of a call (or with a null one between
    them, until iOS 12), or stored as a pair.
    """
    registers: dict[int, int] = {}
    found: list[tuple[int, int]] = []

    def add(address: Optional[int], size: Optional[int]) -> None:
        if (found_blob := blob(address, size)) is not None:
            found.append(found_blob)

    def blob(address: Optional[int], size: Optional[int]) -> Optional[tuple[int, int]]:
        if address is None or size is None or not const[0] <= address < address + size <= const[0] + const[1]:
            return None
        return address, size

    for index in range(max(0, end - WINDOW), end):
        instruction = words[index]
        rd = instruction & 0x1F
        rn = (instruction >> 5) & 0x1F
        if instruction & 0x9F000000 == 0x90000000:  # adrp
            page = ((instruction >> 5) & 0x7FFFF) << 2 | (instruction >> 29) & 3
            page -= (page & 0x100000) << 1
            registers[rd] = ((text[0] + index * 4) & ~0xFFF) + (page << 12)
        elif instruction & 0xFFC00000 == 0x91000000 and rn in registers:  # add xd, xn, #imm
            registers[rd] = registers[rn] + ((instruction >> 10) & 0xFFF)
        elif instruction & 0x7F800000 == 0x52800000:  # movz
            registers[rd] = ((instruction >> 5) & 0xFFFF) << ((instruction >> 21) & 3) * 16
        elif instruction & 0x7F800000 == 0x72800000 and rd in registers:  # movk
            shift = ((instruction >> 21) & 3) * 16
            registers[rd] = registers[rd] & ~(0xFFFF << shift) | ((instruction >> 5) & 0xFFFF) << shift
        elif instruction & 0x7FE0FFE0 == 0x2A0003E0 and (instruction >> 16) & 0x1F in registers:  # mov xd, xm
            registers[rd] = registers[(instruction >> 16) & 0x1F]
        elif instruction & 0xFFC00000 == 0xA9000000:  # stp xt, xt2, [xn, #imm]
            add(registers.get(rd), registers.get((instruction >> 10) & 0x1F))
        elif instruction & 0xFC000000 == 0x94000000:  # bl
            for register in range(7):
                null = registers.get(register + 1) == 0
                add(registers.get(register), registers.get(register + 1 + null))
            registers = {register: value for register, value in registers.items() if register > 17}
        elif (instruction >> 25) & 5 != 4 and (instruction >> 26) & 7 != 5:
            # Neither a load, a store nor a branch: whatever it is, it sets its first register
            # shortcut: a constant which is set by another instruction (a bitmask `mov`) is not
            # followed, decode it if the size of a blob ever comes this way
            registers.pop(rd, None)
    return found


def _operations(kernel: bytes, pointer: Pointer, const: Section, cstring: Section) -> list[str]:
    """Return the operation names: an array of pointers to strings, starting with ``default``."""
    default = kernel.find(b"\0default\0", cstring[2] - 1, cstring[2] + cstring[1])
    if default == -1:
        raise ValueError("the sandbox kext has no operation names")
    default += 1 - cstring[2] + cstring[0]

    def string(offset: int) -> Optional[str]:
        address = pointer(struct.unpack_from("<Q", kernel, offset)[0])
        if address is None or not cstring[0] <= address < cstring[0] + cstring[1]:
            return None
        start = address - cstring[0] + cstring[2]
        return kernel[start : kernel.index(b"\0", start)].decode()

    operations: list[str] = []
    end = const[2] + const[1]
    for offset in range(const[2], end, 8):
        if pointer(struct.unpack_from("<Q", kernel, offset)[0]) != default:
            continue
        # Several arrays may start with it: the operation names are the longest one
        names: list[str] = []
        # Other arrays of names may follow it (those of the variables do, until iOS 12)
        while offset < end and (name := string(offset)) is not None and OPERATION_NAME.fullmatch(name):
            names.append(name)
            offset += 8
        operations = max(operations, names, key=len)
    if not operations:
        raise ValueError("the sandbox kext has no operation names")
    return operations


def find_sandbox_data(kernel: bytes) -> SandboxData:
    """
    Find the sandbox blobs of a kernelcache, given as a thin Mach-O.

    :raises ValueError: if the kernelcache is not one the blobs can be found in.
    """
    sections, pointer = _sandbox_kext(kernel)
    try:
        text = sections["__TEXT_EXEC,__text"]
        const = sections["__TEXT,__const"]
        cstring = sections["__TEXT,__cstring"]
        data_const = sections["__DATA_CONST,__const"]
    except KeyError as e:
        raise ValueError(f"the sandbox kext has no {e.args[0]} section") from None
    words = struct.unpack_from(f"<{text[1] // 4}I", kernel, text[2])

    panics: dict[int, bytes] = {}
    for panic in (*COLLECTION_PANICS, *PROTOBOX_PANICS, PLATFORM_PROFILE_PANIC):
        offset = kernel.find(b"\0" + panic, cstring[2] - 1, cstring[2] + cstring[1])
        if offset != -1:
            kinds = [kind for kind in (COLLECTION_PANICS, PROTOBOX_PANICS) if panic in kind]
            panics[offset + 1 - cstring[2] + cstring[0]] = kinds[0][0] if kinds else panic

    # The instruction referring to each panic, and where each conditional branch leads to
    references: dict[bytes, int] = {}
    branches: dict[int, int] = {}
    for index, instruction in enumerate(words):
        if instruction & 0x9F000000 == 0x90000000 and index + 1 < len(words):  # adrp, followed by its add
            add = words[index + 1]
            if add & 0xFFC00000 == 0x91000000 and (add >> 5) & 0x1F == instruction & 0x1F:
                page = ((instruction >> 5) & 0x7FFFF) << 2 | (instruction >> 29) & 3
                page -= (page & 0x100000) << 1
                address = ((text[0] + index * 4) & ~0xFFF) + (page << 12) + ((add >> 10) & 0xFFF)
                if address in panics:
                    references.setdefault(panics[address], index)
        elif (target := _branch_target(index, instruction)) is not None:
            # The first branch to a panic is the check of what was just loaded
            branches.setdefault(target, index)

    blobs: dict[bytes, tuple[int, int]] = {}
    for panic, reference in references.items():
        # The panic is either branched to, or right after the check which skips it
        start = reference
        while start > 0 and not _is_block_end(words[start - 1]):
            start -= 1
        checks = [branch for target, branch in branches.items() if start <= target <= reference]
        found = _blobs_before(text, words, min(checks, default=start), const)
        if found:
            blobs[panic] = found[-1]
        if panic == PLATFORM_PROFILE_PANIC and COLLECTION_PANIC not in references and len(found) > 1:
            # Without a panic of its own, the collection is what is loaded right before the platform profile
            blobs[COLLECTION_PANIC] = found[-2]

    if COLLECTION_PANIC not in blobs or PLATFORM_PROFILE_PANIC not in blobs:
        raise ValueError("the sandbox profiles were not found in the sandbox kext")
    if len(set(blobs.values())) != len(blobs):
        raise ValueError("the sandbox profiles of the sandbox kext could not be told apart")

    def read(panic: bytes) -> bytes:
        if panic not in blobs:
            return b""
        address, size = blobs[panic]
        return kernel[address - const[0] + const[2] :][:size]

    return SandboxData(
        collection=read(COLLECTION_PANIC),
        protobox=read(PROTOBOX_PANICS[0]),
        platform_profile=read(PLATFORM_PROFILE_PANIC),
        operations=_operations(kernel, pointer, data_const, cstring),
    )
