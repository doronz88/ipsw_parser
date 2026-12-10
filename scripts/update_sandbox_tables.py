#!/usr/bin/env python3
"""
Maintain ipsw_parser/sandbox/tables.py: the tables of libsandbox which sandbox profiles are decompiled with.

A compiled sandbox profile names its filters, their values and its modifiers by numbers, which are those of the
libsandbox which compiled it. That library is not part of an iOS firmware, but macOS has the same one: a release of
iOS is supported once the tables of the libsandbox of the matching release of macOS are in tables.py. A release is
told by the names of the sandbox operations of its kernel, so a kernel whose operations are not known is refused:
"unsupported sandbox profile format: its N operations are those of no supported release".

    check KERNEL
        Tell whether a kernel is supported and, if it is not, what its operations are next to those of the nearest
        supported release, and what to give `add`.

    add --library LIBRARY --kernel KERNEL
        Add the tables of a libsandbox for the operations of a kernel, and generate tables.py again.

    generate [--check]
        Generate tables.py again from what is known (--check: only tell whether it is up to date).

KERNEL is an IPSW of iOS (a file or a URL, of which only the kernelcache is fetched), an extracted one (the output
of `ipsw-parser extract`), or a kernelcache file.

LIBRARY is an IPSW of macOS of the same release as the kernel (a file or a URL, of which only the restore ramdisk
is fetched, about 200 MB; mounting it needs macOS), or a libsandbox.1.dylib with --macos-version and
--macos-build. The one of a restore ramdisk is /usr/lib/libsandbox.1.dylib. The one of a dyld shared cache has to
be extracted first (`ipsw-parser device-support`, or the dsc_extractor of Xcode): a shared cache is not read here.
The library is the right one when its operations are those of the kernel, which is checked.

What is known lives in two files, which `add` updates together: tables.py itself, and sandbox_releases.json next
to this script for what only this script needs (the operations of each release, the releases of iOS and macOS it
was made from, and the values left without a name).

Two things are not a matter of tables, and are refused:
- a kernel whose profiles have none of the layouts which ipsw_parser/sandbox/decompile.py reads (see HEADERS
  there): the decompiler has to learn the new layout first;
- a library which has the operations of a supported release, but other filters, modifiers or rules for the
  operations without a rule: these releases cannot share their tables, and the decompiler has to tell them apart.

Releases of macOS which share their operations may still number the values of a filter differently (macOS 15.0 and
15.3 do, for system-attribute). Nothing in a kernel tells such releases apart, so a value they do not name alike
is left without a name, and a profile shows its number. This is only found when the libraries of both releases
are added: add the library of each release of macOS you can, not just one per list of operations, and mind what
`add` reports. A renumbering between two releases none of whose libraries was added goes unnoticed, and the
names of these values are then wrong for one of them.

Once a release is added, check it on its kernelcache (a file: see `ipsw-parser extract-kernel`):

    IPSW_PARSER_TEST_KERNELCACHE=kernelcache python -m pytest tests/test_sandbox_decompile.py \\
        tests/test_sandbox_equivalence.py tests/test_sandbox_kernel.py

which decompiles every profile, and proves that each one decides what its compiled rules do (z3 is needed for
the largest ones; IPSW_PARSER_TEST_PLATFORM_PROFILE=1 adds the platform profile, which takes minutes).
"""

import argparse
import hashlib
import json
import plistlib
import re
import struct
import sys
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any, Optional, Union

ROOT = Path(__file__).resolve().parent.parent
# The package of this checkout, rather than one which is installed
sys.path.insert(0, str(ROOT))

from pyimg4 import IM4P, Compression  # noqa: E402
from remotezip2 import RemoteZip  # noqa: E402

from ipsw_parser.build_identity import fat_slice, im4p_payload  # noqa: E402
from ipsw_parser.ipsw import IPSW  # noqa: E402
from ipsw_parser.process import run  # noqa: E402
from ipsw_parser.sandbox import Sandbox  # noqa: E402
from ipsw_parser.sandbox.kernel import find_sandbox_data  # noqa: E402
from ipsw_parser.sandbox.tables import RELEASES, Release  # noqa: E402

TABLES = ROOT / "ipsw_parser/sandbox/tables.py"
SIDECAR = Path(__file__).resolve().with_name("sandbox_releases.json")
Aliases = list[tuple[str, int]]
# Where a shared cache of arm64e is mapped: the pointers of a library which was extracted from one start there
SHARED_CACHE = 0x180000000
IDENTIFIER = re.compile(r"^[%A-Za-z][-\w.*%]*$")
# The header of a collection and what a profile has before its nodes, by layout: those of decompile.py
LAYOUTS = (("<HHBBBBBBHHH", 8), ("<HHBBBxHHH", 4), ("<HHBBHHHHH", 6))

HEADER = '''"""
The tables of libsandbox which a compiled profile refers to by index: they are not part of the kernelcache.

A release of libsandbox is told by the names of its operations, which are those of the kernels it compiles
profiles for. Generated by scripts/update_sandbox_tables.py from the libsandbox.1.dylib of each macOS release
named below: do not edit. The releases which share their operations share their tables as well, but for the names
of a few values: a value they do not name alike has no name here, and is a number in a profile.
"""

# fmt: off

import hashlib
from typing import NamedTuple, Optional, Union

Aliases = list[tuple[str, int]]


class Release(NamedTuple):
    """The tables of a release of libsandbox, and the layout of the profiles it compiles."""

    # The releases of macOS the tables are those of
    source: str
    # The first and the last release of iOS whose kernel was found to have these operations
    first_ios: str
    last_ios: str
    # The layout of a profile: 0, or 1 until iOS 17 (no profile flag), or 2 until iOS 16.3 (no profile flag, and a
    # table of the names of the entitlements)
    layout: int
    # The name of each filter, the type of its argument, and the names of its values
    filters: list[Optional[tuple[str, int, Aliases]]]
    # The protocols of the network filters
    network: Aliases
    # The name of each modifier, the actions it applies to, its kind, the bits of its flag and their value, and
    # the names of its values
    modifiers: list[Optional[tuple[str, int, int, int, int, Aliases]]]
    # What an operation without a rule of its own falls back to: an operation, or else whether it is allowed
    fallbacks: dict[str, Union[str, bool]]
    # The operations each version of the profile language allows before the rules of a profile
    preludes: dict[int, list[str]]


def find_release(operations: list[str]) -> Optional[Release]:
    """Return the release of libsandbox whose operations are those of a kernel, if it is known."""
    return RELEASES.get(hashlib.sha1("\\n".join(operations).encode()).hexdigest())


'''


def digest(operations: list[str]) -> str:
    """Return what a release is known by: see find_release() of tables.py."""
    return hashlib.sha1("\n".join(operations).encode()).hexdigest()


def order(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


# Reading a kernel


def read_kernel(source: str) -> tuple[bytes, Optional[str]]:
    """Return a kernelcache of an IPSW (a file, a URL or an extracted one) or of a file, and its version of iOS."""
    path = Path(source)
    if (path / "Kernels").is_dir():
        kernels = sorted(entry / entry.name for entry in (path / "Kernels").iterdir() if (entry / entry.name).is_file())
        if not kernels:
            raise SystemExit(f"{source} has no kernelcache")
        version = path / "System/Library/CoreServices/SystemVersion.plist"
        product = plistlib.loads(version.read_bytes())["ProductVersion"] if version.is_file() else None
        return kernels[0].read_bytes(), product
    if "://" in source or path.is_dir() or (path.is_file() and zipfile.is_zipfile(path)):
        manifest = IPSW.create_from_path(source).build_manifest
        # The kernels of an IPSW have the same operations
        identity = next(identity for identity in manifest.build_identities if identity.has_component("KernelCache"))
        return im4p_payload(identity.get_component("KernelCache").data), manifest.product_version
    try:
        return Sandbox.open(path).kernel, None
    except (OSError, ValueError) as e:
        raise SystemExit(str(e)) from e


def detect_layout(collection: bytes) -> Optional[int]:
    """
    Return the layout a collection of profiles has, out of those decompile.py reads: the one with which the names
    of its profiles are strings, and its operations have nodes. None when it is not exactly one of them.
    """
    fitting = [layout for layout in range(len(LAYOUTS)) if _fits(collection, layout)]
    return fitting[0] if len(fitting) == 1 else None


def _fits(blob: bytes, layout: int) -> bool:
    header, entry = LAYOUTS[layout]
    try:
        flags, nodes, operations, variables, states, *counts = struct.unpack_from(header, blob)
        # What comes between the state flags and the message filters: the profile flags, or the entitlements
        if layout == 0:
            *between, _, profiles, regexes, filters = counts
        elif layout == 1:
            between, (profiles, regexes, filters) = [], counts
        else:
            profiles, regexes, *between, filters = counts
        if flags != 0x8000 or not profiles:
            return False
        start = struct.calcsize(header) + 2 * (regexes + variables + states + sum(between) + filters)
        base = ((start + profiles * (entry + 2 * operations) + 7) & ~7) + 8 * nodes
        for index in range(profiles):
            offset = start + index * (entry + 2 * operations)
            name = base + 8 * int(struct.unpack_from("<H", blob, offset)[0])
            text = blob[name + 2 : name + 2 + int(struct.unpack_from("<H", blob, name)[0])]
            if not text.endswith(b"\0") or not text[:-1].decode("ascii").isprintable():
                return False
            if max(struct.unpack_from(f"<{operations}H", blob, offset + entry)) >= nodes:
                return False
    except (struct.error, UnicodeDecodeError):
        return False
    return True


# Reading a libsandbox


def read_library(source: str, version: Optional[str], build: Optional[str]) -> tuple[bytes, str, str]:
    """Return a libsandbox.1.dylib (the one of the restore ramdisk of an IPSW of macOS, or a file), and its release."""
    path = Path(source)
    if "://" not in source and not (path.is_file() and zipfile.is_zipfile(path)):
        if not path.is_file():
            raise SystemExit(f"{source} does not exist")
        if version is None or build is None:
            raise SystemExit("--macos-version and --macos-build tell which release a libsandbox.1.dylib is the one of")
        return path.read_bytes(), version, build
    if sys.platform != "darwin":
        raise SystemExit("mounting the restore ramdisk of an IPSW needs macOS: give its /usr/lib/libsandbox.1.dylib")
    with RemoteZip(source) if "://" in source else zipfile.ZipFile(path) as archive:
        manifest = plistlib.loads(archive.read("BuildManifest.plist"))
        ramdisk = manifest["BuildIdentities"][0]["Manifest"]["RestoreRamDisk"]["Info"]["Path"]
        print(f"fetching {ramdisk} of macOS {manifest['ProductVersion']} ({manifest['ProductBuildVersion']})")
        payload = IM4P(archive.read(ramdisk)).payload
    if payload is None:
        raise SystemExit(f"{ramdisk} has no payload")
    if payload.compression != Compression.NONE:
        payload.decompress()
    with TemporaryDirectory() as temporary:
        image, mount = Path(temporary) / "ramdisk.dmg", Path(temporary) / "mnt"
        image.write_bytes(payload.output().data)
        mount.mkdir()
        run("hdiutil", "attach", "-readonly", "-nobrowse", "-mountpoint", mount, image)
        try:
            library = mount / "usr/lib/libsandbox.1.dylib"
            if not library.is_file():
                raise SystemExit(f"{ramdisk} has no usr/lib/libsandbox.1.dylib: give the library itself")
            return library.read_bytes(), manifest["ProductVersion"], manifest["ProductBuildVersion"]
        finally:
            run("hdiutil", "detach", "-force", mount)


class MachO:
    """The symbols and the contents of a 64 bits Mach-O, which is all that is read of a libsandbox."""

    def __init__(self, data: bytes) -> None:
        self.data = data = fat_slice(data, "arm64e")
        if data[:4] != b"\xcf\xfa\xed\xfe":
            raise SystemExit("not a 64 bits Mach-O: a libsandbox.1.dylib is expected")
        self.segments: list[tuple[int, int, int]] = []
        self.symbols: dict[str, int] = {}
        offset = 32
        for _ in range(int(struct.unpack_from("<I", data, 16)[0])):
            command, size = struct.unpack_from("<II", data, offset)
            if command == 0x19:
                address, _, start, length = struct.unpack_from("<QQQQ", data, offset + 24)
                self.segments.append((address, start, length))
            elif command == 2:
                symbols, count, strings, _ = struct.unpack_from("<IIII", data, offset + 8)
                for index in range(count):
                    name, _, _, _, value = struct.unpack_from("<IBBHQ", data, symbols + 16 * index)
                    if value:
                        self.symbols[data[strings + name : data.index(b"\0", strings + name)].decode()] = value
            offset += size
        self.addresses = sorted(set(self.symbols.values()))
        # A library which was extracted from a shared cache keeps the addresses it has there
        self.cached = min(address for address, _, length in self.segments if length) >= SHARED_CACHE

    def symbol(self, name: str) -> int:
        if name not in self.symbols:
            raise SystemExit(f"this library has no {name}: it is not a libsandbox.1.dylib which compiles profiles")
        return self.symbols[name]

    def end(self, address: int) -> int:
        """Return where what a symbol names ends: at the next symbol."""
        return min(other for other in self.addresses if other > address)

    def read(self, address: int, size: int) -> bytes:
        for start, offset, length in self.segments:
            if start <= address and address + size <= start + length:
                return self.data[offset + address - start : offset + address - start + size]
        raise SystemExit(f"address {address:#x} is not in the library: its pointers are not in a known format")

    def words(self, address: int, layout: str) -> tuple[int, ...]:
        return struct.unpack(layout, self.read(address, struct.calcsize(layout)))

    def pointer(self, value: int) -> int:
        """Return the address a pointer to data has, as the chained fixups and a shared cache encode it."""
        if not value:
            return 0
        return SHARED_CACHE + (value & 0xFFFFFFFF) if self.cached else value & 0xFFFFFF

    def string(self, address: int) -> str:
        for start, offset, length in self.segments:
            if start <= address < start + length:
                at = offset + address - start
                return self.data[at : self.data.index(b"\0", at)].decode("utf-8", "replace")
        raise SystemExit(f"address {address:#x} is not in the library: its pointers are not in a known format")

    def name(self, pointer: int) -> Optional[str]:
        """Return the identifier a pointer leads to, if it does."""
        address = self.pointer(pointer)
        if not any(start <= address < start + length for start, _, length in self.segments):
            return None
        text = self.string(address)
        return text if IDENTIFIER.match(text) else None

    def aliases(self, address: int) -> Aliases:
        aliases: Aliases = []
        while address:
            name, value = self.words(address, "<QQ")
            if not name:
                break
            aliases.append((self.string(self.pointer(name)), value & 0xFFFF))
            address += 16
        return aliases


def read_tables(library: bytes) -> dict[str, Any]:
    """Return the tables of a libsandbox: its operations, filters, network protocols, modifiers, fallbacks and preludes."""
    macho = MachO(library)
    filters: list[Optional[tuple[str, int, Aliases]]] = []
    start = macho.symbol("_filter_info")
    for address in range(start, macho.end(start) - 31, 32):
        pointer, _, kind, aliases = macho.words(address, "<QQQQ")
        name = macho.name(pointer)
        if pointer and name is None:
            break
        kind &= 0xFF
        filters.append(
            None if name is None else (name, kind, macho.aliases(macho.pointer(aliases)) if kind in (2, 3) else [])
        )
    # Until macOS 13.2, the name of an entitlement had a type of its own (4), before the one of a string: it is
    # the type 9 of decompile.py, and the ones which follow are those of the later releases
    if next(entry for entry in filters if entry and entry[0] == "path")[1] == 8:
        renumbered = {4: 9, 5: 4, 6: 5, 7: 6, 8: 7, 9: 8}
        filters = [entry and (entry[0], renumbered.get(entry[1], entry[1]), entry[2]) for entry in filters]

    modifiers: list[Optional[tuple[str, int, int, int, int, Aliases]]] = []
    start = macho.symbol("_modifier_info")
    for address in range(start, macho.end(start) - 31, 32):
        pointer, applies, flag, aliases = macho.words(address, "<QQQQ")
        name = macho.name(pointer)
        if pointer and (name is None or applies & 0xFFFFFFFF > 15 or not 1 <= applies >> 32 <= 4):
            break
        modifiers.append(
            None
            if name is None
            else (
                name,
                applies & 0xFFFFFFFF,
                applies >> 32,
                flag & 0xFFFFFFFF,
                flag >> 32,
                macho.aliases(macho.pointer(aliases)),
            )
        )

    operations: list[str] = []
    start = macho.symbol("_operation_names")
    for address in range(start, macho.end(start), 8):
        name = macho.name(macho.words(address, "<Q")[0])
        if name is None:
            break
        operations.append(name)
    fallbacks: dict[str, Union[str, bool]] = {}
    start = macho.symbol("_operation_info")
    for index, operation in enumerate(operations):
        kind, target, allowed, _ = macho.words(start + 40 * index, "<IIII")
        if kind > 1 or (kind == 1 and target >= len(operations)):
            raise SystemExit(f"the fallback of {operation} is not in a known format")
        fallbacks[operation] = operations[target] if kind else bool(allowed)
    del fallbacks["default"]

    preludes: dict[int, list[str]] = {}
    for version in (1, 2, 3):
        start = macho.symbol(f"_sbpl{version}_scm")
        source = macho.read(start, macho.end(start) - start).decode("latin-1")
        preludes[version] = re.findall(r"^\(allow ([^\s()]+)\)$", source, re.M)
    return {
        "operations": operations,
        "filters": filters,
        "network": macho.aliases(macho.symbol("_network_filter_constants")),
        "modifiers": modifiers,
        "fallbacks": fallbacks,
        "preludes": preludes,
    }


# Merging the tables of the releases which share their operations


def merge_aliases(known: Aliases, unnamed: list[int], new: Aliases, newest: bool) -> tuple[Aliases, list[int]]:
    """
    Merge the names a library gives to the values of a filter into those of the libraries which were merged before.

    A name is kept when every library which names its value gives it this name. ``unnamed`` are the values which
    no name was kept for: they stay so. The names of the ``newest`` library come first, in its order.

    :returns: The names, and the values which are left without a name by this library.
    """
    names: dict[int, list[str]] = {}
    for name, value in new:
        names.setdefault(value, []).append(name)
    seen = {value for _, value in known} | set(unnamed)
    kept = [(name, value) for name, value in known if value not in names or name in names[value]]
    lost = sorted({value for _, value in known} - {value for _, value in kept})
    added = [(name, value) for name, value in new if value not in seen]
    if not newest:
        return kept + added, lost
    mine = [alias for alias in new if alias in kept or alias[1] not in seen]
    return list(dict.fromkeys(mine + kept)), lost


def merge_release(
    release: Release, unnamed: dict[str, dict[str, list[int]]], tables: dict[str, Any], newest: bool
) -> tuple[Release, list[str]]:
    """
    Merge the tables of a library into the release which has its operations.

    :returns: The release, and what the library numbers differently, to be reported.
    :raises SystemExit: if the library differs by more than the names of some values.
    """
    filters, modifiers = list(release.filters), list(release.modifiers)
    new_filters: list[Any] = tables["filters"]
    new_modifiers: list[Any] = tables["modifiers"]
    shared = min(len(filters), len(new_filters))
    different = [
        what
        for what, mine, theirs in (
            ("filters", [f and f[:2] for f in filters[:shared]], [f and f[:2] for f in new_filters[:shared]]),
            ("modifiers", [m and m[:5] for m in modifiers], [m and m[:5] for m in new_modifiers]),
            ("network protocols", release.network, tables["network"]),
            ("fallbacks of the operations", release.fallbacks, tables["fallbacks"]),
            ("preludes", release.preludes, tables["preludes"]),
        )
        if mine != theirs
    ]
    if different:
        raise SystemExit(
            f"this library has the operations of {release.source}, but other {', '.join(different)}: these releases "
            "cannot share their tables, and ipsw_parser/sandbox/decompile.py has to tell them apart first"
        )
    report: list[str] = []
    for kind, mine, theirs in (("filters", filters, new_filters), ("modifiers", modifiers, new_modifiers)):
        for index, (entry, other) in enumerate(zip(mine, theirs)):
            if entry is None:
                continue
            values = unnamed[kind].get(entry[0], [])
            aliases, lost = merge_aliases(entry[-1], values, other[-1], newest)
            mine[index] = (*entry[:-1], aliases)
            if lost:
                unnamed[kind][entry[0]] = sorted({*values, *lost})
                was = {value: name for name, value in reversed(entry[-1])}
                now = {value: name for name, value in reversed(other[-1])}
                report += [f"{entry[0]} {value}: {was[value]} or {now[value]}" for value in lost]
    # A later library of the same operations may know more filters
    filters += new_filters[shared:]
    return release._replace(filters=filters, modifiers=modifiers), report


# Writing tables.py


def load_sidecar() -> dict[str, Any]:
    return json.loads(SIDECAR.read_text(encoding="utf-8"))


def source_of(entry: dict[str, Any]) -> str:
    return "macOS " + ", ".join(f"{version} ({build})" for version, build in entry["macos"])


def render(releases: dict[str, Release], sidecar: dict[str, Any]) -> str:
    """Return the source of tables.py for releases, by increasing release of iOS."""
    pool: dict[str, str] = {}

    def shared(aliases: Aliases) -> str:
        text = repr([tuple(alias) for alias in aliases])
        return text if len(aliases) < 6 else pool.setdefault(text, f"_ALIASES_{len(pool)}")

    keys = sorted(sidecar, key=lambda key: order(sidecar[key]["ios"][0]))
    lines: list[str] = []
    for key in keys:
        release, (first, last) = releases[key], sidecar[key]["ios"]
        lines += [
            f"    {key!r}: Release(",
            f"        source={release.source!r},",
            f"        first_ios={first!r},",
            f"        last_ios={last!r},",
        ]
        lines += [f"        layout={release.layout!r},", "        filters=["]
        lines += [
            "            None," if f is None else f"            ({f[0]!r}, {f[1]}, {shared(f[2])}),"
            for f in release.filters
        ]
        lines += [
            "        ],",
            f"        network={[tuple(alias) for alias in release.network]!r},",
            "        modifiers=[",
        ]
        lines += [
            "            None,"
            if m is None
            else f"            ({m[0]!r}, {m[1]}, {m[2]}, {m[3]}, {m[4]}, {shared(m[5])}),"
            for m in release.modifiers
        ]
        lines += ["        ],", "        fallbacks={"]
        lines += [f"            {name!r}: {fallback!r}," for name, fallback in release.fallbacks.items()]
        lines += ["        },", "        preludes={"]
        lines += [f"            {version}: {allowed!r}," for version, allowed in release.preludes.items()]
        lines += ["        },", "    ),"]
    out = HEADER + "".join(f"{name}: Aliases = {text}\n" for text, name in pool.items())
    out += "\n# By the SHA-1 of the names of the operations, one per line\nRELEASES: dict[str, Release] = {\n"
    out += "\n".join(lines) + "\n}\n"
    supported = f"iOS {sidecar[keys[0]]['ios'][0]} to {sidecar[keys[-1]]['ios'][1]}"
    return (
        out + f'\n# The releases of iOS whose kernels have the operations of one of these\nSUPPORTED = "{supported}"\n'
    )


def write(releases: dict[str, Release], sidecar: dict[str, Any]) -> None:
    for path, text in ((TABLES, render(releases, sidecar)), (SIDECAR, json.dumps(sidecar, indent=1) + "\n")):
        with open(path, "w", encoding="utf-8", newline="\n") as file:
            file.write(text)


# The commands


def check(arguments: argparse.Namespace) -> int:
    kernel, version = read_kernel(arguments.kernel)
    data = find_sandbox_data(kernel)
    sidecar = load_sidecar()
    key = digest(data.operations)
    layout = detect_layout(data.collection)
    name = f"iOS {version}" if version else "this kernel"
    if key in RELEASES:
        entry = sidecar[key]
        print(f"supported: the {len(data.operations)} operations of {name} are those of {source_of(entry)}")
        print(f"(iOS {entry['ios'][0]} to {entry['ios'][1]}, layout {RELEASES[key].layout})")
        if version and not order(entry["ios"][0]) <= order(version) <= order(entry["ios"][1]):
            print(f"\n{name} is not one of them: releases which share their operations may number values differently.")
            print("Add the libsandbox of its release of macOS to find out (see --help):")
            print(f"    {sys.argv[0]} add --library MACOS_IPSW --kernel {arguments.kernel}")
        return 0
    print(f"not supported: no release has the {len(data.operations)} operations of {name} (SHA-1 {key})")
    nearest = min(sidecar, key=lambda other: len(set(sidecar[other]["operations"]) ^ set(data.operations)))
    known: list[str] = sidecar[nearest]["operations"]
    print(f"nearest: {source_of(sidecar[nearest])}, iOS {sidecar[nearest]['ios'][0]} to {sidecar[nearest]['ios'][1]}")
    print(f"    added: {', '.join(sorted(set(data.operations) - set(known))) or 'none'}")
    print(f"    removed: {', '.join(sorted(set(known) - set(data.operations))) or 'none'}")
    if set(known) == set(data.operations):
        print("    the same operations, in another order")
    if layout is None:
        print("\nIts profiles have none of the layouts which ipsw_parser/sandbox/decompile.py reads: the decompiler")
        print("has to learn the new one (see HEADERS there, and LAYOUTS here) before tables are of any use.")
        return 1
    print(f"\nIts profiles have a known layout ({layout}). Add the libsandbox of the same release of macOS:")
    print(f"    {sys.argv[0]} add --library MACOS_IPSW_OR_URL --kernel {arguments.kernel}")
    return 1


def add(arguments: argparse.Namespace) -> int:
    kernel, ios = read_kernel(arguments.kernel)
    ios = arguments.ios_version or ios
    if ios is None:
        raise SystemExit("--ios-version tells which release of iOS a kernelcache file is the one of")
    data = find_sandbox_data(kernel)
    library, version, build = read_library(arguments.library, arguments.macos_version, arguments.macos_build)
    tables = read_tables(library)
    if tables["operations"] != data.operations:
        theirs, mine = set(tables["operations"]), set(data.operations)
        raise SystemExit(
            f"macOS {version} ({build}) is not the release of this kernel: its libsandbox has {len(theirs)} operations, "
            f"the kernel {len(mine)}\n    only the library: {', '.join(sorted(theirs - mine)) or 'none'}\n"
            f"    only the kernel: {', '.join(sorted(mine - theirs)) or 'none'}"
        )
    layout = detect_layout(data.collection)
    if layout is None:
        raise SystemExit(
            "the profiles of this kernel have none of the layouts which ipsw_parser/sandbox/decompile.py reads: "
            "the decompiler has to learn the new one first (see HEADERS there, and LAYOUTS here)"
        )
    sidecar, releases, key = load_sidecar(), dict(RELEASES), digest(data.operations)
    entry = sidecar.setdefault(
        key,
        {"ios": [ios, ios], "macos": [], "unnamed": {"filters": {}, "modifiers": {}}, "operations": data.operations},
    )
    report: list[str] = []
    if key in releases:
        if releases[key].layout != layout:
            raise SystemExit(f"this kernel has the operations of {releases[key].source}, but another layout")
        if [version, build] not in entry["macos"]:
            newest = all(order(version) > order(other) for other, _ in entry["macos"])
            releases[key], report = merge_release(releases[key], entry["unnamed"], tables, newest)
    else:
        releases[key] = Release(
            "",
            ios,
            ios,
            layout,
            tables["filters"],
            tables["network"],
            tables["modifiers"],
            tables["fallbacks"],
            tables["preludes"],
        )
    entry["macos"] = sorted({(version, build), *map(tuple, entry["macos"])}, key=lambda release: order(release[0]))
    entry["macos"] = [list(release) for release in entry["macos"]]
    entry["ios"] = [min(entry["ios"][0], ios, key=order), max(entry["ios"][1], ios, key=order)]
    releases[key] = releases[key]._replace(source=source_of(entry), first_ios=entry["ios"][0], last_ios=entry["ios"][1])
    write(releases, sidecar)

    print(f"iOS {ios}: {len(data.operations)} operations, layout {layout}, tables of {source_of(entry)}")
    if report:
        print("\nThis library does not number these values like the ones it shares its operations with. They are left")
        print("without a name, and a profile shows their number:")
        print("".join(f"    {line}\n" for line in report), end="")
    print(
        f"\nwrote {TABLES.relative_to(ROOT)} and {SIDECAR.relative_to(ROOT)}. Check them on the kernelcache (a file):"
    )
    print("    IPSW_PARSER_TEST_KERNELCACHE=KERNELCACHE python -m pytest tests/test_sandbox_decompile.py \\")
    print("        tests/test_sandbox_equivalence.py tests/test_sandbox_kernel.py")
    return 0


def generate(arguments: argparse.Namespace) -> int:
    sidecar = load_sidecar()
    if set(sidecar) - set(RELEASES):
        raise SystemExit(f"{SIDECAR.name} has releases which {TABLES.name} has not: restore both files")
    if not arguments.check:
        write(dict(RELEASES), sidecar)
        return 0
    current = TABLES.read_text(encoding="utf-8") == render(dict(RELEASES), sidecar)
    print(f"{TABLES.relative_to(ROOT)} is {'up to date' if current else 'not what is generated: run `generate`'}")
    return 0 if current else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("check", help="tell whether a kernel is supported, and what it lacks")
    command.add_argument("kernel", help="an IPSW of iOS (file, URL or extracted), or a kernelcache")
    command.set_defaults(run=check)
    command = commands.add_parser("add", help="add the tables of a libsandbox for the operations of a kernel")
    command.add_argument("--library", required=True, help="an IPSW of macOS (file or URL), or a libsandbox.1.dylib")
    command.add_argument("--kernel", required=True, help="an IPSW of iOS (file, URL or extracted), or a kernelcache")
    command.add_argument("--ios-version", help="the release of iOS, for a kernelcache which does not tell")
    command.add_argument("--macos-version", help="the release of macOS, for a libsandbox.1.dylib (e.g. 27.2.1)")
    command.add_argument("--macos-build", help="its build (e.g. 26B131)")
    command.set_defaults(run=add)
    command = commands.add_parser("generate", help="generate tables.py again from what is known")
    command.add_argument("--check", action="store_true", help="only tell whether tables.py is up to date")
    command.set_defaults(run=generate)
    arguments = parser.parse_args()
    return arguments.run(arguments)


if __name__ == "__main__":
    sys.exit(main())
