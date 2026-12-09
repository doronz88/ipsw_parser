import ctypes
import hashlib
import logging
import mmap
import plistlib
import struct
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Optional

from ipsw_parser.process import ProcessExecutionError, run

logger = logging.getLogger(__name__)


DSC_DIRECTORIES = (
    "System/Library/Caches/com.apple.dyld",
    "private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
    # Some devices report the cryptex through its /System/Cryptexes/OS symlink instead
    "System/Cryptexes/OS/System/Library/Caches/com.apple.dyld",
)
# The main cache file is the one with no extension: its subcaches and symbols are named after it
# (`.01`, `.25.dylddata`, `.symbols`...). Its own name varies beyond the architecture, e.g.
# `dyld_shared_cache_arm64e_x1`.
DSC_NAME_PATTERN = "dyld_shared_cache_*"
PACKAGE_ROOT = Path(__file__).parent.parent


def find_dsc(directory: Path) -> list[Path]:
    """Return the main dyld shared cache files which are directly under ``directory``."""
    return sorted(file for file in directory.glob(DSC_NAME_PATTERN) if "." not in file.name and file.is_file())


CSMAGIC_CODEDIRECTORY = 0xFADE0C02
# By the hashType of a CodeDirectory. Its hashSize truncates them.
CS_HASHES = {1: "sha1", 2: "sha256", 3: "sha256", 4: "sha384"}


class _Block(ctypes.Structure):
    _fields_ = (
        ("isa", ctypes.c_void_p),
        ("flags", ctypes.c_int),
        ("reserved", ctypes.c_int),
        ("invoke", ctypes.c_void_p),
        ("descriptor", ctypes.c_void_p),
    )


def call_extractor(bundle: str, dsc: str, output: str) -> int:
    """Call the extractor of Xcode, which reports its errors on stderr."""

    # void (^progress)(unsigned current, unsigned total)
    def progress(block: int, current: int, total: int) -> None:
        pass

    invoke = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint)(progress)
    descriptor = (ctypes.c_ulong * 2)(0, ctypes.sizeof(_Block))
    isa = ctypes.addressof(ctypes.c_void_p.in_dll(ctypes.CDLL(None), "_NSConcreteGlobalBlock"))
    # 1 << 28: BLOCK_IS_GLOBAL
    block = _Block(isa, 1 << 28, 0, ctypes.cast(invoke, ctypes.c_void_p), ctypes.addressof(descriptor))
    extract = ctypes.CDLL(bundle).dyld_shared_cache_extract_dylibs_progress
    extract.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p)
    return extract(dsc.encode(), output.encode(), ctypes.byref(block))


def _extract_images(dsc: Path, output: Path) -> None:
    """Split ``dsc`` into its images under ``output``, using the extractor of Xcode."""
    try:
        developer = run("xcode-select", "-p").strip()
    except (FileNotFoundError, ProcessExecutionError) as e:
        raise FileNotFoundError(f"splitting a dyld shared cache requires Xcode: {e}") from e
    bundle = Path(developer) / "Platforms/iPhoneOS.platform/usr/lib/dsc_extractor.bundle"
    if not bundle.exists():
        raise FileNotFoundError(f"splitting a dyld shared cache requires Xcode: {bundle} does not exist")
    # In a process of its own, which the extractor takes down with it when it crashes
    script = "from ipsw_parser.dsc import call_extractor; sys.exit(call_extractor(*sys.argv[2:]))"
    # The path of this very package, wherever it was imported from
    run(
        sys.executable,
        "-c",
        f"import sys; sys.path.insert(0, sys.argv[1]); {script}",
        PACKAGE_ROOT,
        bundle,
        dsc,
        output,
    )


def _resign(cache_file: Path) -> int:
    """
    Make the code signature of a dyld shared cache file match its pages again.

    :returns: The number of page hashes which were replaced.
    """
    replaced = 0
    with cache_file.open("r+b") as f, mmap.mmap(f.fileno(), 0) as data:
        if data[:7] != b"dyld_v1":
            return 0
        # dyld_cache_header.codeSignatureOffset
        (signature,) = struct.unpack_from("<Q", data, 0x28)
        # A CS_SuperBlob, whose index of (type, offset) follows its magic, length and count
        (count,) = struct.unpack_from(">I", data, signature + 8)
        for _, blob in struct.iter_unpack(">2I", data[signature + 12 : signature + 12 + 8 * count]):
            directory = signature + blob
            if struct.unpack_from(">I", data, directory)[0] != CSMAGIC_CODEDIRECTORY:
                continue
            # hashOffset, identOffset, nSpecialSlots, nCodeSlots, codeLimit, hashSize, hashType, platform, pageSize
            hash_offset, _, _, slots, code_limit, hash_size, hash_type, _, page_shift = struct.unpack_from(
                ">5I4B", data, directory + 16
            )
            for slot in range(slots):
                page = data[slot << page_shift : min((slot + 1) << page_shift, code_limit)]
                digest = hashlib.new(CS_HASHES[hash_type], page).digest()[:hash_size]
                offset = directory + hash_offset + slot * hash_size
                if data[offset : offset + hash_size] != digest:
                    data[offset : offset + hash_size] = digest
                    replaced += 1
    return replaced


def _extract_resigned_images(dsc: Path, output: Path) -> bool:
    """
    Split a copy of ``dsc`` whose code signature was made to match it.

    :returns: Whether its code signature did not match.
    """
    # Next to the cache, for the copy to be a clone
    with TemporaryDirectory(dir=dsc.parent) as temp_dir:
        run("cp", "-c", dsc, *dsc.parent.glob(f"{dsc.name}.*"), temp_dir)
        if not sum(_resign(file) for file in Path(temp_dir).iterdir()):
            return False
        _extract_images(Path(temp_dir) / dsc.name, output)
    return True


def split_dsc(root: Path, directories: Sequence[str] = DSC_DIRECTORIES, output: Optional[Path] = None) -> list[Path]:
    """
    Split dyld shared caches found in ``directories`` of ``root`` into their images, under ``output``
    (``root`` by default).

    It is done by Xcode's own extractor, which refuses a cache whose code signature does not match
    (a patched one, for instance). Such a cache is split from a copy whose signature was fixed instead.

    :returns: The shared caches which were split.
    """
    output = root if output is None else output
    split: list[Path] = []
    seen: set[Path] = set()
    for directory in directories:
        for dsc in find_dsc(root / directory):
            # /System/Cryptexes/OS is a symlink to the cryptex: the same cache is not split twice
            if dsc.resolve() in seen:
                continue
            seen.add(dsc.resolve())
            logger.info(f"splitting DSC: {dsc}")
            try:
                _extract_images(dsc, output)
            except ProcessExecutionError as e:
                logger.warning(f"failed to split {dsc}, splitting a copy with a matching code signature instead: {e}")
                if not _extract_resigned_images(dsc, output):
                    raise
            split.append(dsc)
    return split


def get_device_support_path(product_type: str, product_version: str, product_build_version: str) -> Path:
    """Return the Xcode DeviceSupport path for the given product metadata."""
    device_support_path = Path("~/Library/Developer/Xcode/iOS DeviceSupport").expanduser()
    device_support_path /= f"{product_type} {product_version} ({product_build_version})"
    return device_support_path


def create_device_support_layout(
    product_type: str, product_version: str, product_build_version: str, root_path: Path
) -> Path:
    """
    Create the Xcode DeviceSupport layout for extracted symbol files.

    :raises FileNotFoundError: if ``root_path`` holds no dyld shared cache to split.
    """
    device_support_path = get_device_support_path(product_type, product_version, product_build_version)

    # Split DSC files
    if not split_dsc(root_path):
        raise FileNotFoundError(f"no dyld shared cache was found under {root_path}")

    # Clean up the cryptex DSC files after splitting
    for directory in DSC_DIRECTORIES[1:]:
        cryptex_dsc_dir = root_path / directory
        if cryptex_dsc_dir.exists():
            for file in cryptex_dsc_dir.iterdir():
                file.unlink()

    # Create the device support metadata files
    (device_support_path / "Info.plist").write_bytes(
        plistlib.dumps({
            "DSC Extractor Version": "1228.0.0.0.0",
            "DateCollected": datetime.now(),
            "Version": "16.0",
        })
    )
    (device_support_path / ".finalized").write_bytes(plistlib.dumps({}))
    (device_support_path / ".processed_dyld_shared_cache_arm64e").touch()
    (device_support_path / ".processing_lock").touch()

    return device_support_path
