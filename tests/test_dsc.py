import hashlib
import struct
import sys
from pathlib import Path

import pytest

from ipsw_parser import dsc
from ipsw_parser.process import ProcessExecutionError

CRYPTEX_SYMLINK_DSC = "System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e"
CRYPTEX_DSC = "private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e"
SYSTEM_DSC = "System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e"
SUFFIXED_DSC = "System/Cryptexes/OS/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64e_x1"
SUBCACHE_EXTENSIONS = (".01", ".25.dylddata", ".26.dyldreadonly", ".79.dyldlinkedit", ".symbols")


def _create(root: Path, path: str) -> Path:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(b"dsc")
    return file


@pytest.fixture
def commands(monkeypatch: pytest.MonkeyPatch) -> list[tuple[str, ...]]:
    """The (cache, output) pairs given to the extractor."""
    commands: list[tuple[str, ...]] = []
    monkeypatch.setattr(dsc, "_extract_images", lambda *args: commands.append(tuple(str(arg) for arg in args)))
    return commands


@pytest.mark.parametrize("path", [SYSTEM_DSC, CRYPTEX_DSC, CRYPTEX_SYMLINK_DSC, SUFFIXED_DSC])
def test_split_dsc_finds_the_cache(tmp_path: Path, commands: list[tuple[str, ...]], path: str) -> None:
    cache = _create(tmp_path, path)

    assert dsc.split_dsc(tmp_path) == [cache]
    assert commands == [(str(cache), str(tmp_path))]


@pytest.mark.parametrize("path", [SYSTEM_DSC, SUFFIXED_DSC])
def test_split_dsc_splits_only_the_main_cache_file(tmp_path: Path, commands: list[tuple[str, ...]], path: str) -> None:
    cache = _create(tmp_path, path)
    for extension in SUBCACHE_EXTENSIONS:
        _create(tmp_path, path + extension)

    assert dsc.split_dsc(tmp_path) == [cache]
    assert commands == [(str(cache), str(tmp_path))]


def test_split_dsc_splits_every_architecture(tmp_path: Path, commands: list[tuple[str, ...]]) -> None:
    caches = [_create(tmp_path, SYSTEM_DSC[:-1]), _create(tmp_path, SYSTEM_DSC)]

    assert dsc.split_dsc(tmp_path) == caches


def test_split_dsc_ignores_subcaches_without_their_main_cache(tmp_path: Path, commands: list[tuple[str, ...]]) -> None:
    for extension in SUBCACHE_EXTENSIONS:
        _create(tmp_path, SUFFIXED_DSC + extension)

    assert dsc.split_dsc(tmp_path) == []
    assert commands == []


def _create_signed(root: Path, path: str, pages: bytes = b"A" * 0x1800, page_shift: int = 12) -> Path:
    """Create a cache file whose code signature holds a SHA-1 and a SHA-256 directory of its pages."""
    slots = -(-len(pages) // (1 << page_shift))
    directories = [(hash_type, hashlib.new(name)) for hash_type, name in ((1, "sha1"), (2, "sha256"))]
    signature_size = 12 + sum(8 + 40 + slots * digest.digest_size for _, digest in directories)
    header = b"dyld_v1  arm64e\0".ljust(0x28, b"\0") + struct.pack("<2Q", len(pages), signature_size)
    pages = header + pages[len(header) :]
    blobs = b""
    index = b""
    for hash_type, digest in directories:
        hashes = b"".join(
            hashlib.new(digest.name, pages[slot << page_shift : (slot + 1) << page_shift]).digest()
            for slot in range(slots)
        )
        index += struct.pack(">2I", 0, 12 + 8 * len(directories) + len(blobs))
        # A CS_CodeDirectory up to its pageSize, followed by its hashes
        fields = (40 + len(hashes), 0, 0, 40, 0, 0, slots, len(pages), digest.digest_size, hash_type, 0, page_shift)
        blobs += struct.pack(">9I4B", 0xFADE0C02, *fields)
        blobs += hashes
    file = _create(root, path)
    file.write_bytes(pages + struct.pack(">3I", 0xFADE0CC0, signature_size, len(directories)) + index + blobs)
    return file


def test_resign_replaces_the_hashes_of_the_patched_pages_only(tmp_path: Path) -> None:
    cache = _create_signed(tmp_path, SYSTEM_DSC)
    signed = cache.read_bytes()
    assert dsc._resign(cache) == 0
    assert cache.read_bytes() == signed

    # The second page, which is a partial one
    patched = bytearray(signed)
    patched[0x1400] ^= 0xFF
    cache.write_bytes(patched)

    # Once in each code directory
    assert dsc._resign(cache) == 2
    assert dsc._resign(cache) == 0
    resigned = cache.read_bytes()
    assert resigned[:0x1800] == patched[:0x1800]
    assert resigned != patched


@pytest.mark.skipif(sys.platform != "darwin", reason="a cache is cloned and split on macOS only")
def test_split_dsc_splits_a_resigned_copy_of_a_cache_the_splitter_refuses(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = _create_signed(tmp_path, CRYPTEX_DSC)
    subcache = _create_signed(tmp_path, CRYPTEX_DSC + ".01")
    patched = bytearray(subcache.read_bytes())
    patched[0x400] ^= 0xFF
    subcache.write_bytes(patched)
    caches: list[Path] = []

    def extract_images(cache: Path, output: Path) -> None:
        caches.append(cache)
        if cache.with_name(subcache.name).read_bytes() == patched:
            raise ProcessExecutionError([], 255, "", "code signature for page 0 is incorrect")

    monkeypatch.setattr(dsc, "_extract_images", extract_images)

    assert dsc.split_dsc(tmp_path) == [cache]
    # The copy is gone, and the cache itself was left as it is
    assert [cache, cache.parent] == [caches[0], caches[1].parent.parent]
    assert sorted(cache.parent.iterdir()) == [cache, subcache]
    assert subcache.read_bytes() == patched


def test_split_dsc_fails_for_a_refused_cache_whose_signature_matches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _create_signed(tmp_path, CRYPTEX_DSC)

    def extract_images(cache: Path, output: Path) -> None:
        raise ProcessExecutionError([], 255, "", "unrecognized dyld shared cache magic")

    monkeypatch.setattr(dsc, "_extract_images", extract_images)

    with pytest.raises(ProcessExecutionError):
        dsc.split_dsc(tmp_path)


@pytest.mark.parametrize("path", [CRYPTEX_DSC, CRYPTEX_SYMLINK_DSC, SUFFIXED_DSC])
def test_device_support_layout_removes_the_split_cryptex_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, commands: list[tuple[str, ...]], path: str
) -> None:
    device_support = tmp_path / "DeviceSupport"
    symbols = device_support / "Symbols"
    cache = _create(symbols, path)
    monkeypatch.setattr(dsc, "get_device_support_path", lambda *args: device_support)

    assert dsc.create_device_support_layout("iPhone15,2", "16.0", "20A362", symbols) == device_support

    assert len(commands) == 1
    assert not cache.exists()
    assert (device_support / ".finalized").exists()


def test_device_support_layout_is_not_finalized_without_a_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, commands: list[tuple[str, ...]]
) -> None:
    device_support = tmp_path / "DeviceSupport"
    symbols = device_support / "Symbols"
    symbols.mkdir(parents=True)
    monkeypatch.setattr(dsc, "get_device_support_path", lambda *args: device_support)

    with pytest.raises(FileNotFoundError):
        dsc.create_device_support_layout("iPhone15,2", "16.0", "20A362", symbols)

    assert commands == []
    assert not (device_support / ".finalized").exists()


def test_split_dsc_splits_a_symlinked_cryptex_once(tmp_path: Path, commands: list[tuple[str, ...]]) -> None:
    cache = _create(tmp_path, CRYPTEX_DSC)
    (tmp_path / "System/Cryptexes").mkdir(parents=True)
    (tmp_path / "System/Cryptexes/OS").symlink_to("../../private/preboot/Cryptexes/OS")

    assert dsc.split_dsc(tmp_path) == [cache]
    assert len(commands) == 1
