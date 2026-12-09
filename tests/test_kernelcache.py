import plistlib
import struct
from pathlib import Path

import pytest

from ipsw_parser import build_identity
from ipsw_parser.archive import DirectoryArchive
from ipsw_parser.ipsw import IPSW


def _fat(magic: bytes, fat_arch: str, slices: dict[int, bytes]) -> bytes:
    """Build a FAT Mach-O of arm64 slices, by their CPU subtype."""
    offset = 8 + len(slices) * struct.calcsize(fat_arch)
    header = magic + struct.pack(">I", len(slices))
    for cpu_subtype, data in slices.items():
        header += struct.pack(fat_arch, build_identity.CPU_TYPE_ARM64, cpu_subtype, offset, len(data))
        offset += len(data)
    return header + b"".join(slices.values())


@pytest.mark.parametrize(("magic", "fat_arch"), [(b"\xca\xfe\xba\xbe", ">IIII4x"), (b"\xca\xfe\xba\xbf", ">IIQQ8x")])
def test_fat_slice(magic: bytes, fat_arch: str) -> None:
    fat = _fat(magic, fat_arch, {0: b"arm64 kernel", 0x80000002: b"arm64e kernel"})

    assert build_identity._fat_slice(fat, "arm64") == b"arm64 kernel"
    assert build_identity._fat_slice(fat, "arm64e") == b"arm64e kernel"
    assert build_identity._fat_slice(b"\xcf\xfa\xed\xfe thin kernel", "arm64e") == b"\xcf\xfa\xed\xfe thin kernel"
    with pytest.raises(ValueError, match="no arm64e slice"):
        build_identity._fat_slice(_fat(magic, fat_arch, {0: b"arm64 kernel"}), "arm64e")


def test_kernelcache_payload_is_sliced_by_arch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    (tmp_path / "BuildManifest.plist").write_bytes(
        plistlib.dumps({
            "SupportedProductTypes": ["iPhone1,1"],
            "ProductVersion": "1.0",
            "ProductBuildVersion": "1A1",
            "BuildIdentities": [
                {"Info": {"DeviceClass": "N61AP"}, "Manifest": {"KernelCache": {"Info": {"Path": "kernelcache"}}}}
            ],
        })
    )
    (tmp_path / "kernelcache").write_bytes(b"im4p")
    fat = _fat(b"\xca\xfe\xba\xbe", ">IIII4x", {0: b"arm64 kernel", 0x80000002: b"arm64e kernel"})
    monkeypatch.setattr(build_identity, "_im4p_payload", lambda data: fat)

    ipsw = IPSW(DirectoryArchive(tmp_path))
    assert ipsw.build_manifest.build_identities[0].get_kernelcache_payload() == fat
    assert ipsw.build_manifest.build_identities[0].get_kernelcache_payload(arch="arm64e") == b"arm64e kernel"
