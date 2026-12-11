import sys
import threading
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import pytest

from ipsw_parser import build_identity
from ipsw_parser.build_identity import BuildIdentity

CRYPTEX_DSC = "private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld"

if TYPE_CHECKING:
    from ipsw_parser.build_manifest import BuildManifest


def test_extract(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events: list = []
    cryptex_dsc_is_split = threading.Event()
    manifest = {name: {"Info": {"Path": f"{name}.dmg"}} for name in ("OS", "Cryptex1,AppOS", "Cryptex1,SystemOS")}
    build_manifest = cast("BuildManifest", SimpleNamespace(ipsw=SimpleNamespace(archive=None)))
    # Two devices, the first of them having two build identities (erase and upgrade)
    kernels = ("kernelcache.release.iphone16", "kernelcache.release.iphone16", "kernelcache.release.iphone17")
    identities = [
        BuildIdentity(build_manifest, {"Manifest": {**manifest, "KernelCache": {"Info": {"Path": kernel}}}})
        for kernel in kernels
    ]
    identity = identities[0]
    identity.build_manifest.build_identities = identities

    def extract_dmg(dmg: Path, output: Path, **kwargs: object) -> None:
        if dmg.name == "OS.dmg":
            # The OS image is the last one to be done
            events.append(("split before the OS is done", cryptex_dsc_is_split.wait(timeout=10)))
        events.append((dmg.name, output))

    def split_dsc(root: Path, directories: list, output: Path) -> None:
        assert output != root
        events.append(("split", root, *directories))
        if directories == [CRYPTEX_DSC]:
            cryptex_dsc_is_split.set()

    monkeypatch.setattr(build_identity, "extract_as", lambda archive, member, path: None)
    monkeypatch.setattr(build_identity, "_extract_dmg", extract_dmg)
    monkeypatch.setattr(
        build_identity,
        "_extract_kernelcache",
        lambda identity, output: events.append(("kernel", output / identity.get_component_path("KernelCache"))),
    )
    monkeypatch.setattr(
        build_identity,
        "_decode_sandbox_profiles",
        lambda kernel, output, profile_type=None: events.append(("sandbox", output)),
    )
    # Only the cryptex has a shared cache
    monkeypatch.setattr(
        build_identity, "find_dsc", lambda directory: [directory] if "Cryptexes" in str(directory) else []
    )
    monkeypatch.setattr(build_identity, "split_dsc", split_dsc)

    identity.extract(tmp_path)

    cryptexes = tmp_path / "private/preboot/Cryptexes"
    # The shared cache of the cryptex is split once the cryptex is extracted, without waiting for the OS
    assert sorted(events, key=str) == sorted(
        [
            ("OS.dmg", tmp_path),
            ("Cryptex1,AppOS.dmg", cryptexes / "App"),
            ("Cryptex1,SystemOS.dmg", cryptexes / "OS"),
            ("split", tmp_path, CRYPTEX_DSC),
            ("split before the OS is done", True),
            # Every kernelcache is extracted once, and has sandbox profiles of its own
            *(
                event
                for kernel in set(kernels)
                for event in (
                    ("kernel", tmp_path / "Kernels" / kernel / kernel),
                    ("sandbox", tmp_path / "Kernels" / kernel / "sandbox/profiles"),
                    ("sandbox", tmp_path / "Kernels" / kernel / "sandbox/profiles/protobox"),
                )
            ),
        ],
        key=str,
    )
    assert events.index(("Cryptex1,SystemOS.dmg", cryptexes / "OS")) < events.index(("split", tmp_path, CRYPTEX_DSC))


def test_sandbox_profiles_of_every_kernelcache_get_a_directory(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    decoded: list = []
    build_manifest = cast("BuildManifest", SimpleNamespace())
    kernels = ("kernelcache.release.iphone16", "kernelcache.release.iphone16", "kernelcache.release.iphone17")
    identities = [
        BuildIdentity(build_manifest, {"Manifest": {"KernelCache": {"Info": {"Path": kernel}}}}) for kernel in kernels
    ]
    build_manifest.build_identities = identities

    monkeypatch.setattr(
        build_identity, "_extract_kernelcache", lambda identity, output: identity.get_component_path("KernelCache")
    )
    monkeypatch.setattr(
        build_identity,
        "_decode_sandbox_profiles",
        lambda kernel, output, profile_type=None: decoded.append((kernel, output)),
    )

    identities[0].extract_sandbox_profiles(tmp_path)

    assert sorted(decoded) == sorted(
        (kernel, directory)
        for kernel in set(kernels)
        for directory in (tmp_path / kernel, tmp_path / kernel / "protobox")
    )


@pytest.mark.skipif(sys.platform == "win32", reason="images are only extracted on macOS")
def test_move_tree_goes_through_the_symlinks_of_the_destination(tmp_path: Path) -> None:
    src, dst = tmp_path / "src", tmp_path / "dst"
    (src / "Frameworks/WebKit.framework").mkdir(parents=True)
    (src / "Frameworks/WebKit.framework/WebKit").write_bytes(b"webkit")
    (src / "Frameworks/Foundation.framework").mkdir()
    (src / "Frameworks/Foundation.framework/Foundation").write_bytes(b"foundation")
    (dst / "Cryptex/WebKit.framework").mkdir(parents=True)
    (dst / "Frameworks").mkdir()
    (dst / "Frameworks/WebKit.framework").symlink_to("../Cryptex/WebKit.framework")

    build_identity._move_tree(src, dst)

    assert not src.exists()
    assert (dst / "Frameworks/WebKit.framework").is_symlink()
    assert (dst / "Cryptex/WebKit.framework/WebKit").read_bytes() == b"webkit"
    assert (dst / "Frameworks/Foundation.framework/Foundation").read_bytes() == b"foundation"


def test_an_extraction_again_skips_what_is_done(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    events: list = []
    manifest: dict = {name: {"Info": {"Path": f"{name}.dmg"}, "Digest": name.encode()} for name in ("OS",)}
    manifest["KernelCache"] = {"Info": {"Path": "kernelcache.release.iphone17"}, "Digest": b"kernel"}
    build_manifest = cast("BuildManifest", SimpleNamespace(ipsw=SimpleNamespace(archive=None)))
    identity = BuildIdentity(build_manifest, {"Manifest": manifest})
    identity.build_manifest.build_identities = [identity]
    monkeypatch.setattr(build_identity, "extract_as", lambda archive, member, path: None)
    monkeypatch.setattr(build_identity, "_extract_dmg", lambda dmg, output, **kwargs: events.append(dmg.name))
    monkeypatch.setattr(build_identity, "_extract_kernelcache", lambda identity, output: events.append("kernel"))
    monkeypatch.setattr(build_identity, "_decode_sandbox_profiles", lambda kernel, output, profile_type=None: None)
    monkeypatch.setattr(build_identity, "find_dsc", lambda directory: [])
    monkeypatch.setattr(build_identity, "_index_sandbox", lambda output: events.append("index"))
    monkeypatch.setattr(build_identity, "_code_digest", lambda: "code")

    def extract(**kwargs: object) -> list:
        events.clear()
        identity.extract(tmp_path, **kwargs)  # type: ignore[arg-type]
        return sorted(events)

    assert extract() == ["OS.dmg", "index", "kernel"]
    assert extract() == []
    # Other code: the kernelcache and the index are made again, not the image
    monkeypatch.setattr(build_identity, "_code_digest", lambda: "other code")
    assert extract() == ["index", "kernel"]
    # Another image
    manifest["OS"]["Digest"] = b"another"
    assert extract() == ["OS.dmg", "index"]
    assert extract(force=True) == ["OS.dmg", "index", "kernel"]
    # A stage which did not finish is done again
    monkeypatch.setattr(build_identity, "_index_sandbox", lambda output: 1 / 0)
    with pytest.raises(ZeroDivisionError):
        identity.extract(tmp_path, force=True)
    monkeypatch.setattr(build_identity, "_index_sandbox", lambda output: events.append("index"))
    assert extract() == ["index"]
    assert "OS" in (tmp_path / build_identity.STATE_NAME).read_text()
