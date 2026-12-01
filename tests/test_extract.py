from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import pytest

from ipsw_parser import build_identity
from ipsw_parser.build_identity import BuildIdentity

if TYPE_CHECKING:
    from ipsw_parser.build_manifest import BuildManifest


def test_extract_splits_the_dsc_only_after_every_image_is_extracted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list = []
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

    monkeypatch.setattr(build_identity, "extract_as", lambda archive, member, path: None)
    monkeypatch.setattr(build_identity, "_extract_dmg", lambda dmg, output, **kwargs: events.append((dmg.name, output)))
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
    monkeypatch.setattr(build_identity, "split_dsc", lambda output: events.append(("split", output)))

    identity.extract(tmp_path)

    cryptexes = tmp_path / "private/preboot/Cryptexes"
    images = {
        ("OS.dmg", tmp_path),
        ("Cryptex1,AppOS.dmg", cryptexes / "App"),
        ("Cryptex1,SystemOS.dmg", cryptexes / "OS"),
    }
    split = events.index(("split", tmp_path))
    assert images <= set(events[:split])
    # Every kernelcache is extracted once, and has sandbox profiles of its own
    assert sorted(event for event in events if event[0] != "split" and event not in images) == sorted(
        event
        for kernel in set(kernels)
        for event in (
            ("kernel", tmp_path / "Kernels" / kernel / kernel),
            ("sandbox", tmp_path / "Kernels" / kernel / "sandbox/profiles"),
            ("sandbox", tmp_path / "Kernels" / kernel / "sandbox/profiles/protobox"),
        )
    )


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
