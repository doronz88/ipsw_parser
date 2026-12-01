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
    identity = BuildIdentity(build_manifest, {"Manifest": manifest})
    identity.build_manifest.build_identities = [identity]

    monkeypatch.setattr(build_identity, "extract_as", lambda archive, member, path: None)
    monkeypatch.setattr(
        build_identity, "_extract_dmg", lambda dmg, output, pem_db=None: events.append((dmg.name, output))
    )
    monkeypatch.setattr(build_identity, "_extract_kernelcache", lambda identity, output: output / "kernelcache")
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
    assert {("sandbox", tmp_path / "sandbox/profiles"), ("sandbox", tmp_path / "sandbox/profiles/protobox")} <= set(
        events
    )
