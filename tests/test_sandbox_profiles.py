import json
from pathlib import Path
from typing import Optional

import pytest

from ipsw_parser import build_identity
from ipsw_parser.process import ProcessExecutionError

PROFILES = ["baseline", "com.apple.cloudd", "com.apple.homed", "spotlightknowledged", "spotlightknowledged.updater"]


def _fake_ipsw(calls: list, batch: Optional[str] = None) -> object:
    def run(tool: str, *args: object) -> str:
        calls.append((tool, *map(str, args)))
        assert tool == "ipsw"
        if args[1] == "list":
            return "\n".join(PROFILES) + "\n"
        if "json" in args:
            if batch is None:
                raise ProcessExecutionError(["ipsw", "sb", "dec"], 1, "", "unknown flag: --format")
            return batch
        name = str(args[3])
        if name == "com.apple.homed":
            raise ProcessExecutionError(["ipsw", "sb", "dec"], 1, "", "cannot decode")
        return f"(profile {name})\n"

    return run


def test_every_profile_gets_a_file_of_its_own(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list = []
    monkeypatch.setattr(build_identity, "run", _fake_ipsw(calls))
    output = tmp_path / "profiles"

    build_identity._decode_sandbox_profiles(tmp_path / "kernelcache", output)

    # A dotted name keeps all of its parts, and a profile that fails to decode is skipped
    assert {path.name: path.read_text() for path in output.iterdir()} == {
        "baseline.sb": "(profile baseline)\n",
        "com.apple.cloudd.sb": "(profile com.apple.cloudd)\n",
        "spotlightknowledged.sb": "(profile spotlightknowledged)\n",
        "spotlightknowledged.updater.sb": "(profile spotlightknowledged.updater)\n",
    }


def test_profile_type_is_passed_to_list_and_decode(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list = []
    monkeypatch.setattr(build_identity, "run", _fake_ipsw(calls))
    kernel = tmp_path / "kernelcache"

    build_identity._decode_sandbox_profiles(kernel, tmp_path / "protobox", profile_type="protobox")

    assert calls[1] == ("ipsw", "sb", "list", str(kernel), "--type", "protobox")
    assert ("ipsw", "sb", "dec", str(kernel), "spotlightknowledged.updater", "--type", "protobox") in calls


def test_profiles_are_decoded_by_a_single_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list = []
    batch = json.dumps([{"name": name, "sbpl": f"(profile {name})\n"} for name in PROFILES])
    monkeypatch.setattr(build_identity, "run", _fake_ipsw(calls, batch))
    kernel = tmp_path / "kernelcache"
    output = tmp_path / "protobox"

    build_identity._decode_sandbox_profiles(kernel, output, profile_type="protobox")

    assert calls == [("ipsw", "sb", "dec", str(kernel), "--format", "json", "--type", "protobox")]
    assert {path.name: path.read_text() for path in output.iterdir()} == {
        f"{name}.sb": f"(profile {name})\n" for name in PROFILES
    }
