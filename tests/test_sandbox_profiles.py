import json
from pathlib import Path
from typing import Optional

import pytest

from ipsw_parser import build_identity
from ipsw_parser.process import ProcessExecutionError
from ipsw_parser.sandbox import SandboxDecompileError, SandboxFormatError
from ipsw_parser.sandbox.kernel import SandboxData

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

    build_identity._decode_sandbox_profiles_using_ipsw(tmp_path / "kernelcache", output)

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

    build_identity._decode_sandbox_profiles_using_ipsw(kernel, tmp_path / "protobox", profile_type="protobox")

    assert calls[1] == ("ipsw", "sb", "list", str(kernel), "--type", "protobox")
    assert ("ipsw", "sb", "dec", str(kernel), "spotlightknowledged.updater", "--type", "protobox") in calls


def test_profiles_are_decoded_by_a_single_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list = []
    batch = json.dumps([{"name": name, "sbpl": f"(profile {name})\n"} for name in PROFILES])
    monkeypatch.setattr(build_identity, "run", _fake_ipsw(calls, batch))
    kernel = tmp_path / "kernelcache"
    output = tmp_path / "protobox"

    build_identity._decode_sandbox_profiles_using_ipsw(kernel, output, profile_type="protobox")

    assert calls == [("ipsw", "sb", "dec", str(kernel), "--format", "json", "--type", "protobox")]
    assert {path.name: path.read_text() for path in output.iterdir()} == {
        f"{name}.sb": f"(profile {name})\n" for name in PROFILES
    }


def _decompiler(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, ipsw: bool, failed: Optional[str] = None) -> Path:
    """Fake a kernelcache having a builtin profile and a protobox one, and whether `ipsw` is installed."""
    kernel = tmp_path / "kernelcache"
    kernel.write_bytes(b"kernel")

    def decompile_collection(blob: bytes, operations: list[str], errors: dict) -> dict[str, str]:
        if blob == b"unsupported":
            raise SandboxFormatError("unsupported")
        if failed is not None:
            errors[failed] = SandboxDecompileError("too entangled")
        return {f"com.apple.{blob.decode()}": f"({blob.decode()})\n"}

    data = SandboxData(collection=b"builtin", protobox=b"protobox", platform_profile=b"", operations=["default"])
    monkeypatch.setattr(build_identity, "find_sandbox_data", lambda kernel: data)
    monkeypatch.setattr(build_identity, "decompile_collection", decompile_collection)
    monkeypatch.setattr(build_identity.shutil, "which", lambda tool: "/usr/bin/ipsw" if ipsw else None)
    return kernel


@pytest.mark.parametrize("profile_type", [None, "protobox"])
def test_profiles_are_decompiled_without_ipsw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, profile_type: Optional[str]
) -> None:
    kernel = _decompiler(monkeypatch, tmp_path, ipsw=True)
    monkeypatch.setattr(build_identity, "run", lambda *argv: pytest.fail("ipsw is not needed"))
    output = tmp_path / "profiles"

    build_identity._decode_sandbox_profiles(kernel, output, profile_type=profile_type)

    kind = profile_type or "builtin"
    assert {path.name: path.read_text() for path in output.iterdir()} == {f"com.apple.{kind}.sb": f"({kind})\n"}


def test_an_unsupported_kernelcache_is_left_to_ipsw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = _decompiler(monkeypatch, tmp_path, ipsw=True)
    monkeypatch.setattr(build_identity, "find_sandbox_data", lambda kernel: (_ for _ in ()).throw(ValueError("old")))
    calls: list = []
    monkeypatch.setattr(build_identity, "run", _fake_ipsw(calls))

    build_identity._decode_sandbox_profiles(kernel, tmp_path / "profiles")

    assert calls[0][:3] == ("ipsw", "sb", "dec")
    assert (tmp_path / "profiles/baseline.sb").exists()


def test_an_unsupported_kernelcache_is_an_error_without_ipsw(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    kernel = _decompiler(monkeypatch, tmp_path, ipsw=False)
    monkeypatch.setattr(build_identity, "find_sandbox_data", lambda kernel: (_ for _ in ()).throw(ValueError("old")))

    with pytest.raises(ValueError, match="old"):
        build_identity._decode_sandbox_profiles(kernel, tmp_path / "profiles")


@pytest.mark.parametrize("ipsw", [True, False])
def test_only_a_profile_which_is_not_decompiled_is_left_to_ipsw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ipsw: bool
) -> None:
    kernel = _decompiler(monkeypatch, tmp_path, ipsw=ipsw, failed="baseline")
    calls: list = []
    monkeypatch.setattr(build_identity, "run", _fake_ipsw(calls))
    output = tmp_path / "profiles"

    build_identity._decode_sandbox_profiles(kernel, output)

    assert calls == ([("ipsw", "sb", "dec", str(kernel), "baseline")] if ipsw else [])
    assert sorted(path.name for path in output.iterdir()) == (["baseline.sb"] if ipsw else []) + [
        "com.apple.builtin.sb"
    ]
