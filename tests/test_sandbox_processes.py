import json
import plistlib
import sqlite3
import struct
import sys
from pathlib import Path
from typing import Any, Optional

import pytest
from typer.testing import CliRunner

from ipsw_parser import __main__ as main
from ipsw_parser.sandbox import Graph, GraphNode, GraphProfile, sandbox
from ipsw_parser.sandbox.kernel import SandboxData
from ipsw_parser.sandbox.processes import find_executables, find_home, find_process, index_processes, read_signature
from ipsw_parser.sandbox.report import AGENTS_MARKER, write_agents, write_html, write_sqlite

# The executables of an extraction are told by their mode, which Windows does not keep
executables = pytest.mark.skipif(sys.platform == "win32", reason="an IPSW is only extracted on macOS")

ARM64 = 0x0100000C


def _executable(identifier: str, entitlements: Optional[dict[str, Any]] = None, file_type: int = 2) -> bytes:
    """Build a Mach-O having only a code signature."""
    name = identifier.encode() + b"\0"
    directory = struct.pack(">II12xI", 0xFADE0C02, 24 + len(name), 24) + name
    blobs = [directory]
    if entitlements is not None:
        plist = plistlib.dumps(entitlements)
        blobs.append(struct.pack(">II", 0xFADE7171, 8 + len(plist)) + plist)
    offset = 12 + 8 * len(blobs)
    index = b""
    for i, blob in enumerate(blobs):
        index += struct.pack(">II", i, offset)
        offset += len(blob)
    signature = struct.pack(">III", 0xFADE0CC0, offset, len(blobs)) + index + b"".join(blobs)
    command = struct.pack("<IIII", 0x1D, 16, 48, len(signature))
    return struct.pack("<IiiIIIII", 0xFEEDFACF, ARM64, 0, file_type, 1, len(command), 0, 0) + command + signature


def _fat(macho: bytes) -> bytes:
    return struct.pack(">IIiiIII", 0xCAFEBABE, 1, ARM64, 0, 4096, len(macho), 14).ljust(4096, b"\0") + macho


def _write(root: Path, path: str, data: bytes, mode: int = 0o755) -> None:
    file = root / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_bytes(data)
    file.chmod(mode)


def _graphs() -> dict[str, Graph]:
    """A builtin collection, a protobox one, and a platform profile giving the apps the container profile."""
    allow, deny, container = (
        GraphNode(0, decision="allow"),
        GraphNode(1, decision="deny"),
        GraphNode(2, decision="allow", modifiers=['(with default-sandbox "container")']),
    )
    apps = GraphNode(3, "path", ['(subpath "/Applications")'], 2, 0)
    server = GraphNode(4, "system-attribute", ["(system-attribute private-cloud-os)"], 0, 3)
    required = GraphNode(5, "%entitlement-is-bool-true", ['(require-entitlement "container-required")'], 2, 4)
    named = GraphNode(6, "global-name", ['(global-name "com.apple.a")'], 0, 1)
    nodes = {node.index: node for node in (allow, deny, container, apps, server, required, named)}
    builtin = [GraphProfile(name, None, [], {"default": 1, "mach-lookup": 6}) for name in ("daemon", "container")]
    return {
        "builtin": Graph(builtin, nodes),
        "protobox": Graph([GraphProfile("tool", None, [], {"default": 0, "mach-lookup": 0})], nodes),
        "platform": Graph(
            [GraphProfile("platform", None, [], {"default": 0, "mach-lookup": 0, "process-exec-update-label": 5})],
            nodes,
        ),
    }


@pytest.mark.parametrize("fat", [False, True])
def test_read_signature(tmp_path: Path, fat: bool) -> None:
    macho = _executable("com.apple.daemon", {"seatbelt-profiles": ["daemon"]})
    (tmp_path / "daemon").write_bytes(_fat(macho) if fat else macho)

    assert read_signature(tmp_path / "daemon") == ("com.apple.daemon", {"seatbelt-profiles": ["daemon"]})


def test_read_signature_of_what_is_not_an_executable(tmp_path: Path) -> None:
    for name, data in (
        ("library", _executable("com.apple.library", file_type=6)),
        ("script", b"#!/bin/sh\n"),
        ("truncated", _executable("com.apple.daemon")[:40]),
        ("class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(64)),
    ):
        (tmp_path / name).write_bytes(data)
        assert read_signature(tmp_path / name) is None
    (tmp_path / "unsigned").write_bytes(struct.pack("<IiiIIIII", 0xFEEDFACF, ARM64, 0, 2, 0, 0, 0, 0))
    assert read_signature(tmp_path / "unsigned") == ("", {})


@executables
def test_index(tmp_path: Path) -> None:
    _write(tmp_path, "usr/libexec/daemon", _executable("com.apple.daemon", {"seatbelt-profiles": ["daemon"]}))
    _write(tmp_path, "usr/libexec/gone", _executable("com.apple.gone", {"com.apple.private.sandbox.profile": "gone"}))
    _write(tmp_path, "Applications/App.app/App", _executable("com.apple.app", {}))
    _write(tmp_path, "usr/bin/required", _executable("com.apple.required", {"container-required": True}))
    _write(tmp_path, "usr/bin/tool", _executable("com.apple.tool"))
    _write(tmp_path, "usr/lib/data", _executable("com.apple.data"), mode=0o644)
    (tmp_path / "usr/bin/link").symlink_to("tool")
    graphs = _graphs()

    executables = find_executables(tmp_path)
    assert sorted(executables) == [
        "Applications/App.app/App",
        "usr/bin/required",
        "usr/bin/tool",
        "usr/libexec/daemon",
        "usr/libexec/gone",
    ]
    processes = index_processes(executables, graphs["builtin"], graphs["protobox"], graphs["platform"])
    assert {p["name"]: (p["profile"], p["certainty"], p["profile_found"], p["protobox"]) for p in processes} == {
        "App": ("container", "platform-rule", True, None),
        "required": ("container", "platform-rule", True, None),
        "tool": (None, "none", None, "tool"),
        "daemon": ("daemon", "entitlement", True, None),
        # Named by its entitlement, but not a profile of this kernelcache
        "gone": ("gone", "entitlement", False, None),
    }
    assert find_process(processes, "/usr/libexec/daemon")["name"] == "daemon"
    assert find_process(processes, "com.apple.app")["path"] == "Applications/App.app/App"
    with pytest.raises(LookupError, match="no executable"):
        find_process(processes, "nothing")
    with pytest.raises(LookupError, match="several"):
        find_process([*processes, {**processes[0], "path": "other/App"}], "App")


def test_sqlite(tmp_path: Path) -> None:
    graphs = _graphs()
    processes = index_processes({"usr/bin/tool": ("com.apple.tool", {})}, graphs["builtin"], None, graphs["platform"])
    write_sqlite(tmp_path / "sandbox.sqlite", graphs, processes)
    # Writing it again replaces it
    write_sqlite(tmp_path / "sandbox.sqlite", graphs, processes)

    database = sqlite3.connect(tmp_path / "sandbox.sqlite")
    try:
        assert database.execute("SELECT collection, count(*) FROM profile GROUP BY 1").fetchall() == [
            ("builtin", 2),
            ("platform", 1),
            ("protobox", 1),
        ]
        # The profiles whose mach-lookup tests a name, through the graph
        rows = database.execute(
            "SELECT p.name, a.text, e.branch, d.decision FROM profile p JOIN operation o ON o.profile = p.id "
            "JOIN argument a ON a.node = o.node JOIN edge e ON e.src = o.node JOIN node d ON d.id = e.dst "
            "WHERE o.name = 'mach-lookup' AND p.name = 'daemon' ORDER BY e.branch"
        ).fetchall()
        assert rows == [
            ("daemon", '(global-name "com.apple.a")', "match", "allow"),
            ("daemon", '(global-name "com.apple.a")', "unmatch", "deny"),
        ]
        assert database.execute("SELECT name, profile, certainty FROM process").fetchall() == [("tool", None, "none")]
    finally:
        database.close()


def test_html(tmp_path: Path) -> None:
    graphs = _graphs()
    graphs["builtin"].nodes[6].arguments = ['(global-name "</script>")']
    write_html(tmp_path / "graph.html", "kernelcache.test", graphs)

    page = (tmp_path / "graph.html").read_text(encoding="utf-8")
    assert '"kernel":"kernelcache.test"' in page and "/*DATA*/null" not in page
    # The data cannot end the script it is embedded in, and the page loads nothing
    assert page.count("</script>") == 1 and "http" not in page.replace("http://www.w3.org", "")


def test_agents_notes(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    write_agents(tmp_path, ["kernelcache.a"])
    notes = tmp_path / "AGENTS.md"
    assert notes.read_text().startswith(AGENTS_MARKER) and "--kernel" not in notes.read_text()

    # A generated file follows the extraction, a file of the user is left alone
    write_agents(tmp_path, ["kernelcache.a", "kernelcache.b"])
    assert "--kernel kernelcache.a" in notes.read_text() and "Kernels/kernelcache.b/" in notes.read_text()
    notes.write_text("my notes\n")
    write_agents(tmp_path, ["kernelcache.a"])
    assert notes.read_text() == "my notes\n" and "left as it is" in caplog.text


@executables
def test_commands(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    root = tmp_path / "extraction"
    _write(root, "Kernels/kernelcache.a/kernelcache.a", b"\xcf\xfa\xed\xfe kernel", mode=0o644)
    _write(root, "usr/libexec/daemon", _executable("com.apple.daemon", {"seatbelt-profiles": ["daemon"]}))
    graphs = _graphs()
    data = SandboxData(collection=b"c", protobox=b"p", platform_profile=b"f", operations=["default", "mach-lookup"])
    monkeypatch.setattr(sandbox, "find_sandbox_data", lambda kernel: data)
    monkeypatch.setattr(
        sandbox, "load_graphs", lambda data, names=("builtin", "protobox", "platform"): {n: graphs[n] for n in names}
    )

    def run(*arguments: str) -> str:
        result = CliRunner().invoke(main.cli, ["sb", *arguments])
        assert result.exit_code == 0, result.output
        return result.output

    assert run("list", str(root)).split() == ["daemon", "container"]
    assert run("list", str(root), "--type", "all").splitlines()[-1] == "platform\tplatform"
    assert run("ops", str(root)).split() == ["default", "mach-lookup"]
    # A kernelcache file, with no extraction around it
    assert run("ops", str(root / "Kernels/kernelcache.a/kernelcache.a")).split() == ["default", "mach-lookup"]

    output = run("check", str(root), "mach-lookup", "global-name=com.apple.a", "--profile", "daemon")
    assert "builtin profile daemon, mach-lookup: allow" in output and "platform profile platform" in output
    answer = json.loads(
        run("check", str(root), "mach-lookup", "global-name=com.apple.b", "--process", "daemon", "--json")
    )
    assert answer["process"]["profile"] == "daemon"
    assert [(r["collection"], r["verdict"]) for r in answer["results"]] == [("builtin", "deny"), ("platform", "allow")]
    # The index of an extraction which had none is kept for the next time
    assert (root / "Kernels/kernelcache.a/sandbox/processes.json").is_file()

    assert run("who-can", str(root), "mach-lookup", "global-name=com.apple.a").split() == [
        "daemon:",
        "allow",
        "container:",
        "allow",
    ]
    run("graph", str(root), str(tmp_path / "graph.html"))
    run("export", str(root), str(tmp_path / "sandbox.sqlite"))
    assert (tmp_path / "graph.html").stat().st_size and (tmp_path / "sandbox.sqlite").stat().st_size

    for arguments in (
        ["check", str(root), "mach-lookup"],
        ["check", str(root), "mach-lookupp", "--profile", "daemon"],
        ["check", str(root), "mach-lookup", "--profile", "nothing"],
        ["check", str(root / "Kernels/kernelcache.a/kernelcache.a"), "mach-lookup", "--process", "daemon"],
        ["check", str(root), "mach-lookup", "extension=x", "--profile", "daemon"],
        ["ops", str(tmp_path / "missing")],
        ["ops", str(root), "--kernel", "kernelcache.b"],
    ):
        assert CliRunner().invoke(main.cli, ["sb", *arguments]).exit_code == 2, arguments


@executables
def test_an_extraction_gets_its_index_and_notes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from ipsw_parser import build_identity

    _write(tmp_path, "Kernels/kernelcache.a/kernelcache.a", b"kernel", mode=0o644)
    _write(tmp_path, "Kernels/kernelcache.old/kernelcache.old", b"old", mode=0o644)
    _write(tmp_path, "usr/libexec/daemon", _executable("com.apple.daemon", {"seatbelt-profiles": ["daemon"]}))
    graphs = _graphs()

    def load_graphs(data: bytes) -> dict[str, Graph]:
        if data == b"old":
            raise ValueError("unsupported sandbox profile format")
        return graphs

    monkeypatch.setattr(build_identity, "find_sandbox_data", lambda kernel: kernel)
    monkeypatch.setattr(build_identity, "load_graphs", load_graphs)

    build_identity._index_sandbox(tmp_path)

    index = json.loads((tmp_path / "Kernels/kernelcache.a/sandbox/processes.json").read_text())
    assert [(p["path"], p["profile"]) for p in index["processes"]] == [("usr/libexec/daemon", "daemon")]
    assert "daemon" in (tmp_path / "Kernels/kernelcache.a/sandbox/sandbox-webui.htm").read_text(encoding="utf-8")
    # A kernelcache whose profiles are not read has no index, which is not an error
    assert not (tmp_path / "Kernels/kernelcache.old/sandbox").exists()
    assert "Kernels/kernelcache.old/" in (tmp_path / "AGENTS.md").read_text()


def test_the_home_of_a_daemon_is_the_one_of_its_user(tmp_path: Path) -> None:
    (tmp_path / "private/etc").mkdir(parents=True)
    (tmp_path / "private/etc/passwd").write_text(
        "root:*:0:0::/var/root:/bin/sh\nmobile:*:501:501::/var/mobile:/bin/sh\n"
    )
    daemons = tmp_path / "System/Library/LaunchDaemons"
    daemons.mkdir(parents=True)
    (tmp_path / "System/Library/xpc").mkdir()
    jobs = {
        "/System/Library/LaunchDaemons/a.plist": {"ProgramArguments": ["/usr/libexec/a"], "UserName": "mobile"},
        "/System/Library/LaunchDaemons/b.plist": {"Program": "/usr/libexec/b"},
        "/System/Library/LaunchDaemons/c.plist": {"Program": "/usr/libexec/c", "UserName": {"#Then": "x"}},
    }
    (tmp_path / "System/Library/xpc/launchd.plist").write_bytes(plistlib.dumps({"LaunchDaemons": jobs}))
    (daemons / "d.plist").write_bytes(plistlib.dumps({"Program": "/usr/libexec/d", "UserName": "root"}))

    assert find_home(tmp_path, "usr/libexec/a") == (
        "/private/var/mobile",
        "the home of mobile, the UserName of a.plist",
    )
    assert find_home(tmp_path, "private/preboot/Cryptexes/OS/usr/libexec/d") == (
        "/private/var/root",
        "the home of root, the UserName of d.plist",
    )
    # No user, a user which depends on a feature flag, no daemon: not known
    assert [find_home(tmp_path, f"usr/libexec/{name}") for name in "bce"] == [None, None, None]
