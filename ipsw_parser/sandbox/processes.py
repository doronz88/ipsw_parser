"""Tell which sandbox profile each executable of an extracted filesystem runs under."""

import contextlib
import json
import logging
import os
import plistlib
import re
import struct
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Optional, cast

from ipsw_parser.sandbox.decompile import Graph
from ipsw_parser.sandbox.query import Query

logger = logging.getLogger(__name__)

INDEX_NAME = "processes.json"
MH_MAGIC_64 = b"\xcf\xfa\xed\xfe"
MH_EXECUTE = 2
LC_CODE_SIGNATURE = 0x1D
CPU_TYPE_ARM64 = 0x0100000C
CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
CSMAGIC_CODEDIRECTORY = 0xFADE0C02
CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171

# The entitlements naming the profile of a process, the first one which is there being the one
PROFILE_ENTITLEMENTS = (
    "seatbelt-profiles",
    "com.apple.private.sandbox.profile:embedded",
    "com.apple.private.sandbox.profile",
)
# The operation of the platform profile whose rules give a process its default profile
DEFAULT_SANDBOX_OPERATION = "process-exec-update-label"
DEFAULT_SANDBOX_MODIFIER = "(with default-sandbox "
# What the rules of the default profile are asked as: an iPhone is neither of those
NOT_A_SERVER = {"(system-attribute private-cloud-os)": False, "(system-attribute darwin-os)": False}

# (signing identifier, entitlements)
Signature = tuple[str, dict[str, Any]]


def read_signature(path: "os.PathLike[str]") -> Optional[Signature]:
    """Return the signing identifier and the entitlements of an executable, or None if the file is not one."""
    try:
        with open(path, "rb") as f:
            head = f.read(4096)
            base = 0
            fat_arch = {b"\xca\xfe\xba\xbe": ">iiII4x", b"\xca\xfe\xba\xbf": ">iiQQ8x"}.get(head[:4])
            if fat_arch is not None:
                (count,) = struct.unpack_from(">I", head, 4)
                size = struct.calcsize(fat_arch)
                # A Java class has the same magic, and a version where a FAT has a count
                slices = [struct.unpack_from(fat_arch, head, 8 + i * size) for i in range(min(count, 16))]
                base = next((offset for cpu, _, offset, _ in slices if cpu == CPU_TYPE_ARM64), None)
                if base is None:
                    return None
                f.seek(base)
                head = f.read(4096)
            if head[:4] != MH_MAGIC_64:
                return None
            file_type, command_count, commands_size = struct.unpack_from("<III", head, 12)
            if file_type != MH_EXECUTE:
                return None
            if 32 + commands_size > len(head):
                f.seek(base)
                head = f.read(32 + commands_size)
            offset, blob = 32, b""
            for _ in range(command_count):
                command, size = struct.unpack_from("<II", head, offset)
                if command == LC_CODE_SIGNATURE:
                    data_offset, data_size = struct.unpack_from("<II", head, offset + 8)
                    f.seek(base + data_offset)
                    blob = f.read(data_size)
                offset += size
        identifier = ""
        entitlements: dict[str, Any] = {}
        if blob and struct.unpack_from(">I", blob)[0] == CSMAGIC_EMBEDDED_SIGNATURE:
            for i in range(struct.unpack_from(">I", blob, 8)[0]):
                (start,) = struct.unpack_from(">I", blob, 16 + 8 * i)
                magic, length = struct.unpack_from(">II", blob, start)
                if magic == CSMAGIC_CODEDIRECTORY and not identifier:
                    name = start + struct.unpack_from(">I", blob, start + 20)[0]
                    identifier = blob[name : blob.index(b"\0", name)].decode(errors="replace")
                elif magic == CSMAGIC_EMBEDDED_ENTITLEMENTS:
                    loaded = plistlib.loads(blob[start + 8 : start + length])
                    entitlements = cast(dict[str, Any], loaded) if isinstance(loaded, dict) else {}
    except (OSError, struct.error, ValueError, plistlib.InvalidFileException):
        # Not an executable which can be read: a truncated one, or a malformed signature
        return None
    return identifier, entitlements


def find_home(root: Path, path: str) -> Optional[tuple[str, str]]:
    """
    Return the home directory of the user a launchd daemon of an extraction runs as, and the plist naming this user.

    None if no plist runs the executable at ``path`` (relative to ``root``), or they do not name a single user.
    """
    # An executable of a cryptex runs at its path in the cryptex
    program = "/" + re.sub(r"^private/preboot/Cryptexes/[^/]+/", "", path)
    # The jobs, by their plist: launchd reads those of the system from a single plist
    jobs: dict[str, Any] = {}
    for plist in [
        root / "System/Library/xpc/launchd.plist",
        *root.glob("private/preboot/Cryptexes/*/System/Library/xpc/launchd.plist"),
    ]:
        with contextlib.suppress(OSError, ValueError, plistlib.InvalidFileException, AttributeError):
            jobs.update(plistlib.loads(plist.read_bytes()).get("LaunchDaemons", {}))
    for plist in [
        *root.glob("System/Library/LaunchDaemons/*.plist"),
        *root.glob("private/preboot/Cryptexes/*/System/Library/LaunchDaemons/*.plist"),
    ]:
        with contextlib.suppress(OSError, ValueError, plistlib.InvalidFileException):
            jobs.setdefault("/" + str(plist.relative_to(root)), plistlib.loads(plist.read_bytes()))
    users: dict[str, str] = {}
    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job = cast(dict[str, Any], job)
        arguments: Any = job.get("ProgramArguments") or [None]
        if job.get("Program", arguments[0]) == program:
            user = job.get("UserName")
            # No user, or one which depends on a feature flag (a dictionary), is not known
            users[Path(name).name] = user if isinstance(user, str) else ""
    if len(set(users.values())) != 1 or "" in users.values():
        return None
    user = next(iter(users.values()))
    try:
        lines = (root / "private/etc/passwd").read_text().splitlines()
    except OSError:
        return None
    for line in lines:
        fields = line.split(":")
        if len(fields) >= 6 and fields[0] == user:
            # The kernel sees the path /var links to
            home = "/private" + fields[5] if (fields[5] + "/").startswith("/var/") else fields[5]
            return home, f"the home of {user}, the UserName of {', '.join(users)}"
    return None


def find_executables(root: Path) -> dict[str, Signature]:
    """Return the signature of each executable under ``root``, by its path in it."""
    paths: list[str] = []
    for directory, _, files in os.walk(root):
        for name in files:
            path = os.path.join(directory, name)
            try:
                mode = os.lstat(path).st_mode
            except OSError:
                continue
            # A regular file which may be executed
            if mode & 0o170000 == 0o100000 and mode & 0o111:
                paths.append(path)
    with ThreadPoolExecutor() as executor:
        signatures = executor.map(read_signature, paths)
        return {os.path.relpath(path, root): signature for path, signature in zip(paths, signatures) if signature}


def default_profile(platform: Graph, path: str, signature: Signature) -> Optional[str]:
    """
    Return the profile the rules of the platform profile give an executable which names none.

    :param path: The path of the executable on the device.
    """
    identifier, entitlements = signature
    query = Query(
        platform,
        values={"path": [path], "vnode-type": ["REGULAR-FILE"], "signing-identifier": [identifier]},
        assumptions=NOT_A_SERVER,
        entitlements=entitlements,
    )
    if DEFAULT_SANDBOX_OPERATION not in platform.profiles[0].operations:
        return None
    result = query.check(platform.profiles[0].name, DEFAULT_SANDBOX_OPERATION)
    if len(result.outcomes) != 1 or result.truncated:
        return None
    for modifier in result.outcomes[0].modifiers:
        if modifier.startswith(DEFAULT_SANDBOX_MODIFIER):
            return modifier[len(DEFAULT_SANDBOX_MODIFIER) : -1].strip('"')
    return None


def index_processes(
    executables: dict[str, Signature], builtin: Graph, protobox: Optional[Graph], platform: Graph
) -> list[dict[str, Any]]:
    """
    Return the profile of each executable, and how it is known:

    - ``entitlement``: the code signature of the executable names the profile.
    - ``platform-rule``: the rules of the platform profile give the executable this default profile, as
      they are evaluated here for its path, signing identifier and entitlements.
    - ``none``: neither of those. The process is left to the platform profile alone, unless whoever spawns
      it tells otherwise (the extension point of an app extension, for instance).

    ``protobox`` is the profile of the protobox collection having the name or the signing identifier of the
    executable. That the kernel picks it this way is a guess.
    """
    known = {profile.name for profile in builtin.profiles}
    protoboxes = {profile.name for profile in protobox.profiles} if protobox is not None else set[str]()
    processes: list[dict[str, Any]] = []
    for path, (identifier, entitlements) in sorted(executables.items()):
        name = os.path.basename(path)
        profile, source, certainty = None, None, "none"
        for entitlement in PROFILE_ENTITLEMENTS:
            value = entitlements.get(entitlement)
            names = cast(list[Any], [value] if isinstance(value, str) else value if isinstance(value, list) else [])
            if names and isinstance(names[0], str):
                profile, source, certainty = names[0], entitlement, "entitlement"
                break
        if profile is None:
            profile = default_profile(platform, "/" + path, (identifier, entitlements))
            if profile is not None:
                source, certainty = f"platform profile: {DEFAULT_SANDBOX_OPERATION}", "platform-rule"
        processes.append({
            "path": path,
            "name": name,
            "signing_identifier": identifier,
            "profile": profile,
            "source": source,
            "certainty": certainty,
            # A profile which is named but not compiled into this kernelcache cannot be asked about
            "profile_found": profile in known if profile is not None else None,
            "protobox": name if name in protoboxes else identifier if identifier in protoboxes else None,
        })
    return processes


def write_index(path: Path, processes: list[dict[str, Any]]) -> None:
    path.write_text(json.dumps({"processes": processes}, indent=1) + "\n")


def find_process(processes: list[dict[str, Any]], name: str) -> dict[str, Any]:
    """
    Return the process having a path, or else a name or a signing identifier.

    :raises LookupError: if there is none, or several.
    """
    name = name.lstrip("/")
    matches = [process for process in processes if process["path"] == name] or [
        process for process in processes if name in (process["name"], process["signing_identifier"])
    ]
    if len(matches) != 1:
        paths = ", ".join(process["path"] for process in matches[:20])
        raise LookupError(f"several executables are named {name}: {paths}" if matches else f"no executable: {name}")
    return matches[0]
