"""
The sandbox violations which the kernel logs, and the names of the numbers they give.

The kernel logs a violation as ``<policy>: <process>(<pid>) <action>(<n>) <operation> <argument>``, under the
subsystem ``com.apple.sandbox.reporting``. For an operation whose argument is a system call, a Mach trap or a MIG
routine, the argument is a number. It is named by the tables of the release of libsandbox which the kernel goes
with, which the version of the kernel tells: no kernelcache is needed.
"""

import re
from dataclasses import dataclass
from typing import Optional

from ipsw_parser.sandbox.tables import RELEASES, Release

# The policies a violation is reported for, as the kernel names them
POLICIES = ("Sandbox", "Autobox", "Protobox", "System Policy", "XProtect Policy")
# The filter whose values number the argument of an operation
NUMBERED = {"syscall-unix": "syscall-number", "syscall-mach": "machtrap-number", "syscall-mig": "kernel-mig-routine"}

_VIOLATION = re.compile(
    r"(?:(?P<duplicates>\d+) duplicate reports? for )?(?P<policy>" + "|".join(POLICIES) + r"): "
    r"(?P<process>.+)\((?P<pid>\d+)\) (?P<decision>\w+\(\d+\)) (?P<operation>[\w*-]+)(?: (?P<argument>.+?))?\s*$"
)
_DARWIN = re.compile(r"(?:Darwin Kernel Version )?(\d+)\.(\d+)")


@dataclass
class Violation:
    """A violation which the kernel reported."""

    #: Which denied it: Sandbox (the profile of the process), Autobox, Protobox...
    policy: str
    process: str
    pid: int
    #: What the kernel prints after the process, such as ``deny(1)``
    decision: str
    operation: str
    argument: Optional[str]
    #: How many more times it was reported, when the line says so rather than repeat it
    duplicates: int = 0

    def argument_name(self, release: Release) -> Optional[str]:
        """Return the name of the argument, when it is a number which the tables of the release name."""
        filter_name = NUMBERED.get(self.operation)
        if filter_name is None or self.argument is None or not self.argument.isdigit():
            return None
        number = int(self.argument)
        for described in release.filters:
            if described is not None and described[0] == filter_name:
                return next((name for name, value in described[2] if value == number), None)
        return None

    def explain(self, release: Release) -> str:
        """Return the report, with the name of its argument after the number when it has one."""
        name = self.argument_name(release)
        argument = "" if self.argument is None else f" {self.argument}" + (f" ({name})" if name else "")
        plural = "s" if self.duplicates > 1 else ""
        prefix = f"{self.duplicates} duplicate report{plural} for " if self.duplicates else ""
        return f"{prefix}{self.policy}: {self.process}({self.pid}) {self.decision} {self.operation}{argument}"


def parse_violation(line: str) -> Optional[Violation]:
    """Return the violation which a line of the log reports, if it reports one."""
    match = _VIOLATION.search(line)
    if match is None:
        return None
    return Violation(
        match["policy"],
        match["process"],
        int(match["pid"]),
        match["decision"],
        match["operation"],
        match["argument"],
        int(match["duplicates"] or 0),
    )


@dataclass
class KernelTables:
    """The tables which name the numbers a kernel logs, found by the version of the kernel."""

    #: The release of libsandbox
    release: Release
    #: The release of iOS the kernel goes with, such as ``26.4``
    ios: str
    #: Whether a kernel of that release of iOS was found to have these tables. It is not when the kernel is newer
    #: than the last release which was: a release may number its values differently.
    known: bool


def _version(text: str) -> tuple[int, int]:
    major, minor = text.split(".")[:2]
    return int(major), int(minor)


def _ios_of_kernel(kernel_version: str) -> str:
    match = _DARWIN.match(kernel_version.strip())
    if match is None:
        raise ValueError(f"not a version of the kernel: {kernel_version!r}")
    major, minor = int(match[1]), int(match[2])
    # Darwin 22 to 24 are iOS 16 to 18, Darwin 25 is iOS 26, and from Darwin 27 on they are the same
    if 22 <= major <= 24:
        return f"{major - 6}.{minor}"
    if major == 25:
        return f"26.{minor}"
    if major >= 27:
        return f"{major}.{minor}"
    raise ValueError(f"Darwin {major} is not a release of iOS which is supported")


def find_release_of_kernel(kernel_version: str) -> KernelTables:
    """
    Return the tables which name the numbers a kernel logs.

    :param kernel_version: Its ``Darwin Kernel Version X.Y...`` string (``osversion`` of a stackshot), or ``X.Y``.
    :raises ValueError: if the version is not one of a kernel, or older than every release.
    """
    ios = _ios_of_kernel(kernel_version)
    candidates = [release for release in RELEASES.values() if _version(release.first_ios) <= _version(ios)]
    if not candidates:
        raise ValueError(f"iOS {ios} is older than every release which is supported")
    release = max(candidates, key=lambda candidate: _version(candidate.first_ios))
    return KernelTables(release, ios, _version(ios) <= _version(release.last_ios))
