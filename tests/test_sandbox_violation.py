from typing import Optional

import pytest

from ipsw_parser.sandbox.tables import RELEASES
from ipsw_parser.sandbox.violation import KernelTables, Violation, find_release_of_kernel, parse_violation

# Logged by a vphone, whose kernel is the one of cloudOS 26.4
VPHONE = "Darwin Kernel Version 25.4.0: Wed Feb  4 23:04:24 PST 2026; root:xnu-12377.100.591.502.1~2/RELEASE_ARM64_VRESEARCH1"
LOG = [
    "2026-12-10 08:48:05.560946 kernel{Sandbox}[0] <ERROR>: Autobox: dasd(87) deny(1) syscall-mig 133",
    "2026-12-10 08:48:06.092941 kernel{Sandbox}[0] <NOTICE>: /usr/libexec/centaurid[972] ==> (apply-protobox)",
    "2026-12-10 08:48:06.105436 kernel{Sandbox}[0] <ERROR>: 15 duplicate reports for Autobox: dasd(87) deny(1) "
    "syscall-mig 133",
    "2026-12-10 08:48:06.105527 kernel{Sandbox}[0] <ERROR>: Protobox: centaurid(972) deny(1) syscall-unix 494",
]


def test_a_violation_is_read_from_a_line_of_the_log() -> None:
    assert parse_violation(LOG[0]) == Violation("Autobox", "dasd", 87, "deny(1)", "syscall-mig", "133")
    assert parse_violation(LOG[1]) is None
    assert parse_violation(LOG[2]) == Violation("Autobox", "dasd", 87, "deny(1)", "syscall-mig", "133", 15)
    assert parse_violation("Sandbox: Web Content(12) deny(1) file-read-data /private/var/a b") == Violation(
        "Sandbox", "Web Content", 12, "deny(1)", "file-read-data", "/private/var/a b"
    )


@pytest.mark.parametrize(
    ("kernel_version", "ios"),
    [(VPHONE, "26.4"), ("22.3", "16.3"), ("24.6.0", "18.6"), ("Darwin Kernel Version 27.3.0: Sat", "27.3")],
)
def test_a_kernel_goes_with_a_release_of_ios(kernel_version: str, ios: str) -> None:
    assert find_release_of_kernel(kernel_version).ios == ios


@pytest.mark.parametrize("kernel_version", ["21.6", "26.0", "iOS 27"])
def test_what_is_no_kernel_of_ios_is_refused(kernel_version: str) -> None:
    with pytest.raises(ValueError):
        find_release_of_kernel(kernel_version)


def test_each_release_is_found_by_the_kernels_it_was_found_with() -> None:
    darwin = {16: 22, 17: 23, 18: 24, 26: 25}
    for release in RELEASES.values():
        for ios in (release.first_ios, release.last_ios):
            major, minor = (int(part) for part in ios.split(".")[:2])
            found = find_release_of_kernel(f"{darwin.get(major, major)}.{minor}")
            assert found == KernelTables(release, f"{major}.{minor}", True)


def test_a_newer_kernel_gets_the_last_tables_but_is_told_apart() -> None:
    last = next(reversed(RELEASES.values()))
    major, minor = (int(part) for part in last.last_ios.split(".")[:2])

    assert find_release_of_kernel(f"{major}.{minor + 1}") == KernelTables(last, f"{major}.{minor + 1}", False)


@pytest.mark.parametrize(
    ("line", "name"),
    [
        (LOG[0], "io_service_get_matching_services_bin"),
        (LOG[3], "SYS_persona"),
        ("Sandbox: a(1) deny(1) syscall-unix 999999", None),
        ("Sandbox: a(1) deny(1) mach-lookup com.apple.tccd", None),
    ],
)
def test_the_numbers_are_named(line: str, name: Optional[str]) -> None:
    release = find_release_of_kernel(VPHONE).release
    violation = parse_violation(line)

    assert violation is not None
    assert violation.argument_name(release) == name


def test_a_violation_is_explained_with_the_name_of_its_number() -> None:
    release = find_release_of_kernel(VPHONE).release
    explained = [violation.explain(release) for violation in map(parse_violation, LOG) if violation is not None]

    assert explained == [
        "Autobox: dasd(87) deny(1) syscall-mig 133 (io_service_get_matching_services_bin)",
        "15 duplicate reports for Autobox: dasd(87) deny(1) syscall-mig 133 (io_service_get_matching_services_bin)",
        "Protobox: centaurid(972) deny(1) syscall-unix 494 (SYS_persona)",
    ]
