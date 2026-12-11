#!/usr/bin/env python3
import contextlib
import dataclasses
import json
import logging
import sys
from collections.abc import Generator
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Any, Optional

import ansilogs
import typer
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn

from ipsw_parser.build_identity import _decode_sandbox_profiles  # pyright: ignore[reportPrivateUsage]
from ipsw_parser.ipsw import IPSW
from ipsw_parser.sandbox import Sandbox
from ipsw_parser.sandbox.query import LIMIT, VALUE_FILTERS, Condition, Outcome, Result
from ipsw_parser.sandbox.report import COLLECTIONS, SCHEMA_HELP
from ipsw_parser.sandbox.sandbox import ORDINARY_FILE, RELEASE_DEVICE, THIRD_PARTY_APP

ansilogs.install(logging.DEBUG)

logging.getLogger("asyncio").disabled = True
logging.getLogger("parso.cache").disabled = True
logging.getLogger("parso.cache.pickle").disabled = True
logging.getLogger("parso.python.diff").disabled = True
logging.getLogger("blib2to3.pgen2.driver").disabled = True
logging.getLogger("urllib3.connectionpool").disabled = True

logger = logging.getLogger(__name__)

PEM_DB_ENV_VAR = "IPSW_PARSER_PEM_DB"

cli = typer.Typer(
    help="CLI utility for extracting info from IPSW files",
)

IpswArgument = Annotated[str, typer.Argument(help="Path to an IPSW zip, extracted IPSW directory, or HTTP URL.")]
OutputArgument = Annotated[Path, typer.Argument(help="Output path.", exists=False)]
PemDbOption = Annotated[
    Optional[str],
    typer.Option(
        "--pem-db",
        envvar=PEM_DB_ENV_VAR,
        help="Path DB file url (can be either a filesystem path or an HTTP URL). "
        "Alternatively, use the IPSW_PARSER_PEM_DB envvar.",
    ),
]
ArchOption = Annotated[Optional[str], typer.Option(help="Arch name to extract using lipo")]


@cli.command("info")
def info(ipsw: IpswArgument) -> None:
    """Print basic metadata for an IPSW."""
    parsed_ipsw = IPSW.create_from_path(ipsw)
    print(f"SupportedProductTypes: {parsed_ipsw.build_manifest.supported_product_types}")
    print(f"ProductVersion: {parsed_ipsw.build_manifest.product_version}")
    print(f"ProductBuildVersion: {parsed_ipsw.build_manifest.product_build_version}")

    development_files = parsed_ipsw.get_development_files()
    if development_files:
        print("DevelopmentFiles:")
        for file in development_files:
            print(f"- {file}")


@cli.command("extract")
def extract(
    ipsw: IpswArgument,
    output: OutputArgument,
    pem_db: PemDbOption = None,
    force: Annotated[
        bool, typer.Option("--force", help="Extract everything again, even what an earlier extraction did.")
    ] = False,
) -> None:
    """
    Extract an IPSW into the project filesystem layout.

    Extracting again into the same output skips what is done already (OUTPUT/.ipsw-parser.json tells what): the
    same images, and the kernelcaches and the index when the same code of ipsw-parser made them.
    """
    parsed_ipsw = IPSW.create_from_path(ipsw)

    if not output.exists():
        output.mkdir(parents=True, exist_ok=True)

    # Log records keep being printed, above the progress display (which is not drawn unless on a terminal)
    with Progress(
        SpinnerColumn(finished_text="[green]✓"),
        TextColumn("[bold]{task.description}[/] [dim]{task.fields[phase]}"),
        BarColumn(),
        TaskProgressColumn(text_format_no_percentage=""),
        TimeElapsedColumn(),
        console=Console(stderr=True),
    ) as progress:
        parsed_ipsw.build_manifest.build_identities[0].extract(output, pem_db=pem_db, progress=progress, force=force)
    parsed_ipsw.archive.extractall(
        path=output, members=[f for f in parsed_ipsw.archive.filelist if f.filename.startswith("Firmware")]
    )


@cli.command("extract-kernel")
def extract_kernel(ipsw: IpswArgument, output: OutputArgument, arch: ArchOption = None) -> None:
    """Extract the kernelcache payload into a single output file."""
    parsed_ipsw = IPSW.create_from_path(ipsw)
    output.write_bytes(parsed_ipsw.build_manifest.build_identities[0].get_kernelcache_payload(arch=arch))


@cli.command("extract-sandbox-profiles")
def extract_sandbox_profiles(ipsw: IpswArgument, output: OutputArgument) -> None:
    """Extract decoded sandbox profiles into the output directory."""
    parsed_ipsw = IPSW.create_from_path(ipsw)

    if not output.exists():
        output.mkdir(parents=True, exist_ok=True)

    parsed_ipsw.build_manifest.build_identities[0].extract_sandbox_profiles(output)


@cli.command("device-support")
def device_support(ipsw: IpswArgument, pem_db: PemDbOption = None) -> None:
    """Create an Xcode DeviceSupport directory for an IPSW."""
    IPSW.create_from_path(ipsw).create_device_support(pem_db=pem_db)


sb = typer.Typer(help="Sandbox profiles which are compiled into a kernelcache.", no_args_is_help=True)
cli.add_typer(sb, name="sb")


SandboxArgument = Annotated[
    str, typer.Argument(help="An extracted IPSW (the output of `extract`), an IPSW, or a kernelcache file.")
]
KernelOption = Annotated[
    Optional[str], typer.Option("--kernel", help="The kernelcache to read, when there are several.")
]
TypeOption = Annotated[str, typer.Option("--type", help="builtin, protobox or platform.")]
OperationArgument = Annotated[str, typer.Argument(help="The operation, as `sb ops` names it.")]
ValuesArgument = Annotated[
    Optional[list[str]],
    typer.Argument(
        metavar="[FILTER=VALUE]...",
        help="The value a filter tests, such as path=/private/var/tmp/x or global-name=com.apple.tccd. "
        "Repeat a filter for the other names of the same thing (the classes an IOKit class inherits from). "
        "The filters: " + ", ".join(sorted(VALUE_FILTERS)) + ".",
    ),
]
VarOption = Annotated[
    Optional[list[str]],
    typer.Option("--var", metavar="NAME=VALUE", help="The value of a ${NAME} of the patterns, such as HOME."),
]
AssumeOption = Annotated[
    Optional[list[str]],
    typer.Option(
        "--assume", metavar="ARGUMENT", help="An argument which matches: '(system-attribute internal-build)'."
    ),
]
AssumeNotOption = Annotated[
    Optional[list[str]], typer.Option("--assume-not", metavar="ARGUMENT", help="An argument which does not match.")
]
WithoutOption = Annotated[
    Optional[list[str]],
    typer.Option(
        "--without",
        metavar="FILTER",
        help="The filters of this name (or starting with it) do not match: the operation has no such thing. "
        "A lookup of a global name has no local-name nor xpc-service-name, for instance.",
    ),
]
NoExtensionOption = Annotated[bool, typer.Option("--no-extension", help="The process holds no sandbox extension.")]
NoEntitlementOption = Annotated[
    bool, typer.Option("--no-entitlement", help="The process has none of the entitlements which are tested.")
]
ExtensionOption = Annotated[
    Optional[list[str]],
    typer.Option(
        "--extension",
        metavar="CLASS",
        help="The process holds a sandbox extension of this class, and none of the other classes. Repeat it for "
        "each one it holds.",
    ),
]
CompactOption = Annotated[
    bool,
    typer.Option(
        "--compact",
        help="Leave out of each way the tests its other tests settle: a path which must not be /dev/null, when it "
        "must be under /private/var, for instance.",
    ),
]
AppOption = Annotated[
    bool,
    typer.Option(
        "--as-third-party-app",
        help="Ask as an app the App Store installs: the container profile (unless --profile), no entitlement, not "
        "Apple-signed nor a platform binary, holding the extension com.apple.sandbox.container only, a signing "
        "identifier no rule names, HOME, FRONT_USER_HOME and ANY_USER_HOME being /private/var/mobile. What is "
        "given otherwise wins.",
    ),
]
ReleaseOption = Annotated[
    bool,
    typer.Option(
        "--release",
        help="Ask about a device as it is sold: not an internal, carrier, vendor or factory build, nor a virtual or "
        "security research device, nor another OS (restore, recovery, darwin, private cloud), developer mode off. "
        "An --assume wins.",
    ),
]
OrdinaryFileOption = Annotated[
    bool,
    typer.Option(
        "--ordinary-file",
        help="The file has no storage class, no attribute (sip-protected, datavault...) and is not a device: "
        "--without " + " --without ".join(ORDINARY_FILE) + ".",
    ),
]
LimitOption = Annotated[int, typer.Option("--limit", help="How many ways of reaching its decisions an answer holds.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print JSON.")]
# The ways of being allowed are fewer than those of reaching every decision, but an app may look up hundreds of names
WHERE_LIMIT = 10000
# How many of what is unsettled an answer names, the JSON one naming them all
UNSETTLED_SHOWN = 10


@contextlib.contextmanager
def _usage() -> Generator[None, None, None]:
    """Report what a command was wrongly asked as a usage error."""
    try:
        yield
    except (LookupError, ValueError, OSError) as e:
        raise typer.BadParameter(str(e)) from e


def _pairs(items: Optional[list[str]], what: str) -> list[tuple[str, str]]:
    pairs = [tuple(item.split("=", 1)) for item in items or []]
    for pair in pairs:
        if len(pair) != 2:
            raise typer.BadParameter(f"expected {what}, not {pair[0]}")
    return pairs  # pyright: ignore[reportReturnType]


def _values(items: Optional[list[str]]) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for name, value in _pairs(items, "FILTER=VALUE"):
        values.setdefault(name, []).append(value)
    return values


def _argument(condition: Condition) -> str:
    more = len(condition.arguments) - 1
    return condition.arguments[0] + (_dim(f" (or {more} more)") if more else "")


# What the text answers are colored with; click leaves the colors out when the output is not a terminal
DECISION_COLORS = {"allow": "green", "deny": "red", "conditional": "yellow"}
_echo = typer.echo


def _dim(text: str) -> str:
    return typer.style(text, dim=True)


def _decision(text: str) -> str:
    return typer.style(text, fg=DECISION_COLORS.get(text, "magenta"), bold=True)


def _not(text: str) -> str:
    return typer.style(text, fg="red")


def _show_outcomes(outcomes: list[Outcome], indent: str, excepts: bool = False) -> None:
    for outcome in outcomes:
        modifiers = " ".join(outcome.modifiers)
        _echo(
            f"{indent}{_decision(outcome.decision)}{' ' * bool(modifiers)}{modifiers}  {_dim(f'[decided by {outcome.profile}]')}"
        )
        for way in outcome.conditions:
            if excepts:
                # The tests which must match, then those which must not, each with all its arguments
                parts = [f"\n{indent}    {_dim('or')} ".join(c.arguments) for c in way if c.matches] or ["anything"]
                parts = parts[:1] + [f"{_dim('and')} {part}" for part in parts[1:]]
                parts += [f"{_not('except')} {_dim(' or ').join(c.arguments)}" for c in way if not c.matches]
                _echo(f"{indent}  - " + f"\n{indent}    ".join(parts))
                continue
            parts = [("" if condition.matches else _not("not ")) + _argument(condition) for condition in way]
            _echo(f"{indent}  - " + (f"\n{indent}    {_dim('and')} ".join(parts) if parts else _dim("always")))
        for operation, filtered in outcome.message_filters.items():
            _echo(f"{indent}  message filter of {operation}:")
            _show_outcomes(filtered, indent + "    ", excepts)


def _show_unsettled(result: Result, indent: str) -> None:
    if result.unsettled:
        shown = ", ".join(result.unsettled[:UNSETTLED_SHOWN])
        more = len(result.unsettled) - UNSETTLED_SHOWN
        label = typer.style("unsettled", fg="yellow", bold=True)
        _echo(
            f"{indent}{label} {_dim('(FILTER=VALUE, --var, --assume, --extension):')} {shown}"
            + f" ({more} more)" * (more > 0)
        )


def _show_truncated(limit: int, indent: str = "  ") -> None:
    _echo(
        typer.style(
            f"{indent}... and more than --limit {limit} ways: raise it, or tell more (FILTER=VALUE, --var, --assume)",
            fg="yellow",
        )
    )


def _header(collection: str, result: Result, end: str) -> None:
    _echo(typer.style(f"{collection} profile {result.profile}, {result.operation}:", bold=True) + f" {end}")


def _show(collection: str, result: Result, limit: int) -> None:
    _header(collection, result, _decision(result.verdict))
    _show_outcomes(result.outcomes, "  ")
    if result.verdict == "conditional":
        _show_unsettled(result, "  ")
    if result.truncated:
        _show_truncated(limit)


@contextlib.contextmanager
def _status(text: str) -> Generator[Any, None, None]:
    """Show what is being done, on a terminal: an answer may take seconds."""
    console = Console(stderr=True)
    if not console.is_terminal:
        yield None
        return
    with console.status(text) as status:
        yield status


def _options(
    values: Optional[list[str]],
    var: Optional[list[str]],
    assume: Optional[list[str]],
    assume_not: Optional[list[str]],
    extension: Optional[list[str]],
    no_extension: bool,
    app: bool = False,
    release: bool = False,
    without: Optional[list[str]] = None,
    ordinary_file: bool = False,
) -> tuple[dict[str, list[str]], dict[str, Any]]:
    """Return the values a query is asked with, and its other options, those of the presets included."""
    tested = _values(values)
    variables = dict(_pairs(var, "NAME=VALUE"))
    assumed, not_assumed = list(assume or ()), list(assume_not or ())
    extensions = extension or None
    if app:
        for name, value in THIRD_PARTY_APP["values"].items():
            tested.setdefault(name, value)
        variables = {**THIRD_PARTY_APP["variables"], **variables}
        # What is given otherwise wins
        assumed += [a for a in THIRD_PARTY_APP["assume"] if a not in not_assumed]
        not_assumed += [a for a in THIRD_PARTY_APP["assume_not"] if a not in assumed]
        if extensions is None and not no_extension:
            extensions = THIRD_PARTY_APP["extensions"]
    if release:
        not_assumed += [a for a in RELEASE_DEVICE if a not in assumed and a not in not_assumed]
    options = {
        "without": [*(without or ()), *(ORDINARY_FILE if ordinary_file else ())],
        "variables": variables,
        "assume": assumed,
        "assume_not": not_assumed,
        "extensions": extensions,
        "no_extension": no_extension,
    }
    return tested, options


def _show_process(source: Sandbox, entry: dict[str, Any], variables: dict[str, str]) -> None:
    _echo(_dim(f"{entry['path']}: profile {entry['profile']} ({entry['certainty']}), protobox {entry['protobox']}"))
    home = source.home(entry["path"])
    if home is not None and "HOME" not in variables:
        _echo(_dim(f"${{HOME}} is {home[0]}: {home[1]} (--var HOME=... for another)"))


def _result(collection: str, result: Result) -> dict[str, Any]:
    return {"collection": collection, "verdict": result.verdict, **dataclasses.asdict(result)}


@sb.command("list")
def sb_list(target: SandboxArgument, kernel: KernelOption = None, profile_type: TypeOption = "builtin") -> None:
    """List the sandbox profiles (--type all: those of every collection, each after its collection)."""
    collections = COLLECTIONS if profile_type == "all" else (profile_type,)
    if not set(collections) <= set(COLLECTIONS):
        raise typer.BadParameter(f"--type is one of {', '.join(COLLECTIONS)}, all")
    with _usage():
        for collection, graph in Sandbox.open(target, kernel).graphs(collections).items():
            for profile in graph.profiles:
                print(profile.name if profile_type != "all" else f"{collection}\t{profile.name}")


@sb.command("ops")
def sb_ops(target: SandboxArgument, kernel: KernelOption = None) -> None:
    """List the sandbox operations of the kernel."""
    with _usage():
        print("\n".join(Sandbox.open(target, kernel).operations))


@sb.command("dec")
def sb_dec(
    target: SandboxArgument,
    profile: Annotated[Optional[str], typer.Argument(help="The profile to decompile. All of them, if omitted.")] = None,
    output: Annotated[
        Optional[Path], typer.Option("-o", "--output", help="A file for one profile, a directory for all of them.")
    ] = None,
    kernel: KernelOption = None,
    profile_type: TypeOption = "builtin",
) -> None:
    """
    Decompile a sandbox profile into SBPL, or all of them into a directory (the protobox ones under protobox/).

    What cannot be decompiled is left to `ipsw`, if it is installed.
    """
    with _usage(), TemporaryDirectory() as temp_dir:
        source = Sandbox.open(target, kernel)
        if profile_type == "platform":
            text = source.decompile("platform", "platform")
        else:
            # The decoder (and ipsw, when it is left to it) reads the kernelcache from a file
            kernel_path = Path(temp_dir) / source.name
            kernel_path.write_bytes(source.kernel)
            profiles = Path(temp_dir) / "profiles" if profile is not None or output is None else output
            if profile is None and output is None:
                raise typer.BadParameter("give a profile, or a directory for all of them with -o")
            if profile is None or profile_type == "builtin":
                _decode_sandbox_profiles(kernel_path, profiles)
            if profile is None or profile_type == "protobox":
                protobox = profiles / "protobox" if profile is None else profiles
                _decode_sandbox_profiles(kernel_path, protobox, profile_type="protobox")
            if profile is None:
                return
            if not (profiles / f"{profile}.sb").is_file():
                raise typer.BadParameter(f"no {profile_type} profile {profile} (see `sb list`)")
            text = (profiles / f"{profile}.sb").read_text()
    if output is None:
        sys.stdout.write(text)
    else:
        output.write_text(text)


@sb.command("check")
def sb_check(
    target: SandboxArgument,
    operation: OperationArgument,
    values: ValuesArgument = None,
    profile: Annotated[Optional[str], typer.Option("--profile", help="The profile to ask.")] = None,
    process: Annotated[
        Optional[str],
        typer.Option(
            "--process",
            help="The executable to ask the profile of, by its path, name or signing identifier. "
            "Its entitlements settle the tests about them. Needs an extracted IPSW.",
        ),
    ] = None,
    kernel: KernelOption = None,
    profile_type: TypeOption = "builtin",
    var: VarOption = None,
    assume: AssumeOption = None,
    assume_not: AssumeNotOption = None,
    no_extension: NoExtensionOption = False,
    no_entitlement: NoEntitlementOption = False,
    without: WithoutOption = None,
    platform: Annotated[
        bool, typer.Option(help="Ask the platform profile as well: it applies to every process.")
    ] = True,
    extension: ExtensionOption = None,
    app: AppOption = False,
    release: ReleaseOption = False,
    ordinary_file: OrdinaryFileOption = False,
    compact: CompactOption = False,
    each: Annotated[
        Optional[list[str]],
        typer.Option(
            "--each",
            metavar="FILTER=VALUE",
            help="Ask once for each of these values, along with FILTER=VALUE, and print a verdict for each: "
            "--each path=/a --each path=/b.",
        ),
    ] = None,
    limit: LimitOption = LIMIT,
    as_json: JsonOption = False,
) -> None:
    """
    Tell what a profile decides about an operation, by walking its compiled rules.

    The verdict is allow, deny, or conditional: each decision which can be reached is then listed with the tests
    it depends on, which nothing given here settles, and the answer ends with what could settle them. A decision
    which is delegated is the one of the parent profile.
    """
    if app and process is not None:
        raise typer.BadParameter("--as-third-party-app is about an app which is not in the IPSW: no --process")
    tested, options = _options(
        values, var, assume, assume_not, extension, no_extension, app, release, without, ordinary_file
    )
    if app and profile is None:
        profile = THIRD_PARTY_APP["profile"]
    asked = [(f"{name}={value}", {**tested, name: [value]}) for name, value in _pairs(each, "FILTER=VALUE")] or [
        (None, tested)
    ]
    with _usage(), _status(f"Asking about {operation}..."):
        source = Sandbox.open(target, kernel)
        entry = source.process(process) if process is not None else None
        answers = [
            (
                label,
                source.check(
                    operation,
                    asked_values,
                    profile=profile,
                    process=process,
                    collection=profile_type,
                    platform=platform,
                    no_entitlement=no_entitlement or app,
                    limit=limit,
                    compact=compact,
                    **options,
                ),
            )
            for label, asked_values in asked
        ]
    if as_json:
        results = [
            {**({"value": label} if label is not None else {}), **_result(collection, result)}
            for label, answer in answers
            for collection, result in answer.items()
        ]
        print(json.dumps({"kernel": source.name, "process": entry, "results": results}, indent=1))
        return
    for label, answer in answers:
        if label is None:
            for collection, result in answer.items():
                _show(collection, result, limit)
            continue
        verdicts = ", ".join(
            f"{collection} {result.profile} {_decision(result.verdict)}" for collection, result in answer.items()
        )
        _echo(f"{typer.style(label, bold=True)}: {verdicts}")
        for collection, result in answer.items():
            if result.verdict == "conditional":
                _show_unsettled(result, f"  {collection} ")
    if entry is not None:
        _show_process(source, entry, options["variables"])


@sb.command("who-can")
def sb_who_can(
    target: SandboxArgument,
    operation: OperationArgument,
    values: ValuesArgument = None,
    kernel: KernelOption = None,
    profile_type: TypeOption = "builtin",
    var: VarOption = None,
    assume: AssumeOption = None,
    assume_not: AssumeNotOption = None,
    no_extension: NoExtensionOption = False,
    no_entitlement: NoEntitlementOption = False,
    without: WithoutOption = None,
    extension: ExtensionOption = None,
    release: ReleaseOption = False,
    ordinary_file: OrdinaryFileOption = False,
    compact: CompactOption = False,
    limit: LimitOption = LIMIT,
    as_json: JsonOption = False,
) -> None:
    """
    List the profiles which allow an operation, or may: a conditional one comes with the ways of being allowed.

    --no-extension and --no-entitlement leave out what needs a sandbox extension or an entitlement.
    """
    tested, options = _options(
        values, var, assume, assume_not, extension, no_extension, False, release, without, ordinary_file
    )
    with _usage(), _status(f"Asking about {operation}..."):
        source = Sandbox.open(target, kernel)
        results = source.who_can(
            operation,
            tested,
            collection=profile_type,
            no_entitlement=no_entitlement,
            limit=limit,
            compact=compact,
            **options,
        )
    if as_json:
        print(json.dumps({"kernel": source.name, "results": [_result(profile_type, r) for r in results]}, indent=1))
        return
    for result in results:
        _echo(f"{typer.style(result.profile, bold=True)}: {_decision(result.verdict)}")
        if result.verdict != "allow":
            _show_outcomes([outcome for outcome in result.outcomes if outcome.decision == "allow"], "  ")


@sb.command("where")
def sb_where(
    target: SandboxArgument,
    operation: OperationArgument,
    values: ValuesArgument = None,
    profile: Annotated[Optional[str], typer.Option("--profile", help="The profile to ask.")] = None,
    process: Annotated[
        Optional[str],
        typer.Option("--process", help="The executable to ask the profile of, as `check` does."),
    ] = None,
    of: Annotated[str, typer.Option("--of", help="The filter whose values are asked about.")] = "path",
    kernel: KernelOption = None,
    profile_type: TypeOption = "builtin",
    var: VarOption = None,
    assume: AssumeOption = None,
    assume_not: AssumeNotOption = None,
    no_extension: NoExtensionOption = False,
    no_entitlement: NoEntitlementOption = False,
    without: WithoutOption = None,
    platform: Annotated[
        bool, typer.Option(help="Ask the platform profile as well: it applies to every process.")
    ] = True,
    extension: ExtensionOption = None,
    app: AppOption = False,
    release: ReleaseOption = False,
    ordinary_file: OrdinaryFileOption = False,
    limit: Annotated[
        int, typer.Option("--limit", help="How many ways of being allowed an answer holds.")
    ] = WHERE_LIMIT,
    as_json: JsonOption = False,
) -> None:
    """
    Tell where a profile allows an operation: the paths (or the values of --of), as the patterns they match.

    Each way of being allowed lists the patterns the value matches, then those it must not ("except"), leaving out
    those which cannot overlap the first ones. Its other tests are what nothing given here settles, listed at the end:
    settle them (FILTER=VALUE, --var, --assume, --extension, --as-third-party-app) for an answer about the paths only.
    """
    if app and process is not None:
        raise typer.BadParameter("--as-third-party-app is about an app which is not in the IPSW: no --process")
    tested, options = _options(
        values, var, assume, assume_not, extension, no_extension, app, release, without, ordinary_file
    )
    if app and profile is None:
        profile = THIRD_PARTY_APP["profile"]
    with _usage(), _status(f"Asking about {operation}..."):
        source = Sandbox.open(target, kernel)
        entry = source.process(process) if process is not None else None
        answers = source.where(
            operation,
            tested,
            of=of,
            profile=profile,
            process=process,
            collection=profile_type,
            platform=platform,
            no_entitlement=no_entitlement or app,
            limit=limit,
            **options,
        )
    if as_json:
        results = [{"collection": collection, **dataclasses.asdict(result)} for collection, result in answers.items()]
        print(json.dumps({"kernel": source.name, "process": entry, "of": of, "results": results}, indent=1))
        return
    for collection, result in answers.items():
        _header(collection, result, "where it is allowed")
        if not result.outcomes:
            _echo("  " + typer.style("nowhere", fg="red", bold=True))
        _show_outcomes(result.outcomes, "  ", excepts=True)
        _show_unsettled(result, "  ")
        if result.truncated:
            _show_truncated(limit)
    if entry is not None:
        _show_process(source, entry, options["variables"])


@sb.command("graph")
def sb_graph(
    target: SandboxArgument,
    output: Annotated[Path, typer.Argument(help="The HTML file to write.")],
    kernel: KernelOption = None,
) -> None:
    """Write a page to browse the decision graph of each operation of each profile. It needs nothing else to open."""
    with _usage():
        Sandbox.open(target, kernel).write_html(output)


@sb.command("export", help="Write the decision graphs as a SQLite database.\n\n\b\n" + SCHEMA_HELP)
def sb_export(
    target: SandboxArgument,
    output: Annotated[Path, typer.Argument(help="The SQLite file to write.")],
    kernel: KernelOption = None,
) -> None:
    with _usage():
        Sandbox.open(target, kernel).write_sqlite(output)


if __name__ == "__main__":
    cli()
