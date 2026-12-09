#!/usr/bin/env python3
import contextlib
import dataclasses
import difflib
import json
import logging
import sys
import zipfile
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Annotated, Any, Optional

import ansilogs
import typer
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TaskProgressColumn, TextColumn, TimeElapsedColumn

from ipsw_parser.build_identity import (
    _decode_sandbox_profiles,  # pyright: ignore[reportPrivateUsage]
    _fat_slice,  # pyright: ignore[reportPrivateUsage]
    _im4p_payload,  # pyright: ignore[reportPrivateUsage]
    _kernel_identities,  # pyright: ignore[reportPrivateUsage]
)
from ipsw_parser.ipsw import IPSW
from ipsw_parser.sandbox import Graph, decompile_profile
from ipsw_parser.sandbox.kernel import SandboxData, find_sandbox_data
from ipsw_parser.sandbox.processes import (
    INDEX_NAME,
    find_executables,
    find_process,
    index_processes,
    read_signature,
    write_index,
)
from ipsw_parser.sandbox.query import LIMIT, VALUE_FILTERS, Outcome, Query, Result
from ipsw_parser.sandbox.report import COLLECTIONS, SCHEMA_HELP, load_graphs, write_html, write_sqlite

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
def extract(ipsw: IpswArgument, output: OutputArgument, pem_db: PemDbOption = None) -> None:
    """Extract an IPSW into the project filesystem layout."""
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
        parsed_ipsw.build_manifest.build_identities[0].extract(output, pem_db=pem_db, progress=progress)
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

MACHO_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")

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
LimitOption = Annotated[int, typer.Option("--limit", help="How many ways of reaching its decisions an answer holds.")]
JsonOption = Annotated[bool, typer.Option("--json", help="Print JSON.")]


@dataclasses.dataclass
class _Source:
    """The kernelcache a command reads, and the extraction it is from (if any)."""

    name: str
    kernel: bytes
    root: Optional[Path] = None

    @property
    def data(self) -> SandboxData:
        try:
            return find_sandbox_data(self.kernel)
        except ValueError as e:
            raise typer.BadParameter(f"{self.name}: {e}") from e

    def graphs(self, collections: tuple[str, ...] = COLLECTIONS) -> dict[str, Graph]:
        try:
            return load_graphs(self.data, collections)
        except ValueError as e:
            raise typer.BadParameter(f"{self.name}: {e}") from e

    def processes(self) -> list[dict[str, Any]]:
        """Return the profile of each executable of the extraction."""
        if self.root is None:
            raise typer.BadParameter("the executables are only known in an extracted IPSW (see `extract`)")
        index = self.root / "Kernels" / self.name / "sandbox" / INDEX_NAME
        if index.exists():
            return json.loads(index.read_text())["processes"]
        graphs = self.graphs()
        processes = index_processes(
            find_executables(self.root), graphs["builtin"], graphs.get("protobox"), graphs["platform"]
        )
        # An extraction which predates the index gets it, for the next time
        with contextlib.suppress(OSError):
            index.parent.mkdir(exist_ok=True)
            write_index(index, processes)
        return processes


def _pick(kernels: dict[str, Any], kernel: Optional[str]) -> str:
    if kernel is None and len(kernels) == 1:
        return next(iter(kernels))
    if kernel not in kernels:
        raise typer.BadParameter(f"choose a kernelcache with --kernel: {', '.join(sorted(kernels)) or 'there is none'}")
    return kernel


def _open(target: str, kernel: Optional[str]) -> _Source:
    path = Path(target)
    if (path / "Kernels").is_dir():
        kernels = {
            entry.name: entry / entry.name for entry in (path / "Kernels").iterdir() if (entry / entry.name).is_file()
        }
        name = _pick(kernels, kernel)
        return _Source(name, kernels[name].read_bytes(), path)
    if "://" in target or path.is_dir() or (path.is_file() and zipfile.is_zipfile(path)):
        identity = IPSW.create_from_path(target).build_manifest.build_identities[0]
        identities = {Path(i.get_component_path("KernelCache")).name: i for i in _kernel_identities(identity)}
        name = _pick(identities, kernel)
        data = _im4p_payload(identities[name].get_component("KernelCache").data)
    elif path.is_file():
        name, data = path.name, path.read_bytes()
        if data[:4] not in MACHO_MAGICS:
            try:
                data = _im4p_payload(data)
            except Exception as e:
                raise typer.BadParameter(f"{target} is neither a kernelcache nor an IPSW") from e
    else:
        raise typer.BadParameter(f"{target} does not exist")
    try:
        data = _fat_slice(data, "arm64")
    except ValueError:
        data = _fat_slice(data, "arm64e")
    return _Source(name, data)


def _pairs(items: Optional[list[str]], what: str) -> list[tuple[str, str]]:
    pairs = [tuple(item.split("=", 1)) for item in items or []]
    for pair in pairs:
        if len(pair) != 2:
            raise typer.BadParameter(f"expected {what}, not {pair[0]}")
    return pairs  # pyright: ignore[reportReturnType]


def _query(
    graph: Graph,
    values: Optional[list[str]],
    variables: Optional[list[str]],
    assume: Optional[list[str]],
    assume_not: Optional[list[str]],
    no_extension: bool,
    no_entitlement: bool,
    without: Optional[list[str]],
    limit: int,
    entitlements: Optional[dict[str, Any]] = None,
    identifier: Optional[str] = None,
) -> Query:
    tested: dict[str, list[str]] = {}
    for name, value in _pairs(values, "FILTER=VALUE"):
        tested.setdefault(name, []).append(value)
    if identifier:
        tested.setdefault("signing-identifier", [identifier])
    filters: dict[str, bool] = dict.fromkeys(without or [], False)
    if no_extension:
        filters["extension"] = False
    if no_entitlement:
        filters.update({"%entitlement": False, "require-ancestor-with-entitlement": False})
    assumptions = {**dict.fromkeys(assume or [], True), **dict.fromkeys(assume_not or [], False)}
    try:
        return Query(graph, tested, assumptions, filters, dict(_pairs(variables, "NAME=VALUE")), entitlements, limit)
    except ValueError as e:
        raise typer.BadParameter(str(e)) from e


def _operation(graph: Graph, operation: str) -> str:
    operations = graph.profiles[0].operations
    if operation not in operations:
        close = difflib.get_close_matches(operation, operations)
        raise typer.BadParameter(f"no operation {operation}" + (f": did you mean {', '.join(close)}?" if close else ""))
    return operation


def _profile(graph: Graph, profile: str) -> str:
    names = [p.name for p in graph.profiles]
    if profile not in names:
        close = difflib.get_close_matches(profile, names)
        raise typer.BadParameter(f"no profile {profile}" + (f": did you mean {', '.join(close)}?" if close else ""))
    return profile


def _show_outcomes(outcomes: list[Outcome], indent: str) -> None:
    for outcome in outcomes:
        print(f"{indent}{' '.join([outcome.decision, *outcome.modifiers])}  [decided by {outcome.profile}]")
        for way in outcome.conditions:
            parts = [
                ("" if condition.matches else "not ")
                + condition.arguments[0]
                + (f" (or {len(condition.arguments) - 1} more)" if len(condition.arguments) > 1 else "")
                for condition in way
            ]
            print(f"{indent}  - " + (f"\n{indent}    and ".join(parts) if parts else "always"))
        for operation, filtered in outcome.message_filters.items():
            print(f"{indent}  message filter of {operation}:")
            _show_outcomes(filtered, indent + "    ")


def _show(collection: str, result: Result, limit: int) -> None:
    print(f"{collection} profile {result.profile}, {result.operation}: {result.verdict}")
    _show_outcomes(result.outcomes, "  ")
    if result.truncated:
        print(f"  ... and more than --limit {limit} ways: raise it, or tell more (FILTER=VALUE, --var, --assume)")


def _result(collection: str, result: Result) -> dict[str, Any]:
    return {"collection": collection, "verdict": result.verdict, **dataclasses.asdict(result)}


@sb.command("list")
def sb_list(target: SandboxArgument, kernel: KernelOption = None, profile_type: TypeOption = "builtin") -> None:
    """List the sandbox profiles (--type all: those of every collection, each after its collection)."""
    collections = COLLECTIONS if profile_type == "all" else (profile_type,)
    if not set(collections) <= set(COLLECTIONS):
        raise typer.BadParameter(f"--type is one of {', '.join(COLLECTIONS)}, all")
    for collection, graph in _open(target, kernel).graphs(collections).items():
        for profile in graph.profiles:
            print(profile.name if profile_type != "all" else f"{collection}\t{profile.name}")


@sb.command("ops")
def sb_ops(target: SandboxArgument, kernel: KernelOption = None) -> None:
    """List the sandbox operations of the kernel."""
    print("\n".join(_open(target, kernel).data.operations))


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
    source = _open(target, kernel)
    with TemporaryDirectory() as temp_dir:
        if profile_type == "platform":
            try:
                text = decompile_profile(source.data.platform_profile, source.data.operations)
            except ValueError as e:
                raise typer.BadParameter(str(e)) from e
        else:
            # The decoder (and ipsw, when it is left to it) reads the kernelcache from a file
            kernel_path = Path(temp_dir) / source.name
            kernel_path.write_bytes(source.kernel)
            profiles = Path(temp_dir) / "profiles" if profile is not None or output is None else output
            try:
                if profile is None and output is None:
                    raise typer.BadParameter("give a profile, or a directory for all of them with -o")
                if profile is None or profile_type == "builtin":
                    _decode_sandbox_profiles(kernel_path, profiles)
                if profile is None or profile_type == "protobox":
                    protobox = profiles / "protobox" if profile is None else profiles
                    _decode_sandbox_profiles(kernel_path, protobox, profile_type="protobox")
            except ValueError as e:
                raise typer.BadParameter(str(e)) from e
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
    limit: LimitOption = LIMIT,
    as_json: JsonOption = False,
) -> None:
    """
    Tell what a profile decides about an operation, by walking its compiled rules.

    The verdict is allow, deny, or conditional: each decision which can be reached is then listed with the tests
    it depends on, which nothing given here settles. A decision which is delegated is the one of the parent profile.
    """
    if (profile is None) == (process is None):
        raise typer.BadParameter("give either --profile or --process")
    source = _open(target, kernel)
    asked: dict[str, str] = {}
    entry: Optional[dict[str, Any]] = None
    entitlements: Optional[dict[str, Any]] = None
    identifier: Optional[str] = None
    if process is not None:
        processes = source.processes()
        assert source.root is not None
        try:
            entry = find_process(processes, process)
        except LookupError as e:
            raise typer.BadParameter(str(e)) from e
        signature = read_signature(source.root / entry["path"])
        if signature is not None:
            identifier, entitlements = signature
        if entry["profile"] is not None:
            asked["builtin"] = entry["profile"]
        if entry["protobox"] is not None:
            asked["protobox"] = entry["protobox"]
    else:
        assert profile is not None
        asked[profile_type] = profile
    if platform and "platform" not in asked:
        asked["platform"] = "platform"
    graphs = source.graphs(tuple(asked))
    results: list[dict[str, Any]] = []
    for collection, name in asked.items():
        if collection not in graphs:
            raise typer.BadParameter(f"{source.name} has no {collection} profiles")
        graph = graphs[collection]
        query = _query(
            graph,
            values,
            var,
            assume,
            assume_not,
            no_extension,
            no_entitlement,
            without,
            limit,
            entitlements,
            identifier,
        )
        result = query.check(_profile(graph, name), _operation(graph, operation))
        results.append(_result(collection, result))
        if not as_json:
            _show(collection, result, limit)
    if as_json:
        print(json.dumps({"kernel": source.name, "process": entry, "results": results}, indent=1))
    elif entry is not None:
        print(f"{entry['path']}: profile {entry['profile']} ({entry['certainty']}), protobox {entry['protobox']}")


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
    limit: LimitOption = LIMIT,
    as_json: JsonOption = False,
) -> None:
    """
    List the profiles which allow an operation, or may: a conditional one comes with the ways of being allowed.

    --no-extension and --no-entitlement leave out what needs a sandbox extension or an entitlement.
    """
    source = _open(target, kernel)
    graphs = source.graphs((profile_type,)) if profile_type in COLLECTIONS else {}
    if profile_type not in graphs:
        raise typer.BadParameter(f"{source.name} has no {profile_type} profiles")
    graph = graphs[profile_type]
    query = _query(graph, values, var, assume, assume_not, no_extension, no_entitlement, without, limit)
    results = query.who_can(_operation(graph, operation))
    if as_json:
        print(json.dumps({"kernel": source.name, "results": [_result(profile_type, r) for r in results]}, indent=1))
        return
    for result in results:
        print(f"{result.profile}: {result.verdict}")
        if result.verdict != "allow":
            _show_outcomes([outcome for outcome in result.outcomes if outcome.decision == "allow"], "  ")


@sb.command("graph")
def sb_graph(
    target: SandboxArgument,
    output: Annotated[Path, typer.Argument(help="The HTML file to write.")],
    kernel: KernelOption = None,
) -> None:
    """Write a page to browse the decision graph of each operation of each profile. It needs nothing else to open."""
    source = _open(target, kernel)
    write_html(output, source.name, source.graphs())


@sb.command("export", help="Write the decision graphs as a SQLite database.\n\n\b\n" + SCHEMA_HELP)
def sb_export(
    target: SandboxArgument,
    output: Annotated[Path, typer.Argument(help="The SQLite file to write.")],
    kernel: KernelOption = None,
) -> None:
    source = _open(target, kernel)
    write_sqlite(output, source.graphs(), source.processes() if source.root is not None else None)


if __name__ == "__main__":
    cli()
