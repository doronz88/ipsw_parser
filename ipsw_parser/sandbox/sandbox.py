"""The sandbox profiles of a kernelcache, whatever it is read from."""

import contextlib
import difflib
import json
import zipfile
from collections.abc import Iterable, Mapping
from functools import cached_property
from pathlib import Path
from typing import Any, Optional, Union

from ipsw_parser.sandbox.decompile import Graph, decompile_collection, decompile_profile
from ipsw_parser.sandbox.kernel import SandboxData, find_sandbox_data
from ipsw_parser.sandbox.processes import (
    INDEX_NAME,
    find_executables,
    find_home,
    find_process,
    index_processes,
    read_signature,
    write_index,
)
from ipsw_parser.sandbox.query import LIMIT, Query, Result
from ipsw_parser.sandbox.report import COLLECTIONS, load_graphs, write_html, write_sqlite

Values = Mapping[str, Union[str, Iterable[str]]]
# What is known of an app the App Store installs, as the arguments of Sandbox.check: the platform profile gives it the
# container profile, and the container extension to its own container
THIRD_PARTY_APP: dict[str, Any] = {
    "profile": "container",
    # A signing identifier no rule names
    "values": {"signing-identifier": ["com.example.app"]},
    "variables": dict.fromkeys(("HOME", "FRONT_USER_HOME", "ANY_USER_HOME"), "/private/var/mobile"),
    "assume": ["(process-attribute is-sandboxed)"],
    "assume_not": [
        f"(process-attribute {attribute})"
        for attribute in (
            "is-apple-signed-executable",
            "is-platform-binary",
            "is-initproc",
            "is-installer",
            "is-datavault-controller",
            "is-protoboxed",
            # Its main executable, not one of its extensions
            "is-plugin",
        )
    ],
    "extensions": ["com.apple.sandbox.container"],
    "no_entitlement": True,
}
# A device as it is sold, with developer mode off: the arguments of Sandbox.check which do not match
RELEASE_DEVICE = [
    f"(system-attribute {attribute})"
    for attribute in (
        "internal-build",
        "carrier-build",
        "vendor-build",
        "factory-build",
        "developer-mode",
        "virtual-device",
        "security-research-device",
        "security-research-device-extended-research-mode",
        "private-cloud-os",
        "darwin-os",
        "restore-os",
        "recovery-os",
    )
]
# A file which has no storage class, no attribute (sip-protected, datavault...) and is not a device: the filters
# (by the start of their name) which do not match it
ORDINARY_FILE = ("storage-class", "file-attribute", "device-conforms-to")
# The filters of which an operation has one value at most: a Mach lookup is of a global name, a local name or an
# XPC service name
EXCLUSIVE_FILTERS = (frozenset({"global-name", "local-name", "xpc-service-name"}),)


def exclusive(names: Iterable[str]) -> list[str]:
    """Return the filters which an operation having a value of each of these filters has none of."""
    names = set(names)
    return sorted({other for group in EXCLUSIVE_FILTERS if names & group for other in group - names})


MACHO_MAGICS = (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")


def _pick(names: Iterable[str], name: Optional[str], what: str) -> str:
    names = sorted(names)
    if name is None and len(names) == 1:
        return names[0]
    if name not in names:
        close = difflib.get_close_matches(name or "", names)
        if name is None:
            raise LookupError(f"choose a {what}: {', '.join(names) or 'there is none'}")
        # Hundreds of profiles are not a hint
        hint = f": did you mean {', '.join(close)}?" if close else f": one of {', '.join(names)}" * (len(names) < 10)
        raise LookupError(f"no {what} {name}{hint}")
    return name


class Sandbox:
    """
    The sandbox profiles which are compiled into a kernelcache: listing, decompiling and asking them.

    ``root`` is the extracted IPSW the kernelcache is from, if any: its executables are then known, and may be
    asked about by their name.

    Its profiles are in three collections: ``builtin``, ``protobox`` and ``platform`` (a single profile).

    :raises ValueError: by any of its methods, if the kernelcache or its profiles are in a format which is not
        supported (see :class:`~ipsw_parser.sandbox.SandboxFormatError`).
    """

    def __init__(self, name: str, kernel: bytes, root: Optional[Path] = None) -> None:
        self.name = name
        self.kernel = kernel
        self.root = root
        self._graphs: dict[str, Graph] = {}
        self._processes: Optional[list[dict[str, Any]]] = None

    @classmethod
    def open(cls, target: Union[str, Path], kernel: Optional[str] = None) -> "Sandbox":
        """
        Open the kernelcache of an extracted IPSW (the output of ``extract``), of an IPSW (a file, a directory
        or a URL) or a kernelcache file (a Mach-O or an IM4P).

        :param kernel: The name of the kernelcache, when there are several.
        :raises LookupError: if a kernelcache has to be chosen, or is not there.
        :raises ValueError: if ``target`` is none of these.
        """
        # build_identity decodes the profiles of an extraction using this package
        from ipsw_parser.build_identity import fat_slice, im4p_payload, kernel_identities
        from ipsw_parser.ipsw import IPSW

        path = Path(target)
        if (path / "Kernels").is_dir():
            kernels = {
                entry.name: entry / entry.name
                for entry in (path / "Kernels").iterdir()
                if (entry / entry.name).is_file()
            }
            name = _pick(kernels, kernel, "kernelcache")
            return cls(name, kernels[name].read_bytes(), path)
        if "://" in str(target) or path.is_dir() or (path.is_file() and zipfile.is_zipfile(path)):
            identity = IPSW.create_from_path(str(target)).build_manifest.build_identities[0]
            identities = {Path(i.get_component_path("KernelCache")).name: i for i in kernel_identities(identity)}
            name = _pick(identities, kernel, "kernelcache")
            data = im4p_payload(identities[name].get_component("KernelCache").data)
        elif path.is_file():
            name, data = path.name, path.read_bytes()
            if data[:4] not in MACHO_MAGICS:
                try:
                    data = im4p_payload(data)
                except Exception as e:
                    raise ValueError(f"{target} is neither a kernelcache nor an IPSW") from e
        else:
            raise FileNotFoundError(f"{target} does not exist")
        try:
            data = fat_slice(data, "arm64")
        except ValueError:
            data = fat_slice(data, "arm64e")
        return cls(name, data)

    @cached_property
    def data(self) -> SandboxData:
        """The compiled profiles, and the names of the operations."""
        return find_sandbox_data(self.kernel)

    @property
    def operations(self) -> list[str]:
        """The names of the sandbox operations of the kernel."""
        return self.data.operations

    def graphs(self, collections: Iterable[str] = COLLECTIONS) -> dict[str, Graph]:
        """Return the decision graph of each of ``collections`` the kernelcache has, by its name."""
        collections = tuple(collections)
        unknown = set(collections) - set(COLLECTIONS)
        if unknown:
            raise LookupError(f"no collection {', '.join(sorted(unknown))}: one of {', '.join(COLLECTIONS)}")
        self._graphs.update(load_graphs(self.data, [name for name in collections if name not in self._graphs]))
        return {name: self._graphs[name] for name in collections if name in self._graphs}

    def graph(self, collection: str = "builtin") -> Graph:
        """
        Return the decision graph of a collection.

        :raises LookupError: if the kernelcache has no such collection.
        """
        graphs = self.graphs((collection,))
        if collection not in graphs:
            raise LookupError(f"{self.name} has no {collection} profiles")
        return graphs[collection]

    def profiles(self, collection: str = "builtin") -> list[str]:
        """Return the names of the profiles of a collection."""
        return [profile.name for profile in self.graph(collection).profiles]

    def decompile_all(self, collection: str = "builtin") -> dict[str, str]:
        """Return the SBPL source of each profile of a collection, by its name."""
        if collection == "platform":
            return {"platform": decompile_profile(self.data.platform_profile, self.operations)}
        self.graph(collection)
        blob = self.data.protobox if collection == "protobox" else self.data.collection
        return decompile_collection(blob, self.operations)

    def decompile(self, profile: str, collection: str = "builtin") -> str:
        """
        Return the SBPL source of a profile.

        :raises LookupError: if there is no such profile, or it cannot be decompiled.
        """
        sources = self.decompile_all(collection)
        return sources[_pick(sources, profile, f"{collection} profile")]

    def processes(self) -> list[dict[str, Any]]:
        """
        Return the profile of each executable of the extraction, and how it is known.

        :raises LookupError: if the kernelcache was not opened from an extracted IPSW.
        """
        if self._processes is not None:
            return self._processes
        if self.root is None:
            raise LookupError("the executables are only known in an extracted IPSW (see `extract`)")
        index = self.root / "Kernels" / self.name / "sandbox" / INDEX_NAME
        if index.exists():
            self._processes = json.loads(index.read_text())["processes"]
        else:
            graphs = self.graphs()
            self._processes = index_processes(
                find_executables(self.root), graphs["builtin"], graphs.get("protobox"), graphs["platform"]
            )
            # An extraction which predates the index gets it, for the next time
            with contextlib.suppress(OSError):
                index.parent.mkdir(exist_ok=True)
                write_index(index, self._processes)
        assert self._processes is not None
        return self._processes

    def process(self, name: str) -> dict[str, Any]:
        """
        Return the executable having a path, or else a name or a signing identifier.

        :raises LookupError: if there is none, or several.
        """
        return find_process(self.processes(), name)

    def home(self, process: str) -> Optional[tuple[str, str]]:
        """
        Return the ``${HOME}`` of an executable which a launchd daemon runs, and how it is known: the home of the
        user its plists name. None if this is not known.
        """
        assert self.root is not None
        return find_home(self.root, self.process(process)["path"])

    def query(
        self,
        collection: str = "builtin",
        values: Optional[Values] = None,
        *,
        variables: Optional[Mapping[str, str]] = None,
        assume: Iterable[str] = (),
        assume_not: Iterable[str] = (),
        without: Iterable[str] = (),
        no_extension: bool = False,
        no_entitlement: bool = False,
        entitlements: Optional[Mapping[str, Any]] = None,
        limit: int = LIMIT,
        extensions: Optional[Iterable[str]] = None,
        compact: bool = False,
    ) -> Query:
        """
        Return what is known about an operation, to ask the profiles of a collection about it.

        :param values: The value a filter tests, by the name of the filter: ``{"global-name": "com.apple.tccd"}``.
            Several values are several names of the same thing.
        :param variables: The value of the ``${NAME}`` variables of the patterns, such as ``HOME``.
        :param assume: Arguments which match, by their SBPL source: ``(system-attribute internal-build)``.
        :param assume_not: Arguments which do not match.
        :param without: Filters (by their name, or its start) which do not match: the operation has no such thing.
        :param no_extension: The process holds no sandbox extension.
        :param no_entitlement: The process has none of the entitlements which are tested.
        :param entitlements: The entitlements of the process, if they are known.
        :param limit: How many ways of reaching its decisions an answer holds.
        :param extensions: The classes of the sandbox extensions the process holds: it holds no other.
        :param compact: Leave out of a way of reaching a decision the tests which must not match, when another test
            of it rules out that they do.
        """
        if no_extension and extensions is not None:
            raise ValueError("a process holding no extension holds none of the extensions which are given")
        tested = {name: [value] if isinstance(value, str) else list(value) for name, value in (values or {}).items()}
        filters: dict[str, bool] = dict.fromkeys([*exclusive(tested), *without], False)
        if no_extension:
            filters["extension"] = False
        if no_entitlement:
            filters.update({"%entitlement": False, "require-ancestor-with-entitlement": False})
        assumptions = {**dict.fromkeys(assume, True), **dict.fromkeys(assume_not, False)}
        return Query(
            self.graph(collection),
            tested,
            assumptions,
            filters,
            dict(variables or {}),
            entitlements,
            limit,
            extensions,
            compact,
        )

    def _operation(self, graph: Graph, operation: str) -> str:
        return _pick(graph.profiles[0].operations, operation, "operation")

    def check(
        self,
        operation: str,
        values: Optional[Values] = None,
        *,
        profile: Optional[str] = None,
        process: Optional[str] = None,
        collection: str = "builtin",
        platform: bool = True,
        decision: Optional[str] = None,
        **options: Any,
    ) -> dict[str, Result]:
        """
        Tell what a profile decides about an operation, by walking its compiled rules.

        A decision which is delegated is the one of the parent profile. What nothing given here settles is a
        condition of the answer, whose verdict is then ``conditional``.

        :param profile: The profile to ask, of ``collection``.
        :param process: Or the executable to ask the profiles of (see :meth:`process`). Its entitlements settle
            the tests about them, and its ``${HOME}`` is the one :meth:`home` tells, unless ``variables`` gives it.
        :param platform: Ask the platform profile as well: it applies to every process.
        :param decision: Keep only the ways of reaching this decision (allow, deny...).
        :param options: The other arguments of :meth:`query`.
        :returns: The answer of each profile which was asked, by its collection.
        :raises LookupError: if there is no such profile, process or operation.
        """
        if (profile is None) == (process is None):
            raise ValueError("give either a profile or a process")
        asked: dict[str, str] = {}
        values = dict(values or {})
        if process is not None:
            entry = self.process(process)
            assert self.root is not None
            signature = read_signature(self.root / entry["path"])
            if signature is not None:
                identifier, entitlements = signature
                options.setdefault("entitlements", entitlements)
                if identifier:
                    values.setdefault("signing-identifier", identifier)
            home = self.home(process)
            if home is not None:
                options["variables"] = {"HOME": home[0], **(options.get("variables") or {})}
            if entry["profile"] is not None:
                asked["builtin"] = entry["profile"]
            if entry["protobox"] is not None:
                asked["protobox"] = entry["protobox"]
        else:
            assert profile is not None
            asked[collection] = profile
        if platform:
            asked.setdefault("platform", "platform")
        results: dict[str, Result] = {}
        for asked_collection, name in asked.items():
            query = self.query(asked_collection, values, **options)
            names = [p.name for p in query.graph.profiles]
            results[asked_collection] = query.check(
                _pick(names, name, f"{asked_collection} profile"), self._operation(query.graph, operation), decision
            )
        return results

    def where(
        self, operation: str, values: Optional[Values] = None, *, of: str = "path", **options: Any
    ) -> dict[str, Result]:
        """
        Tell for which values of a filter (the path, by default) a profile allows an operation.

        Each way of being allowed is a set of patterns the value matches, or must not match. The tests about anything
        else are part of a way as well: what the query leaves unsettled.

        :param of: The filter whose values are asked about. ``values`` does not give it.
        :param options: The other arguments of :meth:`check`.
        :returns: The answer of each profile which was asked, by its collection, holding only its ways of allowing.
        """
        if of in (values or {}):
            raise ValueError(f"{of} is what is asked about: do not give its value")
        options.setdefault("compact", True)
        options["without"] = [*options.get("without", ()), *exclusive([of])]
        results = self.check(operation, values, decision="allow", **options)
        for result in results.values():
            result.unsettled = [item for item in result.unsettled if item != f"{of}="]
        return results

    def who_can(
        self, operation: str, values: Optional[Values] = None, *, collection: str = "builtin", **options: Any
    ) -> list[Result]:
        """
        Return the answer of each profile of a collection which allows an operation, or may.

        :param options: The other arguments of :meth:`query`.
        :raises LookupError: if there is no such operation.
        """
        query = self.query(collection, values, **options)
        return query.who_can(self._operation(query.graph, operation))

    def write_html(self, path: Path) -> None:
        """Write a page to browse the decision graph of each operation of each profile."""
        write_html(path, self.name, self.graphs())

    def write_sqlite(self, path: Path) -> None:
        """Write the decision graphs (and the executables of an extraction) as a SQLite database."""
        write_sqlite(path, self.graphs(), self.processes() if self.root is not None else None)
