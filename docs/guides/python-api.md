# Python API

The command line is a thin layer over the `ipsw_parser` package. This page goes through it; the
[API reference](../api/index.md) has every class and function.

## Opening an IPSW

```python
from ipsw_parser.ipsw import IPSW

ipsw = IPSW.create_from_path("iPhone19,4_27.3_24C65_Restore.ipsw")
```

`create_from_path()` takes a `.ipsw` file, a directory it was unzipped into, or an HTTP(S) URL (read with
`remotezip2`, which downloads only the members which are read). Each is an archive backend:
`ZipArchive` wraps a `zipfile.ZipFile` (or a `RemoteZip`), `DirectoryArchive` a directory. `IPSW(archive)`
takes any object having the methods of the `Archive` protocol (`filelist`, `namelist()`, `open()`, `read()`,
`extractall()`).

```python
ipsw.archive.namelist()  # the members
ipsw.read("BuildManifest.plist")  # one member, as bytes
ipsw.get_development_files()  # the members of development builds (devel, kasan, research)
```

## The build manifest and its identities

```python
manifest = ipsw.build_manifest
manifest.supported_product_types  # ['iPhone19,4']
manifest.product_version  # '27.3'
manifest.product_build_version  # '24C65'

identity = manifest.build_identities[0]
identity = manifest.get_build_identity("v68ap", restore_behavior="Erase")  # by device class
identity.device_class, identity.restore_behavior, identity.variant  # 'v68ap', 'Erase', 'Customer Erase Install (IPSW)'
identity.has_component("KernelCache")
identity.get_component_path("KernelCache")  # its path in the IPSW
identity.get_component("KernelCache").data  # its bytes, as they are in the IPSW (an IM4P)
```

A build identity is one way of restoring one device: see [the build manifest](../internals/build-manifest.md).
`get_build_identity()` raises `NoSuchBuildIdentityError` when none matches.

## Extracting

```python
from pathlib import Path

identity.extract(Path("extracted"))  # what `ipsw-parser extract` does, but for Firmware/
identity.extract_dsc(Path("symbols"))  # the system cryptex and its split shared cache only
identity.extract_sandbox_profiles(Path("profiles"))  # the .sb files of each kernelcache
kernel = identity.get_kernelcache_payload()  # the decompressed kernelcache, as bytes
ipsw.create_device_support()  # the Xcode DeviceSupport directory
```

`extract()` takes `pem_db` (see [Extracting an IPSW](extract.md#encrypted-images-and-pem-db)) and a
`rich.progress.Progress`, which gets a task for each part of the extraction. The requirements are those of
the commands: see [Installation](../installation.md).

Three helpers of `ipsw_parser.build_identity` are of use on their own:

| Function | Does |
| --- | --- |
| `im4p_payload(data)` | The decompressed payload of an IM4P |
| `fat_slice(data, arch)` | The slice of a FAT Mach-O for `arm64` or `arm64e`; a thin one is returned as it is |
| `aea_key(path, pem_db=None)` | The base64 key of an Apple Encrypted Archive, for `aea decrypt -key-value base64:...` |

`ipsw_parser.dsc.split_dsc(root)` splits the dyld shared caches found under a tree, and returns those it
split.

## Sandbox profiles

`Sandbox` is what the [`sb` commands](sandbox.md) are written with.

```python
from ipsw_parser.sandbox import Sandbox

sandbox = Sandbox.open("extracted")  # or an .ipsw, a URL, or a kernelcache file
sandbox.operations  # the names of the operations
sandbox.profiles()  # the names of the builtin profiles
sandbox.profiles("protobox")
sandbox.decompile("nointernet")  # SBPL
sandbox.decompile("platform", "platform")
```

`open()` takes `kernel="name"` when there are several kernelcaches, and raises a `LookupError` naming them
otherwise.

```python
answers = sandbox.check("mach-lookup", {"global-name": "com.apple.tccd"}, profile="backboardd", platform=False)
result = answers["builtin"]  # one Result per collection which was asked
result.verdict  # 'allow', 'deny' or 'conditional'
for outcome in result.outcomes:
    outcome.decision, outcome.modifiers, outcome.profile  # the profile whose rule decides
    outcome.conditions  # the ways of reaching it: lists of Condition(filter, arguments, matches)

results = sandbox.who_can(
    "iokit-open-user-client",
    {"iokit-registry-entry-class": "IOSurfaceRootUserClient"},
    no_extension=True,
    no_entitlement=True,
)
[result.profile for result in results if result.verdict == "allow"]
```

`check()` and `who_can()` take the options of the commands as keyword arguments: `variables`, `assume`,
`assume_not`, `without`, `no_extension`, `no_entitlement`, `entitlements`, `limit`. `check(process="name")`
asks the profiles of an executable; it needs a `Sandbox` opened from an extracted IPSW.

```python
sandbox.processes()  # the profile of each executable of the extraction
sandbox.write_html(Path("graph.html"))
sandbox.write_sqlite(Path("sandbox.sqlite"))
```

What is wrongly asked (no such profile, operation, process or kernelcache) is a `LookupError` whose message
names the close ones. A kernelcache or a profile in a format which is not supported is a
`SandboxFormatError`, which is a `ValueError`.

### The parts

`ipsw_parser.sandbox` also exports what `Sandbox` is made of:

| Name | Does |
| --- | --- |
| `find_sandbox_data(kernel)` | Finds the compiled profiles and the operation names in a kernelcache: a `SandboxData` |
| `decompile_collection(blob, operations)` | The SBPL source of each profile of a collection, by its name |
| `decompile_profile(blob, operations)` | The SBPL source of a single profile (the platform profile) |
| `parse_graph(blob, operations)` | The decision graph, as it is compiled: a `Graph` of `GraphProfile` and `GraphNode` |
| `Query(graph, ...)` | What is known about an operation, to ask the profiles of a graph: `check()`, `who_can()` |
| `parse_violation(line)` | The `Violation` a line of the log reports, or `None` |
| `find_release_of_kernel(version)` | The tables of the release of libsandbox a kernel goes with, by its version: a `KernelTables` |

```python
from ipsw_parser.sandbox import decompile_collection, find_sandbox_data, parse_graph

data = find_sandbox_data(kernel)
sources = decompile_collection(data.collection, data.operations)
graph = parse_graph(data.collection, data.operations)
root = graph.profiles[0].operations["mach-lookup"]  # the node its rules start at
graph.nodes[root]  # a test (filter, arguments, match, unmatch) or a decision
```

The formats behind these are described in [the compiled profile format](../internals/sandbox-format.md).

A device's kernel logs each operation a sandbox denies, such as `Autobox: dasd(87) deny(1) syscall-mig 133`
(`pymobiledevice3 syslog live` shows them). A system call, Mach trap or MIG routine is logged as a number,
which the tables of the release of libsandbox the kernel goes with name. They are found by the version of the
kernel alone: the `osversion` of a stackshot of the device
(`pymobiledevice3 developer dvt core-profile-session stackshot --out FILE`). It has to be the kernel the device
runs: a research VM such as a vphone runs the kernel of another OS under iOS, which numbers them differently.

```python
from ipsw_parser.sandbox import find_release_of_kernel, parse_violation

tables = find_release_of_kernel("Darwin Kernel Version 25.4.0: ...")
tables.ios  # '26.4', the release of iOS the kernel goes with
tables.known  # False when the kernel is newer than the tables, which a later release may have changed
release = tables.release
violation = parse_violation("Autobox: dasd(87) deny(1) syscall-mig 133")
violation.argument_name(release)  # 'io_service_get_matching_services_bin'
violation.explain(release)  # the line, with the name after the number
```
