# ipsw-parser

[![Python application](https://github.com/doronz88/ipsw_parser/actions/workflows/python-app.yml/badge.svg?branch=master)](https://github.com/doronz88/ipsw_parser/actions/workflows/python-app.yml?query=branch%3Amaster "Python application action")
[![Pypi version](https://img.shields.io/pypi/v/ipsw-parser.svg)](https://pypi.org/project/ipsw-parser/ "PyPi package")
[![Python versions](https://img.shields.io/pypi/pyversions/ipsw-parser)](https://pypi.org/project/ipsw-parser/ "Supported Python versions")
[![License](https://img.shields.io/pypi/l/ipsw-parser)](https://github.com/doronz88/ipsw_parser/blob/master/LICENSE "License")
[![Docs](https://img.shields.io/badge/docs-online-blue)](https://doronz88.github.io/ipsw_parser/ "Documentation")
[![Downloads](https://static.pepy.tech/personalized-badge/ipsw-parser?period=total&units=none&left_color=grey&right_color=blue&left_text=Downloads)](https://pepy.tech/project/ipsw-parser)

## Overview

python3 utility for parsing and extracting data from IPSW.

Documentation: <https://doronz88.github.io/ipsw_parser/>

## Installation

```shell
python3 -m pip install ipsw-parser
```

Extracting an IPSW requires macOS (`hdiutil` and `aea`). Splitting the dyld shared cache additionally requires Xcode.

[blacktop/ipsw](https://github.com/blacktop/ipsw) is optional: if installed, it decodes the sandbox profiles of
the kernelcaches whose format is not supported yet.

## Usage

```
Usage: ipsw-parser [OPTIONS] COMMAND [ARGS]...

  CLI utility for extracting info from IPSW files

Options:
  --help  Show this message and exit.

Commands:
  info                      Print basic metadata for an IPSW.
  extract                   Extract an IPSW into the project filesystem layout.
  extract-kernel            Extract the kernelcache payload into a single output file.
  extract-sandbox-profiles  Extract decoded sandbox profiles into the output directory.
  device-support            Create an Xcode DeviceSupport directory for an IPSW.
  sb                        Sandbox profiles which are compiled into a kernelcache.
```

### Sandbox profiles

The `sb` commands read the sandbox profiles which are compiled into a kernelcache. They take an extracted IPSW
(the output of `extract`), an `.ipsw` or a kernelcache file, and `--kernel NAME` when it has several kernelcaches.

```shell
ipsw-parser sb list IPSW                 # the profiles (--type builtin|protobox|platform|all)
ipsw-parser sb ops IPSW                  # the operations
ipsw-parser sb dec IPSW backboardd       # a profile as SBPL (all of them into a directory with -o)
ipsw-parser sb graph IPSW graph.html     # a self-contained page to browse the decision graphs
ipsw-parser sb export IPSW sandbox.sqlite  # the decision graphs as a SQLite database
```

`check`, `where` and `who-can` answer what the compiled rules decide, by walking them:

```shell
# What a profile decides. FILTER=VALUE gives the value a filter tests.
ipsw-parser sb check EXTRACTED mach-lookup global-name=com.apple.tccd --profile backboardd
# The same for an executable of an extracted IPSW: its profile is looked up, and its entitlements are read
ipsw-parser sb check EXTRACTED file-write-data path=/private/var/tmp/x --process backboardd
# Where an app the App Store installs may create a file: the paths, as patterns
ipsw-parser sb where EXTRACTED file-write-create vnode-type=REGULAR-FILE --as-third-party-app --release --ordinary-file
# Which Mach services a daemon may look up
ipsw-parser sb where EXTRACTED mach-lookup --of global-name --process backboardd --release
# Which profiles allow it, leaving out what needs a sandbox extension or an entitlement
ipsw-parser sb who-can EXTRACTED iokit-open-user-client iokit-registry-entry-class=IOSurfaceRootUserClient \
    --no-extension --no-entitlement
```

The verdict is `allow`, `deny` or `conditional`. A conditional answer lists each decision which can be reached
with the tests it depends on: what the files cannot tell (the extensions a process holds, the state of the
device...) is reported, not guessed, and named on its `unsettled` line. `--var HOME=/private/var/mobile`,
`--assume '(system-attribute internal-build)'`, `--assume-not`, `--extension CLASS` and `--without FILTER` settle
more of them. `--release` settles the state of a device as it is sold, `--ordinary-file` the storage class and
attributes of a file, and `--process` the `${HOME}` of a daemon whose launchd plist names its user. `--json`
prints the answer for tools. A decision a profile delegates is the one of its parent profile. More questions, each with its command, are
in [Common questions](https://doronz88.github.io/ipsw_parser/guides/sandbox-recipes/).

`extract` also writes, for each kernelcache, `Kernels/<name>/sandbox/processes.json` (the profile of each
executable, and how it is known), `Kernels/<name>/sandbox/sandbox-webui.htm` (the page `sb graph` writes, to
browse the decision graphs), and an `AGENTS.md` at the root of the extraction describing all of this to
the tools reading it.

## Python API

```python
from pathlib import Path

from ipsw_parser.ipsw import IPSW
from ipsw_parser.sandbox import Sandbox

ipsw = IPSW.create_from_path("iPhone.ipsw")  # a file, an extracted IPSW directory or a URL
identity = ipsw.build_manifest.build_identities[0]
identity.extract(Path("extracted"))  # the filesystem layout
kernel = identity.get_kernelcache_payload()  # the decompressed kernelcache

sandbox = Sandbox.open("extracted")  # or an .ipsw, or a kernelcache file
sandbox.profiles()  # names, also of "protobox" and "platform"
sandbox.decompile("backboardd")  # SBPL
answers = sandbox.check("mach-lookup", {"global-name": "com.apple.tccd"}, profile="backboardd")
answers["builtin"].verdict  # "allow", "deny" or "conditional" (see .outcomes)
sandbox.check("file-read-data", {"path": "/private/var/tmp/x"}, process="backboardd", no_extension=True)
sandbox.who_can("iokit-open-user-client", {"iokit-registry-entry-class": "IOSurfaceRootUserClient"})
sandbox.write_sqlite(Path("sandbox.sqlite"))
```

`ipsw_parser.sandbox` also has the parts it is made of: `find_sandbox_data()` (the compiled profiles of a
kernelcache), `decompile_collection()`, `parse_graph()` (the decision graphs) and `Query`.
`ipsw_parser.build_identity` has `fat_slice()`, `im4p_payload()` and `aea_key()`.

The profiles are decompiled with the tables of libsandbox, which each release numbers its own way: the supported
releases are those of `ipsw_parser/sandbox/tables.py` (iOS 16.0 to 27.3). A kernelcache of another one is refused
(`unsupported sandbox profile format`). `scripts/update_sandbox_tables.py` tells what a kernelcache lacks and adds
a release, from an IPSW of the matching macOS:

```shell
python scripts/update_sandbox_tables.py check IPSW
python scripts/update_sandbox_tables.py add --library MACOS_IPSW --kernel IPSW
python scripts/update_sandbox_tables.py --help
```
