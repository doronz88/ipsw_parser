# ipsw-parser

`ipsw-parser` is a Python 3 utility for parsing and extracting data from IPSW, the firmware archive of
Apple devices. It ships a command line (`ipsw-parser`) and a Python package (`ipsw_parser`).

What it does:

- **Reads an IPSW** from a file, an extracted directory or a URL, and gives its build manifest, build
  identities and components. See [the IPSW](internals/ipsw.md).
- **Extracts it into a filesystem layout**: the system volume, the cryptexes, the split dyld shared cache,
  each kernelcache and the firmware files. See [Extracting an IPSW](guides/extract.md).
- **Decompiles the sandbox profiles** which are compiled into a kernelcache, into SBPL. See
  [the sandbox overview](internals/sandbox-overview.md).
- **Answers what a sandbox profile allows**, by walking its compiled rules: `sb check` and `sb who-can`.
  See [Sandbox profiles](guides/sandbox.md).
- **Creates an Xcode DeviceSupport directory** from an IPSW.

```shell
python3 -m pip install ipsw-parser

ipsw-parser info iPhone.ipsw
ipsw-parser extract iPhone.ipsw extracted/
ipsw-parser sb check extracted/ mach-lookup global-name=com.apple.tccd --profile backboardd
```

## Where to go

| To | Read |
| --- | --- |
| Install it, and know what each feature requires | [Installation](installation.md) |
| Extract an IPSW, a kernelcache or sandbox profiles | [Extracting an IPSW](guides/extract.md) |
| Ask what a process may do | [Sandbox profiles](guides/sandbox.md), then [Common questions](guides/sandbox-recipes.md) |
| Use it from Python | [Python API](guides/python-api.md) |
| Look up a command or an option | [CLI Reference](cli.md) |
| Let a coding agent work in an extraction | [AGENTS.md and the skill](guides/agents.md) |
| Understand how an IPSW becomes an answer | [From an IPSW to an answer](internals/pipeline.md), then each Internals page |
| Support a new iOS release | [Maintaining the sandbox tables](guides/maintaining-tables.md) |
