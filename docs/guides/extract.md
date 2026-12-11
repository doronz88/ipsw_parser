# Extracting an IPSW

Every command takes the IPSW as a `.ipsw` file, as a directory it was unzipped into, or as an HTTP(S) URL.
A URL is read in place: only the members a command needs are downloaded.

## `info`

```console
$ ipsw-parser info iPhone19,4_27.3_24C65_Restore.ipsw
SupportedProductTypes: ['iPhone19,4']
ProductVersion: 27.3
ProductBuildVersion: 24C65
```

It also lists, under `DevelopmentFiles:`, the members whose name contains `devel`, `kasan` or `research`,
when there are any.

## `extract`

```shell
ipsw-parser extract iPhone.ipsw extracted/
```

Requires macOS (see [Installation](../installation.md)). It writes:

| Path | What |
| --- | --- |
| `/` | The system volume (the `OS` image) |
| `private/preboot/Cryptexes/App`, `private/preboot/Cryptexes/OS` | The app and system cryptexes, when the IPSW has them |
| `System/Library/...`, `usr/lib/...` | The libraries of the dyld shared cache, split out of it at their paths |
| `Kernels/<name>/<name>` | Each kernelcache of the IPSW, decompressed |
| `Kernels/<name>/sandbox/profiles/*.sb` | Its builtin sandbox profiles, decompiled |
| `Kernels/<name>/sandbox/profiles/protobox/*.sb` | Those of its protobox collection |
| `Kernels/<name>/sandbox/processes.json` | The sandbox profile of each executable of the tree |
| `Kernels/<name>/sandbox/sandbox-webui.htm` | A self-contained page to browse the decision graph of each operation of each profile (what `sb graph` writes) |
| `Firmware/` | The firmware members of the IPSW, as they are |
| `AGENTS.md` | Notes for the tools reading the tree: see [AGENTS.md and the skill](agents.md) |

An IPSW for several devices has several kernelcaches: each gets a directory of its own.

The images and the kernelcaches are extracted at the same time. On a terminal, a progress line per image and
per kernelcache names its current step (unpacking, decrypting, mounting, copying, splitting).

How each part is read is described in the Internals: [disk images](../internals/images.md),
[the kernelcache](../internals/kernelcache.md), [the dyld shared cache](../internals/dyld-shared-cache.md).

### Extracting again

Extracting into an output that an earlier extraction wrote skips what that extraction already did.
`OUTPUT/.ipsw-parser.json` records each stage that finished (each image, each kernelcache, and the index of
sandbox profiles), what it was made from, and the version of ipsw-parser that made it:

| Stage | Done again when |
| --- | --- |
| An image (`OS`, `Cryptex1,SystemOS`, `Cryptex1,AppOS`), its shared cache split | Its digest in the build manifest changes (another IPSW), or the way images are extracted changes (`IMAGE_FORMAT` in `build_identity.py`) |
| A kernelcache, its sandbox profiles decompiled | Its digest changes, or the code of ipsw-parser changes |
| `processes.json`, `sandbox-webui.htm`, `AGENTS.md` | An image or a kernelcache is done again, or the code of ipsw-parser changes |

The images are what takes time (decrypting, mounting, copying, splitting), and their extraction rarely
changes. The sandbox decompiler changes more often, and a kernelcache takes seconds to redo, so a new
version of ipsw-parser redoes kernelcaches and the index without extracting the images again. A stage that
did not finish is not recorded, and is done the next time. `--force` does everything again.

```shell
ipsw-parser extract iPhone.ipsw extracted/            # the first time: everything
ipsw-parser extract iPhone.ipsw extracted/            # again: what changed only
ipsw-parser extract iPhone.ipsw extracted/ --force    # everything again
```

The files of a stage are written over, not removed first: a file that an older version wrote and the new
one does not write stays.

### Encrypted images and `--pem-db`

An image which is an Apple Encrypted Archive (`.dmg.aea`) is decrypted with a key which is itself wrapped for
a private key that Apple publishes at a URL named in the archive. By default that private key is fetched from
the URL. `--pem-db` (or the `IPSW_PARSER_PEM_DB` environment variable) gives a database of such keys, as a
path or a URL: a JSON object of base64 encoded PEMs, by the last part of their URL. It is looked at first, and
the URL is used for a key it lacks.

```shell
ipsw-parser extract iPhone.ipsw extracted/ --pem-db fcs-keys.json
```

## `extract-kernel`

```shell
ipsw-parser extract-kernel iPhone.ipsw kernelcache
```

Writes the decompressed kernelcache of the first build identity into one file. `--arch arm64e` takes that
slice of a FAT kernelcache; a kernelcache which is not FAT is written as it is.

## `extract-sandbox-profiles`

```shell
ipsw-parser extract-sandbox-profiles iPhone.ipsw profiles/
```

Writes `profiles/<kernelcache name>/*.sb` and `profiles/<kernelcache name>/protobox/*.sb` for each kernelcache
of the IPSW, without extracting anything else. `ipsw-parser sb dec` does the same for one profile, or from a
kernelcache file: see [Sandbox profiles](sandbox.md).

## `device-support`

```shell
ipsw-parser device-support iPhone.ipsw
```

Requires macOS and Xcode. It creates
`~/Library/Developer/Xcode/iOS DeviceSupport/<product type> <version> (<build>)/`, the directory Xcode looks
for the symbols of a device in: the system cryptex is extracted under `Symbols/`, its dyld shared cache is
split there, and the directory is marked as finalized. It fails, and marks nothing, when the IPSW has no dyld
shared cache to split. `--pem-db` is as for `extract`.

## Troubleshooting

`not enough free space in ... to decrypt ...`
:   An encrypted image is decrypted into the temporary directory before it is mounted, and it is at least
    as large as its archive (10 GB for the largest one of the iPhone 27.3 IPSW this was tested with). Free some space there, or point `TMPDIR` at a volume which has it.
    (`aea` itself reports a full disk as `Authentication failed`, which is why it is checked for here.)

`splitting a dyld shared cache requires Xcode: ...`
:   Xcode is not installed, or `xcode-select -p` does not lead to it.

`Failed to extract sandbox profiles: unsupported sandbox profile format: ...`
:   The kernelcache is of a release whose tables are not known. The rest of the extraction is not affected.
    See [Maintaining the sandbox tables](maintaining-tables.md).

`N entries were not copied into ...`
:   Some files of a mounted image could not be copied; the first of them are listed with the reason. When
    extracting over a previous extraction, its symlinks and read-only files are expected there.
