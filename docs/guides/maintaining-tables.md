# Maintaining the sandbox tables

When a new iOS release is refused with `unsupported sandbox profile format`, the tables the profiles are
decompiled with have to be told about it. This page is the procedure. It is for the maintainers of ipsw-parser:
using the tool never needs it.

## Why there are tables

A compiled sandbox profile names its filters, their values and its modifiers by number. The numbers are those of
the `libsandbox` which compiled it, they change between releases, and that library is not in an iOS firmware (the
one of iOS is a stub). macOS has the same library, so the tables are read from the `libsandbox.1.dylib` of the
matching macOS release, and kept in `ipsw_parser/sandbox/tables.py`
(see [what is not in the blob](../internals/sandbox-format.md#what-is-not-in-the-blob)).

A release is recognised by **the names of the sandbox operations of its kernel**. So:

- a new iOS release with the operations of a supported one works with no change;
- a release with other operations is refused, until its tables are added.

Across the 69 builds of iOS 16.0 to 27.2.1 which were looked at, the list of operations changed 10 times: about
two or three times a year.

## When an update is needed

- A command fails with
  `unsupported sandbox profile format: its N operations are those of no supported release (iOS 16.0 to 27.3)`.
- `ipsw-parser extract` logs `Failed to extract sandbox profiles` for a new firmware. The rest of the extraction
  is not affected.
- A new iOS release is out: check it even when nothing fails (see [the silent case](#the-silent-case)).

## The procedure

Everything is done by `scripts/update_sandbox_tables.py`. Its `--help` is the reference.

### 1. Check the kernel

`check` takes an iOS IPSW (a file or a URL, of which only the kernelcache is fetched), an extracted IPSW, or a
kernelcache file.

```console
$ python scripts/update_sandbox_tables.py check kernelcache.release.v6x-pandia
supported: the 210 operations of this kernel are those of macOS 27.0 (26A428), 27.2.1 (26B131)
(iOS 27.0 to 27.3, layout 0)
```

For a kernel which is not supported, it prints what its operations are next to those of the nearest release,
and the command to run. This is the output for an iOS 27.3 extraction, from a run in which the 27.x release had
been removed from the tables first:

```console
not supported: no release has the 210 operations of iOS 27.3 (SHA-1 fdd6c178d62d5427fe4fd84e35af5bb401fb164a)
nearest: macOS 26.4 (25E246), 26.6.2 (25G83), iOS 26.4 to 26.6.2
    added: asr-parser-enter, coalition-info, fs-info, isp-command-send, qtn-exec, qtn-exec-no-quarantine
    removed: none

Its profiles have a known layout (0). Add the libsandbox of the same release of macOS:
    scripts/update_sandbox_tables.py add --library MACOS_IPSW_OR_URL --kernel ...
```

It exits with 1 when the kernel is not supported.

### 2. Add the release

```console
$ python scripts/update_sandbox_tables.py add --library MACOS_IPSW_OR_URL --kernel IOS_IPSW_OR_URL
fetching 043-70833-682.dmg of macOS 27.0 (26A428)
iOS 27.0: 210 operations, layout 0, tables of macOS 27.0 (26A428)
```

- **The library** is the IPSW of the macOS release of the same train as the iOS one (iOS 27.2 goes with macOS
  27.2). Only its restore ramdisk is fetched, about 200 MB, and mounted with `hdiutil`: this needs macOS.
- A `libsandbox.1.dylib` file works anywhere, with `--macos-version` and `--macos-build`. A dyld shared cache is
  not read: extract the library from it first.
- **The kernel** is what `check` takes. For a kernelcache file, which does not tell its release, add
  `--ios-version`.
- The library is the right one when its operations are those of the kernel. This is checked: when it is "not
  the release of this kernel", try the macOS release before or after.

`add` rewrites two files together:

| File | What it is |
|---|---|
| `ipsw_parser/sandbox/tables.py` | The tables, generated. Also what the script reads the known releases back from. Never edit it by hand. |
| `scripts/sandbox_releases.json` | What only the script needs: the operations of each release, the iOS and macOS releases it was made from, the values left without a name. |

Adding a release needs its own library only, never those of the releases which are already there.

### 3. Verify

On the kernelcache as a file (`ipsw-parser extract-kernel IPSW kernelcache`):

```console
$ IPSW_PARSER_TEST_KERNELCACHE=kernelcache python -m pytest tests/test_sandbox_decompile.py \
      tests/test_sandbox_equivalence.py tests/test_sandbox_kernel.py
35 passed in 14.95s
$ python scripts/update_sandbox_tables.py generate --check
ipsw_parser/sandbox/tables.py is up to date
$ python -m pytest
```

The gated tests decompile every profile of the kernelcache, and prove that each one decides what its compiled
rules do (see [how it is known to be right](../internals/sandbox-decompiler.md#how-it-is-known-to-be-right)).
`z3` has to be installed for the largest graphs, or the proof is skipped. `IPSW_PARSER_TEST_PLATFORM_PROFILE=1`
adds the platform profile, and takes minutes.

A profile which fails, or which is found to differ, is not a matter of tables: the decompiler needs work. Do not
ship the tables in that state.

### 4. Commit

`ipsw_parser/sandbox/tables.py` and `scripts/sandbox_releases.json` together, and the supported range where the
documentation names it. A test (`tests/test_sandbox_tables.py`) fails when `tables.py` is not what the script
generates.

## When it is not a matter of tables

`check` and `add` refuse in two cases, which both mean changing `ipsw_parser/sandbox/decompile.py`:

- **The profiles have none of the layouts which are read.** The header of the compiled profiles changed. The
  three known ones are `HEADERS` and `ENTRIES` in `decompile.py`
  ([the header](../internals/sandbox-format.md#the-header)), mirrored by `LAYOUTS` in the script. The new one
  has to be worked out from the collection (the counts, then the tables, then one entry per profile whose first
  word is the offset of its name), and added to both.
- **A library has the operations of a supported release, but other filters, modifiers or implicit rules.** The
  two releases cannot share their tables, and something other than the operations has to tell them apart.

## The silent case

Releases which share their operations may still number the **values** of a filter differently: macOS 15.0 and
15.3 do, for `system-attribute`. Nothing in a kernel tells such releases apart.

When the libraries of both are added, `add` reports the values and leaves them without a name: a profile then
shows the number, which is right for both. This is why some values are numbers in decompiled profiles.

It is only found between libraries which were added. So:

- add the library of every macOS release you can, not one per list of operations;
- when `check` says a new release is `supported` but "is not one of them", still run `add` with the library of
  its macOS release:

    ```console
    supported: the 210 operations of iOS 27.3 are those of macOS 27.0 (26A428)
    (iOS 27.0 to 27.0, layout 0)

    iOS 27.3 is not one of them: releases which share their operations may number values differently.
    Add the libsandbox of its release of macOS to find out (see --help):
    ```

A renumbering between two releases neither of whose libraries was added goes unnoticed, and the names of those
values are then wrong for one of them. Nothing detects this.

## What is taken on trust

- The tables are those of **macOS**. They are taken to be those of iOS because the operations are the same, and
  because the iOS profiles decompile and check with them. No iOS compiler was run.
- The procedure was exercised by removing the 27.x release and adding it back (2026-12-09), not on a release the
  tables had never seen.

## For an agent

The same procedure is kept as a skill for coding agents, in `.claude/skills/ipsw-parser-sandbox-tables/SKILL.md`.
See also [`AGENTS.md` and the skill](agents.md).
