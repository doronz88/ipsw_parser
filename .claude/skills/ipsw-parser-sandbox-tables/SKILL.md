---
name: ipsw-parser-sandbox-tables
description: Update the libsandbox tables which ipsw-parser decompiles sandbox profiles with. Use when a kernelcache is refused with "unsupported sandbox profile format: its N operations are those of no supported release", when a new iOS or macOS release is out, or when asked to update, regenerate or check the sandbox tables (ipsw_parser/sandbox/tables.py).
---

# Updating the sandbox tables of ipsw-parser

A Claude Code skill for the maintainers of this repository.

A compiled sandbox profile refers to filters, values and modifiers by number. The numbers are those of the
libsandbox which compiled it, and change between releases. `ipsw_parser/sandbox/tables.py` holds them per release;
a release is recognised by the names of the sandbox operations of its kernel. Everything is done by
`scripts/update_sandbox_tables.py`: read its `--help` first, it is the reference.

## When an update is needed

- `SandboxFormatError: unsupported sandbox profile format: its N operations are those of no supported release (iOS X to Y)`
- `ipsw-parser extract` logs `Failed to extract sandbox profiles` for a new firmware
- a new iOS release: check it even if nothing fails (see "The silent case")

## Procedure

1. Check the kernel. It takes an iOS IPSW (file or URL: only the kernelcache is fetched), an extracted IPSW or a
   kernelcache file.

   ```shell
   python scripts/update_sandbox_tables.py check IOS_IPSW_OR_URL
   ```

   It prints either `supported`, or the operations which were added and removed next to the nearest supported
   release, the layout of the profiles, and the `add` command to run.

2. Add the release. The library is the IPSW of the macOS of the same release train (iOS 27.2 goes with macOS
   27.2: same letter in the build number). Only its restore ramdisk is fetched (about 200 MB) and mounted with
   `hdiutil`, so this step needs macOS. A `libsandbox.1.dylib` works anywhere, with `--macos-version` and
   `--macos-build`.

   ```shell
   python scripts/update_sandbox_tables.py add --library MACOS_IPSW_OR_URL --kernel IOS_IPSW_OR_URL
   ```

   If it says the library "is not the release of this kernel", its operations differ: try the macOS release
   before or after. Find the URLs of restore images with the user rather than guessing them.

3. Verify on the kernelcache, as a file (`ipsw-parser extract-kernel IPSW kernelcache`):

   ```shell
   IPSW_PARSER_TEST_KERNELCACHE=kernelcache python -m pytest tests/test_sandbox_decompile.py \
       tests/test_sandbox_equivalence.py tests/test_sandbox_kernel.py
   python scripts/update_sandbox_tables.py generate --check
   python -m pytest
   ```

   The gated tests decompile every profile and prove each one decides what its compiled rules do (`z3` must be
   installed for the largest ones; `IPSW_PARSER_TEST_PLATFORM_PROFILE=1` adds the platform profile and takes
   minutes). Any profile which fails or differs means the decompiler needs work: do not ship the tables.

4. Commit `ipsw_parser/sandbox/tables.py` and `scripts/sandbox_releases.json` together, and the README line
   naming the supported releases if the range changed. Never edit `tables.py` by hand: a test compares it with what
   the script generates.

## Where the data lives

- `ipsw_parser/sandbox/tables.py`: the tables, generated. It is also what the script reads back.
- `scripts/sandbox_releases.json`: what only the script needs. Per release: its operations, the iOS and macOS
  releases it was made from, and the values left without a name.

Adding a release needs only the new library, never the old ones.

## When it is not a matter of tables

`check` and `add` refuse in two cases. Both mean code changes in `ipsw_parser/sandbox/decompile.py`, to be
discussed with the user before starting:

- "none of the layouts which decompile.py reads": the header of the compiled profiles changed. The layouts are
  `HEADERS` and `ENTRIES` in `decompile.py`, mirrored by `LAYOUTS` in the script. Work out the new header from
  the collection (count fields, then the tables, then one entry per profile whose first word is the offset of its
  name), add it to both, give it a number in `Release.layout`, and add a synthetic test next to
  `test_collection_of_a_release_without_profile_flags`.
- "these releases cannot share their tables": a library has the operations of a supported release but other
  filters, modifiers or fallbacks. Something other than the operations has to tell the two releases apart.

## The silent case

Releases which share their list of operations can still number the values of a filter differently (macOS 15.0
and 15.3 do for `system-attribute`). A kernel cannot tell them apart. When the libraries of both are added, `add`
reports the values ("does not number these values like the ones it shares its operations with") and leaves them
without a name: profiles then show the number, which is correct for both.

This is only detected between libraries which were added. So when `check` says a new iOS release is `supported`
but "is not one of them", still run `add` with the macOS library of that release. Without a library, a
renumbering cannot be detected, and the names of the renumbered values would be wrong for that release.

Also unverified by construction: the tables are those of macOS, taken to be those of iOS because the operations
match.
