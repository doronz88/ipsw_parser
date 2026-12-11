# From an IPSW to an answer

This page follows an IPSW through `ipsw-parser`, from the zip to the answer of `sb check`. Each stage
has a page of its own, linked from its section. This page says what each stage takes, what it produces,
and where in the code it happens.

```mermaid
flowchart TD
    A[IPSW: a zip, a directory or a URL] --> B[BuildManifest.plist]
    B --> C[The first build identity]
    C --> D[Images: OS, Cryptex1,SystemOS, Cryptex1,AppOS]
    C --> E[A KernelCache for each device]
    D --> D1[AEA decrypted, mounted, copied]
    D1 --> D2[dyld shared cache split into its libraries]
    E --> E1[IM4P decompressed, FAT sliced]
    E1 --> E2[Sandbox kext: three blobs and the operation names]
    E2 --> E3[Decision graphs]
    E3 --> F1[.sb files, decompiled]
    E3 --> F2[processes.json]
    D1 --> F2
    E3 --> F3[sandbox-webui.htm]
    F2 --> F4[AGENTS.md]
    E3 --> Q[sb check / where / who-can: walking the graphs]
```

## 1. The archive

An IPSW is a zip. `IPSW.create_from_path()` opens a local `.ipsw`, a directory it was unzipped into, or a
URL. A URL is read with HTTP range requests, so only the members that are needed are downloaded. The rest of
the code only sees the `Archive` interface (`namelist()`, `open()`, `read()`...), so all three behave the
same. Opening the archive reads its build manifest.

→ [The IPSW archive](ipsw.md) · `ipsw_parser/ipsw.py`, `ipsw_parser/archive.py`

## 2. The build manifest

`BuildManifest.plist` lists the **build identities**: one for each board and restore behaviour (erase,
update) and each variant (customer, recovery...). Each identity has a `Manifest` that maps a component name
(`OS`, `Cryptex1,SystemOS`, `KernelCache`, `iBoot`...) to its path in the zip and its digest. The commands
read the images from the first identity, because every board has the same images. They extract a
kernelcache for each distinct `KernelCache` path (`kernel_identities()`), because the kernelcache is what
differs between boards.

→ [The build manifest](build-manifest.md) · `ipsw_parser/build_manifest.py`, `ipsw_parser/build_identity.py`

## 3. The images

Three components are disk images: `OS` (the system volume), `Cryptex1,SystemOS` and `Cryptex1,AppOS`. For
each one, `extract`:

1. copies it out of the zip;
2. decrypts it, if it is an Apple Encrypted Archive (`.dmg.aea`). The key is wrapped for a private key that
   is fetched from the URL in the archive's header, or taken from `--pem-db`;
3. mounts it and copies its files to `OUTPUT/`, `OUTPUT/private/preboot/Cryptexes/OS/` or
   `OUTPUT/private/preboot/Cryptexes/App/`.

→ [Disk images](images.md) · `_extract_dmg()` in `ipsw_parser/build_identity.py`

## 4. The dyld shared cache

The system libraries are not files on the image. They are linked into the dyld shared cache, which the
system cryptex holds. As soon as an image that holds a cache is copied, the cache is split into its
libraries (using Xcode's `dsc_extractor`), and each library is written at its path (`System/Library/...`,
`usr/lib/...`).

→ [The dyld shared cache](dyld-shared-cache.md) · `ipsw_parser/dsc.py`

## 5. The kernelcache

The `KernelCache` component is an IM4P: an ASN.1 wrapper around a compressed payload. The payload is
decompressed. If it is a FAT Mach-O, its `arm64` slice is taken. The result is written to
`Kernels/<name>/<name>`. A kernelcache can be laid out in one of three ways (prelinked, merged, or a
fileset). Finding the sandbox kext (`com.apple.security.sandbox`) in it depends on the layout.

→ [The kernelcache](kernelcache.md) · `_extract_kernelcache()`, `im4p_payload()`, `fat_slice()`

## 6. The sandbox blobs

The profiles are compiled when the OS is built, not on the device. They sit in the sandbox kext as three
blobs, and nothing in the kext names them. Each blob is found through the code that loads it: the kext
panics with a message of its own when loading fails, so `find_sandbox_data()` locates that message and
follows the registers back to the blob's address and size. The names of the operations are an array of
string pointers that starts at `default`.

| Blob | Holds |
|---|---|
| Builtin collection | The named profiles: daemons, `container` for apps, `baseline`... |
| Protobox (autobox) collection | A second collection of named profiles |
| Platform profile | A single profile that applies to every process |

→ [Sandbox overview](sandbox-overview.md) · [Compiled profile format](sandbox-format.md#finding-the-blobs) ·
`ipsw_parser/sandbox/kernel.py`

## 7. The decision graphs

A blob holds a header, tables of strings, regular expressions and other data, each profile's entry node
for each operation, and the nodes. A node is either a **test** (a filter, its arguments, and the node to go
to when it matches and when it does not) or a **decision** (allow, deny, delegate to the parent profile,
with modifiers such as `report` or `(with default-sandbox "container")`). `parse_graph()` reads a blob into
a `Graph`, whose nodes are shared between the profiles of a collection. The layout of the tables changes
between releases. `ipsw_parser/sandbox/tables.py` holds the tables for each supported release, and an
unknown release is refused with `unsupported sandbox profile format`.

→ [Compiled profile format](sandbox-format.md) · [Maintaining the sandbox tables](../guides/maintaining-tables.md) ·
`ipsw_parser/sandbox/decompile.py`, `ipsw_parser/sandbox/pattern.py`, `ipsw_parser/sandbox/tables.py`

## 8. Decompiling

The decompiler turns each operation's graph back into SBPL rules, `(allow file-read* (subpath "..."))`, one
`.sb` file per profile: `Kernels/<name>/sandbox/profiles/` holds the builtin collection, and its
`protobox/` directory holds the protobox collection. It recovers `require-any`/`require-all`/`require-not`
from the shape of the graph, and adds `;; implicit:` comments for the decisions the compiler took when a
profile had no rule. If `ipsw` is installed, it decompiles whatever this one cannot. The output is checked
in four ways, including recompiling it with Apple's compiler.

→ [The decompiler](sandbox-decompiler.md) · `decompile_collection()`, `_decode_sandbox_profiles()`

## 9. Which profile each executable gets

Once the images are copied, every executable of the tree is read: its signing identifier and entitlements
come from its code signature. Its profile is then the first of these that applies:

- a profile named by an entitlement (`seatbelt-profiles`...);
- the default that the platform profile's `process-exec-update-label` rules give it, such as `container` for
  `/Applications/*.app`.

The result is written to `Kernels/<name>/sandbox/processes.json`, with how the profile is known
(`certainty`). `sandbox-webui.htm`, a page for browsing the graphs, is written next to it, and `AGENTS.md`
is written at the root of the output.

→ [Sandbox overview](sandbox-overview.md#which-profile-a-process-gets) · [AGENTS.md](../guides/agents.md) ·
`ipsw_parser/sandbox/processes.py`, `_index_sandbox()`

## 10. Answering

`sb check` does not read the `.sb` files. It walks the decision graph of the asked operation, starting at
the profile's entry node:

- A test is decided by what the query gives: a value (`path=...`), a variable (`--var HOME=...`), an
  assumption (`--assume ...`), the extensions held (`--extension`), or the entitlements (`--process`).
- A test that nothing decides is followed both ways. The decision is then `conditional`, and is reached in
  each of the ways listed.
- `delegate` continues in the parent profile.
- The platform profile is asked as well, because it applies to every process.

`sb where` asks the same thing with the value left open: the ways of being allowed are then the patterns
the value has to match.

→ [Answering queries](sandbox-queries.md) · [Common questions](../guides/sandbox-recipes.md) ·
`ipsw_parser/sandbox/query.py`, `ipsw_parser/sandbox/sandbox.py`

## What is inferred

Most of the pipeline reads what the files say. The following are inferences, and each page marks them:

- how the kernel combines the platform profile's answer with the process's own profile;
- that a protobox profile is chosen by the name of the process;
- the value of `${HOME}` for a process (see
  [Answering queries](sandbox-queries.md#a-variable-var-namevalue));
- the device state (`system-attribute`) and the extensions a process holds, which are never in the files.
  An answer lists these as unsettled rather than guessing them.
