# Kernelcache

The kernelcache is the kernel and its extensions (kexts), linked into one file. It is also where the
[sandbox profiles](sandbox-overview.md) of the OS are. This page covers how it is packed in an
[IPSW](ipsw.md), the layouts it had over the years, and where it lands in an extraction.

## One for each device

The kernelcache is the `KernelCache` component of a [build identity](build-manifest.md), a member of the root
of the archive:

| Archive | Kernelcaches |
|---|---|
| `iPhone19,4_27.3_24C65_Restore.ipsw` | `kernelcache.release.v6x-pandia` |
| `iPhone19,2,iPhone19,3,iPhone19,7_27.2.1_24B156_Restore.ipsw` | `kernelcache.release.v63` (`v63ap`), `kernelcache.release.v64` (`v64ap`), `kernelcache.release.v6x-pandia` (`v64sap`), `kernelcache.research.v63` (the research identities of `v63ap`) |

An archive of several devices has a kernelcache for each board, and its build identities share them: the
erase, update and recovery identities of a board name the same file. `kernel_identities()` returns one
identity for each distinct kernelcache.

```python
from ipsw_parser.build_identity import kernel_identities
from ipsw_parser.ipsw import IPSW

ipsw = IPSW.create_from_path("iPhone19,2,iPhone19,3,iPhone19,7_27.2.1_24B156_Restore.ipsw")
for identity in kernel_identities(ipsw.build_manifest.build_identities[0]):
    print(identity.device_class, identity.get_component_path("KernelCache"))
# v63ap kernelcache.release.v63
# v64ap kernelcache.release.v64
# v64sap kernelcache.release.v6x-pandia
# v63ap kernelcache.research.v63
```

## IM4P

The member is not a Mach-O. It is an *IM4P*, the container of the payloads of a restore: a DER encoded
sequence of the string `IM4P`, a four letter type, a description, and the payload.

| | iOS 27.3 (`v6x-pandia`) | iOS 12.4.1 (`iphone10b`) |
|---|---|---|
| Type | `krnl` | `krnl` |
| Description | `KernelManagement_host-514.60.2` | `KernelCacheBuilder-1469.260.15` |
| Compression of the payload | LZFSE | LZSS |
| Size of the member | 24 MB | 17.8 MB |
| Size of the payload, decompressed | 78.9 MB | 36.4 MB |

The payload of a kernelcache is compressed, with LZSS on old releases and LZFSE since. `im4p_payload()` returns
it decompressed, whichever it is ([pyimg4](https://github.com/m1stadev/PyIMG4) does both):

```python
import struct

from ipsw_parser.build_identity import im4p_payload

identity = IPSW.create_from_path("iPhone19,4_27.3_24C65_Restore.ipsw").build_manifest.build_identities[0]
member = identity.get_component("KernelCache").data
print(len(member), member[:1].hex())  # 24094149 30: a DER sequence
kernel = im4p_payload(member)
print(len(kernel), kernel[:4].hex())  # 78888960 cffaedfe: a 64-bit Mach-O
print(struct.unpack_from("<I", kernel, 12)[0])  # 12: MH_FILESET
```

`pyimg4` 0.8.8 decompresses the LZSS kernelcache of iOS 12.4.1 into garbage; 0.8.9 does not. `ipsw_parser`
requires 0.8.9.

Most files under `Firmware/` are IM4P files as well, with other types: see [Firmware](firmware.md).

## FAT or thin

The payload is a Mach-O, or a FAT file having one. The kernelcache of an A11 device on iOS 16.7 (`20H392`,
`iphone10b`) is a FAT file of a single `arm64` slice, which starts 28 bytes in.

`fat_slice(data, arch)` returns the slice of an architecture (`arm64` or `arm64e`), and returns a thin Mach-O
as it is. It reads both FAT headers: `0xcafebabe`, whose entries have 32-bit offsets, and `0xcafebabf`, whose
entries have 64-bit ones. A FAT file without the architecture is a `ValueError`.

- `extract` writes the `arm64` slice of a FAT kernelcache, and a thin one as it is;
- `ipsw-parser extract-kernel IPSW OUTPUT --arch arm64e` (`BuildIdentity.get_kernelcache_payload(arch=...)`)
  returns the slice which is asked for.

## Three layouts

How the kexts are put together with the kernel changed twice. `ipsw_parser/sandbox/kernel.py` tells the three
layouts apart, because finding the sandbox kext depends on it.

| Layout | Seen on | Mach-O file type | How it is told |
|---|---|---|---|
| Prelinked | iOS 12.4.1 (A11); iOS 16.7 on A11 | `MH_EXECUTE` (2) | Not a fileset, and `__PRELINK_TEXT,__text` is not empty |
| Merged | iOS 13.7, 14.8 (A11); iOS 15.6.1 (A15) | `MH_EXECUTE` (2) | Not a fileset, and `__PRELINK_TEXT,__text` is empty |
| Fileset | iOS 16.6.1 to 27.3 (A15 and later) | `MH_FILESET` (12) | The file type |

The A11 kernelcache of iOS 16.7 is prelinked, while the A15 one of iOS 16.6.1 is a fileset: the layout goes
with the device as much as with the release.

### Prelinked

Each kext is a Mach-O of its own (`MH_KEXT_BUNDLE`), one after the other in the `__PRELINK_TEXT` segment of
the kernel. `__PRELINK_INFO` has a property list describing them.

The sections of such a kext have file offsets which were those of the kext before it was linked in, and are
wrong in the kernelcache. `kernel.py` only trusts their addresses, and finds where an address is in the file
through the segments of the kernel.

A kext is not found by its name there, but by its content: the sandbox kext is the one whose `__cstring`
has the message it panics with when the platform profile fails to load.

### Merged

The kexts are not Mach-Os anymore: their code and data are merged into the segments of the kernel itself.
`__PRELINK_TEXT` is still there, empty. The sections of the kernel are those of the sandbox kext too.

Pointers are stored in a packed form (see below).

### Fileset

The kernelcache is a Mach-O of the `MH_FILESET` type, whose load commands list its *entries*: the kernel and
each kext, each a Mach-O header inside the file. An entry is an `LC_FILESET_ENTRY` command:

```text
uint32  cmd         LC_FILESET_ENTRY (0x80000035)
uint32  cmdsize
uint64  vmaddr      where the entry is loaded
uint64  fileoff     where its Mach-O header is in the file
uint32  entry_id    offset of its name in the command
```

| Kernelcache | Load commands | Entries | The first ones |
|---|---|---|---|
| iOS 16.6.1, `iphone14` | 253 | 242 | `com.apple.kernel`, `com.apple.AGXFirmwareKextG14PRTBuddy`, ... |
| iOS 26.6.2, `iphone14` | 262 | 249 | `com.apple.kernel`, `com.apple.AGXFirmwareKextG14PRTBuddy`, ... |
| iOS 27.3, `v6x-pandia` | 317 | 304 | `com.apple.kernel`, `com.apple.kec.Libm`, `com.apple.kec.pthread`, ... |

The sandbox kext is the entry named `com.apple.security.sandbox`. Unlike in a prelinked kernelcache, the file
offsets of the sections of an entry are those of the kernelcache.

The segments of the fileset itself, on iOS 27.3: `__TEXT`, `__PRELINK_TEXT`, `__DATA_CONST`, `__DATA_SPTM`,
`__TEXT_EXEC`, `__TEXT_BOOT_EXEC`, `__PRELINK_INFO`, `__DATA`, `__LINKEDIT`.

## Pointers

A pointer stored in a kernelcache (in a table of strings, for instance) is not always an address. Following
one, as `kernel.py` does for the names of the sandbox operations, depends on the layout:

| Layout | A stored pointer |
|---|---|
| Prelinked | The address itself (its top 16 bits are set) |
| Merged | Either the address itself, or a packed one: its top byte in bits 43 to 50, and its 43 low bits, which are sign extended. One with its top bit set is authenticated |
| Fileset | The offset of its target from the base of the kernelcache (the address of its first segment), in its 30 low bits. One with its top bit set is authenticated |

`kernel.py` does not follow an authenticated pointer: those lead to code, and what it follows leads to data.
This is as much of the pointer formats as it needs: the bits which chain a pointer to the next one, and those
of an authenticated pointer, are not decoded.

## In an extraction

`extract` writes each kernelcache of the archive, decompressed, into a directory of its own:

```text
Kernels/
  kernelcache.release.v6x-pandia/
    kernelcache.release.v6x-pandia     the Mach-O
    sandbox/
      profiles/                        its sandbox profiles, decompiled
      processes.json                   the profile of each executable
```

The directory is named after the member, so that the kernelcaches of an archive of several devices sit side by
side, each with the sandbox profiles which are its own. See [Sandbox profiles](sandbox-overview.md).

To get the kernelcache alone:

```console
$ ipsw-parser extract-kernel iPhone19,4_27.3_24C65_Restore.ipsw kernelcache
```

This writes the kernelcache of the first build identity, decompressed.

## In the code

- `ipsw_parser/build_identity.py`: `im4p_payload()`, `fat_slice()`, `kernel_identities()`,
  `BuildIdentity.get_kernelcache_payload()`, `_extract_kernelcache()`
- `ipsw_parser/sandbox/kernel.py`: `_sandbox_kext()` (the three layouts), `_load_commands()`, `_sections()`,
  `_segments()`, `_threaded()` (the pointers of a kernelcache which is not a fileset)
- `ipsw_parser/__main__.py`: the `extract-kernel` command

See also the [Python API](../guides/python-api.md) and [the sandbox commands](../guides/sandbox.md).
