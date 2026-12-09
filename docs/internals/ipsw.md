# The IPSW archive

An IPSW is the file a device is restored from. This page covers what the archive is made of, how `ipsw_parser`
reads it, and where each part ends up when it is [extracted](../guides/extract.md). The other pages of this
section go into each part:

- [BuildManifest.plist](build-manifest.md): which file is which, for which device
- [Disk images](images.md): the system volume and the cryptexes, encrypted or not
- [Kernelcache](kernelcache.md): the kernel and its extensions
- [dyld shared cache](dyld-shared-cache.md): the system libraries
- [Firmware](firmware.md): everything else
- [Sandbox profiles](sandbox-overview.md): what the kernelcache carries besides code

The figures below are those of `iPhone19,4_27.3_24C65_Restore.ipsw` (iOS 27.3), unless another file is named.

## A zip archive

An IPSW is a zip archive. That one has 188 members (155 files and 33 directories) adding up to 14.7 GB. Its root:

| Member | Size | In the zip | What it is |
|---|---|---|---|
| `BuildManifest.plist` | 879 KB | deflated | The index of the archive: see [BuildManifest.plist](build-manifest.md) |
| `Restore.plist` | 1 KB | deflated | The devices the archive is for, and the file system of its OS images |
| `RestoreVersion.plist` | 358 B | deflated | The version of the restore software |
| `SystemVersion.plist` | 489 B | deflated | The version of the OS, as the OS itself reports it |
| `141-81758-096.dmg.aea` | 10.1 GB | stored | The OS image |
| `141-80832-104.dmg.aea` | 2.5 GB | stored | The system cryptex |
| `141-80868-106.dmg.aea` | 889 MB | stored | The exclave OS image |
| `141-80903-106.dmg.aea` | 264 MB | stored | The OS image of the recovery OS |
| `141-82350-106.dmg` | 18 MB | deflated | The app cryptex |
| `141-82426-106.dmg`, `141-82452-106.dmg` | 250 MB, 245 MB | deflated | The restore ramdisks (update, erase) |
| `kernelcache.release.v6x-pandia` | 24 MB | deflated | The [kernelcache](kernelcache.md) |
| `Firmware/` | 471 MB | | 143 files: see [Firmware](firmware.md) |

The names of the images say nothing: `BuildManifest.plist` is what tells that `141-81758-096.dmg.aea` is the
OS. The encrypted images are stored in the zip without compression; the others are deflated.

The three small property lists are plain XML:

```python
>>> plistlib.loads(archive.read("SystemVersion.plist"))
{'BuildID': '3E049D5A-F06E-11F1-AF80-B59B1E953E20', 'ProductBuildVersion': '24C65',
 'ProductCopyright': '1983-2026 Apple Inc.', 'ProductName': 'iPhone OS', 'ProductVersion': '27.3'}
>>> plistlib.loads(archive.read("RestoreVersion.plist"))
{'RestoreBuildGroup': '0', 'RestoreLongVersion': '24.3.65.0.0,0', 'RestoreVersion': '24.3.65.0.0'}
>>> plistlib.loads(archive.read("Restore.plist"))
{'DeviceMap': [{'BDID': 14, 'BoardConfig': 'v68ap', 'CPID': 33120, 'Platform': 't8160', 'SCEP': 0, 'SDOM': 1}],
 'ProductBuildVersion': '24C65', 'ProductVersion': '27.3',
 'SupportedProductTypeIDs': {'DFU': [234914144], 'Recovery': [234914144]},
 'SupportedProductTypes': ['iPhone19,4'],
 'SystemRestoreImageFileSystems': {'141-80903-106.dmg.aea': 'APFS', '141-81758-096.dmg.aea': 'APFS'}}
```

`DeviceMap` has an entry for each board the archive restores: its board configuration (`v68ap`), its chip
(`CPID` 33120 is `0x8160`, the `t8160` platform) and its board ID (`BDID`). `ipsw_parser` reads
`SystemVersion.plist` and `RestoreVersion.plist` as bytes (`IPSW.system_version`, `IPSW.restore_version`), and
does not read `Restore.plist`: what it needs is in the build manifest.

## Companions of the images

Each image comes with small files under `Firmware/`, named after it:

| File | Component | What it is |
|---|---|---|
| `Firmware/141-81758-096.dmg.aea.trustcache` | `StaticTrustCache` | The trust cache of the image |
| `Firmware/141-81758-096.dmg.aea.root_hash` | `SystemVolume` | The root hash of the volume |
| `Firmware/141-81758-096.dmg.aea.mtree` | `Ap,SystemVolumeCanonicalMetadata` | The canonical metadata of the volume |
| `Firmware/141-80868-106.dmg.aea.integrity_catalog` | `Ap,ExclaveOSIntegrityCatalog` | The integrity catalog of the exclave OS image |

All of them are IM4P files (see [Kernelcache](kernelcache.md#im4p)). They are described in
[Firmware](firmware.md#companions-of-the-images).

## Several devices in one archive

An archive may restore several devices. `iPhone19,2,iPhone19,3,iPhone19,7_27.2.1_24B156_Restore.ipsw` has
three boards in its `DeviceMap` (`v63ap`, `v64ap`, `v64sap`) and:

- one set of images, which the three devices share;
- four kernelcaches: `kernelcache.release.v63`, `kernelcache.release.v64`, `kernelcache.release.v6x-pandia`
  and `kernelcache.research.v63`;
- the firmware of each board side by side: `Firmware/all_flash/iBoot.v63.RELEASE.im4p`,
  `iBoot.v64.RELEASE.im4p`, `iBoot.v64s.RELEASE.im4p`...

Its build manifest has 11 build identities, each naming the files of one device for one kind of restore.
The `research` files are those of the research variants of the `v63ap` identities; `ipsw-parser info` lists
them as development files:

```console
$ ipsw-parser info iPhone19,2,iPhone19,3,iPhone19,7_27.2.1_24B156_Restore.ipsw
SupportedProductTypes: ['iPhone19,2', 'iPhone19,3', 'iPhone19,7']
ProductVersion: 27.2.1
ProductBuildVersion: 24B156
DevelopmentFiles:
- Firmware/all_flash/LLB.v63.RESEARCH_RELEASE.im4p
- Firmware/all_flash/iBoot.v63.RESEARCH_RELEASE.im4p
...
- Firmware/txm.iphoneos.research.im4p
- kernelcache.research.v63
```

A development file is a member whose name has `devel`, `kasan` or `research` in it
(`IPSW.get_development_files()`).

## How ipsw_parser reads it

`IPSW.create_from_path()` takes what it is given for one of three things:

| Given | Backend | Reads |
|---|---|---|
| A URL (`http://`, `https://`) | `ZipArchive` over `remotezip2.RemoteZip` | The zip over HTTP range requests: a member is downloaded when it is read, not the archive |
| A directory | `DirectoryArchive` | An archive which was unzipped: its files are its members |
| Anything else | `ZipArchive` over `zipfile.ZipFile` | A local `.ipsw` |

The three of them are an `Archive` (`ipsw_parser/archive.py`): `namelist()`, `filelist`, `open()`, `read()`
and `extractall()`. The rest of the package only knows this interface, so everything it does works on the
three alike.

```python
from ipsw_parser.ipsw import IPSW

ipsw = IPSW.create_from_path("iPhone19,4_27.3_24C65_Restore.ipsw")
manifest = ipsw.build_manifest
print(manifest.supported_product_types, manifest.product_version, manifest.product_build_version)
# ['iPhone19,4'] 27.3 24C65
print(len(ipsw.filelist))  # the members of the zip, directories included
# 188
kernel = ipsw.read("kernelcache.release.v6x-pandia")  # the member as it is: an IM4P
```

Opening an archive reads its build manifest, which is the first member whose name starts with
`BuildManifest` and ends with `.plist`. An archive without one is refused (`IpswException`).

A `DirectoryArchive` is an *unzipped* IPSW: the same members, as files. The output of `ipsw-parser extract` is
something else, the file system which the images hold: see below.

## Where each part ends up

`ipsw-parser extract IPSW OUTPUT` lays the content of the archive out as the file system of the device:

| Part of the archive | In the extraction |
|---|---|
| The OS image (`OS`) | `OUTPUT/`: `System/`, `usr/`, `bin/`, `private/`, `Applications/`... |
| The system cryptex (`Cryptex1,SystemOS`) | `OUTPUT/private/preboot/Cryptexes/OS/` |
| The app cryptex (`Cryptex1,AppOS`) | `OUTPUT/private/preboot/Cryptexes/App/` |
| The dyld shared cache, inside one of the above | Split into its libraries, at their paths (`OUTPUT/System/Library/Frameworks/...`, `OUTPUT/usr/lib/...`) |
| Each kernelcache | `OUTPUT/Kernels/<name>/<name>`, decompressed |
| The sandbox profiles of each kernelcache | `OUTPUT/Kernels/<name>/sandbox/` |
| `Firmware/` | `OUTPUT/Firmware/`, as it is |

The exclave OS image, the recovery OS image, the restore ramdisks and the property lists of the root are not
extracted.

The images and the kernelcaches are extracted at the same time, each on a thread of its own: most of the time
is spent waiting for the image to be decrypted, mounted and copied. `extract` always works from the first
build identity of the manifest for the images, and extracts the kernelcache of every device.

## In the code

- `ipsw_parser/ipsw.py`: `IPSW`, `IPSW.create_from_path()`, `IPSW.read()`, `IPSW.get_development_files()`
- `ipsw_parser/archive.py`: `Archive`, `ZipArchive`, `DirectoryArchive`
- `ipsw_parser/build_identity.py`: `BuildIdentity.extract()`, which lays the extraction out
- `ipsw_parser/__main__.py`: the `info` and `extract` commands (`extract` is what copies `Firmware/`)

See also the [Python API](../guides/python-api.md).
