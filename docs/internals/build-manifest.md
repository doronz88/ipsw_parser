# BuildManifest.plist

`BuildManifest.plist` is the index of an [IPSW](ipsw.md): for each device and each kind of restore, it names
the file of every component. Nothing else in the archive tells that `141-81758-096.dmg.aea` is the OS image.
This page covers its structure, how a build identity is chosen, and the classes which model it.

The examples are those of `iPhone19,4_27.3_24C65_Restore.ipsw` unless another file is named.

## Top level

```python
{
    "ManifestVersion": 0,
    "ProductBuildVersion": "24C65",
    "ProductVersion": "27.3",
    "SupportedProductTypes": ["iPhone19,4"],
    "BuildIdentities": [...],
}  # 3 of them
```

| Key | Read as |
|---|---|
| `ProductVersion` | `BuildManifest.product_version` |
| `ProductBuildVersion` | `BuildManifest.product_build_version`; its leading digits are `BuildManifest.build_major` (24) |
| `SupportedProductTypes` | `BuildManifest.supported_product_types`; the first one gives `supported_product_types_family` (`iPhone`, `iBridge` or `Mac`) |
| `BuildIdentities` | `BuildManifest.build_identities`, a list of `BuildIdentity` |

## Build identities

A build identity is one way of restoring one device: its board, and whether it is erased, updated or
recovered. This archive has three, for its single board:

| # | `DeviceClass` | `Variant` | `RestoreBehavior` | Components | `OS` |
|---|---|---|---|---|---|
| 0 | `v68ap` | `Customer Erase Install (IPSW)` | `Erase` | 172 | `141-81758-096.dmg.aea` |
| 1 | `v68ap` | `Customer Upgrade Install (IPSW)` | `Update` | 172 | `141-81758-096.dmg.aea` |
| 2 | `v68ap` | `Recovery Customer Install` | `Erase` | 79 | `141-80903-106.dmg.aea` |

The erase and update identities name the same files but for their restore ramdisk. The recovery identity is the
recovery OS: a smaller OS image, no cryptex, fewer components.

An archive of several devices has these for each board. `iPhone19,2,iPhone19,3,iPhone19,7_27.2.1_24B156_Restore.ipsw`
has 11: erase, update and recovery for each of `v63ap`, `v64ap` and `v64sap`, plus
`Research Customer Erase Install (IPSW)` and `Research Customer Upgrade Install (IPSW)` for `v63ap`, which
name `kernelcache.research.v63` and the `RESEARCH_RELEASE` boot loaders instead of the release ones.

A build identity is a dictionary of three kinds of keys.

### Its own keys

They identify the hardware the identity is for, and are what a signing request to Apple is made of:

```python
{'ApBoardID': '0x0E', 'ApChipID': '0x8160', 'ApSecurityDomain': '0x01',
 'Ap,ProductType': 'iPhone19,4', 'Ap,Target': 'V68AP', 'Ap,TargetType': 'v68',
 'Ap,OSLongVersion': '24.3.65.0.0,0', 'Ap,ProductMarketingVersion': '27.3', 'Ap,SDKPlatform': 'iphoneos',
 'UniqueBuildID': b'...',
 'Cryptex1,ChipID': ..., 'Cryptex1,Type': ..., 'Cryptex1,SubType': ..., 'Cryptex1,ProductClass': ...,
 'SE,ChipID': ..., 'Rap,BoardID': ..., 'Rap,ChipID': ..., 'Wireless1,BoardID': ..., 'Cellular1,ChipID': ...,
 ...}
```

`ApChipID` and `ApBoardID` are those of the `DeviceMap` of `Restore.plist` (`CPID`, `BDID`). The keys with
another prefix are the chip and board of another processor of the device (the secure element, the baseband,
the wireless chip...), which has its firmware signed for it. `ipsw_parser` keeps these keys as they are
(a `BuildIdentity` is a dictionary) and uses none of them.

### Info

```python
{'DeviceClass': 'v68ap',
 'Variant': 'Customer Erase Install (IPSW)',
 'RestoreBehavior': 'Erase',
 'RecoveryVariant': 'Recovery Customer Install',
 'BuildNumber': '24C65', 'BuildTrain': 'RaveC', 'ImageName': 'V68RestoreIPSW',
 'ContentEncoding': 'aea',
 'MinimumSystemPartition': 10341, 'OSDiskImageSize': 10958, 'OSVarContentSize': 848453632,
 'Cryptex1,SystemOSSize': 6066, 'Cryptex1,AppOSSize': 18,
 'VariantContents': {'OS': 'Production', 'Cryptex1,SystemOS': 'CryptexOne', 'InstalledKernelCache': 'Production',
                     'RestoreRamDisk': 'Production', 'SEP': 'Production', 'BasebandFirmware': 'Release', ...},
 ...}
```

| Key | Read as | |
|---|---|---|
| `DeviceClass` | `BuildIdentity.device_class` (lower case) | The board configuration |
| `Variant` | `BuildIdentity.variant` | The kind of restore, as a sentence |
| `RestoreBehavior` | `BuildIdentity.restore_behavior` | `Erase` or `Update` |
| `MacOSVariant` | `BuildIdentity.macos_variant` | Only in a macOS archive: absent here |
| `MinimumSystemPartition` | `BuildIdentity.minimum_system_partition` | The size the system partition needs: 10341 here, megabytes going by the 10.1 GB of the OS image (inferred) |

`ContentEncoding` is `aea` in an archive whose images are [encrypted](images.md#apple-encrypted-archive).

### Manifest

`Manifest` maps the name of each component to its entry:

```python
identity["Manifest"]["KernelCache"] == {
    "Digest": b"\xea\x2a\xc8\xdd...",  # 48 bytes
    "Trusted": True,
    "Info": {
        "Path": "kernelcache.release.v6x-pandia",
        "Personalize": True,
        "IsFTAB": False,
        "IsLoadedByiBoot": False,
        "IsLoadedByiBootStage1": False,
        "IsiBootEANFirmware": False,
        "IsiBootNonEssentialFirmware": False,
        "RestoreRequestRules": [
            {"Actions": {"EPRO": True}, "Conditions": {"ApRawProductionMode": True, "ApRequiresImage4": True}},
            ...,
        ],
    },
}
```

| Key | |
|---|---|
| `Info.Path` | The member of the archive. The only key `ipsw_parser` reads: `BuildIdentity.get_component_path()`. Four components of this identity have none (`ftap`, `ftsp`, `rfta`, `rfts`) |
| `Digest` | The digest of the component. An image also has `Info.HashMethod` (`sha2-384`) |
| `Info.Personalize` | Whether the component is signed for the device at restore (`True` for the kernelcache, `False` for the OS image) |
| `Info.RestoreRequestRules` | How the signing request is filled in, depending on the state of the device |
| `Trusted` | `True` on 125 of the 172 components, absent from the others |

The digests and the rules are for the software which restores a device, and asks Apple to sign what it
installs. `ipsw_parser` does not check a digest nor makes such a request. What it has of that is the
`tss` argument of `BuildIdentity.get_component()`: a signing response which names another path for a component
(`TSSResponse.get_path_by_entry()`) takes precedence over the manifest. It is there for the restore code of
[pymobiledevice3](https://github.com/doronz88/pymobiledevice3), which gives its own signing response (anything
having `get_path_by_entry()`: the `SupportsPathByEntry` protocol).

## Components

The erase identity has 172 components. Those which matter to an extraction:

| Component | Path | |
|---|---|---|
| `OS` | `141-81758-096.dmg.aea` | The OS image: the system volume |
| `Cryptex1,SystemOS` | `141-80832-104.dmg.aea` | The system cryptex, which has the dyld shared cache |
| `Cryptex1,AppOS` | `141-82350-106.dmg` | The app cryptex |
| `KernelCache` | `kernelcache.release.v6x-pandia` | The [kernelcache](kernelcache.md) |

`BuildIdentity.extract()` reads these four and no other. See [Disk images](images.md).

Some of the others, for orientation:

| Component | Path |
|---|---|
| `RestoreRamDisk` | `141-82452-106.dmg`: the OS which performs the restore |
| `Ap,ExclaveOS` | `141-80868-106.dmg.aea` |
| `StaticTrustCache`, `SystemVolume`, `Ap,SystemVolumeCanonicalMetadata` | The [companions](firmware.md#companions-of-the-images) of the OS image |
| `Cryptex1,SystemTrustCache`, `Cryptex1,SystemVolume` | Those of the system cryptex |
| `LLB`, `iBoot`, `iBSS`, `iBEC`, `DeviceTree` | The boot chain, under `Firmware/all_flash/` and `Firmware/dfu/` |
| `SEP`, `RestoreSEP` | `Firmware/all_flash/sep-firmware.v68.RELEASE.im4p` |
| `AppleLogo`, `RecoveryMode`, `Liquid` | Pictures shown by the boot loader |
| `Ap,TrustedExecutionMonitor`, `Ap,SecurePageTableMonitor` | `Firmware/txm.iphoneos.release.im4p`, `Firmware/sptm.t8160.release.im4p` |
| `SE,UpdatePayload`, `eUICC,Main`, `Rap,RTKitOS`, `ANE`, `AOP`, `AVE`, ... | The firmware of the other processors: see [Firmware](firmware.md) |

## Choosing a build identity

`BuildManifest.get_build_identity()` returns the first identity which matches:

```python
from ipsw_parser.ipsw import IPSW

manifest = IPSW.create_from_path("iPhone19,4_27.3_24C65_Restore.ipsw").build_manifest

identity = manifest.get_build_identity("v68ap", restore_behavior="Erase")
print(identity.variant)  # Customer Erase Install (IPSW)
print(identity.get_component_path("OS"))  # 141-81758-096.dmg.aea
print(identity.has_component("Cryptex1,SystemOS"))  # True

recovery = manifest.get_build_identity("v68ap", variant="Recovery")
print(recovery.get_component_path("OS"))  # 141-80903-106.dmg.aea

manifest.get_build_identity("n61ap")  # raises NoSuchBuildIdentityError
```

- `device_class` is compared to `Info.DeviceClass`, in lower case;
- `restore_behavior`, if given, is compared to `Info.RestoreBehavior`;
- `variant`, if given, has to be *part of* `Info.Variant`: `"Recovery"` matches `Recovery Customer Install`.

The commands of `ipsw-parser` do not choose: they take the first identity of the manifest
(`build_identities[0]`), which is the erase identity of the first board. That is the right one for looking at
the content of an OS: the images are those of every board. What differs between boards is the kernelcache, and
`extract` extracts each of them (`kernel_identities()` returns one identity for each distinct `KernelCache`
path).

## A component

`BuildIdentity.get_component(name)` returns a `Component`, which resolves the path and reads the member:

```python
kernel = identity.get_component("KernelCache")
print(kernel.path)  # kernelcache.release.v6x-pandia
print(len(kernel.data))  # 24094149: the member as it is in the archive (an IM4P)
```

`data` and `path` may also be given to `get_component()`, for a component which does not come from the
archive.

## In the code

- `ipsw_parser/build_manifest.py`: `BuildManifest`, `BuildManifest.get_build_identity()`
- `ipsw_parser/build_identity.py`: `BuildIdentity` (a `UserDict` over the identity), `kernel_identities()`
- `ipsw_parser/component.py`: `Component`, `TSSResponse`
- `ipsw_parser/exceptions.py`: `NoSuchBuildIdentityError`

See also the [Python API](../guides/python-api.md).
