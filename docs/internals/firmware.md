# Firmware

Everything in an [IPSW](ipsw.md) which is neither an image, a kernelcache nor a property list is under
`Firmware/`: the boot chain, the firmware of the other processors of the device, and the files which vouch for
the images. This page lists what is there, and says what `ipsw_parser` does with it, which is little: it copies
the directory.

The listing is the one of `iPhone19,4_27.3_24C65_Restore.ipsw` (iOS 27.3): 143 files, 471 MB. What the
directories are named after, and which chips they are for, changes from a device to another.

## What ipsw_parser does with it

`ipsw-parser extract` copies every member whose path starts with `Firmware` into the output, as it is:
`OUTPUT/Firmware/` is the directory of the archive. This is done by the command itself, after the images are
extracted, not by `BuildIdentity.extract()`.

Nothing under `Firmware/` is parsed, decrypted or decompressed. The [build manifest](build-manifest.md) is
what gives each file a meaning: a component whose `Info.Path` is the file. 105 of the 143 files are named by a
component of this archive. The 38 others are property lists which sit next to a file which is (`vinyl_20.plist` next to `vinyl_20.vnlfw`,
the others named after the file with `.plist` added).

## Formats

Most files are *IM4P* files, the container the [kernelcache](kernelcache.md#im4p) is in: a four letter type,
a description, and a payload which may be compressed. The type says what the file is, whatever its name:

```python
import pyimg4

im4p = pyimg4.IM4P(ipsw.read("Firmware/all_flash/iBoot.v68.RELEASE.im4p"))
print(im4p.fourcc, im4p.description, im4p.payload.compression.name)
# ibot mBoot-20457.62.1 LZFSE
```

The others:

| Files | Format |
|---|---|
| `*/ftab.bin` | A table of several firmware files (the bytes `rkosftab` at offset `0x20`) |
| `*.plist` | A property list |
| `SE/*.sefw`, `Volchok/*/DigestMap.der` | Payloads for a chip which has its own format |
| `vinyl_20.vnlfw` | A zip archive |

A payload being inside an IM4P does not make it readable: `pyimg4` tells the type and decompresses, and what
the payload is (a boot loader, a device tree, a picture) is another matter, which this package does not go
into.

## Companions of the images

At the root of `Firmware/`, each [image](images.md) has files named after it:

| File | Size | IM4P type | Component |
|---|---|---|---|
| `141-81758-096.dmg.aea.trustcache` | 94 KB | `trst` | `StaticTrustCache` |
| `141-81758-096.dmg.aea.root_hash` | 229 B | `isys` | `SystemVolume` |
| `141-81758-096.dmg.aea.mtree` | 43 MB | `msys` | `Ap,SystemVolumeCanonicalMetadata` |
| `141-80832-104.dmg.aea.trustcache` | 3 KB | `trcs` | `Cryptex1,SystemTrustCache` |
| `141-80832-104.dmg.aea.root_hash` | 229 B | `cssy` | `Cryptex1,SystemVolume` |
| `141-82350-106.dmg.trustcache` | 863 B | `trca` | `Cryptex1,AppTrustCache` |
| `141-82350-106.dmg.root_hash` | 229 B | `casy` | `Cryptex1,AppVolume` |
| `141-80868-106.dmg.aea.trustcache` | 2 KB | `extc` | `Ap,ExclaveOSTrustCache` |
| `141-80868-106.dmg.aea.root_hash` | 229 B | `exvl` | `Ap,ExclaveOSVolume` |
| `141-80868-106.dmg.aea.integrity_catalog` | 1.4 MB | `exic` | `Ap,ExclaveOSIntegrityCatalog` |
| `141-82452-106.dmg.trustcache`, `141-82426-106.dmg.trustcache` | 8 KB | `rtsc` | `RestoreTrustCache` |

The recovery OS image (`141-80903-106.dmg.aea`) has a `.trustcache`, a `.root_hash` and a `.mtree` as well,
with the types of the OS image.

Going by their names: a trust cache is what lets the code of an image run, a root hash seals the content of a
volume, and the `mtree` file describes each file of the system volume. `ipsw_parser` reads none of them, and
this is as far as this page goes.

## The boot chain

| Directory | Files | Components |
|---|---|---|
| `all_flash/` | `LLB.v68.RELEASE.im4p` (`illb`), `iBoot.v68.RELEASE.im4p` (`ibot`), `iBootData.v68.RELEASE.im4p` (`ibdt`) | `LLB`, `iBoot`, `iBootData` |
| `all_flash/` | `DeviceTree.v68ap.im4p` (`dtre`) | `DeviceTree`, `RestoreDeviceTree` |
| `all_flash/` | `sep-firmware.v68.RELEASE.im4p` (`sepi`), `sep-patches.v68.im4p` (`stg1`), each with a `.plist` | `SEP` and `RestoreSEP`, `SepStage1` |
| `all_flash/` | `applelogo@2d~iphone.im4p` (`logo`), `recoverymode@2d~iphone.im4p` (`recm`), `liquiddetect@2d~iphone.im4p` (`liqd`) | `AppleLogo`, `RecoveryMode`, `Liquid` |
| `dfu/` | `iBSS.v68.RELEASE.im4p` (`ibss`), `iBEC.v68.RELEASE.im4p` (`ibec`) | `iBSS`, `iBEC` |
| (root) | `sptm.t8160.release.im4p` (`sptm`), `txm.iphoneos.release.im4p` (`trxm`) | `Ap,SecurePageTableMonitor`, `Ap,TrustedExecutionMonitor` |
| `image4/` | `exclavecore_bundle.v68.RELEASE.im4p`, `...restore.im4p` (`excl`) | `Ap,cL4`, `Ap,RestorecL4` |

The names carry the board (`v68`, `v68ap`) or the chip (`t8160`). An archive of several devices has a file for
each: `iBoot.v63.RELEASE.im4p`, `iBoot.v64.RELEASE.im4p`, `iBoot.v64s.RELEASE.im4p`. The boot loaders and the
device tree are compressed (LZFSE); the pictures and the SEP firmware are not.

A research variant has its own boot loaders, `LLB.v63.RESEARCH_RELEASE.im4p` and so on, and its own
`txm.iphoneos.research.im4p`.

## The other processors

| Directory | Files | Components |
|---|---|---|
| `AOP/`, `AOP2/` | `aopfw-v68aop.RELEASE.im4p`, `aop2fw-v68aop2.RELEASE.im4p` | `AOP`, `AOP2` |
| `ane/` | `h19_ane0_fw_perses_v6x_release.im4p`, `h19_ane1_...` | `ANE`, `Ap,ANE1`, `Ap,RestoreANE1` |
| `agx/` | `armfw_g19p.im4p`, `armfw1_g19p.im4p` | `GFX`, `Ap,GFX1Firmware` |
| `ave/`, `avd/` | `AppleAVE2FW_H19*.im4p` (10), `AppleAVDFW_H19P.im4p` | `AVE`, `Ap,AppleVideoEncoder0` to `8`, `Ap,AVD` |
| `dcp/` | `t8160dcp.im4p`, `t8160dcp_restore.im4p` | `DCP`, `RestoreDCP` |
| `isp_bni/` | `adc-boreas-v68.im4p` | `ISP` |
| `pmp/`, `pmc/`, `msr/` | `t8160pmp.im4p`, `t8160pmcfw.im4p`, `t8160.msrf.im4p`, `t8160.rmsr.im4p` | `PMP`, `Ap,ApplePMCFirmware`, `Ap,MSRFirmware`, `Ap,RestoreMSRFirmware` |
| `M3/` | `bin/securem3fw-v68.im4p` | `Ap,SecureM3Firmware`, `Ap,RestoreSecureM3Firmware` |
| `AppleLPM/` | `AppleLPM.v68.release.im4p` | `Ap,LowPowerMode` |
| `WirelessPower/` | `WirelessPower.v68.im4p` | `WCHFirmwareUpdater` |
| `embeddedaudioresources/` | `image4/v68-boot-chime.im4p` | `Ap,AudioBootChime` |
| (root) | `ansf.t8160.release.im4p`, `rans.t8160.release.im4p` | `ANS`, `RestoreANS` (their description is `AppleStorageFirmware`) |
| (root) | `V68_Multitouch.im4p`, `V68_MtpFirmware.im4p`, `V68_HapticAssets.im4p`, `V68_LeapHapticsFirmware.im4p`, `V68_MandoFirmware.im4p`, `SmartIOFirmware_ASCv8.im4p` | `Multitouch`, `MtpFirmware`, `Ap,HapticAssets`, `LeapHaptics`, `Ap,MandoFW`, `SIO` |
| `c4020iphone/` | `Release/patched/ftab.bin`, 211 MB | The `Cellular1,*` components: the baseband |
| `t2026phoneG2/` | `Release/ftab.bin`, 30 MB | The `Wireless1,*` components |
| `Rose/` | `r2p1/ftab.bin` | The `Rap,*` components |
| `SE/` | `Stockholm91.RELEASE.sefw` and its `.plist` | `SE,UpdatePayload` |
| `Volchok/` | `BAT8193/DigestMap.der`, `BAT8193/FirmwareMap.plist`, each with a `.plist` | `BMU,*`, `BMU2,*` |
| `Glenbrook/`, `Lakeville/` | 16 `YonkersIR2,SysTopPatch*` (and `YonkersIR1,*`) files, each with a `.plist` | The components of the same names |
| (root) | `vinyl_20.vnlfw` (and `vinyl_20.plist`) | `eUICC,Main`, `eUICC,Gold` |

An `ftab.bin` is one file for several components: the manifest gives the same path to each of them, and the
table inside tells them apart.

## What an older archive has

`IPSW` has three methods for things this archive does not have. The restore code of
[pymobiledevice3](https://github.com/doronz88/pymobiledevice3) calls `get_firmware()` and `bootability` with the
archives which do:

| Method | Reads | |
|---|---|---|
| `IPSW.get_firmware(path)` | `<path>/manifest`, a list of file names | Maps each name to a component by its prefix (`LLB`, `iBoot`, `DeviceTree`, `applelogo`, `sep-firmware`...), as `idevicerestore` does. `Firmware/all_flash` of this archive has no `manifest`, and the method raises `KeyError` |
| `IPSW.get_global_manifest(macos_variant, device_class)` | `Firmware/Manifests/restore/<variant>/apticket.<class>.im4m` | The restore manifest of a macOS archive |
| `IPSW.bootability` | `BootabilityBundle/Restore/Bootability/*` | The bootability bundle of a macOS archive, as a cpio archive |

None of the three iOS 27 archives these pages were written from has a `manifest`, a `Firmware/Manifests` or a
`BootabilityBundle`. These methods are documented from the code, not from data.

## In the code

- `ipsw_parser/__main__.py`: the `extract` command, which copies `Firmware/` (`Archive.extractall()`)
- `ipsw_parser/firmware.py`: `Firmware`, `Firmware.get_component_name()`
- `ipsw_parser/ipsw.py`: `IPSW.get_firmware()`, `IPSW.get_global_manifest()`, `IPSW.bootability`
- `ipsw_parser/component.py`: `Component`, which reads the file of a component whatever it is

See also [BuildManifest.plist](build-manifest.md#components).
