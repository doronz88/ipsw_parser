# Installation

```shell
python3 -m pip install ipsw-parser
```

Python 3.9 or later. From a checkout:

```shell
git clone https://github.com/doronz88/ipsw_parser
cd ipsw_parser
python3 -m pip install -e .
```

## What each feature requires

| Feature | Requires |
| --- | --- |
| `info`, `extract-kernel`, `extract-sandbox-profiles`, the `sb` commands, the Python API of the manifest | nothing else |
| `extract` | macOS: the disk images are mounted with `hdiutil`, and the encrypted ones are decrypted with `aea` |
| Splitting the dyld shared cache (part of `extract`, and `device-support`) | macOS and Xcode: the split is done by Xcode's `dsc_extractor.bundle` |
| The sandbox profiles of a kernelcache | iOS 16.0 to 27.3: see [Maintaining the sandbox tables](guides/maintaining-tables.md) |

The tests of the commands which need nothing else run on Linux, macOS and Windows.

## Optional: ipsw

[blacktop/ipsw](https://github.com/blacktop/ipsw) is not needed. If it is on the `PATH`, it is used for one
thing: the sandbox profiles which cannot be decompiled here (a kernelcache of a release which is not supported,
or a single profile which fails) are then decoded by `ipsw sb dec`. Without it, the extraction goes on without
those profiles and logs the error.

## Shell completion

```shell
ipsw-parser --install-completion
```
