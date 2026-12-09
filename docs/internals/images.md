# Disk images

The file system of a device is in the disk images of the [IPSW](ipsw.md): one for the system volume, and one
for each cryptex. This page covers which image is which, how the encrypted ones are decrypted, what is inside
them, and how `extract` turns them into a directory.

The examples are those of `iPhone19,4_27.3_24C65_Restore.ipsw` (iOS 27.3).

## Which image is which

The images are members of the root of the archive, named after a part number. The
[build manifest](build-manifest.md) tells what each one is:

| Component | Member | Size | Extracted to |
|---|---|---|---|
| `OS` | `141-81758-096.dmg.aea` | 10.1 GB | the root of the extraction |
| `Cryptex1,SystemOS` | `141-80832-104.dmg.aea` | 2.5 GB | `private/preboot/Cryptexes/OS` |
| `Cryptex1,AppOS` | `141-82350-106.dmg` | 18 MB | `private/preboot/Cryptexes/App` |
| `Ap,ExclaveOS` | `141-80868-106.dmg.aea` | 889 MB | not extracted |
| `OS` of the recovery identity | `141-80903-106.dmg.aea` | 264 MB | not extracted |
| `RestoreRamDisk` | `141-82452-106.dmg`, `141-82426-106.dmg` | 245 MB, 250 MB | not extracted |

The restore ramdisks are not plain images: each is an IM4P (type `rdsk`) wrapping the image, like the
[kernelcache](kernelcache.md#im4p).

### The system volume and the cryptexes

The OS image is the system volume: `/System`, `/usr`, `/bin`, `/private`, `/Applications`... It is not the
whole OS. Part of it ships in *cryptexes*, images of their own with their own trust cache and root hash
([companions](firmware.md#companions-of-the-images)), which the device mounts beside the system volume:

- the **system cryptex** (`Cryptex1,SystemOS`) has the dyld shared cache, hence most of the code of the OS:
  see [dyld shared cache](dyld-shared-cache.md). In this archive it has two directories, `System` and `usr`;
- the **app cryptex** (`Cryptex1,AppOS`) has the same two directories, and is small.

The system volume refers to them through symbolic links, which the OS image has, and which tell where they
are found on a device:

```console
$ ls -l extracted/System/Cryptexes
App -> ../../private/preboot/Cryptexes/App
ExclaveOS -> ../../private/preboot/Cryptexes/ExclaveOS
OS -> ../../private/preboot/Cryptexes/OS
Supplemental -> ../../private/preboot/Cryptexes/Supplemental
```

`extract` puts each cryptex where these links lead, so that a path such as
`/System/Cryptexes/OS/System/Library/Caches/com.apple.dyld` resolves in the extraction as it does on a device.
The `ExclaveOS` and `Supplemental` links lead nowhere in an extraction: the first image is not extracted, and
the archive has no image for the second.

An archive older than the cryptexes has neither component, and `extract` extracts its OS image alone
(`BuildIdentity.has_component()` is asked for each cryptex).

## Apple Encrypted Archive

An image whose name ends with `.aea` is an *Apple Encrypted Archive*. `Info.ContentEncoding` of the build
identity is then `aea`. Here the OS image, the system cryptex, the exclave OS and the recovery OS are
encrypted; the app cryptex and the ramdisks are not.

`ipsw_parser` does not go by the name: an image is an encrypted archive when it starts with `AEA1`.

### The header

```text
offset  size
0       4     magic: "AEA1"
4       3     profile
7       1     scrypt strength
8       4     size of the authentication data (little endian)
12      n     authentication data
...           the encrypted segments
```

The four images of this archive have profile 1 and an scrypt strength of 0. `aea` names that profile
`hkdf_sha256_aesctr_hmac__symmetric__none`: the content is encrypted with a symmetric key, and is not signed.

The authentication data is not encrypted. It is a list of entries, each a little endian length (its own four
bytes included) followed by `key\0value`:

| Key | Size | Value |
|---|---|---|
| `com.apple.wkms.url` | 25 B | `https://wkms.sd.apple.com` |
| `com.apple.wkms.auth-data` | 804 B | base64 |
| `saksKey` | 877 B | JSON: `{"metadata":{"applicationId":"wkms","environment":"prod","auth-data":...` |
| `com.apple.wkms.fcs-response` | 187 B | JSON: `{"enc-request": ..., "wrapped-key": ...}`, both base64 |
| `com.apple.wkms.fcs-key-url` | 83 B | `https://wkms-public.apple.com/fcs-keys/s2VZV3To47tWKrWELbL18w5Pfz2AiDr9z1LxfgLT5zA=` |

(The sizes are those of the OS image. The four images name the same key URL.)

Reading it takes a few lines:

```python
import struct

with open("141-80903-106.dmg.aea", "rb") as f:
    magic, _, size = struct.unpack("<4sII", f.read(12))
    auth_data = f.read(size)

offset = 0
while offset < len(auth_data):
    (length,) = struct.unpack_from("<I", auth_data, offset)
    key, _, value = auth_data[offset + 4 : offset + length].partition(b"\0")
    print(key.decode(), len(value))
    offset += length
```

### The key

The symmetric key of the archive is in its own header, wrapped. Two of the entries are what unwraps it:

- `com.apple.wkms.fcs-key-url` is the URL of a private key, which Apple publishes: an elliptic curve key
  (P-256) in PEM form;
- `com.apple.wkms.fcs-response` is the symmetric key sealed for that private key with
  [HPKE](https://www.rfc-editor.org/rfc/rfc9180): `enc-request` is the encapsulated key, `wrapped-key` the
  ciphertext.

`aea_key()` fetches the private key and opens the seal, with DHKEM(P-256, HKDF-SHA256) as the KEM,
HKDF-SHA256 as the KDF and AES-256-GCM as the cipher. The result is the 32 bytes of the symmetric key, which
it returns in base64.

```python
from pathlib import Path

from ipsw_parser.build_identity import aea_key

key = aea_key(Path("141-80903-106.dmg.aea"))  # fetches the private key from Apple
```

### The PEM database

Fetching the private key needs the network, and a key which Apple still serves. `--pem-db` (or the
`IPSW_PARSER_PEM_DB` environment variable) gives a JSON file of private keys to look in first. It is an object
whose keys are the last part of a key URL and whose values are the PEM, base64 encoded:

```json
{
  "s2VZV3To47tWKrWELbL18w5Pfz2AiDr9z1LxfgLT5zA=": "LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1JR0hB..."
}
```

It may be a path or a URL. The name is matched without regard to case, and a key which is not in the database
is fetched from its URL. This is the format of the `--pem-db` of
[blacktop/ipsw](https://github.com/blacktop/ipsw).

### Decrypting

The archive is decrypted by `aea`, which ships with macOS, given the key:

```console
$ aea decrypt -i 141-80903-106.dmg.aea -o 141-80903-106.dmg -key-value base64:<key>
```

`ipsw_parser` unwraps the key itself and leaves the rest to `aea`: the tool is there on every Mac which can
mount the image afterwards, it is fast (the 264 MB image takes a fraction of a second, using 31 MB of memory),
and the encrypted segments are a format of their own which nothing here needs to know.

`aea` reports a full disk as `Authentication failed`. `ipsw_parser` checks that the temporary directory has
room for the image before decrypting it, and reports a write error of `aea` as a lack of space
(`OSError`, `ENOSPC`).

## What is inside

A decrypted image is a disk image which `hdiutil` attaches. `Restore.plist` says of the OS images that their
file system is APFS:

```python
'SystemRestoreImageFileSystems': {'141-80903-106.dmg.aea': 'APFS', '141-81758-096.dmg.aea': 'APFS'}
```

`ipsw_parser` does not read the file system itself. It has macOS mount the image, and copies the files. That
is why an extraction needs macOS.

## How extract copies an image

For each of the three images, `BuildIdentity.extract()`:

1. copies the member out of the archive into a temporary directory (`extract_as()`);
2. if it is encrypted, unwraps its key and decrypts it (`aea_key()`, then `aea decrypt`);
3. mounts it on a directory of the temporary directory: `hdiutil attach -mountpoint <dir> <image>`;
4. copies the tree into its place in the output, keeping the symbolic links as links;
5. detaches it: `hdiutil detach -force <dir>`.

The three images are extracted at the same time, each on a thread of its own, along with the kernelcaches.

Some entries cannot be copied, and are not an error: the copy goes on, and a warning lists them at the end
(the first 20 of them). On the OS image of this archive it is a single entry. When an extraction is made over a
previous one, the links and the read-only files of the previous one are reported this way as well.

The progress which `ipsw-parser extract` shows for an image counts the bytes copied against the used space of
the mounted volume.

Once an image is copied, its [dyld shared cache](dyld-shared-cache.md) is split, if it has one.

## In the code

All in `ipsw_parser/build_identity.py`:

- `aea_key()`: the header of an encrypted archive, the PEM database, the HPKE seal
- `_extract_dmg()`: decrypting, mounting, copying, detaching
- `_copy_tree()`: the copy, and the report of what was not copied
- `extract_as()`: a member of the archive into a file
- `BuildIdentity.extract()`: the three images and where each goes; `BuildIdentity.extract_dsc()`: the system
  cryptex alone

See also [Extracting an IPSW](../guides/extract.md).
