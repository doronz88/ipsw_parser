# dyld shared cache

The system libraries of the OS are not files on the device. They are linked together into the *dyld shared
cache*, a few large files which the dynamic linker maps into every process. This page covers where the cache
is in an [IPSW](ipsw.md), the files it is made of, how `ipsw_parser` splits it back into libraries, and the
Xcode DeviceSupport directory it can build out of one.

The figures are those of `iPhone19,4_27.3_24C65_Restore.ipsw` (iOS 27.3).

## Where it is

The cache is in a directory named `System/Library/Caches/com.apple.dyld`, of one of two
[images](images.md):

| Directory, in an extraction | Image |
|---|---|
| `private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld` | The system cryptex (`Cryptex1,SystemOS`) |
| `System/Library/Caches/com.apple.dyld` | The OS image, in an archive older than the cryptexes |

In this archive it is in the system cryptex, and the OS image has no such directory.

`ipsw_parser` also looks at `System/Cryptexes/OS/System/Library/Caches/com.apple.dyld`, the same directory
through the symbolic link of the system volume: a tree which was copied from a device may have it there. A
cache which is reached through two of these paths is split once.

## Its files

The directory has 84 files, 7.5 GB in all:

| File | Count | |
|---|---|---|
| `dyld_shared_cache_arm64e_x1` | 1 | The main file, 803 KB |
| `dyld_shared_cache_arm64e_x1.01` to `.78` | 74 | Subcaches, alternately about 131 MB and a few hundred KB |
| `dyld_shared_cache_arm64e_x1.25.dylddata`, `.54.dylddata`, `.79.dylddata` | 3 | 187 MB to 233 MB each |
| `dyld_shared_cache_arm64e_x1.26.dyldreadonly`, `.55.dyldreadonly`, `.80.dyldreadonly` | 3 | 214 MB, 3.7 MB, 64 KB |
| `dyld_shared_cache_arm64e_x1.81.dyldlinkedit` | 1 | 703 MB |
| `dyld_shared_cache_arm64e_x1.symbols` | 1 | 1.2 GB |
| `dyld_shared_cache_arm64e_x1.atlas` | 1 | 3.1 MB |

- **The main file** is the one without an extension. Every other file is named after it. Its name goes
  beyond the architecture: it is `dyld_shared_cache_arm64e_x1` here, where older releases have
  `dyld_shared_cache_arm64e`. `find_dsc()` therefore takes any `dyld_shared_cache_*` file without a dot in
  its name for a main file.
- **The subcaches** are numbered from `.01` to `.81`. Those having data, read-only data and link-edit data
  carry the kind after their number.
- All of these but `.atlas` start with the same 16 bytes, `dyld_v1arm64ex1` and a zero: each is a cache file
  with a header of its own. `.atlas` is another format (it starts with `AA01`).

A cache is given to a tool by its main file, which finds the others next to it.

## Splitting

Splitting a cache writes each library it has as a Mach-O file at its path: 4827 files here, such as
`System/Library/Frameworks/Foundation.framework/Foundation` and `usr/lib/dyld`.

```console
$ file extracted/System/Library/Frameworks/Foundation.framework/Foundation
Mach-O 64-bit dynamically linked shared library arm64e.x1
```

`ipsw_parser` does not do this itself. Xcode ships an extractor, `dsc_extractor.bundle`, and `split_dsc()`
calls it:

1. `xcode-select -p` gives the developer directory. The bundle is
   `Platforms/iPhoneOS.platform/usr/lib/dsc_extractor.bundle` in it.
2. The bundle is loaded with `ctypes`, and its one function is called:

    ```c
    int dyld_shared_cache_extract_dylibs_progress(const char *shared_cache_file_path,
                                                  const char *extraction_root_path,
                                                  void (^progress)(unsigned current, unsigned total));
    ```

    The last argument is a block, which Python has no syntax for. `call_extractor()` builds one by hand: a
    structure of the class of global blocks (`_NSConcreteGlobalBlock`), the `BLOCK_IS_GLOBAL` flag, a pointer
    to a `ctypes` callback, and a descriptor giving its size.
3. The call is made in a child process (`python -c ...`), not in the process which extracts. The extractor
   reports its errors on its standard error, which is how they are caught, and a crash of it does not take
   the extraction down.

Splitting this cache takes about 14 seconds. It needs Xcode: without it, `split_dsc()` raises
`FileNotFoundError` saying so.

```python
from pathlib import Path

from ipsw_parser.dsc import find_dsc, split_dsc

root = Path("extracted")
print(find_dsc(root / "private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld"))
split = split_dsc(root)  # every cache under root, into root; returns the main files which were split
```

### In an extraction

`extract` splits the cache of an image as soon as that image is copied, while the other images are still being
extracted. It does not split into the output right away, but into `.shared-cache` under it: some libraries
are at paths which go through symbolic links of the OS image (those of WebKit lead to the cryptex), and these
links have to be there first. When every image is copied, the tree is moved into the output, through its
links. `.shared-cache` is on the volume of the output so that this is a rename, not a copy.

The files of the cache itself stay where they were, next to the libraries they were split into.

### A cache which does not match its signature

The extractor checks a cache before splitting it. Each cache file ends with a code signature having the hash
of each of its pages, and a page whose hash is not the one of the signature is refused:

```text
code signature for page 64 is incorrect
```

This is what happens to a cache which was patched. The pages are all the extractor checks: it does not verify
who signed. So `split_dsc()` falls back, when the extractor fails:

1. the files of the cache are cloned into a temporary directory next to them (`cp -c`: on APFS a clone takes
   no space until it is written to);
2. in each clone, the hash of every page which does not match is rewritten (`_resign()`);
3. the clone is split.

The cache itself is never modified. If no hash had to be rewritten, the failure was something else, and the
error of the extractor is raised as it was.

`_resign()` reads what it needs of a cache file: the offset of the code signature (`codeSignatureOffset`, at
`0x28` of the header), the blobs of the signature, and of each code directory its hash type and size, its page
size and its number of pages. SHA-1, SHA-256 and SHA-384 are handled.

This was checked on this cache: with one byte changed at `0x100000` of the `.01` file, the extractor refuses
it (page 64), the fallback splits it into the same 4827 files, and the only file which differs from a split
of the untouched cache is `usr/lib/dyld`.

## Xcode DeviceSupport

Xcode keeps the libraries of each OS it debugged under
`~/Library/Developer/Xcode/iOS DeviceSupport/<product type> <version> (<build>)`, where it finds their
symbols. It normally fills this directory from a connected device. `ipsw-parser device-support IPSW` fills it
from an archive, for a device which is not at hand:

```console
$ ipsw-parser device-support iPhone19,4_27.3_24C65_Restore.ipsw
```

It writes `~/Library/Developer/Xcode/iOS DeviceSupport/iPhone19,4 27.3 (24C65)`:

1. The `System` directory of the system cryptex is copied to
   `Symbols/private/preboot/Cryptexes/OS/System` (`BuildIdentity.extract_dsc()`). Nothing else of the archive
   is extracted.
2. The cache is split into `Symbols/`.
3. The files of the cache are deleted from the cryptex directory: only the libraries are of use.
4. The files which mark the directory as complete are written: `Info.plist` (`DSC Extractor Version`,
   `DateCollected`, `Version`), `.finalized`, `.processed_dyld_shared_cache_arm64e` and `.processing_lock`.

The product type is the first of the archive. If no cache is found, nothing is marked as complete and
`FileNotFoundError` is raised.

## In the code

- `ipsw_parser/dsc.py`: `DSC_DIRECTORIES`, `find_dsc()`, `split_dsc()`, `call_extractor()`,
  `_extract_images()`, `_resign()`, `_extract_resigned_images()`, `get_device_support_path()`,
  `create_device_support_layout()`
- `ipsw_parser/build_identity.py`: `BuildIdentity.extract()` (when a cache is split, and `_move_tree()`),
  `BuildIdentity.extract_dsc()`
- `ipsw_parser/ipsw.py`: `IPSW.create_device_support()`

See also [Extracting an IPSW](../guides/extract.md).
