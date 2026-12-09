# Compiled profile format

The binary format of the sandbox profiles which are compiled into a kernelcache, as `ipsw_parser.sandbox` reads
it: how the blobs are found, their header and tables, the decision nodes, and the two string-matching programs.
The format is private to Apple and has no specification: everything here was worked out from the bytes, and
holds for the releases which were checked (iOS 16.0 to 27.3).

The hexdumps are from the builtin collection of `kernelcache.release.v6x-pandia`, iOS 27.3 (24C65). All
integers are little-endian.

## Finding the blobs

The sandbox kernel extension holds three blobs (see the [overview](sandbox-overview.md#where-the-profiles-are))
in its `__TEXT,__const` section. Nothing names them, so they are found through the code which loads them: each
one is handed to an initializer, and the kext panics with a message of its own when that fails.

| Panic message | Blob |
|---|---|
| `failed to initialize builtin collection` (`failed to initialize collection` on iOS 13 and 14) | Builtin collection |
| `failed to initialize autobox collection` (`... protobox collection` before iOS 18) | Protobox collection |
| `failed to initialize platform sandbox` | Platform profile |

`find_sandbox_data()` does this:

1. It finds the sandbox kext. How depends on the layout of the kernelcache (a fileset, kexts merged into the
   kernel, or prelinked kexts): see [the kernelcache](kernelcache.md).
2. It finds the instruction which refers to each panic message (an `adrp` and its `add`), and the conditional
   branch which leads to that panic: this is the check of what was just loaded.
3. It follows the registers through the instructions before that check, at most 96 of them, decoding only what
   builds an address or a constant (`adrp`, `add`, `movz`, `movk`, `mov`). The blob is the last (address, size)
   pair, the address being in `__TEXT,__const`, which is either in two consecutive registers of a call, or
   stored as a pair.
4. The operation names are an array of pointers to strings in `__DATA_CONST,__const`, the first of which is
   `default`. The longest such array is taken, up to the first pointer which does not lead to a name made of
   `[a-z0-9*-]`.

On the 15 fileset kernelcaches which were compared (iOS 16.6 to 27.3), the blobs are byte-identical to those of
`ipsw sb dump`, and the names equal to `ipsw sb opts`.

## What is not in the blob

A compiled profile refers to its filters, to their named values and to its modifiers by **number**, and the
numbers are those of the `libsandbox` which compiled it. They change between releases: the message filter
modifier is number 19 before iOS 18 and 21 since, for instance. The header does not change with them, and
nothing in a blob tells which release compiled it.

`ipsw_parser/sandbox/tables.py` has the tables of each supported release. A release is recognised by the
**names of the operations of the kernel**: the SHA-1 of the names, one per line, is the key of its tables.

```python
>>> hashlib.sha1("\n".join(data.operations).encode()).hexdigest()
'fdd6c178d62d5427fe4fd84e35af5bb401fb164a'      # the 210 operations of iOS 27.0 to 27.3
```

A kernel whose operations are those of no release is refused (`SandboxFormatError`). There are 10 lists of
operations from iOS 16.0 to 27.3; see [maintaining the tables](../guides/maintaining-tables.md).

A release has:

| Table | Content | In the 27.x release |
|---|---|---|
| `layout` | Which of the three headers below the profiles have | 0 |
| `filters` | By filter number: its name, the type of its argument, the names of its values | 113 entries |
| `modifiers` | By modifier number: its name, the decisions it applies to, its kind, its flag bits, the names of its values | 22 entries |
| `network` | The protocols of the network filters | |
| `fallbacks` | What an operation without a rule falls back to: another operation, or allowed, or denied | 209 entries |
| `preludes` | The operations each version of the language allows before the rules | 39, 17 and 14 operations |

## The header

A blob starts with a header, whose first word tells a collection (`0x8000`) from a single profile (the flags of
that profile). There are three layouts:

| Layout | Releases | Size | Fields |
|---|---|---|---|
| 0 | iOS 18.0 to 27.3 | 16 | flags `u16`, nodes `u16`, operations `u8`, variables `u8`, state flags `u8`, profile flags `u8`, tested profile flags `u8`, one byte, profiles `u16`, regexes `u16`, message filters `u16` |
| 1 | iOS 16.4 to 17.7 | 14 | flags `u16`, nodes `u16`, operations `u8`, variables `u8`, state flags `u8`, one byte, profiles `u16`, regexes `u16`, message filters `u16` |
| 2 | iOS 16.0 to 16.3.1 | 16 | flags `u16`, nodes `u16`, operations `u8`, variables `u8`, state flags `u16`, profiles `u16`, regexes `u16`, entitlements `u16`, message filters `u16` |

```text
00000000  00 80  64 a0  cc  18  0a  1d  21  00  28 01  fb 00  0a 00
          │      │      │   │   │   │   │       │      │      └ 10 message filters
          │      │      │   │   │   │   │       │      └ 251 regexes
          │      │      │   │   │   │   │       └ 296 profiles
          │      │      │   │   │   │   └ 33 profile flags which are tested
          │      │      │   │   │   └ 29 profile flags which may be enabled
          │      │      │   │   └ 10 state flags
          │      │      │   └ 24 variables
          │      │      └ 204 operations
          │      └ 41060 nodes
          └ 0x8000: a collection
```

The profiles have 204 operations, although the kernel names 210: the last six names are those of the message
filters, which have no entry of their own in a profile.

## The tables

The header is followed by tables of `u16`, each entry being the offset of a piece of data (see
[data](#data)), in this order:

| Table | Entries are | At (27.3) |
|---|---|---|
| Regexes | Compiled regular expressions | `0x10` |
| Variables | Names: `HOME`, `FRONT_USER_HOME`, `PROCESS_TEMP_DIR`, `ANY_UUID`... | `0x206` |
| State flags | Names: `blastdoor-post-launch`... | `0x236` |
| Profile flags (layout 0) | Names of the flags a profile may enable: `common-rules`... | `0x24a` |
| Tested profile flags (layout 0) | Names of the flags a rule may test | `0x284` |
| Entitlements (layout 2) | Names of entitlements | |
| Message filters | **Node indices**, not data: where the rules of each message filter start | `0x2c6` |

## The profiles

A collection then has one entry per profile: a few words, followed by one `u16` per operation, the index of
the node its rules start at.

| Layout | Words before the operations |
|---|---|
| 0 | name, flags, name of the parent profile, bitmap of the profile flags it enables |
| 1 | name, flags |
| 2 | name, flags, and the message filter the profile registers for `mach-kernel-endpoint` (not used here: a rule of the profile applies the same one) |

```text
000002da  04 00  08 10  00 00  00 00   1c 74  1c 74  19 74 ...      baseline
          │      │      │      │       └ default starts at node 29724, then one word per operation
          │      │      │      └ no profile flag
          │      │      └ no parent
          │      └ flags 0x1008
          └ its name is the data at offset 4

0000047a  ad 05  04 08  04 00  ac 05   63 a0  63 a0  63 a0 ...      AGXCompilerService
          │      │      │      │       └ default starts at node 41059 (a delegate decision)
          │      │      │      └ the flags it enables are the bitmap at offset 0x5ac
          │      │      └ its parent is the data at offset 4: baseline
          │      └ flags 0x0804: extends a profile, enables flags
          └ its name
```

The flags of a profile:

| Bit | Meaning | In SBPL |
|---|---|---|
| `0x1` | | `(disable-callouts)` |
| `0x2` | | `(disable-full-symbolication)` |
| `0x4` | The profile extends another one | `(%extends-builtin "...")`, or `(extends protobox)` until iOS 17 |
| `0x8` | | `(accept-profile-extension)` |
| `0x800` | The profile enables flags | `(enable-profile-flag "...")` |

A blob which is a single profile (the platform profile) has no entry: its header is followed by its operations.

## The nodes

The nodes follow the profiles, at the next multiple of 8 (`0x1e3e0` here). A node is 8 bytes, and is referred
to by its index. Its first byte tells what it is.

### A test

```text
00  0a  02 04  62 a0  0d 2f
│   │   │      │      └ if it does not match, go to node 12045
│   │   │      └ if it matches, go to node 41058
│   │   └ its argument: the data at offset 0x402
│   └ filter 10: control-name
└ a test
```

This node is `(control-name "com.apple.flow-divert")`, of the `network-outbound` rules of `nointernet`. The low
7 bits of the second byte are the number of the filter. Its **high bit** changes how the argument is read: for
a filter matching strings, the argument is then an index in the regex table; for a filter taking a number, it
is the offset of a bitmap of several values.

What the argument is depends on the type the tables give the filter:

| Type | The argument is |
|---|---|
| Pattern (strings) | The offset of a [pattern](#strings-patterns), or the index of a [regex](#regular-expressions) |
| Text | The offset of a string. For `state-flag` and `profile-flag`, an index in their table |
| Entitlement (layout 2) | An index in the entitlement table |
| Number, bitfield | The value itself, which the tables may give a name (`SYS_open`, `ENOENT`...) |
| Boolean | Zero or not |
| Network address | The offset of four bytes: a protocol, whether the host is `localhost`, and a port |

### A decision

```text
01  05 00 00  00  00  00 00         deny
01  00 00 00  00  00  00 00         allow
01  01 00 00  00  00  00 00         deny (with no-report)
01  05 00 80  02  00  02 00         deny (with errno ENOENT)
│   │         │   │   └ its argument: 2, which the tables name ENOENT
│   │         │   └ an operation, for a message filter
│   │         └ modifier 2: errno
│   └ flags (24 bits): 0x800005
└ a decision
```

The flags:

| Bits | Meaning |
|---|---|
| `0x1` | Deny. Otherwise allow. |
| `0x400` | Delegate to the parent profile |
| `0x1000` | Autobox |
| `0x800000` | The last four bytes are one modifier |
| others | Modifiers which are flags: `0x4` is `report` (a plain `deny` has it, and `(with no-report)` is its absence), `0x8` `no-sandbox`, `0x20` `no-times`... The tables give the bits of each. |

When `0x800000` is not set and the fifth byte is not zero, a decision has several modifiers: the fifth byte is
their count, and the last word the offset of a list of four-byte entries of the same shape.

A **message filter** is a modifier whose operation byte is the operation which is filtered, and whose argument
is an index in the message filter table:

```text
01  00 00 80  15  d0  01 00         allow, applying a message filter
              │   │   └ entry 1 of the message filter table: the rules start at node 32962
              │   └ operation 208: mach-message-send
              └ modifier 21: the message filter
```

### The graph

The nodes of an operation form a graph: a test leads to two nodes, down to a decision. There is no loop. The
nodes are shared by every profile of a collection: 41,060 nodes serve the 296 profiles of this one, each with
204 operations.

```mermaid
flowchart LR
    A["network-outbound of nointernet<br>control-name com.apple.flow-divert"] -- matches --> B([allow])
    A -- does not --> C["local ip *:*"]
    C -- matches --> D([deny])
    C -- does not --> B
```

`ipsw-parser sb graph` draws these graphs, and `sb export` writes them as tables
(see [queries](sandbox-queries.md#the-sqlite-database)).

## Data

Everything else is after the nodes, and is referred to by an **offset counted in units of 8 bytes** from the end
of the nodes (`0x6e700` here). A piece of data starts with its length, a `u16`.

```text
(global-name "com.apple.tccd")   →   node 00 06 26 06 62 a0 e1 9b   →   data at offset 0x626

13 00  4d 63 6f 6d 2e 61 70 70 6c 65 2e 74 63 63 64  0f  00  0f  0a
│      │                                             │   │   │   └ accept
│      │                                             │   │   └ then
│      │                                             │   └ the end of the input
│      │                                             └ then
│      └ 0x4d: a literal of 0x4d - 0x3f = 14 bytes, "com.apple.tccd"
└ 19 bytes
```

### Strings: patterns

The strings a test matches are compiled together into one program, a trie: a common prefix is matched once, and
the program branches where the strings differ. This is why one compiled test may stand for many arguments (up
to 141 in this collection).

An instruction is followed by a link. The link is either `0x0f` (go on with the next instruction), or the
length of what to skip when the instruction does not match (`0x80` and above, or `0x08` and a `u16` for a long
one): the matcher then resumes after it, at the same position of its input.

| Opcode | Matches |
|---|---|
| `0x40`–`0x7f` | A literal of `opcode - 0x3f` bytes |
| `0x04` | A longer literal: the next byte is its length minus `0x41` |
| `0x00` | The end of the input |
| `0x10`–`0x3f`, `0x01` | A variable (`${HOME}`...), by its index in the variable table |
| `0x0b` | One byte of a set of ranges, or any number of them |
| `0x02` | Anything up to a given byte |
| `0x03` | Anything, then a given byte (the start of an unanchored regex) |
| `0x06`, `0x05` | Save the position of the input, and restore it: for alternatives which overlap |
| `0x0a` | Accept |
| `0x07` | Fail |

A string which ends on "the end of the input" is a literal. One which is accepted before that is a prefix. A
path and everything below it (`/a` and `/a/`) is how `subpath` is compiled. A string using a set or a skip is a
regular expression which was simple enough to be compiled this way.

### Regular expressions

An expression which a pattern cannot hold (nested repetitions, mostly) is compiled as an NFA, and referred to
by its index in the regex table. Its data starts with a version (`00 00 00 03`) and the length of its program:

```text
^/dev/ttys[0-9]*

00 00 00 03  1e 00   19   02 2f  02 64  02 65  02 76  02 2f  02 74  02 74  02 79  02 73
                     ^    /      d      e      v      /      t      t      y      s
2f 1c 00     1b 30 39     0a 13 00       15 00
│            │            │              └ accept
│            │            └ jump back to 0x13 (the split)
│            └ one byte of 1 range: 0 to 9
└ split: go on, or go to 0x1c
```

| Opcode | Meaning |
|---|---|
| `0x02 c` | The byte `c` |
| `0x09` | Any byte |
| `0x19`, `0x29` | The start and the end of the input |
| `0x_b` | One byte of a set: the high nibble is the count of its ranges, which follow |
| `0x2f` | Split: go on, or go to an offset |
| `0x0a` | Jump to an offset |
| `0x15` | Accept |

The source of an expression is rebuilt from the shape of this graph (which jumps go back, where its branches
meet again), not from the order of its instructions.

### Other data

- **A string** (a name, the text of a filter) is its bytes, with a final zero.
- **The profile flags a profile enables** are a bitmap: two bytes, its length as a `u16`, then one bit per entry
  of the profile flag table.
- **Several values of a number filter** are a bitmap of the same shape.

## What is checked while reading

A blob which does not fit is refused as a whole with `SandboxFormatError`, rather than read wrongly: unknown
operations, tables or nodes which do not fit in the blob, an operation without a node, a node which is neither
a test nor a decision, a filter number the tables do not have, a test which leads to itself, a decision with
flag bits no modifier of the tables has.

## In the code

- `ipsw_parser/sandbox/kernel.py`: finding the blobs and the operation names.
- `ipsw_parser/sandbox/decompile.py`: `HEADERS`, `ENTRIES` and `_Blob.__init__` (header, tables, profiles),
  `_Blob._graph` (nodes), `_Blob._filter` (arguments), `_Blob._decision` (decisions and modifiers).
- `ipsw_parser/sandbox/pattern.py`: `decode_pattern()` and `decode_regex()`.
- `ipsw_parser/sandbox/tables.py`: `Release`, `find_release()`.
- `tests/test_sandbox_decompile.py` builds small blobs by hand, which is the shortest way to see the format
  at work.
