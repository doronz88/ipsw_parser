# Sandbox overview

What a sandbox profile is, where iOS keeps its profiles, and what has to be put together to tell what a
process may do. Read this page first: the pages on the [binary format](sandbox-format.md), the
[decompiler](sandbox-decompiler.md) and the [queries](sandbox-queries.md) build on its vocabulary.

Unless said otherwise, the examples and numbers are from one kernelcache, read on 2026-12-09:
`kernelcache.release.v6x-pandia` of iOS 27.3 (build 24C65, iPhone19,4).

## The vocabulary

A profile is written in SBPL, a Scheme dialect, and compiled by `libsandbox` into a binary which the sandbox
kernel extension evaluates. A rule looks like this:

```scheme
(deny network-outbound (with no-report)
    (require-all
        (local ip "*:*")
        (require-not (control-name "com.apple.flow-divert"))))
```

| Term | What it is | In the rule above |
|---|---|---|
| **Operation** | What the process is trying to do. The kernel has a fixed list of them (210 names in this kernelcache, `ipsw-parser sb ops`). | `network-outbound` |
| **Filter** | A test about the operation: the path it is on, the Mach service it names, an entitlement of the process, an extension it holds... | `local`, `control-name` |
| **Argument** | What a filter is compared with. A compiled test holds one or several, and matches when any of them does. | `ip "*:*"`, `"com.apple.flow-divert"` |
| **Decision** | What a rule ends on: `allow`, `deny`, and two which are explained below, `delegate` and `autobox`. | `deny` |
| **Modifier** | What comes with a decision: whether it is logged, the error which is returned, a signal which is sent... | `(with no-report)` |

Operations are named in families: `file-read-data` falls back to `file-read*`, which falls back to `default`,
when a profile has no rule for it. The fallback is resolved by the compiler: a compiled profile has an answer
for **every** operation, and nothing is looked up at run time.

Some operations take a second set of rules, a **message filter**: a decision of `mach-lookup` or
`iokit-open-user-client` may carry rules about the messages which are sent afterwards
(`mach-message-send`, `iokit-external-method`...). They are the last six operation names of the kernel.

## Where the profiles are

iOS does not compile profiles on the device: those of the system are compiled when the OS is built, and linked
into the sandbox kernel extension (`com.apple.security.sandbox`) as three blobs. The
[kernelcache page](kernelcache.md) tells how they are found.

| Blob | `sb list --type` | What it holds | In this kernelcache |
|---|---|---|---|
| Builtin collection | `builtin` | The named profiles of the daemons and of the app containers. | 296 profiles, 751,910 bytes |
| Protobox collection | `protobox` | A second collection of named profiles. The kernel calls it the *autobox* collection since iOS 18, and the *protobox* collection before. | 1,043 profiles, 1,148,953 bytes |
| Platform profile | `platform` | A single profile without a name, with rules for every process. | 1 profile, 149,409 bytes |

A collection shares its strings and its decision nodes between its profiles, which is why it is so much smaller
than its profiles decompiled one by one.

!!! note "What is inferred about the three blobs"
    That the platform profile applies to every process **in addition to** its own profile is inferred from its
    content: its rules test `(process-attribute is-sandboxed)` and `is-protoboxed`, which only makes sense if it
    is asked whatever the profile of the process is. How the kernel combines the two answers was not read from
    the kernel code. `sb check` therefore gives both answers side by side, and does not merge them.

## Parent profiles and `delegate`

`delegate` is a third kind of decision: *this profile does not decide, its parent does*.

```scheme
(version 1)
(%extends-builtin "baseline")
...
(delegate default)
```

In the kernelcache above:

- 277 of the 296 builtin profiles name a parent. It is `baseline` for 265 of them; the others extend
  `restrictive-extension` (4), `custom-extension-point` (2), `accessory-extension-point` (2),
  `usernotifications-accessory`, `container`, `com.apple.dext` and `apple-cloud` (1 each).
- 275 of them decide `default` by delegating.
- `baseline` has no parent, and no `delegate` anywhere.

So a profile such as `backboardd` only holds what is specific to it. Its answer for an operation it has no rule
for, and for whatever its own rules do not match, is the one of `baseline`:

```console
$ ipsw-parser sb check EXTRACTED sysctl-read sysctl-name=kern.hv_vmm_present --profile backboardd --no-platform
builtin profile backboardd, sysctl-read: allow
  allow  [decided by baseline]
    - always
```

!!! note "Inferred"
    That a delegated decision is the one of the **same operation in the parent profile** is inferred from the
    data (every profile which delegates has a parent, and the parent of most has none of its own). The order in
    which the kernel evaluates the two was not read from its code.

Until iOS 17, a profile has no named parent: the only thing a compiled profile says is that it extends
*something*, which the decompiler writes `(extends protobox)`.

## Profile flags

A profile of iOS 18 and later may enable **profile flags**:

```scheme
(enable-profile-flag "common-mach-lookups")
```

and a rule may test one with the `profile-flag` filter. This is how `baseline` holds the rules which most
profiles share, without all of them getting every rule: `baseline` tests the flag, and each profile enables the
flags of the rule sets it wants. A delegated decision is evaluated in the parent with the flags of the
**child**.

!!! note "Not known"
    Whether a profile also gets the flags its *ancestors* enable is not known. A query leaves a flag which only
    an ancestor enables undecided. The same goes for a flag no profile enables at all (such as
    `autobox-client-telemetry`), which must be set some other way.

## What the compiler adds: implicit rules

A profile does not say everything it compiles to. Two things are added by the compiler, whatever the profile
says about `default`:

- **The prelude of its language version.** `(version 1)` allows 39 operations before the rules of the profile
  are read, `(version 2)` allows 17 and `(version 3)` 14 (in the tables of this release).
- **Operations which are denied unless a rule allows them.** `file-write-setugid` is one: `(allow default)`
  does not allow it.

The second point can be checked on a Mac, whose `libsandbox` is the same compiler (macOS 27.2.1 here):

```console
$ touch a b
$ sandbox-exec -p '(version 1)(allow default)' /bin/chmod u+s a; stat -f %Sp a
-rw-r--r--
$ sandbox-exec -p '(version 1)(allow default)(allow file-write-setugid)' /bin/chmod u+s b; stat -f %Sp b
-rwSr--r--
```

A compiled profile only keeps the result: `deny` for `file-write-setugid`, with nothing telling whether the
author wrote it. The decompiler writes the shortest source which compiles to the same thing, so a decision the
compiler makes by itself is not written as a rule. It is listed in a comment instead, when it is not what
`default` says:

```scheme
(version 1)
(enable-profile-flag "common-debugging-rules")

;; implicit: the profile has no rule for the operations below. The compiler decides them by
;; itself, whatever the default of the profile is: (version 1) allows some of them, and the
;; others are denied unless a rule allows them. They are listed for the reader only.
;; (deny file-write-setugid)
;; (deny system-kas-info)
;; (deny storage-class-map)

(allow default)

(allow job-creation)
...
```

This is the `nointernet` profile. Its `(allow job-creation)` is the other side of the same thing:
`job-creation` is denied unless allowed, so the allow has to be written. See
[how the decompiler chooses what to write](sandbox-decompiler.md#what-is-written-and-what-is-not).

!!! note "Inferred"
    The preludes and the list of operations which are denied unless allowed are read from the `libsandbox` of
    macOS. That the compiler which built the iOS profiles has the same ones is inferred from the iOS bytecode
    agreeing with them, not from running that compiler.

## Which profile a process gets

A profile name is not a process name. `extract` works the profile of each executable out, and writes it to
`Kernels/<name>/sandbox/processes.json` with how it is known:

| `certainty` | How the profile is known | Example |
|---|---|---|
| `entitlement` | The code signature of the executable names it, in the first of these entitlements which is there: `seatbelt-profiles`, `com.apple.private.sandbox.profile:embedded`, `com.apple.private.sandbox.profile`. | `usr/libexec/backboardd` → `backboardd` |
| `platform-rule` | The platform profile gives it a default profile. Its rules for `process-exec-update-label` end on a `(with default-sandbox "...")` modifier, and they are evaluated here for the path, the signing identifier and the entitlements of the executable. | `Applications/Diagnostics.app/Diagnostics` → `container` |
| `none` | Neither. The process is left to the platform profile alone, unless whoever spawns it says otherwise. | |

A separate `protobox` field names the profile of the protobox collection which has the name or the signing
identifier of the executable, if there is one.

```json
{
 "path": "usr/libexec/mobileassetd",
 "name": "mobileassetd",
 "signing_identifier": "com.apple.mobileassetd",
 "profile": "mobileassetd",
 "source": "seatbelt-profiles",
 "certainty": "entitlement",
 "profile_found": true,
 "protobox": "mobileassetd"
}
```

`profile_found` is false when the profile which is named is not compiled into this kernelcache.

!!! note "Inferred"
    - `platform-rule` is the result of evaluating the rules here, assuming the device is neither a
      private-cloud nor a darwin OS. It is what the rules say, not an observation of a running device.
    - That the kernel picks a protobox profile **by the name of the process** is a guess, from the names of the
      profiles of that collection.
    - Which of the three entitlements wins when several are there is the order above, and was not checked: no
      executable of the IPSW which was looked at has two of them.

## What can and cannot be known from the files

What a profile decides depends on the operation and on things about the process and the device. Some are in an
IPSW, some are not:

| Known from an IPSW | Not known |
|---|---|
| The compiled rules of every profile | Which sandbox extensions a process holds at a given time |
| The profile of an executable (as above) | State flags, which are set at run time |
| The entitlements of an executable | The value of the variables of a path (`${HOME}`, `${PROCESS_TEMP_DIR}`...) |
| The profile flags a profile enables | Attributes of the device (`internal-build`, developer mode...) |

The tools never guess the right-hand column: [a query](sandbox-queries.md) reports it as the conditions of its
answer, and takes it as an input when you know it.

Path filters are matched case-sensitively here. macOS folds the case of paths, and iOS volumes are
case-sensitive, but how the iOS kernel matches was not tested on a device.

## In the code

- `ipsw_parser/sandbox/kernel.py`: `find_sandbox_data()`, the three blobs and the operation names.
- `ipsw_parser/sandbox/decompile.py`: `parse_graph()` (the decision graphs), `decompile_collection()`.
- `ipsw_parser/sandbox/processes.py`: `index_processes()`, the rules of the table above.
- `ipsw_parser/sandbox/sandbox.py`: `Sandbox`, which ties them together ([Python API](../guides/python-api.md)).
- Using it: [the `sb` commands](../guides/sandbox.md), [`AGENTS.md`](../guides/agents.md).
