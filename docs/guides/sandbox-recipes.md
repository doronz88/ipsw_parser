# Common questions

Each recipe below is a question, the command that answers it, and how to read the output. The outputs are
from the iPhone 27.3 (24C65) IPSW, extracted into `EXTRACTED`. The options are explained in
[Sandbox profiles](sandbox.md), and the way answers are computed in
[Answering queries](../internals/sandbox-queries.md).

Three options appear in almost every recipe, because they settle what the files cannot tell:

| Option | Settles |
|---|---|
| `--release` | The device state: not an internal, carrier, vendor or factory build, not a virtual or security research device, developer mode off. Without it, answers depend on `(system-attribute internal-build)` and similar. |
| `--ordinary-file` | For file operations: the file has no storage class, is not `sip-protected` or `datavault`, and is not a device. Without it, the platform profile's answer depends on about 60 `(storage-class "...")` tests. |
| `--as-third-party-app` | For an App Store app: the `container` profile, no entitlements, not Apple-signed, holding only its own container's extension. |

Use `--process NAME` for an executable of the IPSW. Its entitlements and signing identifier are then read
from it, and its `${HOME}` comes from its launchd plist when that names a user.

## Which profile does a process run under?

```console
$ jq '.processes[] | select(.name == "locationd")' EXTRACTED/Kernels/*/sandbox/processes.json
{
  "path": "usr/libexec/locationd",
  "name": "locationd",
  "signing_identifier": "com.apple.locationd",
  "profile": "locationd",
  "source": "seatbelt-profiles",
  "certainty": "entitlement",
  "profile_found": true,
  "protobox": "locationd"
}
```

Any `sb check --process` prints the same thing on its last line. `certainty` says how the profile is known:
see [Which profile a process gets](../internals/sandbox-overview.md#which-profile-a-process-gets).

## May a process look up a Mach service?

```console
$ ipsw-parser sb check EXTRACTED --process backboardd mach-lookup global-name=com.apple.tccd --release
builtin profile backboardd, mach-lookup: allow
  allow  [decided by backboardd]
    - always
platform profile platform, mach-lookup: allow
  allow  [decided by platform]
    - always
usr/libexec/backboardd: profile backboardd (entitlement), protobox None
${HOME} is /private/var/mobile: the home of mobile, the UserName of com.apple.backboardd.plist (--var HOME=... for another)
```

Every profile that is asked applies: the process's own profile, the platform profile, and its protobox
profile when it has one (locationd does). Each answer is printed separately, because how the kernel
combines them is not known from the files. Read the result as allowed only when every answer is `allow`.

A lookup is by a `global-name`, a `local-name` or an `xpc-service-name`. Giving one of them tells the query
that the other two do not apply, so you don't need `--without`.

## Which Mach services can a process look up?

```console
$ ipsw-parser sb where EXTRACTED --as-third-party-app --release mach-lookup --of global-name
builtin profile container, mach-lookup: where it is allowed
  allow  [decided by container]
    - (global-name "com.apple.lsd.advertisingidentifiers")
      or (global-name "com.apple.storekitd")
      or (global-name "com.apple.gamed")
      ...
  unsettled (FILTER=VALUE, --var, --assume, --extension): (profile-flag "autobox-client-telemetry")
```

Each `- ` item is one way of being allowed. Its names are joined by `or`, and the tests it also depends on
are joined by `and`. For a third-party app this is 56 ways, which together name 1,708 global names. The
`unsettled` line is what the answer still depends on. Here that is a profile flag that is set at run time,
so it cannot be known from the files.

To ask about a list of names, use `--each`. It prints one line per value:

```console
$ ipsw-parser sb check EXTRACTED --as-third-party-app --release mach-lookup \
      --each global-name=com.apple.tccd --each global-name=com.apple.no.such
global-name=com.apple.tccd: builtin container allow, platform platform allow
global-name=com.apple.no.such: builtin container conditional, platform platform allow
  builtin unsettled (FILTER=VALUE, --var, --assume, --extension): (profile-flag "autobox-client-telemetry")
```

## Which profiles may look up a service?

```console
$ ipsw-parser sb who-can EXTRACTED mach-lookup global-name=com.apple.mobile.keybagd.xpc \
      --no-extension --no-entitlement --release
```

This lists every profile of the builtin collection that allows the lookup, or may. A conditional profile
comes with its ways of being allowed. `--no-extension` and `--no-entitlement` leave out what needs an
extension or an entitlement. Leave them out to see those as well.

## Where may a process write?

```console
$ ipsw-parser sb where EXTRACTED --as-third-party-app --release --ordinary-file \
      file-write-create vnode-type=REGULAR-FILE
builtin profile container, file-write-create: where it is allowed
  allow  [decided by container]
    - (regex #"^/private/var/PersonaVolumes/[^/]+/Containers/Data/[^/]+/[^/]+(/tmp|/Library|/Documents)(/|$)")
      except (regex #"^/private/var/PersonaVolumes/[^/]+/Containers/Data/[^/]+/[^/]+/Library/Caches/Snapshots(/|$)")
      ...
```

Each way lists the patterns the path must match, and then the patterns it must not match (`except`).
Patterns that cannot overlap the required ones are left out. `file-write-create` creates a file,
`file-write-data` writes to an existing one, and `file-write*` covers every write operation (`sb ops`
lists them all).

For a daemon, give the variables its patterns use. For a process of the IPSW, `--process` fills in
`${HOME}` when it can. `${FRONT_USER_HOME}` and `${ANY_USER_HOME}` are `/private/var/mobile` on an iPhone:

```shell
ipsw-parser sb where EXTRACTED --process backboardd --release --ordinary-file \
    --var FRONT_USER_HOME=/private/var/mobile --var ANY_USER_HOME=/private/var/mobile \
    file-write-create vnode-type=REGULAR-FILE
```

## May a process read or write a given file?

```console
$ ipsw-parser sb check EXTRACTED --as-third-party-app --release --ordinary-file \
      file-write-create vnode-type=REGULAR-FILE \
      --each path=/private/var/mobile/Containers/Data/Application/X/Documents/a \
      --each path=/private/var/mobile/Containers/Data/Application/X/Documents/Inbox/a \
      --each path=/private/var/tmp/a
path=/private/var/mobile/Containers/Data/Application/X/Documents/a: builtin container allow, platform platform allow
path=/private/var/mobile/Containers/Data/Application/X/Documents/Inbox/a: builtin container deny, platform platform allow
path=/private/var/tmp/a: builtin container deny, platform platform allow
```

Always give `vnode-type` (`REGULAR-FILE`, `DIRECTORY`, `SYMLINK`...). Profiles test it, and an answer
without it depends on it. The path is the one the kernel sees: `/private/var/...`, not `/var/...`.

## May a process open an IOKit user client?

```console
$ ipsw-parser sb check EXTRACTED --as-third-party-app --release iokit-open-user-client \
      --each iokit-registry-entry-class=IOSurfaceRootUserClient \
      --each iokit-registry-entry-class=AppleMobileFileIntegrityUserClient
iokit-registry-entry-class=IOSurfaceRootUserClient: builtin container allow, platform platform allow
iokit-registry-entry-class=AppleMobileFileIntegrityUserClient: builtin container conditional, platform platform allow
  builtin unsettled (FILTER=VALUE, --var, --assume, --extension): iokit-connection=, (profile-flag "autobox-client-telemetry")
```

A rule about a class also matches the classes that inherit from it. Repeat `iokit-registry-entry-class=`
with the superclasses of the class, so that the query knows them too. `iokit-connection=` in the
`unsettled` line means a rule also tests the connection, so give `iokit-connection=...` to settle it.

## Other operations

The pattern is the same for every operation: name the operation (`sb ops` lists them), and give the value
its filter tests.

```shell
ipsw-parser sb check EXTRACTED --as-third-party-app --release sysctl-read --each sysctl-name=kern.boottime --each sysctl-name=kern.proc
ipsw-parser sb check EXTRACTED --as-third-party-app --release user-preference-read preference-domain=com.apple.springboard
ipsw-parser sb check EXTRACTED --process locationd --release darwin-notification-post notification-name=com.apple.locationd.x
ipsw-parser sb where EXTRACTED --process locationd --release sysctl-read --of sysctl-name
```

## Reading what is left

When the verdict is `conditional`, the `unsettled` line names what the answer still depends on. Each kind
is settled in its own way:

| Unsettled | Settle it with | Or |
|---|---|---|
| `FILTER=` | `FILTER=VALUE` | `--without FILTER` when the operation has no such thing |
| `${NAME}` | `--var NAME=VALUE` | |
| `(extension "...")` | `--extension CLASS` (the process holds it, and no other), or `--no-extension` | |
| `(system-attribute ...)` | `--release`, or `--assume` / `--assume-not` | |
| `(process-attribute ...)`, `(profile-flag ...)`, anything else | `--assume '(...)'` / `--assume-not '(...)'` | |
| `(storage-class ...)`, `(file-attribute ...)` | `--ordinary-file` | |

Settle only what you know. A test that is reported as unsettled cannot be known from the files: an
extension the process may be given at run time, a profile flag, or the state of the device. Report it
rather than guess it.

`${ENTITLEMENT:...}` in a pattern names an entitlement of the process. How the kernel fills it in, and what
it does when the process lacks the entitlement, was not read from the kernel, so such patterns are kept as
they are and reported as unsettled.
