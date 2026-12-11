# Sandbox profiles

The sandbox profiles of iOS are compiled into the kernelcache. The `sb` commands list them, decompile them
and answer what they decide. They take an extracted IPSW (the output of `extract`), an `.ipsw` (the
kernelcache is read straight from it) or a kernelcache file, and `--kernel NAME` when there are several
kernelcaches.

The outputs below are those of the kernelcache of iPhone19,4, iOS 27.3 (24C65).

The supported releases are iOS 16.0 to 27.3. Another one is refused with
`unsupported sandbox profile format`: see [Maintaining the sandbox tables](maintaining-tables.md).

## Listing: `sb list`, `sb ops`

A kernelcache has three collections of profiles: `builtin`, `protobox`, and the single `platform` profile.

```console
$ ipsw-parser sb list extracted/ | head -4
baseline
AGXCompilerService
ANECompilerService
APSCarryLog
$ ipsw-parser sb list extracted/ --type all | cut -f1 | sort | uniq -c
 296 builtin
   1 platform
1043 protobox
$ ipsw-parser sb ops extracted/ | head -3
default
appleevent-send
asr-parser-enter
```

`sb ops` lists the 210 operations of that kernel. A profile name is not a process name: see
[which profile a process has](#which-profile-a-process-has).

## Decompiling: `sb dec`

```console
$ ipsw-parser sb dec extracted/ nointernet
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

(deny network*
	(local ip "*:*")
)

(allow network-outbound
	(control-name "com.apple.flow-divert")
)

(deny qtn-exec-no-quarantine)
(allow qtn-exec-no-quarantine
	(require-ancestor-with-entitlement "com.apple.security.files.user-selected.executable")
)
```

`-o FILE` writes it to a file, `--type protobox` or `--type platform` reads another collection, and without a
profile `-o DIRECTORY` gets all of them (the protobox ones under `protobox/`).

Two things to know when reading a decompiled profile:

- The `;; implicit:` lines are decisions which are in the compiled profile although no rule of the source
  asked for them: here `file-write-setugid` is denied in spite of `(allow default)`.
- Most profiles start with `(delegate default)`: what they have no rule for is decided by their parent
  profile (`baseline`, for most).

So the text alone does not tell what a process may do. `check` does.
[The decompiler](../internals/sandbox-decompiler.md) explains how the text is made.

## Asking: `sb check`

`check` walks the compiled rules of a profile for an operation. `FILTER=VALUE` gives the value a filter
tests.

```console
$ ipsw-parser sb check extracted/ mach-lookup global-name=com.apple.tccd --profile backboardd --no-platform
builtin profile backboardd, mach-lookup: allow
  allow  [decided by backboardd]
    - always
```

The verdict is `allow`, `deny` or `conditional`. A conditional answer lists each decision which can be
reached, with the tests it depends on:

```console
$ ipsw-parser sb check extracted/ mach-lookup global-name=com.apple.no.such --profile backboardd \
    --no-extension --no-platform
builtin profile backboardd, mach-lookup: conditional
  allow  [decided by baseline]
    - (profile-flag "autobox-client-telemetry")
  deny  [decided by baseline]
    - not (profile-flag "autobox-client-telemetry")
  unsettled (FILTER=VALUE, --var, --assume, --extension): (profile-flag "autobox-client-telemetry")
```

Here `backboardd` has no rule for that name and delegates to `baseline`, which allows it only under a profile
flag. What the files cannot tell (the extensions a process holds, the state of the device) is reported as a
condition, never guessed. The `unsettled` line names what the answer depends on: a value not given
(`vnode-type=`), a variable (`${HOME}`), or an argument to `--assume`. These options settle more of it:

| Option | Meaning |
| --- | --- |
| `FILTER=VALUE` | The value a filter tests: `path`, `global-name`, `local-name`, `xpc-service-name`, `iokit-registry-entry-class`, `sysctl-name`, `preference-domain`, `syscall-number`... (`sb check --help` lists them). Repeat a filter for the other names of the same thing |
| `--var NAME=VALUE` | The value of a `${NAME}` of the patterns, such as `HOME` |
| `--assume ARGUMENT`, `--assume-not ARGUMENT` | An argument which matches, or does not: `'(system-attribute internal-build)'` |
| `--without FILTER` | The operation has no such thing. A lookup has one of `global-name`, `local-name` and `xpc-service-name`: giving one (or asking `where --of` one) leaves the other two out by itself |
| `--no-extension` | The process holds no sandbox extension |
| `--extension CLASS` | The process holds an extension of this class, and of no other class. Repeat it for each one |
| `--no-entitlement` | The process has none of the entitlements which are tested |
| `--as-third-party-app` | An app the App Store installs: see [below](#a-third-party-app) |
| `--release` | A device as it is sold: not an internal, carrier, vendor or factory build, not a virtual or security research device, not another OS (restore, recovery, darwin, private cloud), developer mode off. An `--assume` wins |
| `--ordinary-file` | The file has no storage class, no attribute (`sip-protected`, `datavault`...) and is not a device: `--without storage-class --without file-attribute --without device-conforms-to` |
| `--no-platform` | Do not ask the platform profile as well. It applies to every process, next to its own profile, so `check` reports both by default |
| `--compact` | Leave out of each way what its other tests settle: `not (literal "/dev/null")` next to `(subpath "${HOME}/Library")`, or the arguments of a test no value of another test can match. Ways which differ by one test are merged into one, its arguments joined by `or` |
| `--each FILTER=VALUE` | Ask once for each value, and print a verdict for each |
| `--limit N` | How many ways of reaching its decisions an answer holds (64) |
| `--json` | Print the answer as JSON, for tools |

An operation or a profile which does not exist is an error naming the close ones:

```console
$ ipsw-parser sb check extracted/ mach-lookupp --profile backboardd
Invalid value: no operation mach-lookupp: did you mean mach-lookup, mach-bootstrap, mach-cross-domain-lookup?
```

### Which profile a process has

With `--process`, in an extracted IPSW, the executable is looked up by its path, name or signing identifier.
Its profile is asked, and its entitlements and signing identifier settle the tests about them:

```console
$ ipsw-parser sb check extracted/ mach-lookup global-name=com.apple.tccd --process backboardd --no-platform
builtin profile backboardd, mach-lookup: allow
  allow  [decided by backboardd]
    - always
usr/libexec/backboardd: profile backboardd (entitlement), protobox None
```

The line after the answers says how the profile is known. When the launchd plist of the executable names the
user it runs as (`UserName`), `${HOME}` is that user's home, from the `passwd` file of the extraction, and a
last line says so; `--var HOME=...` gives another one. A plist without `UserName` leaves `${HOME}` unsettled.
That `${HOME}` is the home of the user is read from the profiles: `container` writes
`${HOME}/Library/SMS` and `${HOME}/Library/Mail`, which are the mobile user's, and never
`${HOME}/Documents`.

The profile comes from `Kernels/<name>/sandbox/processes.json`, which
`extract` writes (and which `--process` writes on first use into an extraction which lacks it):

| `certainty` | The profile is |
| --- | --- |
| `entitlement` | named by the code signature of the executable (`seatbelt-profiles`, `com.apple.private.sandbox.profile:embedded` or `com.apple.private.sandbox.profile`) |
| `platform-rule` | the default the platform profile gives the executable, its rules being evaluated for its path, signing identifier and entitlements |
| `none` | not found: the process is left to the platform profile, unless whoever spawns it gives it one |

`protobox` is the protobox profile having the name or the signing identifier of the executable. That the
kernel picks it this way is a guess.

### A third-party app

`--as-third-party-app` asks as an app the App Store installs: the `container` profile (unless `--profile`), no
entitlement, neither Apple-signed nor a platform binary, holding the extension `com.apple.sandbox.container`
only, neither protoboxed nor a plugin (the app itself, not one of its extensions), a signing identifier no rule
names, and `HOME`, `FRONT_USER_HOME` and `ANY_USER_HOME` being `/private/var/mobile`. What is given otherwise wins. With `--each`, several paths are asked at once:

```console
$ ipsw-parser sb check extracted/ file-write-create vnode-type=REGULAR-FILE --as-third-party-app --no-platform \
    --each path=/private/var/mobile/Containers/Data/Application/X/Documents/a --each path=/private/var/tmp/a
path=/private/var/mobile/Containers/Data/Application/X/Documents/a: builtin container allow
path=/private/var/tmp/a: builtin container deny
```

That the container extension of an app covers its own container only is not something the profiles tell.

## Where it is allowed: `sb where`

`where` answers the other question: for which paths a profile allows an operation. It lists each way of being
allowed as the patterns the path matches, then those it must not match (`except`), leaving out the tests which
cannot overlap the others. Each argument of a test is printed, where `check` prints `(or N more)`:

```console
$ ipsw-parser sb where extracted/ file-write-create vnode-type=REGULAR-FILE --as-third-party-app --release \
    --ordinary-file --no-platform
builtin profile container, file-write-create: where it is allowed
  allow  [decided by container]
    ...
    - (subpath "${FRONT_USER_HOME}")
      or (subpath "${HOME}")
      and (regex #"^/private/var/(mobile|euser[0-9]+|[0-9A-F-]+|Users/[^/]+)/Containers/(Temp/)?Data/[^/]+/[^/]+(/tmp|/Library|/Documents)(/|$)")
      except (regex #"^/private/var/(mobile|...)/Containers/(Temp/)?Data/[^/]+/[^/]+/Documents/Inbox(/|$)")
      except (regex #"^/private/var/(mobile|...)/Containers/(Temp/)?Data/[^/]+/[^/]+/Library/Caches/Snapshots(/|$)")
      ...
```

The tests about anything but the path are part of the ways too: the `unsettled` line names them, to settle
them for an answer about the paths only. `--of FILTER` asks about another filter than the path
(`--of global-name`). It takes the options of `check`, but `--each` and `--compact` (it is always compact).

More questions, each with its command: [Common questions](sandbox-recipes.md).

## Asking the other way: `sb who-can`

```console
$ ipsw-parser sb who-can extracted/ iokit-open-user-client iokit-registry-entry-class=IOSurfaceRootUserClient \
    --no-extension --no-entitlement
baseline: conditional
  allow  [decided by baseline]
    - (profile-flag "autobox-client-telemetry")
AirTraffic: allow
AutoFillHelper: conditional
  allow  [decided by baseline]
    - (profile-flag "autobox-client-telemetry")
BTServer: allow
...
```

It lists the profiles of a collection which allow the operation (80 here) or may (41), the latter with the
ways of being allowed. It takes the options of `check`, but `--process`, `--as-third-party-app` and `--each`.

## Browsing: `sb graph`

```shell
ipsw-parser sb graph extracted/ graph.html
```

Writes one self-contained page (17 MB for this kernelcache) to browse the decision graph of each operation
of each profile: a test leads right when it matches and down when it does not, and selecting a node shows
its arguments and the chain of tests leading to it. A `delegate` decision has a button opening the same
operation in the parent profile.

`extract` writes this page for each kernelcache, as `Kernels/<name>/sandbox/sandbox-webui.htm`.

## Querying: `sb export`

```shell
ipsw-parser sb export extracted/ sandbox.sqlite
```

Writes the decision graphs as a SQLite database (75 MB here), with the executables of an extraction:

| Table | Columns |
| --- | --- |
| `profile` | `id`, `collection`, `name`, `parent`, `enabled_flags` (a JSON array) |
| `operation` | `profile`, `name`, `node`: the node the rules of an operation of a profile start at |
| `node` | `id`, `collection`, `kind` (`filter` or `decision`), `filter`, `decision`, `modifiers` (a JSON array) |
| `argument` | `node`, `text`: the SBPL source of each argument of a test, which matches when any of them does |
| `edge` | `src`, `dst`, `branch`: `match`, `unmatch`, or `message-filter:<operation>` |
| `process` | `path`, `name`, `signing_identifier`, `profile`, `source`, `certainty`, `protobox` |

It is the graph as it is compiled. Whether a profile allows something is a question about the paths of that
graph, which `check` and `who-can` answer: see [Answering queries](../internals/sandbox-queries.md).
