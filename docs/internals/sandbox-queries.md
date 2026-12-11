# Answering queries

How `sb check` and `sb who-can` work out what a profile decides, how to read their answers, and the two other
views of the same graphs: the SQLite database of `sb export` and the page of `sb graph`. For the commands and
their options, see [the `sb` commands](../guides/sandbox.md); for the same from Python,
[the Python API](../guides/python-api.md).

The examples were run on an extraction of iOS 27.3 (24C65). `EXTRACTED` stands for its directory.

## The idea

A query does not read decompiled text. It **walks the compiled graph** of the operation, from its first node
down to a decision, the way the kernel would. At each test, one of three things is true:

- the query tells whether it matches: only that branch is followed;
- the query tells that it does not: only the other one is;
- **nothing tells**: both are followed, and the test becomes a condition of whatever is reached.

The answer is every decision which can be reached, each with the ways of reaching it. Its verdict is `allow` or
`deny` when a single decision is left, and `conditional` otherwise.

```console
$ ipsw-parser sb check EXTRACTED network-outbound --profile nointernet --no-platform
builtin profile nointernet, network-outbound: conditional
  allow  [decided by nointernet]
    - (control-name "com.apple.flow-divert")
    - not (control-name "com.apple.flow-divert")
      and not (local ip "*:*")
  deny  [decided by nointernet]
    - not (control-name "com.apple.flow-divert")
      and (local ip "*:*")
```

Each line starting with `-` is one way: a conjunction of tests which match, or do not (`not`). `always` means
no test is left.

## What decides a test

### A value: `FILTER=VALUE`

`global-name=com.apple.tccd` tells what the `global-name` filter is compared with. Every test of that filter is
then decided, by matching its arguments against the value:

| Argument | Matches when |
|---|---|
| `(literal "x")`, `(global-name "x")` | the value is `x` |
| `(prefix "x")`, `(global-name-prefix "x")` | the value starts with `x` |
| `(subpath "x")` | the value is `x`, or is below it |
| `(regex #"x")`, `(global-name-regex #"x")` | the expression is found in the value |
| `(syscall-number SYS_open)` | the value is the same name. A name and a number are not compared: the test stays undecided. |

Matching is case-sensitive. A value may be given several times, for several names of the same thing (an IOKit
class and those it inherits from).

Only filters which test **one value of the operation** take a value: `path`, `global-name`, `local-name`,
`xpc-service-name`, `sysctl-name`, `syscall-number`, `iokit-registry-entry-class`, `preference-domain`,
`notification-name`, `vnode-type`, `signing-identifier` and about thirty others (`VALUE_FILTERS` in
`query.py`; `sb check --help` lists them). The others test one fact among several a process has (its
attributes, the extensions it holds), and a single value would decide them wrongly:

```console
$ ipsw-parser sb check EXTRACTED mach-lookup foo=bar --profile backboardd
Invalid value: foo: not a filter which tests a single value. Assume its argument instead.
```

### A variable: `--var NAME=VALUE`

Paths of profiles refer to variables: `${HOME}`, `${FRONT_USER_HOME}`, `${PROCESS_TEMP_DIR}`, `${ANY_UUID}`...
A pattern whose variable has no value is not decided, unless the text before the variable already rules the
value out. Giving the variables is what turns most file answers into a verdict:

```console
$ ipsw-parser sb check EXTRACTED file-read-data path=/private/var/mobile/Library/SMS/sms.db \
      vnode-type=REGULAR-FILE --process Diagnostics --no-extension --no-platform \
      --var HOME=/private/var/mobile \
      --var FRONT_USER_HOME=/private/var/mobile --var ANY_USER_HOME=/private/var/mobile \
      --var PROCESS_TEMP_DIR=/private/var/mobile/Containers/Data/Application/X/tmp
builtin profile container, file-read-data: deny
  deny  [decided by baseline]
    - always
Applications/Diagnostics.app/Diagnostics: profile container (platform-rule), protobox None
```

Without the four `--var`, the same query is `conditional`, on tests such as
`(subpath "${FRONT_USER_HOME}/Library/Carrier Bundles/Overlay")`.

These are not the environment variables of the process. They are filled in by the kernel when a rule is
evaluated, and a process cannot change them by setting `HOME` in its environment. What they are for a
process has to be inferred from the profiles:

- `${HOME}` is the home of the user the process runs as, not the container of an app. `container` uses
  `${HOME}/Library/SMS`, `${HOME}/Library/Mail` and `${HOME}/Library/Preferences/com.apple.springboard.plist`,
  which are the mobile user's, and never uses `${HOME}/Documents` or `${HOME}/tmp`. The app's own container
  is matched by explicit regexes, under the `com.apple.sandbox.container` extension. So for an app,
  `${HOME}` is `/private/var/mobile`, as `--as-third-party-app` sets it. (The `HOME` *environment variable*
  of an app is its container: a different thing.)
- With `--process`, `${HOME}` is the home of the `UserName` in the executable's launchd plist
  (`System/Library/xpc/launchd.plist`, or `System/Library/LaunchDaemons/*.plist`), looked up in the
  extraction's `private/etc/passwd`. A plist without `UserName`, or one whose user depends on a feature
  flag, leaves `${HOME}` unsettled. That launchd then runs the job as root is likely, but it is not
  documented, so it is not assumed. `--var HOME=...` wins.
- `${FRONT_USER_HOME}` is the home of the foreground user, and `${ANY_USER_HOME}` the home of any user. On an
  iPhone the user is `mobile`, so both are `/private/var/mobile`. They are not filled in by
  `--process`.
- `${PROCESS_TEMP_DIR}` and `${ANY_UUID}` are not known from the files.
- How the kernel obtains these values was not read from the kernel. What is visible from user space is
  that `libsystem_sandbox.dylib` exports `sandbox_spawnattrs_setcontainer()`, and that launchd knows a
  `SandboxContainer` key: a spawner can hand a container to the sandbox.

### An assumption: `--assume`, `--assume-not`

For a test no value decides, say what its argument is, by its SBPL source as an answer prints it:

```console
--assume '(system-attribute internal-build)'
--assume-not '(process-attribute is-platform-binary)'
```

### A whole filter: `--without`, `--no-extension`, `--no-entitlement`

`--without FILTER` says that no test of the filters whose name starts with `FILTER` matches: the operation has
no such thing. A lookup is of a global name, a local name or an XPC service name, never two of them. So giving
one of these three (or asking `where --of` one) leaves the other two out without `--without`:

```console
$ ipsw-parser sb check EXTRACTED mach-lookup global-name=com.apple.no.such --profile backboardd \
      --no-platform --no-extension
builtin profile backboardd, mach-lookup: conditional
  allow  [decided by baseline]
    - (profile-flag "autobox-client-telemetry")
  deny  [decided by baseline]
    - not (profile-flag "autobox-client-telemetry")
```

`--extension CLASS` says which extensions the process holds, and that it holds no other: an `extension` test
matches when it names one of them and does not otherwise. An `extension-class` test does not match when none of
them is of its class, and is left undecided when one is, which extension it is tested on not being known.

`--no-extension` is `--without extension` (the process holds no sandbox extension), and `--no-entitlement` says
that it has none of the entitlements which are tested. Without these options, the same query lists a
dozen ways, most of them through an extension the process might hold.

Two presets settle groups of tests at once. Each one gives the options below, and what the query gives
otherwise wins:

- `--release` gives `--assume-not` for the `system-attribute`s of a device that is not sold as such:
  `internal-build`, `carrier-build`, `vendor-build`, `factory-build`, `developer-mode`, `virtual-device`,
  `security-research-device`, `security-research-device-extended-research-mode`, `private-cloud-os`,
  `darwin-os`, `restore-os`, `recovery-os`. Developer mode is a setting a user can turn on: give
  `--assume '(system-attribute developer-mode)'` to ask about a device that has it on.
- `--ordinary-file` gives `--without storage-class --without file-attribute --without device-conforms-to`:
  the file has no storage class (the platform profile tests about 60 of them), is neither `sip-protected`
  nor `datavault`, and is not a device node.

### Entitlements: `--process`

With `--process`, the executable is looked up in the index of the extraction
(see [which profile a process gets](sandbox-overview.md#which-profile-a-process-gets)), its profile is the one
which is asked, and its entitlements and signing identifier are read from its code signature: the tests about
them are decided. It needs an extracted IPSW.

What is decided from entitlements: whether one is present, whether it is true, and the value of a string one.
An entitlement whose value is an array is left undecided.

### Profile flags

A `profile-flag` test is decided from the profile which is asked: it matches when the profile enables the flag,
and does not when another profile may enable it but this one does not. It is left undecided when only an
ancestor of the profile enables it, or when no profile does (which is the case of
`autobox-client-telemetry` above: something else sets it).

## Delegation

When the decision which is reached is `delegate`, the walk goes on in the **same operation of the parent
profile**, with the profile flags of the profile which was asked. The answer tells which profile decided:

```console
$ ipsw-parser sb check EXTRACTED sysctl-read sysctl-name=kern.hv_vmm_present --profile backboardd --no-platform
builtin profile backboardd, sysctl-read: allow
  allow  [decided by baseline]
    - always
```

A condition which led to the parent is kept, and the parent is not followed through the opposite of it.

## The platform profile, and the protobox one

`check` asks the profile, and then the platform profile, which has rules for every process. With `--process`,
it also asks the protobox profile of the executable, if it has one. Each is answered on its own:

```console
$ ipsw-parser sb check EXTRACTED mach-lookup global-name=com.apple.tccd --process mobileassetd \
      --no-platform --no-extension
builtin profile mobileassetd, mach-lookup: allow
  allow  [decided by mobileassetd]
    - always
protobox profile mobileassetd, mach-lookup: conditional
  allow  [decided by mobileassetd]
    - (xpc-service-name "com.apple.STExtractionService") (or 1 more)
  ...
```

The answers are **not merged**: how the kernel combines them is not known here
(see [the overview](sandbox-overview.md#where-the-profiles-are)). The answer of the platform profile is usually
long, since most of its tests are about the process (`is-platform-binary`, `is-sandboxed`); `--no-platform`
leaves it out.

## Message filters and modifiers

A decision is printed with its modifiers (`deny (with no-report)`, `allow (with authority)`). When it applies a
message filter, what the filter decides is printed below it, as an answer of its own for the operation it
filters.

## The limit

An answer holds at most `--limit` ways (64 by default). Beyond that it is cut, says so, and its verdict is
`conditional` whatever was reached:

```console
$ ipsw-parser sb check EXTRACTED mach-lookup global-name=com.apple.no.such --profile backboardd \
      --no-platform --limit 2
  ...
  ... and more than --limit 2 ways: raise it, or tell more (FILTER=VALUE, --var, --assume)
```

The walk is memoised per node and does not recurse, so a query takes about a second whatever the profile; most
of that second is reading the kernelcache.

## What is unsettled

A conditional answer ends with what its ways depend on: `FILTER=` for a value which was not given, `${NAME}` for
a variable of a pattern which was not given, and the SBPL source of any other argument, for `--assume`. The
JSON answer has all of them in `unsettled`; the text one names the first ten.

## Compact ways, and `where`

A way lists every test on the way to its decision, the tests which must not match included: most are what led
past the rules before. `--compact` leaves out:

- a test which must not match, when one which must match rules out that it does: `not (literal "/dev/null")`
  next to `(subpath "/private/var")`;
- a test which must match, when another which must match tells that it does: `(prefix "/private/var/")` next
  to `(regex #"^/private/var/mobile/...")`;
- an argument of a test, when no value of another test which must match can match it: of
  `(subpath "/private/var/logs/x")` or `(subpath "${HOME}/Library/Logs")` next to `(subpath "${HOME}")`, only
  the second can be the one which matches, or the one which has to be ruled out.

Then the ways which differ by a single test, which must match in both, are merged into one way whose test
has the arguments of both: `(a) and (c)` with `(b) and (c)` becomes `(a) or (b)` and `(c)`. A test which
must not match is not merged: `not (a) and (c)` with `not (b) and (c)` is `not (a and b)` and `(c)`, which no
single test says.

Two patterns are told apart by their literal start: a literal, prefix or subpath text, or the characters of a
regex up to its first special one (none when the regex is not anchored, or has an alternative at its top).
When that does not tell, both tests stay, so a compact way is the same set of paths, at most written longer
than it needs.

`where` is a `check` which keeps only the ways of allowing, compact, with no value given for the filter asked
about (`path`, or `--of`). Its default `--limit` is 10000.

## `who-can`

`who-can` asks every profile of a collection, and lists those which may allow the operation: `allow` ones, and
`conditional` ones with the ways of being allowed.

```console
$ ipsw-parser sb who-can EXTRACTED iokit-open-user-client \
      iokit-registry-entry-class=IOSurfaceRootUserClient --no-extension --no-entitlement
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

Of the 296 builtin profiles, 80 answer `allow` and 41 `conditional` to this one.

## Reading an answer safely

- **`allow` and `deny` are what the compiled rules decide for what you gave.** A value you did not give was
  not assumed: had it mattered, the answer would be `conditional`.
- **`conditional` is not "maybe allowed"**: read the ways. A way through
  `(extension "com.apple.security.exception...")` only exists for a process which was given that extension.
- **A profile is not a process.** `--profile container` is the answer of the profile, for every app which has
  it. `--process` adds what is known of one executable.
- **Check the name of the filter.** A filter the operation does not test decides nothing, silently:
  `path=/x` on `mach-lookup` changes no answer.

## The SQLite database

`sb export EXTRACTED sandbox.sqlite` writes the graphs as they are compiled, with no interpretation (75 MB and
2 seconds for this kernelcache):

| Table | Columns | |
|---|---|---|
| `profile` | `id`, `collection`, `name`, `parent`, `enabled_flags` | `collection` is `builtin`, `protobox` or `platform`; `enabled_flags` is a JSON array |
| `operation` | `profile`, `name`, `node` | The node the rules of an operation of a profile start at |
| `node` | `id`, `collection`, `kind`, `filter`, `decision`, `modifiers` | `kind` is `filter` (a test) or `decision`; `modifiers` is a JSON array |
| `argument` | `node`, `text` | The SBPL source of each argument of a test, which matches when any does |
| `edge` | `src`, `dst`, `branch` | `match`, `unmatch`, or `message-filter:<operation>` from a decision to the rules of its message filter |
| `process` | `path`, `name`, `signing_identifier`, `profile`, `source`, `certainty`, `protobox` | Only when the database is made from an extraction |

What an operation is decided as without any test:

```sql
SELECT o.name AS operation, n.decision, n.modifiers
FROM profile p JOIN operation o ON o.profile = p.id JOIN node n ON n.id = o.node
WHERE p.collection = 'builtin' AND p.name = 'nointernet' AND n.kind = 'decision' AND n.decision = 'deny';
```

```text
    operation       decision  modifiers
------------------  --------  ---------
file-write-setugid  deny      []
storage-class-map   deny      []
system-kas-info     deny      []
```

Which profiles extend which:

```sql
SELECT coalesce(parent, '(none)') AS parent, count(*) AS profiles
FROM profile WHERE collection = 'builtin' GROUP BY parent ORDER BY 2 DESC;
```

```text
          parent             profiles
---------------------------  --------
baseline                          265
(none)                             19
restrictive-extension               4
...
```

How many profiles have a `mach-lookup` rule which names a service, by following the edges from the node the
operation starts at:

```sql
WITH RECURSIVE reach(profile, id) AS (
  SELECT o.profile, o.node FROM operation o JOIN profile p ON p.id = o.profile
  WHERE o.name = 'mach-lookup' AND p.collection = 'builtin'
  UNION
  SELECT r.profile, e.dst FROM edge e JOIN reach r ON e.src = r.id WHERE e.branch IN ('match', 'unmatch')
)
SELECT count(DISTINCT r.profile) AS profiles
FROM reach r JOIN argument a ON a.node = r.id
WHERE a.text = '(global-name "com.apple.tccd")';
```

```text
250
```

!!! warning "A rule which names a service is not an answer"
    The last query tells that 250 profiles **test** this name on the way to some decision, not that they allow
    the lookup: that depends on the branch which is taken, and on the parent profile when the decision is
    delegated. SQL over the nodes is for exploring the rules. For "is it allowed", ask `check` or `who-can`,
    which follow the graph. There is no table of rules: listing every path of every graph does not fit in one.

## The page of `sb graph`

`sb graph EXTRACTED graph.html` writes one self-contained page (17 MB here) which opens offline. It has the
collections and their profiles on the left, then the operations of a profile, each with either its decision or
the size of its graph, then the graph: a box per test, a line to the right when it matches and a line down when
it does not, a pill per decision. Selecting a node lists its arguments and the chain of tests leading to it; a
`delegate` decision has a button which opens the same operation in the parent profile.

It shows the compiled graph and decides nothing: it does not know a value from another.

## In the code

- `ipsw_parser/sandbox/query.py`: `Query` (`check`, `who_can`), `match_text()`, `VALUE_FILTERS`.
- `ipsw_parser/sandbox/sandbox.py`: `Sandbox.check()` and `Sandbox.who_can()`, which the commands call.
- `ipsw_parser/sandbox/report.py`: `write_sqlite()` and its `SCHEMA`, `write_html()`.
- `ipsw_parser/sandbox/viewer.html`: the page.
- `tests/test_sandbox_query.py`: one small graph per rule of this page.
