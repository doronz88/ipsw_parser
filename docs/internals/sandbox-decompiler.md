# The decompiler

How the decision graphs of a compiled profile are turned back into SBPL, why the result is not the text
`ipsw sb dec` prints, and how it is known to be right. The [format page](sandbox-format.md) tells what the
graphs are made of.

## What it has to do

A compiled profile gives each operation a graph: tests leading to tests, down to a decision. Printing that
graph as it is would be correct and unreadable (the `mach-lookup` graph of `container` has 618 nodes). The
decompiler recovers the **rules** which compile into the graph: a decision, and the filter expression it
applies to.

```scheme
(deny network*
	(local ip "*:*")
)

(allow network-outbound
	(control-name "com.apple.flow-divert")
)
```

Three facts about the compiler make this possible. They were found by compiling small profiles with Apple's
compiler on macOS and looking at the result:

1. **A later rule wins.** Among the rules of an operation which have a filter, the one written last is tried
   first. The compiler lays them out as a chain: the filter of a rule leads to its decision, or else to the next
   rule.
2. **A rule without a filter is the default of its operation**: what is decided when no other rule applies.
3. **An operation without a default goes on with the rules of the operation it falls back to**
   (`network-outbound` with those of `network*`, then `default`).

## Recovering the rules

1. **The nodes are merged.** Nodes which test the same thing and lead to the same nodes are one node, and a
   test leading to the same node either way is dropped. What is left is the function the profile computes,
   whatever the layout of the blob.
2. **The chain is followed.** At a node, the rules of the highest priority are those of some decision *D*: they
   end at the nearest node which every path not ending on *D* goes through. That node is where the next rule
   starts. When several decisions qualify, the one whose rules take the fewest nodes is taken, as the others
   would take the rules which follow as a part of their filter.
3. **The filter of a rule is read as a formula.** The tests between the start of a rule and its decision become
   `require-all`, `require-any` and `require-not` expressions.
4. **Rules which share a test are split.** The compiler also makes rules which exclude each other depend on one
   test they start with. Both outcomes of that test then have rules of their own, and each gets the test, or its
   negation, in its filter.

Step 4 copies rules, and rules which are entangled enough would be copied without end: a budget (2,000,000
copies per profile) stops it, and the profile then fails with `the rules of the profile are too entangled`. No
profile of the kernelcaches which were checked reaches it.

The strings of a test are decoded from the trie or the NFA they are compiled into
(see [strings](sandbox-format.md#strings-patterns)), and named after what they are: `literal`, `prefix`,
`subpath` or `regex` for a path, `global-name` and `global-name-prefix` and `global-name-regex` for a filter of
its own.

## What is written, and what is not

- **An operation which has the rules of its fallback is not written.** Its rules are found again, as those of
  the operation it falls back to.
- **A decision the compiler makes by itself is not written as a rule.** It is listed in the
  `;; implicit:` comment at the top of the profile when it is not what `default` says
  (see [the overview](sandbox-overview.md#what-the-compiler-adds-implicit-rules)).
- **The version of the language is chosen.** A compiled profile does not keep its `(version N)`. Each version
  allows other operations before the rules, so the version which leaves the fewest operations to write is the
  one which is printed. Of the 1,339 collection profiles of iOS 27.3, 1,304 come out as version 1, 17 as
  version 2 and 18 as version 3.
- **A filter expression which is used more than once is named**, when it has four tests or more:

    ```scheme
    (define _filter0
    	(require-all
    		(require-any
    			(subpath "${FRONT_USER_HOME}")
    			(subpath "${HOME}")
    		)
    		(prefix "/private/var/")
    		...
    ```

- **A message filter is written inside the rule which applies it:**

    ```scheme
    (allow mach-lookup
    	(global-name "com.apple.system.notification_center")
    	(apply-message-filter
    		(deny mach-message-send)
    		(deny mach-message-send
    			(with no-report)
    			(message-number 1023)
    		)
    		(allow mach-message-send
    			(message-number 1030)
    		)
    ```

The output is exact, and not always what its author wrote: rules which the compiler entangled come out with
extra catch-all rules, and some profiles are long. Of the builtin profiles of iOS 27.3, `asd` is 7.1 MB,
`container` 0.5 MB, and all 296 together 16 MB. Use [a query](sandbox-queries.md) rather than reading those.

## How it differs from `ipsw sb dec`

The two texts are not the same for any profile, and are not meant to be: there are many sources for one
compiled profile.

| | `ipsw sb dec` | This decompiler |
|---|---|---|
| An operation the compiler decides by itself | Written as a rule when it is not the default: `(deny file-write-setugid)` | Listed in the `;; implicit:` comment |
| An allow the default already implies | Left out | Written when the compiler would deny it otherwise: `(allow job-creation)` |
| Rules which narrow each other | Often both written: a `deny`, then an `allow` requiring more | The one rule they amount to |
| The `autobox` decision | Printed as `allow`, or `deny (with no-report)` | `(autobox ...)`, which Apple's compiler accepts and compiles to the same bytes |

Where the two were found to **disagree on what a profile decides**, the bytecode was looked at. These are the
cases which were adjudicated on 2026-12-09, all in favour of the bytecode as read here:

| Build | Profile | What differed |
|---|---|---|
| iOS 18.6.2 | `AccessibilityUIServer`, `sysctl-read` | The graph allows it unconditionally; the text of `ipsw` has no rule for it. |
| iOS 18.6.2 | `AGXCompilerService`, `mach-lookup` | The text of `ipsw` drops a negation which its own disassembly (`--format sbasm`) has. |
| iOS 17.7 | `ABDatabaseDoctor` | Spelling only: `ipsw` writes a prefix as a literal ending with `*`. |

This is a short list of what was looked at, not a survey: most differences between the two texts were not
adjudicated one by one. On iOS 17.1 to 17.3.1, `ipsw` refuses the kernelcache (it finds one operation name
fewer than the header needs).

## How it is known to be right

Reading a decompiled profile and finding it plausible proves nothing. Four checks were made, each tying the
output to something which does not depend on the part it checks.

### 1. The text decides what the graph decides (symbolic)

`tests/test_sandbox_equivalence.py` parses the SBPL text back with a parser of its own, turns each operation
into a function from the truth of its filters to a decision, and does the same with the compiled graph. It uses
none of the rule recovery. The two functions are compared as BDDs, each filter being a free variable: equal
functions are equal **whatever the filters mean**, and no input is sampled. A graph which tests the same filters
too many times to fit a BDD is given to an SMT solver (z3), which is asked whether the two may ever differ.

The test also changes a decision, a filter, a default and adds a rule, and checks that each change is found.

```console
$ IPSW_PARSER_TEST_KERNELCACHE=kernelcache python -m pytest tests/test_sandbox_decompile.py \
      tests/test_sandbox_equivalence.py tests/test_sandbox_kernel.py
35 passed in 14.95s
```

That run covers every operation of the builtin and protobox profiles of the iOS 27.3 kernelcache. It needs
`z3` on the `PATH` for the largest graphs (13 of the builtin ones); without it, the test is skipped as soon as
it meets one. `IPSW_PARSER_TEST_PLATFORM_PROFILE=1` adds the platform profile, which takes about 12 minutes of
z3.

What this check shares with the decompiler: reading the header, how one compiled test is spelled as filters,
and the tables. It proves the **rules**, not the spelling of a string.

### 2. Each test and decision is spelled as Apple's compiler reads it

Each distinct test and decision of the four iOS 27 builds was written as SBPL, compiled alone by Apple's
compiler on macOS, and the bytes compared with those of the blob. Results of the run of 2026-12-09, over 10,773
distinct tests and 115 distinct decisions:

| | Count |
|---|---|
| Tests which compile to the same bytes | 8,940 |
| Tests which do, once the case folding of macOS is set aside (macOS lowercases paths) | 1,798 |
| Regexes which are not byte-identical, but are the same automaton or the same language | 2 |
| `profile-flag` tests, which cannot be compiled alone; their names are those `ipsw` prints | 33 |
| Decisions which compile to the same bytes, modifiers included | 115 of 115 |

It found one bug, which is fixed: a prefix of an entitlement value was spelled with a name the compiler does
not have.

### 3. Whole profiles, through Apple's compiler

The profiles of the iOS 27.3 collections were compiled again on macOS, with the implicit rules of the compiler
turned off, and the result proven equal to the original graph (same run):

| Collection | Result |
|---|---|
| Protobox (1,043 profiles) | 1,043 the same. For 418, `sysctl*` and `sysctl-read` are left out of the comparison: macOS makes `sysctl-write` an alias of `sysctl*`, and iOS does not. |
| Builtin (296 profiles) | 289 the same, 4 not proven either way (`blastdoor-airlock`, `blastdoor-messages`, `passd`, `quicklookd`), 3 which the macOS compiler does not compile. |
| Platform profile | The macOS compiler does not compile it. |

All of these, the seven included, are equal by check 1.

### 4. Releases

A release decodes without an error whether its tables are right or not, so each one was checked. This is the
state of the sweep of 2026-12-09, over the kernelcaches of one device (iPhone14,5) for iOS 16.0 to 27.2.1, and
the iOS 27.3 kernelcaches of iPhone19,4:

| iOS | Builds | Decode failures | Symbolic check of the collections | Of the platform profile |
|---|---|---|---|---|
| 16.0 – 16.3.1 | 9 | 0 | Proven on 16.0 to 16.1.2. On 16.2, 16.3 and 16.3.1, one profile (`temporary-sandbox`) reached the 600 s limit of the solver; the 269 others are proven. | Proven on 16.0 |
| 16.4 – 16.6.1 | 6 | 0 | Proven | Proven on 16.6.1 |
| 17.0 – 17.0.3 | 4 | 0 | Proven | The solver reached its limit on 17.0 |
| 17.1 – 17.3.1 | 7 | 0 | Proven | Proven on 17.3.1 |
| 17.4 – 17.7 | 9 | 0 | Proven | Proven on 17.7 |
| 18.0 – 18.3.2 | 9 | 0 | Proven | Proven on 18.0 |
| 18.4 – 18.6.2 | 6 | 0 | Proven | Proven on 18.6.2 |
| 26.0 – 26.3.1 | 7 | 0 | Proven | Proven on 26.0 |
| 26.4 – 26.6.2 | 8 | 0 | Proven | Proven on 26.6.2 |
| 27.0 – 27.3 | 4 + 4 | 0 | Proven | Proven on the four 27.x builds which were checked |

A limit which is reached is "not decided", not "different". Both such spots also pass a comparison on sampled
inputs.

## Limits

- **The implicit rules are shared by the checks.** The fallback and prelude tables are used by the decompiler
  and by check 1. They are confirmed independently only by check 3, on iOS 27.3, which rests on the macOS
  compiler.
- **Everything is tied to the macOS compiler.** What the iOS kernel does with the bytes of a string (case, in
  particular) is not checked.
- **The names of values come from macOS.** A syscall or an errno is named after the number macOS gives it. Where
  releases which share their operations number a value differently, it is left as a number (some
  `system-attribute` values on iOS 18.0 to 18.3.2, `kernel-mig-routine` 332 to 348 on 18.4 to 18.6.2,
  `file-attribute` 18 to 23 on 16.0 to 16.3.1).
- **Not every profile compiles back.** A storage class rule, and a regular expression combined with a variable
  (none in the kernelcaches which were checked), are written in a form a normal compile on macOS rejects.
- **Other devices.** The sweep is of one device per release. A kernelcache with another list of operations is
  refused, not guessed at.
- **iOS 15 and older** are refused: their blobs are found, their format is not read.

## In the code

- `ipsw_parser/sandbox/decompile.py`: `_Blob._graph` (merging), `_resolve` and `rules` (recovering),
  `_formula` (filters), `source` (what is written).
- `tests/test_sandbox_decompile.py`: small profiles built by hand, one per behaviour.
- `tests/test_sandbox_equivalence.py`: check 1.
- When a profile fails or the test finds a difference after [adding a release](../guides/maintaining-tables.md),
  the tables are not the problem: the decompiler is.
