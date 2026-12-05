# Lessons from finishing Sydney 2000

The Sydney 2000 N64 prototype exposed gaps between reproducing the ROM and recovering
the C behind it. The project records that work in its `docs/DECOMP_LOG.md`. This page
describes the changes it prompted in the Kit.

## A byte-exact rebuild is not a finished decompilation

The project's completion gate (`make reconstructed-rom`) passed while 1,160 manifest units,
about 607 KB of code, were assembly text inside a file-scope `__asm__` block in a `.c` file.
Progress must be counted by what the source is, not by what the bytes are:

- count a unit as C only when its file has no file-scope `__asm__` (`n64dk credit-audit`
  does this for every manifest row, see below);
- count by real function boundaries. 514 of the event bank's assembly units did not begin at a
  function prologue: they were fragments of larger functions, some of them only a few
  instructions. A fragment that "matches" as C says nothing about the function it was cut from.

## Symbol discovery must stay inside the program

`symbols.discover` walked the whole project and loaded the symbol files of a donor game
vendored as a submodule under `tools/`. Its `osRecvMesg` address made the name ambiguous and
every `match` and `match-batch` in the project stopped. Skipping every nested repository was
the first fix and it was wrong: BattleTanx keeps its own game's function names in a research
clone under `.research/`, and its tests failed. The rule now is by content: a nested repository
whose symbols contradict the project's own files is another program and is left out whole
(`tests/test_symbol_discovery.py`).

## Nested overlays verified in their container's coordinates

The event bank is one ROM range holding several overlays linked at different bases. Rows keep
the container's delta and declare the unit's linked address with `--section-base=.text:ADDR`.
Two places ignored that declaration:

- the strict proof forced `.text` to the catalogue address, so every unit with an internal `j`
  was reported as a mismatch although the exploratory comparison and the digest agreed;
- both comparisons read the unit's `.rodata` at the container address of its linked base, so a
  jump table was compared against unrelated bytes.

Both now honour the declared base (`tests/test_verify_declared_text_base.py`). Before the fix,
project authors had worked around the second problem with a computed `goto` through an
external table plus an unused local table of labels. That is not a decompiled `switch`; with
the fix a real `switch` and `--section-base=.rodata:` verifies.

## Names from another address space

Donor source compiled unchanged keeps the donor's address-spelled names (`D_803AD994`); the
row binds them to this game's addresses. The strict proof's rule against an address-spelled
name at another address is right for drafts and wrong here, so the binding is now explicit:
`--foreign-symbol=NAME:ADDR`.

## Owned size of a data section

A unit's `.rodata` or `.data` can end in alignment padding where the image already holds the
next unit's data. ROM-row manifests had no way to say how many bytes the unit owns;
`--section-size=SEC:SIZE` does.

## Functions that return their first argument

g++ 2.x constructors return `this`. The compiler copies the saved argument to `$v0` before the
last stores and addresses them through it, so a decompiler sees a base pointer and types the
function `void`: one instruction short, every later register different. `draftforms` now
offers a `return-self` form for a `void` function whose first parameter is a pointer
(`tests/test_draftforms_return_self.py`). On Sydney's startup runtime it turned 9 near misses
into matches with no other change.

## `draft-sweep` under-reported exact drafts

Three unmodified m2c drafts were byte-equal, but the sweep counted `exact_bytes: 0` because
their externals were inferred from the ROM rather than declared. Read `asm_score.percent ==
100` in `report.json` as "exact once its symbols are pinned".

## Unit fragments and whole functions

Integration must be by function. `integrate_exact_c.py` in the project replaces every
fragment row that tiles a function's range with one row whose digest is the hash of the ROM
range, and deletes the fragment sources.

## Workers on other machines

Two model workers on two other hosts each got a self-contained bundle (kit snapshot,
toolchain, ROM, three scripts: draft, try, record) and a size-ordered work list. Every match
they record is compiled and compared again on the integrating machine before it replaces
anything. Their notes on what turned near misses into matches are
[`gcc28-source-shapes.md`](gcc28-source-shapes.md).

The try and record scripts are now one kit command, so the next title does not rewrite them:
`n64dk try-source cand.c --rom R --project P --rom-start 0x.. --size 0x.. --delta 0x..
[--record DIR --name NAME]` prints `EXACT` or a short diff from a work-list line (ROM offset,
size, the function's own link delta) and records a source only when it is exact and free of
assembly escapes (the kit's own scan, not a `grep`). Two process lessons:

- m2c drafts can stop early (a `move v0,s0` return copy read as the end of the function);
  workers must read a full disassembly of the range, not only the draft.
- a relocated sibling usually matches with the first sibling's source and one changed offset;
  work lists should group siblings, and the link delta of a nested overlay function can be
  read from an internal `j`, from its jump table, or from a float literal that only becomes a
  round number under the right delta.

## Original source names survive in assertions

Assertion calls pass `__FILE__` (`c:/dev/olympics_2000/code/common/HUD.cpp`) and the message
text. An index of the strings each function refers to attributes functions to original source
files and gives class names for a naming pass (`tools/index_function_strings.py` in the
project).

## The compiler was misidentified for a whole segment

The resident game code had been fingerprinted as KMC GCC 2.7.2, and 203 units were "verified"
through a project normalizer holding one hand-written rewrite of the compiler's assembly per
function, with another 55 units pinning variables to registers. Compiled with the SN lane
(`cc1n64` + `asn64`) 35 of them are byte-exact with no rewriting: the rewrites had been
emulating another compiler. Two rules follow.

- A per-function normalizer, a register pin or an empty `__asm__` barrier is evidence that the
  recipe is wrong, not a way to finish a match. Before accepting one, build the unit under
  every installed lane of the same compiler family.
- When a title's later segments are identified as one compiler, re-test the earlier segments
  under it. `match --sweep` does this per unit; nothing yet does it per project.

The SN lane passed `-D`/`-I`/`-U` to `cc1n64`, which stops with "Invalid option"; they now go
to the preprocessor step (`pipeline.split_preprocessor_flags`). Rows that share a template
source through `-D` defines could not be built under SN at all before that.

## Names are part of the work

The owner's requirement was a derived name and a description for every function. What worked:

- key the names table by ROM offset, because nested overlays reuse link addresses and
  `func_80071234` names a different function in each;
- have the matching workers propose a name and a one-sentence description at the moment they
  match a function, when they understand it best;
- run a naming pass per segment over everything already in C, grouping classes by the vtable
  a constructor installs and by vtable slots, and using assertion strings for original
  module names;
- apply names mechanically (source text, file names, manifest `--symbol=` flags) and
  re-verify. A rename exposed 65 rows that had relied on same-batch symbol resolution; they
  need their references pinned first.

## Alignment padding belongs to the range, not to the function

A row's size often includes the zero words the linker put between objects. When a manifest row
is verified, a unit whose compiled text is shorter than its owned range by fewer than 16 bytes,
in whole words that are all zero in the image, is accepted, and its digest covers the padded
range (`tests/test_verify_declared_text_base.py`). The rule is opt-in
(`strict_compare(..., accept_alignment_padding=True)`): the agent tools keep the stricter
behaviour of finding the true size and releasing the padding, so a catalogue size is corrected
instead of absorbed. Before this, workers had to guess the unpadded size.

## One object, one set of flags; not one program

Within a program otherwise built at `-O2`, one object (string, heap and libm helpers) was
built without instruction scheduling (`-fno-schedule-insns -fno-schedule-insns2`), and a block
of library code (a GSM codec, a PI/debug-port library) is not this compiler's output at all:
unfilled delay slots, constants in `$at`/`$t6`. Signs to check before trying source shapes:
a delay slot left as `nop` where an independent instruction was available means scheduling was
off or the compiler is another one. Per-unit flags go in the row; the unit's neighbours in the
same object should need the same ones.

## Model workers and the permuter do different halves of the job

As functions grew past about 0x300 bytes, a worker round went from 10-18 matches to 1-2: the
worker would get size, control flow and types right and then spend the rest of its context on
two swapped registers or one delay slot. `match-permute` on the same file runs about 20
candidates per second on an 8-core host, and the first parked near miss it was given went from
score 7 to exact in seconds. The division that works:

- the worker's job ends at "right size, right instruction stream"; it parks the file with a
  first-line note of what differs after at most five more attempts;
- a queue (`permq.sh` in the worker bundle: one function at a time, a fixed budget each, exact
  results recorded through the same verify-and-record script the workers use) runs the
  permuter over every parked file, on the machines that otherwise idle between a worker's
  compiles.

The queue needs each near miss's link delta and function name; workers put the delta in the
file's first comment line.

## One spelling for sizes on the command line

`match` and `match-permute` read `--size` as hex with or without `0x`; `m2c-draft` reads a bare
number as decimal. A helper script that passed `534` for 0x534 produced drafts cut at 534
bytes with no error, and a worker then misdiagnosed the permuter as broken. Scripts around the
kit should always pass `0x`-prefixed sizes. The hex-reading commands now say on stderr how they
read a bare all-digit size, and generated project commands write the `0x`.

## Keep what is equivalent but not yet identical

A candidate with the target's size and instruction stream, differing in register numbers or
one scheduling slot, is complete source for the function in every sense but the proof. The
project keeps such files in a `nonmatching/` tree (never built, no credit, removed on match).
For the largest functions this became the realistic per-round product of a worker, and it is
what a port or a reader needs first. The kit's own stores (`resolve`, `decompile-run`) keep best
drafts in run directories; a project-facing export of "best equivalent candidate per unmatched
function" would make this a standard output.

## What the adversarial review of the kit found (2026-11-28)

After the title work, the kit was read with one question: how could a project report "matched"
or "exact" for something that is not recovered source? Findings and what changed:

| Finding | Change |
| --- | --- |
| Nothing in the kit counted what manifest sources *are*. Sydney 2000 rebuilt byte-exact with 35% of its credited bytes in file-scope assembly, 3% behind per-unit output rewrites and 2% behind register pins. | `n64dk credit-audit MANIFESTS --project P [--fail-below PERCENT]` classifies every row: `c`, `assembly-source`, `assembly-in-c`, `c-with-escape`, `output-rewrite`, `missing`, and counts units still named after an address (`n64dk/match/creditaudit.py`). |
| The escape scanner looked for `asm(`; `#define A __asm__` + `A("...")`, a keyword split by a line splice, and a comment mentioning `asm(` were all misjudged. | The scan runs on the token view (`provenance.code_text`): splices joined, comments and literals blanked, keyword matched anywhere. |
| A computed `goto` through an external pointer table reproduces a switch without compiling (or comparing) its jump table. Two such files existed. | New escape `computed-goto` (`goto *` or a label address); logical `&&` is not flagged. |
| A unit that is `#include "body.inc"` away from an assembly block scanned as genuine C. | `provenance.scan_c_file` follows quoted includes; an unresolved non-header include is reported (`unresolved-code-include`). |
| `-include pins.h` or `-DPIN=__asm__` on a row's flags injects code the scan never reads. | `proof.flag_escapes`; such a row is not proof grade and the audit marks it `flag-escape`. |
| `unit_verify` took address declarations from the *candidate source* (`from_source`), so a source could declare the addresses that make it match. | Removed; only the project's symbol files and the row's own pins count. |
| A manifest row rewritten by the kit lost its declared `.text` base and its foreign/size declarations (shared mutable `BuildSpec`). | `BuildSpec.copy()`, `manifest_flags` keeps `.text`, receipts and `verify` pass foreign names and section sizes. |
| The object cache key ignored the SN lane's C/C++ front-end choice: a cached C object answered for a C++ build. | `_lane_variant` is part of the cache identity. |
| The hand-written-assembly classifier accepted a range that does not start at a routine boundary. | `fragment_suspect`: such a range is never classified hand-written. |
| Padding acceptance applied to every caller, hiding wrong catalogue sizes from the agent tools. | Opt-in, as described above. |
| The strict scan refused a plain symbol alias (`extern u8 q[] __asm__("D_80044804");`, 121 honest units), while a first cut of the audit accepted an assembly block that merely *followed* `#endif` or a function body as an "alias". | One rule, `provenance.asm_uses`: an alias ends a declarator on its own statement (no `register`, not on a preprocessor line); everything else is code. |
| The agent tools' `exact` had their own weaker pattern (no splices, no `__asm`, no computed goto). | `source_problems` uses the same token view and rejects computed gotos. |
| Manifests can credit the same ROM bytes twice (Sydney 2000: 3,732 bytes, small fragment units inside a donor library unit that also has a row). | `credit-audit` reports `overlaps` and `overlap_bytes`. |
| Names were applied by a project script that hard-coded the title's segments. | `n64dk apply-names NAMES.tsv MANIFESTS --segment ROM_LO:ROM_HI:DELTA --fixed ADDR_LO:ADDR_HI:DELTA [--manifest-delta PATH_PART:DELTA] [--merge proposals.tsv] [--check]` (`n64dk/match/unitnames.py`): keyed by ROM offset, each reference resolved through the referring unit's own link delta. A dry run against the project script it replaces showed 4 differing references until per-manifest deltas were supported: port a project tool by running both on the project, not by reading it. |
| A draft passes whatever an argument register happens to hold. Two near misses matched at once when a one-parameter callee stopped being called with two; in matched code the same inconsistency is invisible to the byte comparison (467 calls in Sydney 2000) and will not survive a port to a target with checked signatures such as WebAssembly. | `n64dk prototype-audit SRC [--candidates NEAR_MISSES]` (`n64dk/match/protoaudit.py`). |
| `volatile` was accepted for three globals believed to be volatile in the original. Counted across the program, the main one is declared volatile in 6 units and plain in 144 that match without it; 50 more globals (cosine coefficients among them) are volatile in exactly one unit, and 151 uses are per-access casts. A qualifier that came from a shared header would be everywhere. | `n64dk volatile-audit SRC` classifies each global: consistent (probably original), single, inconsistent (a device where it appears), plus per-access casts. Accept `volatile` only from the consistent list. |
| Each row verifies alone, so rows were never compared with each other: 105 shared addresses carried two different real names, 24 names sat at more than one address. | `n64dk pin-audit MANIFESTS --fixed ADDR_LO:ADDR_HI` (`n64dk/match/pinaudit.py`). |
| A bare `--size 534` means 0x534 in some commands and 534 in others. | Stated on stderr; generated commands write `0x`. |

All of the audits run together as `n64dk finish-audit` (one line each; `--strict` as a gate).
On Sydney 2000, with the ROM rebuilding byte for byte, every line was open: 62% ordinary C,
863 address-named units, 58 volatile devices, 468 inconsistent calls, 105 doubly named
addresses. "Byte-exact" and "finished" are different milestones; a kit run should report both.

The full suite also had one red test on the committed tree: `GccFormsTest` in
`tests/test_redraft_debug.py` expected four `double_*` forms to round-trip on `kmc+asn64`, but
the converter's paired-double expansion (`FP32-PAIR`) had become opt-in and the test lane never
asked for it. The lane now passes `--normalizer-enable-FP32-PAIR`; the suite is green.
