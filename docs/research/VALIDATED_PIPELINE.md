# Evidence-driven matching pipeline

This document records findings that survived the first research validation pass.  It is
not a bag of matching folklore: every item is scoped to a compiler/toolchain profile, and
unverified ideas remain hypotheses until a fixture reproduces them.

## Research coverage and quality

The collection phase included more than 1,900 earlier searches, 500 new narrow multilingual
searches, 200 seed searches with 25 evidence branches each (5,000 branches), and 160 focused
compiler/N64/SDK searches.  An independent Fable study produced 529 finding rows and 761
source-index rows as parsed by `n64dk research-audit`; 10 DeepSeek reviews challenged the
design.

The independent source index is not automatically trusted.  Its first audit found 227
search-result-only rows, 19 low-confidence findings, and primary-source labels attached to
some pages that were never fetched.  Those rows are discovery leads, not implementation
evidence.  Only claims reproduced from primary source or a controlled compiler fixture can
enter a toolchain profile.

## Validated primary-source mechanisms

### GCC 2.7.2 allocation

The source of `global.c` states that global allocation sorts allocnos by desirability and
then assigns preferred or available hard registers.  `allocno_compare` computes
`floor_log2(n_refs) * n_refs / live_length * 10000 * size`, with allocno number as the
deterministic tie-break.  `local-alloc.c` uses the analogous quantity priority based on
references, quantity size, and birth/death span; quantity number breaks equal-priority
ties.  Copy and ordinary hard-register preferences can take precedence over this score.

Sources:

- <https://raw.githubusercontent.com/decompals/mips-gcc-2.7.2/main/global.c>
- <https://raw.githubusercontent.com/decompals/mips-gcc-2.7.2/main/local-alloc.c>

Action: parse `.lreg`/`.greg` dumps, show the candidate's allocation order and ties, then
test one source-level lifetime/declaration lever.  Do not infer an original variable name
from a pseudo number, and do not call an estimated priority exact when `qty_size` is absent.

### Flow and loop weighting

`flow.c` tracks `NOTE_INSN_LOOP_BEG` and `NOTE_INSN_LOOP_END` while performing liveness and
reference accounting.  Loop notes therefore matter to allocator inputs even when another
loop transformation is skipped.  Exact weighting and invalid-loop behavior must be proven
with a diagnostic compiler fixture before becoming an automated rewrite rule.

Source: <https://raw.githubusercontent.com/decompals/mips-gcc-2.7.2/main/flow.c>

### Scheduling and delay slots

`sched.c` describes list scheduling from data, memory, call, and control dependencies.
`rank_for_schedule` first compares instruction priority and dependency class and finally
uses original instruction order (`INSN_LUID`) to avoid an unstable sort.  `reorg.c` runs
simple delay-slot filling, eager filling, and delay-slot relaxation in that order during
each reorganization pass.

Sources:

- <https://raw.githubusercontent.com/decompals/mips-gcc-2.7.2/main/sched.c>
- <https://raw.githubusercontent.com/decompals/mips-gcc-2.7.2/main/reorg.c>

Action: scheduling diagnoses must include the dependency graph and pass stage.  A source
statement reorder is justified only when the target order is reachable under the profile;
an instruction-order diff alone is insufficient.

### Toolchain identity is per object

The decomp.me compiler catalogue contains multiple N64 GCC 2.7.2/SN builds, GCC 2.8.1,
IDO variants, and later compilers.  Compiler, assembler, linker, flags, ABI, and object
ownership must be fingerprinted independently rather than inferred once per ROM.

Source: <https://raw.githubusercontent.com/decompme/compilers/main/values.yaml>

### Permutation is a residual tool

The decomp-permuter documentation explicitly describes random source mutations and manual
combinations.  It remains useful after semantics, compiler, ownership, CFG, and residual
class are correct.  It is not evidence that a random transformation is semantically valid,
and it is not the first step for a structural mismatch.

Source: <https://raw.githubusercontent.com/simonlindholm/decomp-permuter/main/README.md>

### Workbench integration

N64 Decomp Workbench provides relocation-aware comparisons, reproducible campaigns,
compiler traces, and pass-replay diagnostics.  The kit should consume its evidence formats
or adapters where possible.  Forced compiler decisions are diagnostic reachability tests;
they cannot be used for final credited output.

Source: <https://github.com/akratch/n64-decomp-workbench>

## Implementation decisions

1. Project-specific addresses, manifests, and commands live behind `ProjectAdapter`.
2. Compiler binaries, flags, selected environment, source closure, and oracle policy are
   content-hashed before any cached result is reused.
3. Exact comparison and ownership/provenance gates precede score optimization.
4. Residual classification is multi-label and may abstain; it never forces a rewrite.
5. Each experiment records one bounded hypothesis and its parent candidate.
6. Function-specific assembler/output normalizers are excluded from proof-grade results.
7. GPU and distributed execution are optional backends.  They are enabled only after a
   paired end-to-end ablation improves time-to-exact-match or matches per CPU-hour.
8. A whole-image digest is accepted only with an expected-unit manifest. Raw fallback can
   reproduce a cartridge without proving source ownership, so digest equality alone grants no
   linked or decompiled credit.

### Fixed-address link validation

The Jeopardy! main-image replay linked 804 of 805 catalogued units from compiled or assembled
source and reproduced the retail main image and cartridge exactly. It also exposed three general
pipeline requirements: replay the receipt's ASN64 lanes at fixed addresses; cap each object's
non-text ownership at the byte count proven by its receipt; and reject unexpected raw fallback
even when the final SHA-1 matches. One 328-byte address-assumed function remains raw and is
reported as such. See
[`JEOPARDY_LINK_RECONCILIATION.md`](JEOPARDY_LINK_RECONCILIATION.md).

## Rejected or deferred claims

- GPU utilization is not a result.  Compilation remains the oracle; ranking/retrieval must
  reduce real compile attempts or elapsed time on held-out functions.
- Search-result snippets do not establish compiler behavior.
- Similar code in another project is a retrieval lead, not source provenance.
- A `.s` file or an exact assembly unit is not proof that the original was handwritten.
- Function-level normalized assembly equality is not enough when owned literal pools,
  jump tables, relocations, or section bounds remain unchecked.
- The proposed PlayStation Madden sibling comparison is deferred until legally held inputs,
  compiler identity, and a measured function-pair census exist.

## Acceptance metrics

Every pipeline change is measured on held-out cross-project fixtures using:

- exact matches per CPU-hour;
- median and tail time-to-first-improvement and time-to-exact;
- compiler invocations per exact match;
- duplicate-build suppression;
- residual-classifier top-k accuracy and abstention quality;
- provenance/ownership false-credit rate (target: zero);
- GPU/distributed end-to-end gain against an optimized CPU/local baseline.
