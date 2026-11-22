# Jeopardy! fixed-address link reconciliation

Date: 2026-11-21

This record documents a fixed-address project replay used to validate general N64 Decomp Kit
linking and ownership behavior. It is not a claim that Jeopardy! is completely decompiled.

## Measured result

The generated project passed all three byte-identity gates:

| gate | SHA-1 | result |
|---|---|---|
| code | `bb52f3b494108cbea913ae729300afbfafd3718e` | exact |
| main image | `9866a60305c9ade6f16b29114af08638a2dacfeb` | exact |
| whole cartridge | `c5bcf3eff6bcdd9e7846ce5fd5db3095db9c58ed` | exact |

The catalogue contains 805 units. Of these, 804 link identically from source and one 328-byte
function (`func_80016548`) remains an address-assumed raw unit. The 599,560-byte main image is
classified as follows:

| representation | bytes |
|---|---:|
| exact C and donor C | 265,700 |
| assembly | 149,288 |
| assumed raw function | 328 |
| other extracted, non-unit bytes | 184,244 |

Compiled or assembled source therefore owns 69.22% of the main image. The exact cartridge digest
does not turn the remaining extracted bytes into source and does not make the project fully
source-linked.

## Defects exposed by fixed-address linking

1. **Normalizer recipe loss.** Twelve KMC/ASN64 units needed explicit floating-point pair and
   load-immediate lanes that their function proofs had used. The assembler replay now supports
   compiler-emitted `ldc1` and `sdc1`, and generated projects retain the recipe choices.
2. **Overclaimed non-text sections.** Two units emitted 48 bytes of `.rodata`, while their
   receipts proved only 44 bytes at `0x80000470` and `0x800004C8`. Generated provenance now records
   receipt-proven section sizes. The relinker owns only that prefix and leaves the four-byte tail
   extracted.
3. **Overlapping jump-table ownership.** `func_8003AF3C` represented the same 36-byte table as
   both fake text instructions and `.rodata`. The project now has one owner.
4. **Duplicate donor declarations.** Seven empty donor functions retained Wheel of Fortune symbol
   names and collided with Jeopardy! definitions. Their project symbols were reconciled to the
   Jeopardy! targets.
5. **False-positive project gate.** A wrapper without its toolchain root could preserve raw units
   and still reproduce the cartridge. A release gate must assert the expected source-linked and
   raw-unit counts in addition to checking hashes.

## Credit boundary

The result contains 461 exact C or donor-C units, 37 hand-written assembly units and 306 generated
assembly fallback units. Generated assembly is reproducible source coverage but is not C
decompilation. `func_80016548` is not credited because the available C remains toolchain-sensitive
(`ldc1` versus paired `lwc1`) and lacks independent address authority.

Publication must keep four statements separate:

- the main image and cartridge relink byte-identically;
- 804 of 805 catalogued units link from source;
- 69.22% of the main image is source-owned;
- one function and the non-unit extracted ranges remain outside source ownership.

## Verification gate

The kit changes were covered by focused relink and matcher tests and by the full standard-library
suite: 2,299 tests passed, with 77 environment skips and one expected failure. The fixed-address
project reported no duplicate definitions, unresolved symbols, overlaps, holes, spills or
ownership conflicts.
