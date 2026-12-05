# Compiler notes (keyed by compiler family; the stage includes the section of the recipe's family)

## gcc

KMC GCC 2.7.2 (and other GCC 2.x for MIPS). Applies to every lane of the family (builtin assembler, the
period assembler `asn64`, gas): the assembler lane decides whether the slot after the last `jr $ra` and some
load delays are filled and whether `lui $at; addu; lw sym($at)` table loads appear (only the asn64 lane makes
those). Try both lanes for every function; a unit already covered by an assembly file may default to one lane.

- Register priority rule (local and global allocation): priority = floor_log2(refs) * refs / live_length, refs
  weighted by loop depth, ties to the lower pseudo number (the earlier declared / first used). Real loops (`for`,
  `while`, `do`) weigh references; goto loops do not. `regdump` shows the competing pseudos.
- Narrow types come from extension instructions: `sll/sra 16` = s16, `sll/sra 24` = s8, `andi 0xFF` = u8,
  `andi 0xFFFF` = u16. A callee result kept narrow (`sll/sra` right after `jal`) means the prototype returns that
  type; a parameter narrowed at one call and passed raw to another is an s32 going to an s16 prototype.
  A flag copied to another register right before `== 1` at a join is an `s16` flag.
  Keep checking widths across inline calls. In a verified alpha update, taking the signed byte from
  the object or passing it as an `s8` parameter both match. Using an `s32` parameter instead gives
  different immediates and registers throughout the clamp.
- Check callers for uses of the return register before tuning a callee's last instructions. A KMC
  routine that stores a flag before returning can keep its result in `v0` and use `a0` for the
  flag constant. The same routine declared `void` can use `v0` for that constant instead.
- Loop forms compile differently: `for`, `while`, `do {} while`, `while (1) { if (!c) break; }`. A test at the
  bottom with a jump into it is `while`/`for`; a test copied to the top (folded entry test) is a top-tested loop.
  If a polling loop already matches except for an inverted branch and a retargeted
  back edge, try expressing the unconditional back edge as `while (1)` with the
  existing entry label inside the loop. This can preserve branch orientation in
  the delay-slot pass. Keep the same volatile read order and verify both branch
  destinations before comparing bytes.
- An unexplained 8-byte stack frame with nothing stored comes from a top-tested `for`/`while` loop (the folded
  entry test leaves a `use`), or from a struct copy through a slot, or a u32 index compared as (u16); KMC frames
  are often 8 bytes larger than the sum of the locals. N*16 extra bytes: N inlined calls of a static helper.
- Cross-jumping: identical tails are merged after register allocation. Two `if`s with the same ending become
  one test: write two ifs, not a ternary or a combined condition. A call repeated per branch (argument set up in
  each predecessor) was written per branch; each copy still counts toward the saved-register choice.
  Use case-local temporaries to vary register lifetimes, then inspect which tails cross-jumping merges.
  A KMC script interpreter matches with each case writing its result and advancing its cursor before
  the break. Its negative division case enters the middle of the positive case's divide sequence.
  Moving the negation onto the numerator exposes the shared instructions. This rewrite requires that
  the signed numerator can be negated without overflow and the divisor is nonzero.
  Block order follows source order: write cases in the order of their code (jump-table targets).
- Struct-member globals (MEM_IN_STRUCT_P): stores to scalar globals may pass stores through struct pointers in
  scheduling; when the target keeps source order, the globals are members of one struct or one array
  (`extern struct S D_x; D_x.a = ...`, `extern s32 D_x[4];`). Neighbouring globals loaded/stored strictly in order
  are one aggregate; a global whose address sits in a saved register across calls is an array element or is
  taken by a block-local pointer.
- Chained stores `a = b = x` store b first. `x += y` vs `x = y + x` swaps operands. A constant assigned in one
  block and tested in another is not folded. One statement per arithmetic step (`v = f(); v -= 3; v /= 4;`)
  gives fresh pseudos; one expression lets a value die earlier and share a register.
  A matching o32 text expander builds the byte address of a trailing pointer slot
  as `(u32)(u16)index * 4 + (u32)result`. This preserves the narrow index and
  the decoded operand order for the address add in two blocks.
- When two paths compute the same distance, test a shared inline helper on the
  actual stored vector. In one KMC match, this preserved both planar arithmetic
  sequences and their register assignments. Verify the loaded component offsets
  and use unsigned arithmetic where the retail instructions wrap.
- For a command stream with fixed and variable record formats, confirm both
  cursor advances and the loads or stores of the optional command bytes. A
  signed halfword local can preserve the command gate across calls even when
  its practical values fit in one bit.
- Loads follow source order while stores to distinct fields reorder: permute the source order of assignments to
  move loads. A store the target keeps first in a join block was written in each branch.
- When a function needs both an unsigned quotient and remainder, try computing the remainder as
  `value - quotient * divisor` with the quotient already assigned. In a matching KMC glyph routine,
  one branch uses that expression and the other uses `%`. The forms alter register assignment and
  scheduling even for the same constant divisor.
- A parameter copied into a local (`T *p = arg0;`) changes where its saved-register copy is made; the position
  of that copy relative to the first call decides whether reorg puts it in the delay slot.
- Pointer walks vs indexing: a strength-reduced induction pointer comes from `a[i]` indexing; `p++` keeps a
  different base. 2D indexing `D[i][j]` vs a pointer walk decides whether constants are hoisted.
- A mask after an unsigned byte or halfword load can come from ordinary type
  conversions at `-O2`. In a packed-record reader, making the
  back-reference count a word and explicitly converting the token to `u8`
  reproduced the mask. Giving the independent table offset its own local
  recovered the original temporary register. Compare `.lreg` and the
  per-function conflicts in `gcc27-regalloc --global-dump` before changing
  optimization flags.
- A narrow flag and its promoted copy can keep one extraction live across a
  branch. In a matching penalty update, a `u16` direction feeds the XOR on
  one path, and a separate `s32` initialized from it feeds the test on the
  other. The compiler shares the load and extraction and retains the retail
  registers and delay slot. Verify any companion switch table along with text.
- Build identified upstream libraries with their original headers and macros
  before reducing a routine to a standalone source. IJG 6a's colormap
  initializer needed the trace macros' comma expression and statement block
  to reproduce the stores and call scheduling.
- Inspect the late jump pass when a simple guard chooses a different
  temporary register. In an overlay state reset, the switch
  distinguished the active state from idle and other states through register
  allocation. The late jump pass then merged the two clearing paths and
  removed the active-state comparison, retaining the original register.
- If common-subexpression elimination removes a field readback, check the
  declaration of the base object and test the CSE follow-jumps and skip-blocks
  options independently. The Overlay 5 resource initializer matched with a
  one-slot pointer array and both options disabled. A volatile qualifier is
  justified by the object's semantics and needs separate evidence.
- When a store-based clamp uses a branch delay slot to compare the current
  value with the lower bound, check which paths actually write the field.
  The reversed-bound path and the below-range path can share a single
  lower-bound store, while an in-range value leaves the field untouched.
  A local snapshot taken only after checking the bounds can feed both value
  comparisons and avoid a duplicate load. Check equality at both bounds,
  reversed bounds, and the register operands before treating the clamp as exact.
- For signed comparisons after wrapping fixed-point addition, subtraction,
  or negation, perform the arithmetic in the corresponding unsigned width
  and convert to the target's signed type at the comparison or store.
  Check the signed endpoints as well as ordinary coordinates. Keep the
  promoted flag result separate from the narrow loaded or stored field when
  the same mask stays live across branches. Compare register allocation and
  trace writes when a second store can hide an earlier missing store.
- `-fno-expensive-optimizations` can also retain masks and change scheduling.
  `-O0` commonly uses `$fp` frames and places locals on the stack.
- A signed 32-by-32 multiply followed by a 16-bit rescale can come from a
  split 64-bit product in C:
  `union { s64 v; struct { u32 hi, lo; } w; } p; p.v = (s64)a * b; r = (p.w.hi << 16) | (p.w.lo >> 16);`
  Compare operand allocation and delay slots independently. GCC 2.7.2 selected
  `$t6` and `$t7` in an ordinary C control with ten other intermediate values
  live across a multiply. Both assembler lanes emitted two independent stores
  after `mflo`. Look for real overlapping lifetimes in the function and verify
  instruction placement separately from register choice.

## ido

IDO 5.3 / 7.1 (libultra and IDO-built titles).
- Local-free sources: IDO register allocation follows expression shape more than declarations; sources written
  without extra locals (operands read in place) match more often. Try the version siblings (5.3 vs 7.1) and the
  optimisation levels (-O1/-O2/-O3, `-g` for unoptimised); libraries mix levels per file.
- `$at` appears in IDO output (assembler expansion of compare-and-branch and indexed addressing): it is not a sign
  of hand-written code there.
- Public SDK sources (libultra) are the best draft when the function is a library routine: compile them with
  the library's recipe before writing anything.
- IDO -O1/-O2: which variables get saved registers ($s0..) follows declaration order and the result type: when the
  saved registers come out permuted, reorder the declarations or fix the declared result type before anything else.
  A plain `register` storage class is ordinary C and allowed; `register ... asm("$n")` is not plain C.
- SDK-style library code built with IDO is often -O1 (not the title's -O2): try the level before rewriting.
