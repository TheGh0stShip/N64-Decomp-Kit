# Source shapes that decide a match (GCC 2.8, SN `cc1n64`, `-O2`)

Collected while finishing Sydney 2000 (C++ in origin, compiled by SN GCC 2.8 with
`-O2 -G0 -mcpu=vr4300 -mips3`). Each item is a difference seen in the assembly and the
source form that produced the target's side of it. They are compiler behaviour, not facts
about one game; most also hold for KMC GCC 2.7.2. The two lists were written by separate
workers on different code (the startup runtime and the event overlays), so a few items
appear in both in different words; they are kept because the examples differ.

For a draft that is within a few instructions of its target, read the list for the
difference class the diff reports (scheduling, register, operand order, branch layout)
before trying edits at random.

## From the startup runtime (constructors, containers, math, particles)

1. Use a real disassembly of the ROM range, not only the m2c draft. The m2c draft
   can stop early (it treated the `addu v0,s0,zero` return copy as the end and
   dropped the trailing stores). Use `n64dk disasm` to read the full linked
   range with rabbitizer.

2. Constructor tail `jal member_ctor; ... addu v0,s0,zero; li v1,N; sw v1,0(v0)`
   (trailing field stores addressed off v0, not s0): declare the called
   constructors as returning a value (`extern int f();`, not `void`). With
   `void` externs GCC keeps `this` in s0 for the stores and copies to v0 last;
   with value-returning callees the return copy is hoisted and the stores go
   through v0. This is the single switch for the whole "ctor returns this"
   family. Pass `this` explicitly to the base ctor (an empty argument list
   changes the a0/lui scheduling).

3. Float constants loaded `lui at; lwc1 fN,lo(at)` from .rodata are literals
   (`1.5f`), not externs: read the 4 bytes at the address and write the value;
   t.sh then reports the .rodata section as matched.

4. A stack frame that is allocated but never used (`addiu sp,-0x10` with no
   saves) comes from an unused local array: `char pad[16];`.
   Comparison operand order in beq/bne follows source order (`a != p` vs
   `p != a`).

5. Inlined sub-object initialisers show up as `addiu v0,s0,OFF; sw zero,OFF(s0);
   sw zero,4(v0); ...`: write `p = this + OFF; *(int*)(this+OFF)=0; *(int*)(p+4)=0;`.

6. Indexed array inside an object: `addu v0,s0,v0` (base first) came from a
   struct member array `((struct T*)this)->arr[i]`; pointer arithmetic
   `(int*)(this+0x138)` gives `addu v0,v0,s0`.

7. Arrays of member objects constructed in a loop with `li s0,N-1; li s3,-1; ...
   addiu s0,-1; bne s0,s3`: `for (i = N-1; i != -1; i--) { ctor(p); p += SIZE; }`.

8. Small struct initialisers where the sub-object address (`addiu v1,v0,OFF`)
   is formed late, right before its stores (not hoisted next to the first
   use): call a `static __inline__` setter, e.g.
   `vset((struct V*)(this+0xD8), 1.0f, 0.0f, 0.0f)`. Open-coded stores let CSE
   hoist `this+OFF` into a different register early.

9. Packed-colour expression read three times from one byte field
   (`lbu; sll 8; or; sll 16; or; or 0xFF000000`) after a store of the same field
   in both arms of a float->unsigned conversion: write the field read inline
   each time (macro style, `RGBA(x,x,x)` with `x` = `this->field`), not via a
   cached temp. The temp version sinks the store and changes registers.

10. A member object constructed inline (call to its base ctor with
    `this+OFF`, then a vtable store at `OFF+0xB4` and field stores addressed off
    the member register) is a `static __inline__ char *mctor(char *m)` helper
    called with `this + OFF`. Writing the stores open-coded in the outer ctor
    also works when the offsets fold, but the inline helper reproduces the
    register use exactly (matched func_800CA860 first try).

11. Unrotated loop (`test at top ... j back to test`) while strength reduction
    still happened: GCC 2.8 refuses to duplicate the exit test when the test
    contains an inline-function call (block notes). `for (j = 0; j < n8(); j++)`
    with `static __inline__ unsigned n8(void){return 8;}` reproduced the
    shape. A plain `goto` loop also stays unrotated but loses loop
    optimisation (no giv), so prefer the inline-in-condition form.

12. Extern float args: a callee taking floats after an int/pointer first arg
    gets them in a1..a3 via mfc1 only when it is prototyped
    (`extern int f(void *, float, float, float, float);`). Unprototyped calls
    promote to double and change the frame size.

13. Random-number idiom `seed = seed*16807 & 0x7FFFFFFF` (shift/add chain
    a*5, *15, *32+a, *7) followed by `((seed>>15) * n) >> 16`: the store of the
    new seed comes AFTER the multiply when the range is a parameter of an
    inline helper: `static __inline__ unsigned rnd(unsigned n){ seed = ...;
    return ((unsigned)seed >> 15) * n >> 16; }` called as `rnd(obj->count)`.
    Open-coding it stores the seed first and shuffles registers.

14. A store that both branches of an `if` reach (branch target lands on the
    `sw` after the guarded block) means the statement is outside the `if` in
    the source; check branch targets against the instruction index before
    nesting statements.

15. A global read hoisted to the very top of the prologue (`lui s0; lw v0,
    G(s0)` before the callee-saved spills), with an earlier-in-source store
    sitting in the delay slot of the test: read the global into a local first
    (`char *cur = G; this->x = y; if (cur) ...`).

16. Field reads of a global struct keep `addiu v0,v0,%lo(G)` plus small
    offsets when the global is declared as a struct and read through
    `f = &G; f->w; f->h`; byte-offset casts on a char array fold the offset
    into the %lo instead.

17. Strings that live in .rodata among other functions' literals: refer to
    them as externs (`extern char D_8008A0F0[];`) so the function's own
    .rodata (float literals) still lines up; inline string literals would be
    placed next to the floats and break the section match.

18. Struct/vector copies `dst = src` field by field with a late
    `addiu vX,s0,OFF` base come from a `static __inline__ vcopy(Vec3*,Vec3*)`;
    `x & ~0x600` shows as `addiu v1,zero,-0x601` (not ~0x601).

19. A multiply by a constant that GCC would normally expand to shifts
    (`x*0x7FFF`, `x*0x147`) but which shows as `li; mult; mflo` comes from
    an inline helper whose factor is a parameter:
    `static __inline__ int scale(int v, int k){ return v*k >> 15; }` called as
    `scale(bank->volume, 0x7FFF)`. The constant reaches the multiply only after
    expansion, so no shift sequence is synthesised.

20. Two different pointers to the same member object (one formed as
    `&((struct T*)this)->slot[idx]` for call arguments, one as
    `(char*)e + OFF` for field accesses) keep two registers in the target;
    using one pointer for both lets CSE merge them.

21. A union in a definition struct: `lw v0,0x1C(a0)` (callback) and
    `lhu v0,0x1E(a0)` (value) at overlapping offsets is a union of a function
    pointer and {short; unsigned short}.

22. A float zero that the target keeps in an FPU callee-saved register and
    stores with swc1 (instead of mfc1 + sw from the argument register):
    pass the call argument as the just-stored field (`f(obj, this->fieldE0)`)
    rather than the zero variable itself. This also fixed the f20/f22
    assignment of the parameter vs the zero.

23. A two-case switch compiled as `beq 5; slti 6; bnez default; beq 7`
    (a decision tree rather than two equality tests) needs a third, empty case
    below the lowest one (`case 4: break;`) to make GCC build the tree.

24. A small constant that the target keeps in a callee-saved register and
    compares with `slt rX, rY, sN` (instead of `slti`) is a local variable
    initialised once (`int win = 0x5A00;`) and used inside a loop; loop
    invariant motion hoists it before combine can fold it into slti. An inline
    helper parameter does NOT achieve this for comparisons (it does for mult,
    see 19).

25. Arrays of 20-byte records walked by a loop: indexing per iteration
    (`c = &TABLE[i];`) gives the single induction pointer the target has;
    walking a separate pointer (`c++` in the for header) adds a second giv.

26. Unsigned-to-float conversion (`(float)(unsigned)x`) shows as
    `cvt.d.w; bgez; ldc1 2^32; add.d; cvt.s.d` with a 4294967296.0 double in
    .rodata; write the cast and let the double constant land on its own.

27. sqrt of a sum with a literal zero term kept as `mtc1 zero,f12; add.s
    f12,f2,f12`: accumulate into a local initialised to zero
    (`float s = 0.0f; s = x*x + s; s += z*z; return sqrtf(s);`). Inline
    `sqrt.s` + `c.eq.s f,f` + call is GCC expanding sqrtf with an errno
    fallback; declare `extern float sqrtf(float);`.

28. A global scalar load that the target keeps AFTER a run of stores through a
    struct pointer (`sw zero,4(a2); ... lw a0,seed`) while yours hoists the load
    above them: GCC 2.8 assumes a plain scalar global cannot alias a struct
    member store (MEM_IN_STRUCT_P heuristic). Declare the global as an array
    (`extern int seed[1]; seed[0] = seed[0]*16807 & 0x7FFFFFFF;`) and the load
    stays below the stores; this also fixed the a0/a1 allocation downstream.
    Conversely a scalar-global load hoisted above struct stores means a scalar.

29. Tail order of two stores in one arm: the targets store order is the
    reverse of the obvious source order when one value needs a load
    (`e->f38 = G->slot[i]; e->state = 1;` gave `lbu; sb state; sb f38`).
    Swap independent stores when only their order differs.

30. Constants that the target loads into callee-saved registers in the
    PREHEADER of an inner loop (re-executed every outer iteration, e.g.
    `addiu s6,0x1E; addiu s5,0x88; lui s2,0xFF` right before the inner test)
    while other invariants (-1, a `lui` of a global) are hoisted to the
    function top: the source assigned those constants to locals just before
    the inner loop (`s2E = 0x1E; col = 0xFFFFFF; while (1) { ... p->f = s2E; }`).
    Literal constants in the body get hoisted out of both loops or not at all.
    An inner loop `addiu s1,-1; beq s1,-1,exit; body; j test; addiu s1,-1` is
    `while (1) { cnt--; if (cnt == -1) break; ... }` (`while (cnt--)` rotates).

31. A random/inline result computed into v0 and copied to another register
    (`srl v0,t1,16; addu a1,v0,zero; andi v0,v0,3`) with the copy only used
    as a 16-bit store later: the variable is `short n = rnd(15);` (narrower
    than the return type); the test reads the wide value and the short copy
    lives on. With `unsigned`/`int` the copy is coalesced away.

32. Branch-arm order in an if/else that clears vs subtracts: the arm at the
    fall-through is the then-arm, so `slt; bnez sub` with the clear code
    falling through is `if (k >= len) { clear } else len -= k;`. A value
    joined from two arms where one arm stores 0 straight into the loop
    counter's register (`j join; addu s1,zero,zero`) and the other does
    `s1 = a0` comes from `if (!c) cnt = 0; else { k = 0; ...; cnt = k; }`.

33. Particle/record initialisers called repeatedly (`p = alloc(); p->a = ..;
    ...`), with constants that the target keeps in callee-saved registers
    across a loop (`lui s7,0xB2FF; lui s6,0xFF`, floats in f22/f24 loaded
    before the loop) while one constant stays inside (`addiu t0,0xC3`): the
    fields are set through a `static __inline__ pinit(p, id, a, b, fa, fb, ...,
    col)` helper whose parameters carry the constants. Parameter pseudos have
    long lifetimes, so loop.c's cost check moves them; literal constants in
    open-coded stores have lifetime 1 and stay in the loop. Where the vector
    loads sit relative to the other stores is decided by where the helper
    reads the source vector into locals (`x = v->x + r; ...` before or after
    `p->b = b; p->a = a;`); reading through the pointer directly in each store
    interleaves load/store pairs (alias with p), locals load all three first.

34. Writes to a member sub-object at a large offset that the target addresses
    as `addiu v0,s1,0xE4; swc1 f8,0x40(v0)` (base + small offset, not the folded
    `0x124(s1)`): the store goes through a `static __inline__` helper taking a
    pointer to the sub-object (`setpos((Sub *)(this + 0xE4), &q)` with
    `o->pos.x = v->x`). Same for `lw v0,0xC0(a0)` after `addiu a0,s1,0xD0`.
    A call result used once as a factor (`cvt.s.d f0` then three `mul.s` by f0)
    is passed straight into the inline (`vscale(&p, &d, (float)rnd(n))`); a
    named float temp moved it to f8.

35. A function whose .text is exact but whose first .rodata literal sits at an
    address that is 4 mod 8 while it also has a double (the float lands 4 bytes
    early in a single-function compile) shares its translation unit with the
    previous function, whose last float occupies the first word. This cannot
    be fixed in the function's own C; it matches only when compiled together
    with that neighbour. Check the word before the first literal.

36. The same float literal appearing twice in a function's .rodata (here
    7680.0f at +0x0 and +0xC) means one use came from an inline function:
    GCC 2.8 integrates the inline's constant pool separately, so the copy
    is not merged. Put that one multiply in a `static __inline__ int fx(float
    v) { return v * 7680.0f; }` and keep the others in the body. A literal
    the target keeps in a callee-saved FPU register across a call and reuses
    after an if/else join is a local (`float fs = 7680.0f;`).

37. A load that the target refuses to schedule above a preceding store
    (`swc1 f6,0xDC(s3); lw v0,0xE4(s3)`) although the addresses obviously
    differ: the store ends a basic block. Typical source: the same assignment
    in both arms of an if/else (`if (c) o->dc = a*fs; else o->dc = a*k*fs;`);
    cross-jumping merges the common tail (`mul; trunc; swc1`) and leaves a
    label after it. Computing a temp in the arms and storing once after the
    join lets the scheduler hoist the next load.

38. A switch whose cases have identical bodies but the target still tests
    each value in a balanced tree (`beq 2; sltiu 3; beq 1; ... beq 3; beq 4`)
    and lands cases on consecutive instructions of one block: each case has
    its own copy of the body (`case 3: ...; break; case 4: ...; break;`),
    merged afterwards by cross-jumping. Grouped labels (`case 2: case 3:
    case 4:`) become a range test. When every case ends in the same call
    sequence that keeps values in s-registers across both calls, write the
    whole tail in every case too.

39. Loop over records where the target's strength-reduced pointer points at
    an odd field (`addiu s0,v0,0xA1A`, all other fields at negative offsets
    from it): loop.c combines the record-field givs into the one whose use
    comes LAST in the body. Order the field stores so the field the target
    uses as the base is the final store (`s->h2 = 0; s->c8 = -1; s->f4 = -1.0f;
    s->bA = 0;`). Also: a then-arm that falls through to the "search" code and
    a taken branch to the short arm is `if (i >= n) { search } else { short }`;
    a search loop that leaves its result in v0 from two exits
    (`j join; addu v0,a0,zero` / `addu v0,zero,zero`) assigns a separate
    result variable on each exit rather than reusing the loop index.

40. Particle spawn blocks with several random terms (emitters func_800EB38C):
    six float literals that the target loads together right after the call
    (`lwc1 f4..f10` before the first random multiply) are parameters of a
    `static __inline__` helper (`vrand(p, ax, ay, az, sx, sy, sz)` doing
    `p->vx = rnd()*K*sx + ax; ...`); open-coded literals are loaded one by one
    at each use. The .rodata order of such literals follows the helpers
    argument list. Where the scheduler places `pos - half` relative to the
    random product (sub.s after vs before the rnd chain) is decided per term by
    whether the random factor comes from an inline returning a float
    (`a = x - h + frand(w);` with `frand(w) = rnd()*K*w`) or is open-coded; the
    target mixed both (x and z through frand, y open-coded), so try each term
    separately. Compute the three components into locals and store them after
    (keeps the seed in a register between draws, no reload).

41. Float values that the target keeps in stack slots and copies to globals
    with `lw v1,X(sp); sw v1,G` (integer registers, no FPU move) while a
    compare reads the same slot with `lwc1`: (a) for incoming arguments
    (`sw a1,0x24(sp); sw a2,0x28(sp)` at entry) the pair is a small struct
    passed by value whose members are int-typed (or a float/int union):
    `typedef union { float f; int i; } U; typedef struct { U x, y; } V2;
    void f(T *this, V2 v, int mode)`, compare `v.y.f`, copy `G.x = v.y`.
    Plain float params get f20/f22; a float struct gets lwc1/swc1 copies.
    (b) for a local loaded from memory before a call and stored to a global
    after it (`lwc1 f0; jal; swc1 f0,0x10(sp)` ... `lw v1,0x10(sp); sw v1,G`):
    the local's address is taken by a type pun, `float t = cfg[n].f4; ...
    G = *(int *)&t;` (int-typed global). `volatile float` gets the slot but
    reloads with lwc1; a plain float gets f20.
    A compare `c.lt.s f2,f0` with the zero materialised first in f2
    (`mtc1 zero,f2; lwc1 f0`) is a block-scoped local `float zero = 0.0f;
    if (zero < v.y.f)`; the literal form gives the zero in f0.

42. Operand order of `addu a0,s0,s3` (index product first, `this` second)
    followed by `addiu a0,0x10F8`, when the same slot address is formed
    elsewhere as `addu a0,s3,(s0+0x10F8)`: write that one use with integer
    arithmetic, `(char *)(i * 0xDC + (int)this) + 0x10F8`. Pointer forms
    (`(char *)this + i*0xDC + 0x10F8`, `i*0xDC + (char *)this`, array
    indexing) are all canonicalised to pointer-first or CSE'd with the other
    use.

43. Several failure exits that all jump to ONE `j epilogue; li v0,-1` block
    placed in the middle of the function (right before the success call),
    with the last test branching around it (`bne fl,0x80,call`): the
    `return -1` is written once, inside the last check, and every other
    failure jumps to it (`if (fl == 0x80) { fail: return -1; }`, earlier
    checks `goto fail;`, and the function's fall-off path `goto fail;`).
    Separate `return -1` statements are cross-jumped onto the LAST copy
    instead (the block lands after the call). Also seen in the same
    function (heap resize): a parameter rounded in place
    (`addiu a2,0x23; and a2,a2,v0; addiu a2,-0x14`, the -16 mask register
    shared with a later `data - 16`) is the accumulator form
    `n += 0x23; n &= ~0xF; n -= 0x14;`; one register holding the next block
    pointer and later the new header pointer (and set to 0 on one path) is a
    single variable reused in the source.

44. If/else-if chains where each arm stores a value to one global plus an
    id to another (`D.id = K; G = v;`): when the target loads the value
    first and puts the G store in the `j` delay slot, the source wrote the
    value store first (`G = v; D.id = K;`); writing the id first makes GCC
    sink the G stores into one shared block, which changes every branch
    offset. A float parameter that the target homes at entry
    (`sw a1,0x24(sp)`) and later copies with `lw/sw` into a float global is
    copied by type pun (`G.i = *(int *)&arg;` with `union { float f; int i; } G`);
    the pun takes the parameter's address so it stays in its home slot.


## From the event overlays (game logic, nested overlays, switches)

1. Nested-overlay delta from a `j`: an internal `j T` whose target is not inside the listed
   function means the code is linked at another base. delta = T - rom_offset(landing insn).
   Example: func at ROM 0xF9864, `j 0x8007B7BC` lands on ROM 0xF98AC -> delta 0x7FF81F10, VRAM
   0x8007B774. Use that delta for d.sh, t.sh and ok.sh. `jal` to externals stays as in the ROM.
2. Float constants loaded with `lui $at, hi; lwc1 $fN, lo($at)` are compiler literals (constant
   pool in .rodata), not extern variables: write the literal (read the value from ROM at
   address - delta). An extern variable is addressed through $v0/$v1 instead of $at.
3. Accumulator form: when the target computes `mul.s f2,f2,f0` (destination equals first source,
   value kept in one register across several ops), write it as compound assignments on one
   variable (`f = a; f *= b; if (..) { f *= hi - lo; f += lo; }`). A single expression
   `f = a*b` / `f = f*(hi-lo)+lo` loads into other registers and swaps operands.
4. Delta for a function with no `j` of its own: neighbouring code in the same nested overlay
   shares the delta. Find a `j` just before the function whose landing is unambiguous (e.g. it
   jumps to the `lw ra` epilogue of its own function) and use T - rom(landing). Confirm with a
   float literal: the right delta makes the literal at (address - delta) a round value (30.0,
   0.5...). work/delta.py ROM [WIN] [RODATA_VRAM] lists candidates and checks the literal.
5. Loop with the test at the top, a `j` back to it at the bottom, and loop invariants (li -1)
   hoisted above it: `while (1) { if (i >= N) break; ...; i++; }`. A `for` loop is rotated
   (test at the bottom); a goto loop is not treated as a loop, so invariants are not hoisted.
   With an unsigned char counter the `andi 0xFF` sits at the loop head and `addiu` in the j delay slot.
6. Siblings: the same source with only the struct offset changed matched three relocated copies
   (func_80087E68, func_800DB3F0, func_800E295C), each at its own delta.
7. Two float loads multiplied: `f = *a * *b;` as one expression gives `lwc1 f0,a; lwc1 f2,b;
   mul.s f2,f0,f2`; `f = *a; f *= *b;` gives `lwc1 f2,a; lwc1 f0,b; mul.s f2,f2,f0`. Pick by
   which register the first load lands in. Sibling functions differ here, so check each one.
8. Switch with a jump table: read the table from ROM at (table VRAM - delta) to map each case to
   its block. A case whose block is the tail of the previous cases block is a C fall-through
   (`case 0: case 1: f(); /* fall through */ case 5: g(5); x = K; break;`). Identical tails of
   later cases (`g(..); x = K; break;`) are merged by cross-jumping into one `j` to a shared
   call, so write the full tail in every case and let the compiler merge it.
9. Register order of loop-invariant pointers follows declaration order (first declared gets the
   lower s-register when both are equally used), and the prologue order of their setup follows
   declaration order too. A stack buffer passed by address inside a loop is hoisted as
   `addiu sN,sp,X`; to get that setup before the other pointers, declare `char *pb = buf;` early
   and pass `pb` (passing `buf` directly sets it up last).
10. CONSTRUCTOR TAIL THROUGH $v0 (big one, matched every ctor in this bank): when a function
   returns `this` and, right after its last call, does `move v0,s0` and then addresses all later
   stores through $v0 (`li v1,K; sw v1,0(v0)`), declare the called base/member constructors as
   returning a value (`extern void *Base_ctor(void *);` or `extern int f();`), not `void`.
   With a `void` callee GCC keeps the stores on $s0 and copies to $v0 at the end; with a
   value-returning callee (result ignored) the copy moves up and the stores use $v0. Combine
   with lesson "return this" (function returns a pointer and `return this;`).
11. Finding the delta of a function that has neither `j` nor jump table but does use a literal:
   config/event_bank_link_units.json records the delta of every already-matched unit
   (section vram - rom_start). work/near.py ROM prints the nearest non-container deltas before
   and after; read the literal with each and keep the one that gives a round float (2.5, 100.0,
   1/4096). Seven relocated constructors matched this way in one pass.
12. Member-array construction (`li sN,COUNT-1; li sM,-1; loop: jal ctor; addiu sN,-1; bne sN,sM`)
   is `M *m = this->arr; int n = COUNT-1; do { ctor(m); m++; } while (--n != -1);` with
   `M *m` declared before `int n`. Do not add an extra copy variable for `this` (`T *r = this`):
   it shifts every s-register.
13. Array element address operand order: `((u16 *)((char *)s + OFF))[i]` gives
   `addu v0,v0,s0` (index first); a struct member array `s->tbl[i]` gives `addu v0,s0,v0`
   (base first). Switch between the two when the only diff is addu operand order.
14. A condition computed into a register and then never used (`lw; beqz; li v1,0; lw; sltu v1`
   with no consumer) is a test whose two branches compiled to identical code and were merged
   after the condition was already emitted: `if (cond) f(x, 7); else f(x, 7);`. Plain dead
   assignments (`t = cond;`), unused inline results, or `cond ? 7 : 7` are deleted entirely.
15. The linked delta of a function with a jump table: read the table with a candidate delta and
   subtract it from each entry; the right delta gives ROM addresses inside the function that land
   on case-block starts (wrong deltas give garbage).
16. `x == 3 || x == 2` with constants is folded into a range test (`addiu -2; sltiu 2`). When the
   target compares each value (`li v0,3; beq; ...; bne v1,s0`) and the second constant already
   lives in a saved register, the second constant is a variable: `int two = 2; ... f(.., two);
   if (m == 3 || m == two) flag = 1;`. Reusing one s-register for a pointer and later for a
   constant means two block-scoped locals (`{ char *p = D; ... } { int two = 2; ... }`).
   Prefer `if (a || b) f = 1;` over `if (a) f = 1; else if (b) f = 1;` (register choice differs).
17. `sw a1,0x2C(sp); lbu a1,0x2D(sp)` at entry (argument spilled to its home slot, then one byte
   other than the low one re-read) is a small struct passed by value: `typedef struct {u8 a,b,c,d;}
   Arg; void f(void *s, Arg arg) { g(.., arg.b); }`.
18. Float expressions stored straight into fields (`p->x = t*C1 + C2; p->y = t*C3 + C4;`) let
   the scheduler interleave both products before the adds, with the literals in source order;
   staging them in locals first changes the register allocation. A later call that passes the
   stored field reloads it from memory with `lw a2` (write the field read again, not the local).
19. A global read that the target performs before an unrelated store (`lw v1,G; li v0,K;
   sw v0,off(s0); bnez v1`) is a value captured into a local before that store
   (`v = G; p->x = K; p->y = L; if (v == 0) ...`). Reading the global in the `if` lets the
   stores go first. Permuting the plain stores alone does not reproduce it.
20. A local array initializer (`u8 t[4] = {0,1,3,6};`) compiles to `lwl/lwr` + `swl/swr` from an
   anonymous .rodata block. When the function's other literals sit elsewhere in .rodata (the
   single-function compile places them all together and the literal lands at the wrong address),
   name the initializer bytes as data instead: `typedef struct { u8 b[4]; } T4; extern T4
   D_80070860; T4 t = D_80070860;` gives the same unaligned copy and leaves only the literal in
   .rodata.
21. Repeated `addu` moves of one pointer (`addu v0,v1; addu a0,v0; addu v1,a0`) between field
   reads mean the source re-reads the stored pointer field each time (`#define CUR (*(R **)(s +
   OFF))` and `CUR->a`, `CUR->b` after `CUR = ...`); CSE turns each re-read into a register copy.
22. Call-argument setup order: a call written directly evaluates constant args late (one lands
   in the jal delay slot); the same call made through a `static inline` wrapper whose parameters
   carry the variable args (`static inline void fade(int h, int v, int on) { g(&M, h, v, 0x3C, on,
   0); }`) loads the variable args first and the wrapper's constants in the order of the inner
   call. Try a wrapper when only the order of argument loads around the final jal differs.
23. If/else arm order: GCC lays out the then-arm first and jumps over the else. When the target
   computes the "complicated" value first and jumps over a constant (`lbu ...; j join; li v0,3`
   at the join), write the condition so the complicated arm is the then-arm
   (`if (id != 8) k = tbl[id].kind; else k = 3;`).
24. Vector code built from tiny `static inline` helpers (`vadd(d,a,b)`, `vsub`, `vscale(d,a,k)`)
   reproduces the field-by-field lwc1/add.s/swc1 interleaving, including the odd reload of a
   just-zeroed component (`sw zero,X; lwc1 f2,X`). Hand-expanding the same arithmetic tends to
   get the register numbers or the evaluation order wrong.
25. OPEN (not solved, 2 near misses func_80077478 / func_80077FC8): target keeps an index product
   (i*0x6990) in a register and re-adds the base (addu v0,a1,a0) separately in each arm of an
   if, one copy hoisted into the branch delay slot; every C form tried (s[i].f, byte offsets,
   offset variable, inline accessors) lets CSE share the sum. Next idea to try: a separate
   inline per arm, or the base pointer passed through a non-inlined-looking expression.
26. Store into a field of a global that is also passed by address (`lui a1,hi; addiu a1,lo;
   sw v0,0x1C(a1); jal f(.., a1)`): declare the global as a struct and write `G.field = v;
   f(&G)`. With `char G[]` and `*(int *)(G + 0x1C)` GCC builds a second %lo address for G+0x1C.
27. A statement after the whole switch (common tail reached from every case and the default)
   shows as cases that `j` into the middle of another case's last call: the cases share the
   final `jal` and its tail. Write the tail once after the switch and let each case end in
   `break;` (the cases' own calls are cross-jumped onto one jal by GCC).
28. A call made only after an if/else in the target (the then-arm `j`s to the call) is outside
   the if in the source: if the only diff is a `j` landing a few instructions later than yours,
   hoist the trailing call out of the else-arm.
29. A boolean built as `li a1,0` in a branch delay slot, then `bnel ...; li a1,1` and a final
   `beqz x; nop; li a1,1` that several tests jump to (the first test jumping straight to the
   `li a1,1`) is a value-producing logical OR: `flag = a == 5 || b != 1 || c != 0;`. Nested
   `if (..) flag = 1; else if (..) flag = 1;` gives bnel for the last test and swaps a0/a1. Read
   the branch targets carefully: the first `beq` lands on `li 1`, i.e. the condition is `==`.
30. GCC 2.8 alias rule (MEM_IN_STRUCT): a load of a plain scalar global is scheduled above a
   store to a struct field (they are assumed not to alias). If the target keeps the global load
   after the field store, declare the global as a one-member struct (`typedef struct { unsigned
   seed; } Rng; extern Rng D_800F13F0;` and use `.seed`). Pointer-cast field access did not help.
31. .rodata shared with the previous function of the same TU: when the function's first literal
   sits 4 bytes past an 8-aligned address (e.g. 0x80078B0C) and the single-function compile puts
   it at 0x...08, define the previous function's last literal first as data:
   `const float D_80078B08 = 1.92f;`. That fixes every %lo offset and the section compares equal.
32. Float literals must reproduce the exact bits: print the shortest decimal that round-trips
   (`0.78539807f` for 3F490FD9, `0.01745329f` for 3C8EFA34); a rounded pi/4 or deg2rad is off
   by one ulp and only shows as a .rodata DIFF.
33. A saved global restored at the end through a copy (`beql v0,zero,exit; addu v1,t2` on loop
   exit, then `beql v1,zero; li v1,1; sw v1,G`) is a block-scoped copy:
   `{ unsigned x = saved; if (x == 0) x = 1; G = x; }`. Assigning to `saved` itself or a ternary
   gives bnez + two stores.
29. A boolean built as `li a1,0` in a branch delay slot, then `bnel ...; li a1,1` and a final
   `beqz x; nop; li a1,1` that several tests jump to (the first test jumping straight to the
   `li a1,1`) is a value-producing logical OR: `flag = a == 5 || b != 1 || c != 0;`. Nested
   `if (..) flag = 1; else if (..) flag = 1;` gives bnel for the last test and swaps a0/a1. Read
   the branch targets carefully: the first `beq` lands on `li 1`, i.e. the condition is `==`.
30. GCC 2.8 alias rule (MEM_IN_STRUCT): a load of a plain scalar global is scheduled above a
   store to a struct field (they are assumed not to alias). If the target keeps the global load
   after the field store, declare the global as a one-member struct (`typedef struct { unsigned
   seed; } Rng; extern Rng D_800F13F0;` and use `.seed`). Pointer-cast field access did not help.
31. .rodata shared with the previous function of the same TU: when the function's first literal
   sits 4 bytes past an 8-aligned address (e.g. 0x80078B0C) and the single-function compile puts
   it at 0x...08, define the previous function's last literal first as data:
   `const float D_80078B08 = 1.92f;`. That fixes every %lo offset and the section compares equal.
32. Float literals must reproduce the exact bits: print the shortest decimal that round-trips
   (`0.78539807f` for 3F490FD9, `0.01745329f` for 3C8EFA34); a rounded pi/4 or deg2rad is off
   by one ulp and only shows as a .rodata DIFF.
33. A saved global restored at the end through a copy (`beql v0,zero,exit; addu v1,t2` on loop
   exit, then `beql v1,zero; li v1,1; sw v1,G`) is a block-scoped copy:
   `{ unsigned x = saved; if (x == 0) x = 1; G = x; }`. Assigning to `saved` itself or a ternary
   gives bnez + two stores.
34. Hoisted loop invariants (constants/addresses kept in s-registers across a loop) are emitted
   in the order an inline helper receives them as arguments. When the prologue sets up e.g. the
   RNG address, then the mask, then a table, then a multiplier, pass them in that order to a
   `static __inline__` helper (`rnd(&Seed, 0x7FFFFFFF, tbl, 7)`); a literal in the helper body is
   not hoisted at all, and the s-register numbers did not follow this order (func_800FE21C, near).
35. Two switch cases whose different comparisons (`slt v0,..`) feed one shared `beqz v0` (one case
   `j`s into the other's beqz with its slt copied into the delay slot) come from a flag set in
   each case and one test: `case 3: ..; c = a < t; goto decide; case 4: c = b < t; decide:
   if (c) f(); else g(); break;`. Use a fresh variable for the flag (reusing another local
   changes the register to v1). Writing the if/else in both cases is not cross-jumped.
36. A switch selector loaded before unrelated stores at the top (`lw a0,4(s0); lw v1; lbu a1,
   sel(a0); ...; sh; sh`) is captured in an `int` local first (lesson 19). A `u8` local adds an
   `andi 0xFF` before the bounds check.
37. Indexed store through a global pointer (`lw v0,G; ...; addu v0,v0,v1` with the index product
   computed in v1 and the base loaded into v0): declare the global as a pointer to a struct that
   contains the array (`typedef struct { Team teams[8]; } GL; extern GL *G; G->teams[i].f = x;`).
   `G[i].f` with `extern Team *G` (or a local copy, or byte arithmetic) swaps v0/v1 and the sll
   operands. Same rule for `this`: `((S *)s)->lanes[i].res` gives `addu v1,s2,v1` (base first)
   where byte arithmetic gave index first.
38. An unrotated `for` loop is not needed when the loop count is a byte field and the exit test
   uses `sltu`: `unsigned int i; Ent *e = G->ents; for (i = 0; i < G->n; i++) if (e[i].x == 0)
   break;` reproduced the rotated loop with a hoisted element pointer, and the pointer `e` taken
   once before the loop is reused after it (`e[i].kind`) even though G itself is reloaded.
39. Sibling finder: `work/sib.py NAME|ROM [THRESH]` compares opcode-mnemonic sequences (difflib
   ratio) of a worklist function against every other worklist function of similar size and marks
   the ones already matched. 0.99 means a relocated copy (only offsets/jal targets differ):
   func_800DDA38 is the copy of func_800D6B5C (delta 0x7FF94610; field offsets +0x160/+0x14/+0x154,
   announcer 0xC6, second 0x80099D70 arg 1 instead of 0). Both share the same open s1/s2 swap.
40. C++ array-of-objects destruction (GCC 2.8 vec-delete expansion) in a destructor:
   `addiu v0,base; beql v0,zero,skip; addiu s0,END; beql v0,s0,skip; addu s2,v0,zero;
   loop: addiu s0,-SZ; <virtual dtor of s0>; bnel s2,s0,loop`. The `addu s2,v0` copy is a
   second pointer variable assigned after the empty-array test (a copy across basic blocks is
   not coalesced): `a = base; if (a != 0) { p = END; if (a != p) { b = a; do { p -= SZ;
   vdtor(p); } while (b != p); } }` with END written from the object (`s + 0xD950`), not as
   `a + n*SZ`. The same macro with an empty body reproduces the leftover empty loop of a
   trivially destructible array (`addiu v0,-8; bne v1,v0` with no call). Member sub-object
   destruction = store its base vtable at +0xB4 then call the base dtor with 2.
41. Float expression shape decides both FP registers and the scheduling of unrelated integer
   loads around it. Target `lwc1 f4,x; lwc1 f0,y; add.s f4,f4,f0; lwc1 f0,z; add.s f4,f4,f0;
   div.s f8,f4,f3.0; sub.s f8,f1.0,f8` = `r = (b.x + b.y + b.z) / 3.0f; r = 1.0f - r;` (the sum
   as one expression, divide and subtract as two statements on one variable). The accumulator
   form `t = b.x; t += b.y; t += b.z;` gave the same arithmetic but moved an RNG global load
   below the float loads. A final `add.s f4,f4,f0` whose destination is the first operand's
   register is `q = <first term>; q += <second term>;` with q itself stored/passed afterwards
   (an extra `r = q` copy allocates a new register).
42. Unfolded sub-object offsets (`addiu v0,s0,0x14; lwc1 f0,0x40(v0); lwc1 f2,0x44(v0); lwc1
   f0,0x48(v0)`) come from an inline helper that takes the sub-object pointer and reads each
   field through it (`get(V3 *d, Sub *o) { d->x = o->pos.x; d->y = o->pos.y; ... }` called with
   `(Sub *)(s + 0x14)`). Passing `&o->pos` to a copy helper folds the address to s+0x54.
   Related: reusing one `char *q` local for two different sub-objects adds an `addu a0,v0`
   copy; give each its own block-scoped pointer.
43. `lui s0,%hi(G); addiu s0,s0,%lo(G)` (high part straight into the callee-saved register)
   versus `lui v0; addiu s0,v0` (separate high temp): the target used the global's address
   directly in every call (`f(&G, ..); g(&G, ..)`), letting CSE create the s-register pseudo.
   A local `Snd *g = &G;` gives the v0 temp. Matched func_800AD8E0 and func_800EAE24.
44. An if/else whose arms both end in the same call, with the then-arm `j`-ing into the middle
   of the else-arm's argument setup (`j L; addu a0,s0` landing on the shared `addiu a2,1; ...;
   jal`), is the same trailing call written in BOTH arms and cross-jumped by GCC. Writing the
   call once after the if/else gives different register use (the then-arm then loads the
   global into a0 instead of the shared s0). Same idea as lesson 8/27 but for if/else.
45. Runs of independent constant stores (matrix identity, zeroing) keep source order: when the
   target stores `0x24,0x20,0x18,0x10,8,4` zeros, then the translation, then the 1.0 diagonal
   `0x28,0x14,0`, write the inline helper in exactly that order. Fields addressed off the outer
   object register (`swc1 f22,0x4354(s1)`) are written through a cast macro of the object
   (`#define A ((Item *)(s + 0x42F4))`), fields addressed off a fresh `addiu v0,s1,OFF` go through
   an inline helper taking the sub-struct pointer. Locals holding sub-object pointers become
   extra s-registers: avoid them.
46. Float code that stores a field and then uses the value again: write the later uses as
   re-reads of the stored field, not as locals (`F(0x448) = F(0x444) * 0.2f; u = F(0x444) -
   (F(0x44C) + F(0x448)); F(0x428) = u / n; F(0x430) = F(0x428); F(0x42C) = PI / F(0x428) /
   30.0f;`). CSE turns the re-reads into register uses (and a `mov.s f4,f0` copy where the
   value must survive a literal load), which reproduced the FP register numbers that every
   local-variable form (accumulators, temporaries, operand swaps) missed. For a float compare
   the operand order in the source decides which stack slot is loaded first: target
   `lwc1 f2,0x10; lwc1 f0,0x14; c.lt.s f0,f2` is `buf[0] > buf[1]`, not `buf[1] < buf[0]`.
47. Switch on {0,1} compiled as a balanced decision tree (`beq x,1; slti x,2; beqz default;
   bnez x,default`) instead of two equality tests: add an empty case ABOVE the highest one
   (`case 2: return;` next to `default: return;`). GCC then builds the tree with pivot 1
   (complements lesson 23 of the macbook notes, which added a case below the lowest).
48. A float literal kept in a callee-saved FPR across a loop (loaded once before the loop) is a
   loop-hoisted constant. GCC 2.8 hoists a literal used once only when its pseudo lives long:
   write it as a local initialised at the top of the loop body (`float ten = 10.0f; ... d /= ten;`).
   The literal at its point of use is not hoisted. The hoisted loads' order (and thus the
   .rodata pool order and FPR numbers) follows the order of those sets in the loop body.
49. Float->unsigned conversion (`c.le 2^31; bc1tl sub; trunc; mfc1 v0; ... or 0x80000000`)
   whose result is moved `addu s0,v0` in both arms, and narrowed only at its use (`andi
   a,s0,0xFF` when passed): the variable is `unsigned char v = 0; if (..) v = (expr);`. With an
   `unsigned`/`int` variable the conversion lands straight in s0 and the copies disappear.
50. Vector add where the first component reads the destination first but adds in the other
   operand order (`lwc1 f2,dst.x; lwc1 f0,src.x; add.s f2,f2,f0`) while y/z go through
   pointer temps: in the inline helper write x as `float t = d->x; t += a->x; d->x = t;` and
   y/z as `d->y += a->y;`. `d->x += a->x` loads src first; `d->x = a->x + d->x` gets the load
   order right but swaps the add operands.
51. Destructors with arrays of polymorphic members: the lesson 40 VECDEL macro plus inline
   base/member dtor helpers ported unchanged from func_80076328 to func_800AF31C (first try);
   when the array end equals the next member's address, GCC reuses that member's register.
52. A small int variable shared by two paths (`addiu s3,1` at entry; one path overwrites s3
   with a byte field that was just compared equal to 1; a final `bne v0,s3`) is ONE local:
   `int k = 1; ... case 1: k = s->sub; switch (k) {.. case 1: s->f = k; ..} ... if (o->m == k)`.
   (func_800E62D4, near: the variable got s2 instead of s3; not solved.)


## From re-matching sources that had been shaped for another compiler

These come from the resident program, whose C had been tuned for KMC GCC 2.7.2 plus per-function
output patches and register pins. "KMC sources" below means that older shape.

1. Not everything in the worklist is SN output. ROM 0x27000-0x2A000 (GSM codec, PI/debug-port
   library) and the 3 init_two_global_constants rows have unfilled delay slots after
   `addiu sp`/`j`, `$at`/`$t6` constant registers (IDO style) or `bltzal $zero` hand-asm
   calls. SN -O2 fills every such slot, so these were parked (out/near/*.c say why).
2. Rows whose size includes trailing alignment `nop`s (next object starts 16-aligned) match
   with the size reduced by the padding (0x120BC: 0x40 -> 0x38).
3. Early return for the error case: `if (status != 0) return -1000; ...; return 0;` gives
   the target's `bnez` + both `jr ra` arms; `if (status == 0) {...; return 0;} return -1000;`
   inverts the branch.
4. Busy-wait `li 11; addiu -1; loop: bgez; addiu -1`: `int n = 11; do {} while (--n >= 0);`
   (a `for`/`while` lets the constant fold to 10).
5. Record arrays: KMC sources took `Record *r = &records[i];` and used r; SN target forms
   `sll` before `lui`: write `records[i].field` directly at each use (CSE merges them).
6. Pinned register copies of a narrow argument (`addu a0,a2` in a delay slot, then `andi a0,a0,0xFFFF`
   in the call arm): the parameter itself is `u16` (KMC sources declared it `int` and pinned).
7. Several KMC sources pinned the record pointer/base; SN reproduces the target from the plain
   `&&`-chain or two independent `if`s with `arr[i].field` (0x9064, 0x18324).
8. Unit 0x38xxx (string/heap/libm helpers) was built WITHOUT instruction scheduling: copy_string
   0x38490 is EXACT with `-fno-schedule-insns -fno-schedule-insns2`, impossible under the fixed
   flags. Needs a per-unit flag in the kit, not a C change.
9. Address sums: the order of terms in `base + a*128 + b*64` decides whether the second global
   load is scheduled before or after an earlier store; KMC-era sources staged the base in a
   local (`p = buf + b*64; return p + a*128;`), SN needs the left-to-right sum (0x189FC).
10. Size column includes trailing 16-byte alignment nops; pass size without them
   (0x120BC 0x40->0x38) — 0x189FC (0x60) matched as 0x58.
11. `if (x == -1) { result = 0; } else { ... }` + single return gives `bne; j epilogue; li v0,0`;
   an early `return 0;` inverts to beq. A header-skipping base (`lw; addiu 4; addu off`) needs
   `u8 *base = records + 4;` as its own local (else GCC folds +4 into the offset). A global
   buffer whose `lui` sits early in the block is bound to a local pointer first
   (`u32 *destination = buffer;`), used for both the call and the result read (0x60B8).
12. A pointer stored to the frame and never reloaded (`addiu sp,-8; sw v1,0(sp)`) is a
   `T *volatile saved = p;` local (KMC sources used an asm "m" constraint). A plain dead array is
   deleted by SN.
13. Loop with conditional source advance: `record[index].field = source[k]` (record indexed by the
   counter, source as `float *` bumped in the if) gives the target's single record giv and the
   split source givs; walking `record++` moves the giv split onto the record (0x18538).
14. Float fields read into locals before an aliasing pointer store (`float x = o->x, y = o->y; e->object = o; e->x = (s32)x*4;`) keep both lwc1 ahead of the sw, as in the target (0x1BE38).
15. Dot products: a `static __inline__ float dot(Vector3*,Vector3*)` gives the target f4/f6 accumulation order where the open-coded expression in the caller swaps f4/f6 (0x185A0, still near on CSE of two plane addresses).
16. Siblings of one template can need different return shapes: 0x6028 (index argument) matches
   `s32 result = -1; if (i != -1) {...; result = sig == X;} return result;`, while 0x5F90 (index
   from a call) needs `if (i != -1) { ...; return sig == X; } return -1;` so the -1 constant
   lands in v0 and doubles as the return value.
17. Arm order matters per function: `if (i != -1) {...} else result = 0;` (0x611C, 0x5E9C) vs
   `if (i == -1) result = 0; else {...}` (0x60B8) — read which arm the target lays out first.
18. Linked-list walks with the test at the top and `j` back (unrotated): `object = head; while (1)
   { if (object == 0) break; f(object); object = object->next; }` — `for`/`while (object)` rotate.
19. Null-terminated pointer tables: an index (`object = table[index++]`) rather than a cursor
   pointer keeps the table address formation after the guard branch (0x181FC).
20. Failure-last layout (`beqz -> li v0,-1` block after the success arm, success arm with v0=0 in
   the slot and `j epilogue`): write the failure as an early return
   (`if (result == 0) return -1; *output = result; ...; return 0;`), not `if (result != 0) {...return 0;} return -1;` (0x687C, 0x67CC).
21. A constant shared between a store and a later compare in one saved register, set up after a
   global's lui in the prologue: `lookupActive = one = 1; ... == one` (0x67CC); `s32 one = 1;`
   at declaration moves the li earlier.
22. Same trick again (0x1EC58): `g = enabled = 1;` puts the global lui ahead of the callee-saved constant. KMC sources pinned it (`register u32 enabled asm("$16") = 1`). Drop `volatile` on externs that KMC sources added: it blocks delay-slot filling.
23. A trailing `jr ra; nop` after a loop with no `li v0` (v0 still holds the loop test result) means the source simply falls off the end of a non-void function: drop the `return 0;` KMC sources added (0x1E0B8). Pointer-walk loops over records again needed `record = &arr[index];` per iteration.
24. OPEN: reads of D_800F1AE0+0x6C (audio configuration master level) are `lui; addiu %lo; lw 0x6C` in the target (0x1E370, 0x1E628); SN folds the offset into %lo for struct globals, char arrays, struct-pointer locals, inline accessors and constant-address casts alike. Something in the original declaration keeps the base address separate; unknown.
25. Callee-saved registers loaded with globals' %hi and constants before a wait loop, used only
   after it (0x7030): the code after the loop is itself inside an enclosing infinite loop, so loop
   invariant motion hoisted it: `for (;;) { receive(); if (msg == 669) { ...; for (;;) {} } }`.
   A store left out of an available jal delay slot (`sw; jal; nop`) is to a `volatile` global.
26. Display-list emitters: write them gbi-style with a `Gfx {u32 w0,w1;}` struct and `{ Gfx *_g = head++; _g->w0 = a; _g->w1 = b; }` (macro); the KMC `u32 *command = head; head = command + 2; command[0] = ...` form reloads/reorders differently (0x1CE98, first try).
27. read_rom 0x11E50: the KMC source carried a dead chunked-DMA loop plus pins; the ROM has only the single-DMA path. Read the target, not the old source, for control flow.
28. Byte patches inside an indexed record re-index the array in every statement (`arr[idx[i].index].bytes[2] = ...`); casting `(u8 *)&arr[...]` lets loop opt create base+2/base+3 givs (0x7EC0).
29. A callee-saved result initialised to 0 just after the first call (`jal; ...; addu s1,zero,zero` in the slot): assign `result = 0;` after that call, not at declaration (0xFEE8).
30. `if (t == 2) ... else if (t == 1 || t == 3)` that compiles to a decision tree (beq 2; slti 3; beq 1 / beq 3) is a `switch` with `case 2:` and `case 1: case 3:` (0x1AC44). Check .rodata words before treating an address as a float vector: D_80000FB8 was a sprite path string.
31. `addiu v0,%lo(sym+15); ... addiu v0,v0,-15; subu` is GCC re-deriving `sym` from the CSEd `sym+15`: write the natural `dest = ALIGN16(start); size = end - start;` (0x5310). Linker-symbol externs (segment starts/ends, ROM addresses like 0xB0127640) resolve fine by relocation.
32. Worker loops whose invariants (globals %hi, constants 1 and 666) are all hoisted into s-registers: one `for (;;)` with `if (...) continue;` tests, not a nested do-while receive loop (0x6F48, near).
33. Prologue parameter-copy order (a2 first, then a0, a1) follows the order the function copies its parameters into locals: `s32 remaining = size; u32 deviceAddress = romAddress; char *destination = ramAddress;` (0x11F00/0x11FDC; the KMC source pinned them).
34. `li v0,0` placed BEFORE `lw ra` at a shared return label (ours schedules it after): a `return 0;` inside an if-arm plus the final `return 0;` (cross-jumped into one block that sched2 keeps in order). Fixed 0x1AE48 and the earlier near 0x1AF30 (return in the first arm only).
35. Separate early-exit tests that GCC would merge when written as one condition (`type != 1 && type == 2` folds to `== 2`): write them as successive `if (...) continue;` statements; the target keeps both compares with the constants hoisted to s-registers (0x16AAC). Locals initialised between calls in the target (sw zero in a later jal slot): assign them at that point in the source.
36. Field loads through an incrementing pointer (`addu v0,s2,s5; lw a1,0(v0); addiu v0,4; lw a2,0(v0); ...`) are a `u32 *parameter = &arr[i].first; a = *parameter++; b = *parameter++; ...` walk; keep the record pointer for the flag test separately (0xD544).
37. A struct global read through a local pointer used twice (`src = &g; src->a ... src->b`) keeps `lui; addiu` base and small offsets (0x117F4); with a single use SN folds the offset. (The open 0x800F1AE0 cases re-form the base in every block, which neither form reproduces.)
38. Mixed access paths reproduce the target giv set: struct fields through a local `state = &g` pointer, the call argument as `&g.entries[slot]` (global form, gives its own pointer giv), the context through a separate extern at its own address (keeps its %hi in a saved register), outer loop as `while (1) { if (slot >= 8 || state->count == 0) break; ... slot++; }` (0x7914).
39. Per-arm `G = next; previous = next;` tails are cross-jumped by SN into one shared `addu`; writing `G = next; previous = G;` keeps one copy per arm with the store before the j (0x15080). Swap if/else so the multi-statement arm falls through and the single store sits in a bnel slot.
40. A 20-word lw/sw x4 copy loop (`bne src,end`) is an 80-byte struct assignment (`activeVideoMode = videoModeSource;`), not a hand loop (0x11C54/0x11D50).
41. Display lists passed by reference (`Gfx **head`): macro on `(*head)++`; the unrotated record loop with hoisted constants is `for (i = 0; i < count(); i++)` with an inline count (runtime lesson 11) - matched first try (0xE37C).
42. Runs of constant stores into a local struct come out in source order modulo small scheduler swaps; when only adjacent constant stores are swapped, reorder those field assignments (0x1ED70).
43. Vertex loops (0x12ECC): re-index `object->outputs[current][index]` in every store; read `source = object->source` before the count guard; scale with in-place `v *= 2048.0f` before the stores; the order of the trailing `index++; source++;` sets the order of the two addiu. Field names in the old struct were swapped (check which offset feeds which compare).

## From finishing near misses (what turned a parked candidate into a match)

A second kind of worker took only parked candidates, read what the permuter had changed in its
best attempt, and finished the last differences by hand. These are the moves that decided a
match, in the order they are worth trying.

1. **Check every call against the callee's matched definition first.** A draft passes whatever
   an argument register happens to hold. `beq ..; li a1,0x400` in a delay slot, with the
   fall-through call doing `addu a0,s1` in its `jal` slot, did not mean a scheduling problem:
   the callee takes one argument and the 0x400 belongs to a later call. Two functions matched
   at once. The reverse also occurs: a register that "happens" to hold a table index before
   `jal f(s)` is a real second argument (`f(s, D_80077620)`), and a call that stores constants
   into `0x10(sp)`/`0x14(sp)` and reloads the same caller-saved registers afterwards has six
   arguments, not three. `n64dk prototype-audit SRC --candidates NEAR --names NAMES --delta D`
   lists the mismatches. On the first run over 27 hinted calls, two functions matched from the
   fix alone (a pass-through second parameter that looked unused; a second argument whose
   field store sat in the `jal` delay slot). Most of the other mismatches were the *definition*
   being truncated (an assert taking file, line and message defined with no parameters): the
   bytes are the same either way, so the target disassembly around the `jal` decides, and the
   definition is the one to fix. Passing an incoming register that is still unchanged at the
   first call compiles identically, which is why truncated callers go unnoticed too.
2. **Index-first address** (`addu a3,idx*SZ,ptr`) where every pointer form gives base-first:
   integer arithmetic with the index term first, `e = (Ent *)(s->cur * sizeof(Ent) + (int)s->ents);`.
   Pointer plus integer is canonicalised pointer-first; integer `+` keeps source order. The
   opposite case (base loaded first, `lw v0,G; addu v0,v0,off`) is a block-scoped local holding
   the element address (`{ Ath *a = &G->a[i]; ... }`), one local per recomputation.
3. **A constant set inside an otherwise hoisted loop** (`li s5,7` in the delay slot of the head
   test, a retry branch landing one instruction past it): the retry is a `goto`, not a loop,
   and the constant is a block-scoped local assigned after the head test:
   `while (1) { unsigned k; if (budget <= 0) break; k = 7; retry: do { ... } while (0); if (..) goto retry; }`.
4. **Hoisted float divisors in `.rodata` order**: declare them as loop-body locals at the top of
   the loop in pool order (`float sc = 32.767f, ten = 10.0f;`) and compute where the target
   does. A literal used twice in a loop body that the target reloads each time goes through a
   `static __inline__` helper parameter. Literal order in `.rodata` follows the order of the
   loads in the instruction stream, so a wrong order is a scheduling symptom, not a source-order one.
5. **A register copy before a second use of a field** (`addu v0,a0,$zero; lw v0,0x1C(v0)`): the
   source read the field again (`p = PC(0x168);`) instead of reusing its local; CSE leaves the copy.
6. **A flag must be `int`** for the false-first form (`if (a || b) k = 0; else k = 1;`) to give
   `beql ..; li v1,1`; an `unsigned char` flag adds an `andi` and moves it.
7. **Shared tails**: a case that jumps into the middle of a later case comes from cross-jumping
   two identical bodies, which needs both to end the same way; see where the `bne` of the
   condition lands and put the common store after the `if`. Two early `return 1` tests whose
   shared return block sits at the top are `if (v < 0) { fail: return 1; } if (..) goto fail;`.
8. **`do { ... } while (0)`** around a call or a group still changes scheduling where a plain
   block does not (argument setup kept after preceding byte stores; s-register order of a
   seed and a mask). The permuter finds these; keep only the ones that matter.
9. **One callee-saved register holding 1 from the first byte store on** (`li s2,1; sb s2,..` and
   the same register for later 1s): the first store takes its value from an `int` parameter of
   a static inline (`attach(o, 1)`); with a literal or a `char` parameter the store gets its own `li`.
10. **Stack arrays**: the first-declared array is the one rematerialised per call; slots follow
    declaration order. When the target rematerialises one that is not the lowest slot,
    declaration order alone cannot give both (still open).
11. **One local, one live range.** A local assigned twice from the same global
    (`g = D_800FC270; ... g = D_800FC270;`) is one pseudo live across the whole function and
    shifts every register around it; read the global directly the second time, or into a new
    block-local. Conversely a derived pointer whose callee-saved register is wrong is assigned
    earlier (so its range crosses the calls) or later (after the call that precedes it).
12. **Declared widths decide allocation priority.** A parameter that is only ever used
    truncated (`andi v0,s6,0xFF` at its use) is an `unsigned char` parameter, not an `int` with
    a cast; with the narrow type the s-registers of all parameters fell into place. A byte
    counter masked twice with two different spellings (`(unsigned char)i >= 3` and
    `(i & 0xFF) + 0x1D`) is an `int`; the two spellings do not CSE. A flag passed to an inline
    member constructor as `int` is a separate pseudo from the literal 1 (one more `li`).
13. **Float chains follow statements.** `f = K - x; f *= A; f *= B;` puts the difference in a
    fresh register where the single expression reuses K's; `x -= m * 60.0f; s = x; x -= s;
    x *= 100.0f;` matched where the equivalent nested expression rotated three registers. A
    call result stored through an index goes through a local first.
14. **Store before compare, shared clamp.** `lim = this->lim; if ((this->t += 0x100) < lim)
    goto done;` per arm, then one clamp block; a flag variable lets the stores sink past the
    join. Two byte fields that take the same chosen value are assigned in each arm
    (`if (m == 2) a = b = 6; else a = b = 1;`), not through a temporary.
15. **Loop shape.** An unrotated loop (test at top, `j` back, invariants hoisted) is
    `for (i = 0; i < n10(); i++)` with `static __inline__ unsigned n10(void) { return 10; }`,
    or a narrow local bound with `while (1) { if (i >= n) break; ...; i++; }`. A loop-invariant
    address the target rematerialises in the body needs a label-and-`goto` loop.
16. **Small switches.** A two-case switch whose target also emits a range test between the
    cases (`beq 1; slti <2; beq 2`) has an empty `case 0: break;`.
17. **One statement per arm.** A value chosen into a variable and used by one shared call or
    store after the join (`id = 0xF9; if (c) id = 0xF8; G = f(id);`) moves the join earlier
    and lets a `%hi` be shared with later code (`addu s6,s1,zero` where the target has a fresh
    `lui`). Writing the call or store once in each arm (`if (c) G = f(0xF8); else G = f(0xF9);`)
    matched; the same fix closed 40 points of a digit-display function.
18. **Shapes that replace `volatile`.** A decrement loop that tests the old value through a
    copy is `while ((n = G--) != 0)` with its *own* counter local per loop. A byte flag re-read
    after a store to an unrelated global is read through an inline getter that names the
    global (`static __inline__ unsigned char held(void) { return D.b3; }`), which keeps the two
    reads from being combined. Both were parked with `volatile`; neither needed it.
19. **Order of derived values.** Two values derived from one halfword come out in source order
    from the memory expression (`half = (short)*p >> 1; w = (short)*p;`), which also decides
    which one is spilled. Hoisted invariants of an inline helper come out in the order of its
    parameters (`vscale(src, dst, f)` versus `vscale(dst, src, f)`).
20. **Vector copies.** All loads then all stores is a `vset(d, s->x, s->y, s->z)` inline;
    interleaved load/store is a field-by-field inline; `lw`/`sw` through temporaries is a
    struct assignment. `a = b = v` stores the rightmost lvalue first. A test written
    `if (ext < 0.0f ? lim < -ext : lim < ext)` gives a block layout that `&&`/`||` cannot.
21. **Identical tails are merged unless their values differ.** Two arms that end in the same
    code are cross-jumped into one tail (the function comes out short) when both use the same
    local; give each arm its own local (`k2`, `k3`) and the duplicate tails survive with their
    own registers. The reverse case, one shared tail behind a label, is written with the
    factor and the update in each arm, field first in the sum:
    `if (c) k = 0.02f, yaw = yaw + d * k; else k = 0.01f, yaw = yaw + d * k;`. The operand
    order of the add decides the product's register.
22. **A block repeated per state is an inline helper.** When the target keeps a resource name in
    a callee-saved register long before its use and every copy of the block has its own stack
    slot, the block is a `static inline` taking the name and the slot
    (`attach(this, &this->sub, name, 32.767f)`); open-coded copies give `lui`/`addiu` at the
    call and a smaller frame. A 0x628-byte state function matched on the first try this way.
23. **Addresses and bits.** A float written to an int global through a stack slot is
    `float z = 0.0f; ... G = *(int *)&z;` (an address-taken float); a struct or union wrapper
    stays in FPRs. Two locals the target keeps in one stack slot are one `union`. Matrix
    element addresses built as `i*4 + j*16` need the matrix wrapped in a struct
    (`typedef struct { float m[4][4]; } MtxF;`). An increment through a temporary
    (`next = j + 1; ...; j = next;`) stops strength reduction where the target recomputes.
24. **Switch layout is in the jump table.** Read the table words and map every case to its
    address before writing the switch. A case that jumps into another case's tail is a `goto`
    to a label in that case, with the target case written last (cases are emitted in source
    order); a case whose entry lies inside another case's code is a case label inside that
    `if` (`if (n == 0) { case 53: f(o); return; }`); an inner switch whose bound is one past
    its last named case needs the empty cases written or all later `.rodata` shifts.
25. **An argument reloaded inside each call sequence** gets a block-local per call
    (`{ char *k3 = P(4); f(D, 0xD, 1, k3, 2); }`), and where two arms' calls are merged from
    that load on, the local is assigned inside the argument list (`f(D, x, 1, k2 = P(4), 2)`).
    Three functions matched from this one change. A product used in a single compare is
    written inline in the `if`; as a local it flips the literal pool order.
