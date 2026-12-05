# General lessons (title-independent; the project's own lessons file adds to these)

- What is left after the unattended run is the hard remainder: expect to write from `dis` by hand.
- Try every lane of the recipe's compiler for every function; use the project's own recipe for a covered unit
  first (some carry extra flags).
- Catalogue boundaries are often wrong: check `boundary` before spending builds on a function without a
  prologue or one that falls into its neighbour.
- Types decide instructions: read the extension and compare instructions and choose variable types from them;
  splitting `x = (a << 8) | b` into `x = a; x <<= 8; x |= b;` changes the code.
- A lone operand reversal in an address addition can still block a byte match. Madden's odd-vertex
  lookup matched when written as a 32-bit byte offset plus the base address. Verify the stride, alignment,
  and target pointer width before trying this form.
- If a table field's linked symbol names the field in the first record, try indexing that byte symbol
  by the record stride. Keeping a computed record pointer can make GCC share the load and store address,
  whereas separate indexed expressions can reproduce the historical assembler's address expansion.
- When the retail branch computes a subobject address in its delay slot, try reading the branch's flag
  into a local before computing the address. This preserves the dependency between the flag load and
  the branch and can reproduce the original lifetime of the subobject pointer in ordinary C.
- Display-list code matches when written with the SDK's `Gfx` type and macros as the SDK expands them, one
  block-scoped command pointer per command.
- Before typing a global, check its type in the project's matched sources (`neighbours`): an `lh` of an s32
  global means `x >> 16`.
- Before changing local lifetimes to fix a register-only diff, check the caller and callee together. Read
  argument setup through the call's delay slot and compare it with the registers the callee reads before
  assigning them. A missing second argument to Madden's `func_800167FC` changed the caller's register
  allocation. Restoring that argument made the caller match.
- A jump table or literal in another unit's rodata needs `--section-base=.rodata:ADDR` (exact prints the base).
- Count verified switch entries when an object's constant pool extends into adjacent data. Madden had 23
  four-byte entries followed by a separate object at the next address. Declaring
  `--section-size=.rodata:0x5C` let the verifier check all 23 entries and validate the object tail as padding.
- A file whose `try` says MATCH and whose only `exact` complaint is a symbol name is fixed by the name or a
  `--symbol` pin, not by changing the C.
- Twins (identical code at other addresses, relocations masked): match one, then write the twin with the twin's
  names and run `exact` on it too.
- Record what you ruled out: the next attempt reads it and must not repeat it.
- A byte-identical function whose only open point is an undeclared data address is not finished until it also
  builds with the project's own toolchain: one double load as `ldc1` where retail has a `lwc1` pair is another
  assembler/compiler setting, not a missing symbol.
- When a KMC `-mfp32` build differs at an `ldc1` or `sdc1` and at branches across that instruction, rerun
  the same C with the ASN64 `FP32-PAIR` recipe if the project has evidence for it. Compare both builds.
  Madden's overlay 2 function at `0x800BAE88` changed one double load into two word loads and corrected the
  branch displacements that crossed the new word. Record the applicable project evidence before crediting
  the matching recipe.
- When a batch reproduces the target bytes with undeclared symbols, verify the addresses independently.
  Madden's initialized-data ledger supplied addresses for libultra queue globals. Loading those declarations
  made seven functions pass strict verification with the same C source and compiler flags.
- A function catalogued a few words late (after padding, its prologue left out) looks like a fragment of the
  function before it: check `boundary` and verify the whole function from its prologue, never merge it backward.
- Check dispatch table pointers as well as direct calls when locating a function entry. Madden had several
  entries with one or two global-load instructions before the stack adjustment. A byte match beginning at the
  stack adjustment hid an uninitialized C local. Verify the full range at the dispatch target, including any
  initialized sections, before retiring the partial match.
- For a shifted overlay, use the image mapping and reviewed catalogue to establish linked call targets.
  Add those linked aliases to the symbol inputs and replay the same C. Keep calls outside that image
  pending until their target overlay has independent evidence.
- Check the complete linked interval in the canonical manifest before assigning the target. A newly
  recognized call can land on a function inside a larger compiled unit. Replay that unit and use its
  physical entry as evidence for the caller's relocation.
- Replay published manifests with a clean checkout of the Kit revision used by the project. When a
  cross-image function name already spells its verified linked address, `--symbol=NAME:ADDR` supplies
  the binding without a path-specific compiler or parser option.
- Check the word after the final return delay slot before changing function boundaries. A direct call to
  Madden's allocation helper lands four bytes after the old catalogue start. Its stack adjustment and
  the preceding function's return establish the intervening word as a separate source span.
- Recover archived near matches by checking whether their first difference comes from the assembler.
  Madden's literal-pair cases matched once the existing generic ASN64 recipe expanded `li.d` into two word
  loads. Record the text and literal pool proofs together.
