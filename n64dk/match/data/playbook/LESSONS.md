# General lessons (title-independent; the project's own lessons file adds to these)

- What is left after the unattended run is the hard remainder: expect to write from `dis` by hand.
- Try every lane of the recipe's compiler for every function; use the project's own recipe for a covered unit
  first (some carry extra flags).
- Catalogue boundaries are often wrong: check `boundary` before spending builds on a function without a
  prologue or one that falls into its neighbour.
- Types decide instructions: read the extension and compare instructions and choose variable types from them;
  splitting `x = (a << 8) | b` into `x = a; x <<= 8; x |= b;` changes the code.
- A loop state with a narrow signed type can change register allocation even when it only holds zero
  and one. Test such a state independently from the loop counter and recompile the whole function.
- If an absolute-value expression negates the destination register but retail negates the input
  register, try a copy followed by a conditional negation. Give distinct loops their own temporaries
  when reusing a temporary causes GCC to coalesce the input and output.
- When a coordinate filter and a distance calculation share a loop, try separate locals for the
  signed delta used by the filter and the distance used by later comparisons. An inlined helper
  with an explicit signed absolute-value branch can preserve those lifetimes through KMC scheduling.
  Check the full function and any switch table after making the change.
- For a packed callback argument, read the callback's unpacking code to establish each field's
  width and signed interpretation. Try a word-width accumulator and separate unsigned shifts
  and mask operations. Check whether the command index remains live across a nullable table
  lookup. A branch-local entry pointer and a separate shifted index can recover their retail
  registers even when the final OR and argument setup still schedule differently.
- A lone operand reversal in an address addition can still block a byte match. An odd-vertex lookup
  reproduced the target order when written as a 32-bit byte offset plus the base address. Verify the
  stride, alignment, and target pointer width before trying this form.
- If a table field's linked symbol names the field in the first record, try indexing that byte symbol
  by the record stride. Keeping a computed record pointer can make GCC share the load and store address,
  whereas separate indexed expressions can reproduce the historical assembler's address expansion.
- When the retail branch computes a subobject address in its delay slot, try reading the branch's flag
  into a local before computing the address. This preserves the dependency between the flag load and
  the branch and can reproduce the original lifetime of the subobject pointer in ordinary C.
- Check the compiler's assembly before changing C for an indexed-symbol load. The same instruction
  can expand through the destination register in one assembler lane and through `$at` in another.
- When a pointer parameter stays live during local aggregate initialization, put the typed alias
  assignment after the initializers and check the first call's delay slot. If the first use follows
  a call, try assigning the alias there to match how the parameter stays live across the call. For multidimensional
  arrays, try a correctly typed pointer to the row and keep indices live across the edits that share them.
- Compare the tails of neighboring switch cases or branches. Writing each real branch's stores in its
  own scope can let GCC merge identical tails. A local holding a branch's calculated flag value can
  also keep two semantically distinct paths from being merged too early. When final code is similar but
  two saved registers swap, inspect the allocation dump. Duplicated stores can still change live
  ranges and reference counts before the compiler merges the tails.
- In a switch predicate that shares its return paths, read the branch delay slots before choosing
  the comparison direction. An unsigned comparison after subtracting and narrowing the selection
  can express a closed interval with one check. If the selector and input are narrow, compare
  the C predicate against the retail instructions over the full input domain before changing
  the source or crediting a match.
- Display-list code matches when written with the SDK's `Gfx` type and macros as the SDK expands them, one
  block-scoped command pointer per command.
- Before typing a global, check its type in the project's matched sources (`neighbours`): an `lh` of an s32
  global means `x >> 16`.
- A byte load may name the interior of an existing record. Look for a matched producer or consumer
  that copies the whole record, then check that the compiled copy reaches the byte and that its
  offset is inside the declared size. Try reading the byte through the existing record declaration
  with the signedness of the retail load. Rebuild the record's peers and the consumer. The
  consumer should relocate to the record symbol plus the field offset, and the placement must
  still produce an exact source-only link.
- Before adding a missing overlay binding from another unit, replay the donor's existing pin
  against the same physical overlay and check that it actually emits the same relocation family.
  Reused virtual addresses can refer to different objects in different overlays. Keep the
  binding on the consuming unit and re-link the complete window with its checked-in inputs.
  If the donor also needs a binding, resolve and verify the full donor first from independent
  evidence. Then use its pointer store or load as evidence for the consumer, without letting
  the consumer's inferred address feed back into the donor's proof.
  For automated source-link audits, read `SourceLinkError.binding_issues`. It retains every
  relocation offset and the section base even when the human-readable error abbreviates the list.
- A catalogue address may describe a different entry than the same number in linked memory.
  For an interior or boundary disassembly, use `disasm --linked` with the named project image.
  Where overlays share a VRAM range, verify the call site's active bank and the target entry there.
- For an uninitialized buffer passed to an SDK routine, trace the whole call including its
  delay slot. When the call resolves to a matched SDK routine, use its declared argument types
  and the actual size or count to establish the referenced storage. A call to
  `osCreateMesgQueue(queue, buffer, 1)`, with another matched consumer of that queue, supports
  an `OSMesgQueue` and a one-entry `OSMesg` buffer.
- Before changing local lifetimes to fix a register-only diff, check the caller and callee together. Read
  argument setup through the call's delay slot and compare it with the registers the callee reads before
  assigning them. Restoring a missing argument can recover the caller's register allocation. Removing
  an unsupported extra argument can free the call's delay slot for a scheduled store.
- A jump table or literal in another unit's rodata needs `--section-base=.rodata:ADDR` (exact prints the base).
- Count verified switch entries when an object's constant pool extends into adjacent data. For 23
  four-byte entries, use `--section-size=.rodata:0x5C` to check the entire table and validate the object
  tail as padding.
- Before closing an apparent alignment gap, compare it with the bytes actually emitted past the
  preceding section's owned extent. The same compiler and assembler recipe must still reproduce
  the owner's text and its relocated data. A recipe that emits the right padding but changes the
  owner's text is only a diagnostic result.
- When a compiled routine emits literal data in a different image range, verify that placement as well
  as the text. A separately owned typed data object can share string definitions with the routine's
  local array initializers and provide those bytes to a source-only link.
- For a separately compiled pointer table, collect unresolved `R_MIPS_32` sites with
  `binding_evidence.observe_data_pointers`. Slice each raw and composite reference at the
  declared table address. The helper subtracts the compiler's REL or RELA addend, requires
  agreement at each site, and rejects conflicting addresses for a symbol. Scope the recorded
  bindings to their owning tables and rerun the source linker with all inferred lookups disabled.
  One resident replay reproduced all 2,450 pointer sites and then matched the complete
  linked sections. A target binding can identify a callback or label without giving its bytes
  source ownership.
- Treat 16-byte stride and a zero flag as preliminary evidence for an N64 vertex array.
  Check whether consumers read or dispatch pointers in the same records. If a field points to a
  counted list, compare the count with the number of elements initialized by the allocator's
  caller. Check the record addresses and relocations against the compiled strings, child records,
  and callbacks. Recompile the affected readers and writers with the recovered field access.
- Give compiler-generated switch tables their own link placements and digests while retaining the
  same C owner. Rebuild both its code and data and check each physical table slot in order. Several
  slots can share a target, and comparing the set of targets alone loses the case mapping.
- To test a fixed compression recipe, pack from isolated payload fixtures with the reference image
  absent. Mutate a literal with no dependent copies and check the predicted hash. A shared literal
  requires changing its dependent bytes as well, otherwise a copy comparison should fail.
- Feed the matcher an independently mapped companion image when an overlay references a literal pool
  stored in the resident program. Verify the text against the raw overlay and use the companion only
  for initialized sections outside that overlay's image.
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
  Expanding a double load into two word loads also changes branches that cross the added word. Record
  the applicable project evidence before crediting the recipe.
- When a batch reproduces the target bytes with undeclared symbols, verify the addresses independently.
  The initialized-data ledger can supply addresses for libultra queue globals while preserving the
  source and compiler flags.
- Keep a decoded address and access width separate from the identity and extent of the object being
  accessed. A single byte load can establish its operand address without proving a larger BSS field
  or an independent relocation binding.
- A function catalogued a few words late (after padding, its prologue left out) looks like a fragment of the
  function before it: check `boundary` and verify the whole function from its prologue, never merge it backward.
- Check dispatch table pointers as well as direct calls when locating a function entry. One or two global
  loads can precede the stack adjustment and initialize a local used later. Verify the full range at the
  dispatch target, including any initialized sections, before retiring the partial match.
- `boundary-solve --show` can report a global load before a catalogued frame when it feeds a live
  register or has call or pointer evidence leading into the load. Treat each hint as a replay target.
- When a procedure passes its own entry address as a lookup key, use the function symbol directly.
  Check the callee's argument type and the address loaded at the relocation, then link from the verified
  entry. This removes a fake external data symbol from the source and linker inputs.
- If retail reads a field before saving the object pointer to a global and then calls with that field,
  capture the field in a local before the global assignment. Check the actual argument order and the
  assembler's expansion of any indexed global load feeding the same call.
- If a lookup replaces an incoming identifier and the original value has no later use, try assigning
  the lookup result back to the parameter. Check the resulting live range through later calls and
  replay any existing callers when updating its declaration.
- When boot code performs volatile I/O writes and then reads an offset header, model the header access
  with its evidenced width and order. Try advancing the original address variable by that offset before
  passing it to the decoder to preserve the address's live range through call setup.
- In a bytewise decoder, try a shared halfword counter with a separate halfword increment temporary
  when retail narrows the increment before the comparison. For a two-byte copy distance, folding the
  high-byte shift into its read can change load order. Verify the resulting loop against an overlapping
  copy fixture as well as the original instruction bytes.
- For a shifted overlay, use the image mapping and reviewed catalogue to establish linked call targets.
  Add those linked aliases to the symbol inputs and replay the same C. Keep calls outside that image
  pending until their target overlay has independent evidence.
- Check the complete linked interval in the canonical manifest before assigning the target. A newly
  recognized call can land on a function inside a larger compiled unit. Replay that unit and use its
  physical entry as evidence for the caller's relocation.
- Replay published manifests with a clean checkout of the Kit revision used by the project. When a
  cross-image function name already spells its verified linked address, `--symbol=NAME:ADDR` supplies
  the binding without a path-specific compiler or parser option.
- For a direct MIPS jump, check that the complete target is word-aligned and in the same 256 MiB
  region as its delay slot. A different-region symbol can produce the same truncated instruction bits.
- Check the word after the final return delay slot before changing function boundaries. When a direct
  call lands after the old catalogue start, the new prologue and the previous return can identify
  intervening padding or data.
- Recover archived near matches by checking whether their first difference comes from the assembler.
  The generic ASN64 recipe can expand `li.d` into two word loads. Record the text and literal pool
  proofs together.
- To isolate an assembler difference, freeze one raw compiler `.s`, run both assembly recipes, and
  compare the instructions and relocations separately. Indexed global loads can use different scratch
  registers while keeping the same relocation sites and resolved addresses.


When old KMC already matches the major blocks of a dispatcher, preserve the distinction
between a scan-failure exit and a shared mode store. An explicit C label for each destination
can keep jump threading from combining two source paths. A resident command
worker then reproduced exactly with stock flags. For the font-width routine, using a distinct
cursor and assigning the signed halfword glyph before subtracting the ASCII base kept both
entry and loop code exact in the two available assemblers.

When a memory store moves across independent-looking loads only in KMC's
second scheduling pass, compare the RTL memory flags. The byte cursor in
two packed glyph-line renderers was declared const in the near
match, and KMC marked its reads `/u` (unchanging). The runtime API supplies
writable font storage. A mutable cursor reads the same bytes and preserves
the retail palette-store order with stock compiler flags. Compare the
caller and storage ownership before changing the qualification.

For a two-word residual, inspect the encoded words at their actual addresses
before changing expressions. The delay-slot hint recognizes the same instruction
moving between two existing slots or swapping with an adjacent direct call.
A resource-file loader matches after its local copy-permission assignment
moves after the flagged archive-open call. The shared file argument then occupies
the original branch delay slot. Confirm that the assignment is local and preserves
the source path before trying the same change elsewhere.
