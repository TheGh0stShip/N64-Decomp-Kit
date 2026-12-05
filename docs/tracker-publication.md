# Publish matching decompilation progress

Use this procedure for each title import and every later progress change. Preserve the title repository's existing reporting conventions. Madden 64 is the reference for separate matched-code and matched-function tracks.

1. Pin the ROM revision by hash and identify the exact catalogue and run used for verification. Record whether the catalogue is complete, doubtful, or incomplete. Keep revisions and overlay image identities explicit.
2. Replay each strict C result against that ROM. Carry receipt-backed C into `MATCHED.tsv` with image, linked address, owned `code_size`, source, and recipe. Give assembly, assembly-assisted C, and unresolved symbols separate classifications. Record donor provenance where it applies.
3. Commit `progress-inventory.tsv` with one row per owned function interval, including unresolved intervals. Its header is `image function vram code_size outcome reproduced_by source source_sha256` (tab-separated). Populate source and SHA-256 only for replayed C. Change the inventory when discovery changes and explain denominator changes in the review.
4. Add `progress-config.json` with `repository` and `scope`, and install `tools/generate_tracker_progress.py` in the title repository. Generate `decomphub.progress.json` from those inputs. Run the generator with `--check` in CI and publish the checked report as a workflow artifact. Scope both byte and function ratios to the inventory. For an incomplete catalogue, leave whole-title progress unmeasured.
5. Update the README with the scoped byte ratio first, the function ratio second, and the report link. Push source, inventory, and report in the same change. Verify the remote head and CI artifact. Where a tracker is configured, check its ingestion or listing separately. A refresh request is not confirmation of a published listing.

CI checks accounting and source drift from the reviewed export. Independent ROM-backed rebuilds supply matching evidence. Use the same report for further progress updates. Preserve distinct scopes for assets, overall ROM mapping, assembly, and full relinking.

Proof receipt issuance and replay scan the resolved include closure for assembly escapes. An exact
comparison can still be recorded when an include contains assembly. The receipt withholds ordinary-C
credit when a resolved include contains an escape or a computed include cannot be resolved.

For ByteMatch, also pass `--objdiff build/report.json` and upload it from successful default-branch push workflows as `<VERSION>_report`. For an incomplete catalogue, use a version label such as `usa-catalogued` and document its scope. Check ByteMatch's versioned project JSON for ingestion at the pushed commit before adding badges. The report measures matching code and functions. Full relink and data remain unmeasured.

ByteMatch displays a missing fuzzy score as zero. Set the score to the verified exact-match percentage as a lower bound, at the report, category, and unit levels. Document that partial matches are unmeasured.

For a verified project relink, commit `progress-linked.tsv` with tab-separated columns `image function vram code_size source_sha256`. Credit only strict C ranges actually placed from compiled objects in a byte-identical linked image. Check the linker's per-unit report and record the ROM digest, exact tool and input revisions, link result, and preserved-input policy. Exclude raw stand-ins and padding from the credited byte count. Keep original object order, source-only reconstruction, and whole-ROM coverage separate.

A matching cartridge digest is necessary but not sufficient for a “fully linked” claim. A project
may preserve unresolved functions or data from extraction and still reproduce the cartridge. Gate
publication on the expected number of compiled/assembled units as well as the image digest, and
fail when an unexpected unit falls back to raw bytes. Publish raw/extracted ranges separately;
never infer their provenance from a passing SHA gate. Generated disassembly is source-accounted
assembly, not C, and an address-assumed unit remains outside strict linked credit until its receipt
has independent symbol authority.

Use `relink-cartridge --require-program-rebuild` to enforce exact relinking and placement of the
declared program images. The gate requires an exact cartridge comparison, source-linked code,
coverage of every declared program segment, zero preserved bytes inside the program images, and
exact repacking of any compressed program segments. Inspect `CARTRIDGE.json` for individual image
blockers. The gate covers the configured program inventory. Whole-title acceptance also requires
an audited inventory, source provenance, and an explicit policy for header and asset inputs.

When `--rom` supplies the cartridge, the relinker can decode a missing program image directly
from a surveyed ROM range with a known codec and a declared load address. Unplaced code candidates
recorded by the survey appear in `unplaced_program_candidates` and block the strict gate.
