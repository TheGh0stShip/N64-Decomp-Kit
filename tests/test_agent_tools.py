"""The model stage's tool protocol (n64dk.match.agenttools) and the stage loop (n64dk.match.agentstage)
on a synthetic project built by the test itself: a reference C file is compiled with the project's
compiler, its code is placed in an image file, and the catalogue, manifest and recipe are written
into n64dk.toml.  Compiler round trips need N64DK_TOOLCHAIN (KMC GCC); they are skipped without it."""
from __future__ import annotations

import json
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from n64dk.match import agentstage as stage
from n64dk.match import agenttools as tools

PRELUDE = "typedef int s32;\ntypedef short s16;\n"
TARGET = PRELUDE + "s32 mix(s32 a, s32 b) {\n    return a + b * 3;\n}\n"
WRONG = PRELUDE + "s32 mix(s32 a, s32 b) {\n    return a + b * 5;\n}\n"
NEIGHBOUR = PRELUDE + ("typedef struct {\n    s32 unk_00;\n    s16 unk_04;\n} Thing;\n\n"
                       "s32 peek(Thing *t) {\n    return t->unk_00 + t->unk_04;\n}\n")
FLAGS = "-O2 -G0 -mips3 -mgp32 -mfp32"
BASE = 0x80000000
MIX_AT, PEEK_AT = 0x80000100, 0x80000200


def _kmc_ready() -> bool:
    from n64dk.match.toolchain import load_config
    return load_config(Path(tempfile.gettempdir())).toolchain("kmc") is not None


def _compile(folder: Path, name: str, text: str) -> bytes:
    from n64dk.elf import Elf
    from n64dk.match import compare as cmp
    from n64dk.match.pipeline import build, split_flags
    from n64dk.match.toolchain import load_config
    path = folder / name
    path.write_text(text)
    elf = Elf.load(build(path, split_flags(FLAGS.split(), "kmc+builtin"), load_config(folder), folder / ("o_" + name)))
    return cmp.find_section(elf, ".text").data.rstrip(b"\0")


def make_project(root: Path) -> dict:
    """A one-image project: mix() at MIX_AT (unmatched), peek() at PEEK_AT (a matched unit)."""
    root.mkdir(parents=True, exist_ok=True)
    (root / "src").mkdir(exist_ok=True)
    mix = _compile(root, "ref_mix.c", TARGET)
    peek = _compile(root, "ref_peek.c", NEIGHBOUR)
    image = bytearray(0x400)
    image[0x100:0x100 + len(mix)] = mix
    image[0x200:0x200 + len(peek)] = peek
    (root / "game.bin").write_bytes(bytes(image))
    (root / "src" / "peek.c").write_text(NEIGHBOUR)
    (root / "functions.toml").write_text(
        "[[section]]\nname = \".main\"\nvram = 0x80000000\nsize = 0x400\nfunctions = [\n"
        f"  {{ name = \"mix\", vram = 0x{MIX_AT:08x}, size = 0x{len(mix):x} }},\n"
        f"  {{ name = \"peek\", vram = 0x{PEEK_AT:08x}, size = 0x{len(peek):x} }},\n]\n")
    (root / "units.tsv").write_text("# OFFSET\tSIZE\tSOURCE\tFLAGS\tSHA256\n"
                                    f"0x200\t0x{len(peek):X}\tsrc/peek.c\t{FLAGS}\t0\n")
    (root / "n64dk.toml").write_text(
        "[images.main]\npath = \"game.bin\"\nvram_delta = 0x80000000\ncatalogue = \"functions.toml\"\n"
        "manifests = [{ path = \"units.tsv\", pipeline = \"kmc+builtin\" }]\n\n"
        f"[run]\npipeline = \"kmc+builtin\"\nflags = \"{FLAGS}\"\n")
    return {"mix": len(mix), "peek": len(peek)}


class ClassifyAndBoundaryTests(unittest.TestCase):
    """No compiler needed."""

    def words(self, *values) -> bytes:
        return struct.pack(f">{len(values)}I", *values)

    def test_categories_from_the_difference(self):
        a = self.words(0x27BDFFE8, 0x00851021, 0x03E00008, 0x27BD0018)       # addiu sp,-24; addu v0,a0,a1; jr; addiu
        regs = self.words(0x27BDFFE8, 0x00A41021, 0x03E00008, 0x27BD0018)    # addu v0,a1,a0
        frame = self.words(0x27BDFFE0, 0x00851021, 0x03E00008, 0x27BD0020)
        longer = a + self.words(0x24020001)
        self.assertEqual(stage.classify(a, regs)[0], "reg-swap")
        self.assertEqual(stage.classify(a, frame)[0], "frame")
        self.assertEqual(stage.classify(a, longer)[0], "merge-tail")
        self.assertEqual(stage.classify(a, None)[0], "unwritten")
        self.assertEqual(stage.classify(a, regs, boundary_agrees=False)[0], "boundary")
        category, evidence = stage.classify(a, regs, fixmul=True)
        self.assertEqual(category, "reg-swap")
        self.assertTrue(any("provenance" in item for item in evidence))
        self.assertEqual(stage.classify(a, None, fixmul=True)[0], "unwritten")
        swapped = self.words(0x27BDFFE8, 0x03E00008, 0x00851021, 0x27BD0018)
        self.assertEqual(stage.classify(a, swapped)[0], "schedule")

    def test_boundary_finds_the_prologue_before_a_piece(self):
        code = self.words(0x27BDFFE8, 0xAFBF0010, 0x0C000000, 0x00000000, 0x8FBF0010, 0x27BD0018,
                          0x03E00008, 0x00000000, 0x27BDFFF0)
        found = tools.find_boundary(code, BASE, BASE + 8, [dict(name="piece", vram=BASE + 8, size=8)])
        self.assertEqual((found["start"], found["size"], found["frame"]), (BASE, 32, 0x18))
        self.assertEqual([r["name"] for r in found["catalogue"]], ["piece"])

    def test_header_reports_aggregate_ownership_after_address_translation(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / "n64dk.toml").write_text(
                '[images.overlay]\npath = "image.bin"\nvram_delta = 0x80000000\n'
                'manifests = [{ path = "units.tsv", pipeline = "kmc+builtin" }]\n')
            (root / "units.tsv").write_text("0x300\t0x50\tsrc/aggregate.c\t-O2\t0\n")
            ws = tools.Workspace(root)
            member = tools.Function("overlay", "member", BASE + 0x330, 0x10)
            partial = tools.Function("overlay", "partial", BASE + 0x340, 0x20)
            own = tools.Function("overlay", "own", BASE + 0x300, 0x50)
            self.assertIn("inside a larger declared unit 0x80000300..0x80000350 src/aggregate.c",
                          tools._header(ws, member))
            self.assertIn("partially overlaps a declared unit", tools._header(ws, partial))
            self.assertIn("same declared unit boundary", tools._header(ws, own))

    def test_playbook_is_package_data_and_title_independent(self):
        for name in ("BRIEF.md", "COMPILERS.md", "TECHNIQUES.md", "LESSONS.md"):
            text = stage.playbook_text(name)
            self.assertNotRegex(text, r"\b8[0-9A-F]{7}\b", name)      # no title addresses
            self.assertNotIn("Madden", text)
        self.assertIn("floor_log2(refs)", stage.sections(stage.playbook_text("COMPILERS.md"), ["gcc"]))
        self.assertIn("version siblings", stage.sections(stage.playbook_text("COMPILERS.md"), ["ido"]))
        for category in stage.CATEGORIES:
            self.assertTrue(stage.sections(stage.playbook_text("TECHNIQUES.md"), [category]), category)

    def test_command_provider_refuses_credentials_and_substitutes_the_folder(self):
        from n64dk.match.providers import CredentialLeak
        with self.assertRaises(CredentialLeak):
            stage.CommandAgentProvider(["agent", "--api-key", "abcdefabcdefabcdefabcdef"])
        seen = {}

        def runner(argv, prompt, timeout, env, cwd=None, output_limit=0):
            seen.update(argv=argv, cwd=cwd, prompt=prompt, env=env)
            return "done"
        os.environ["N64DK_TEST_AGENT_SECRET"] = "s3"
        try:
            provider = stage.CommandAgentProvider(["agent", "--dir", "{workdir}"], env_names=["N64DK_TEST_AGENT_SECRET"],
                                                  runner=runner)
            out = provider.run("ORDER", Path("/tmp/w"), 5)
        finally:
            del os.environ["N64DK_TEST_AGENT_SECRET"]
        self.assertEqual(seen["argv"], ["agent", "--dir", "/tmp/w"])
        self.assertEqual(seen["env"], {"N64DK_TEST_AGENT_SECRET": "s3"})
        self.assertEqual(out["transcript"], "done")
        self.assertNotIn("s3", json.dumps(provider.identity))

    def test_lessons_are_appended_once_without_addresses(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "n64dk.toml").write_text("")
            ws = tools.Workspace(tmp)
            fn = tools.Function("main", "f", 0x80001234, 8)
            entry = stage.append_lesson(ws, fn, "type", "- (type) flag at 800A1234 was s16, not s32")
            self.assertEqual(entry, "- (type) flag at ADDR was s16, not s32")
            self.assertIsNone(stage.append_lesson(ws, fn, "type", "flag at 800A1234 was s16, not s32"))
            self.assertIn(entry, stage.lessons_path(ws).read_text())


@unittest.skipUnless(_kmc_ready(), "KMC GCC toolchain not configured (N64DK_TOOLCHAIN)")
class ToolProtocolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(prefix="n64dk-agent-tools-")
        cls.root = Path(cls.tmp.name) / "proj"
        cls.sizes = make_project(cls.root)
        (cls.root / "work").mkdir()
        cls.good = cls.root / "work" / "good.c"
        cls.good.write_text(TARGET)
        cls.bad = cls.root / "work" / "bad.c"
        cls.bad.write_text(WRONG)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def ws(self):
        return tools.Workspace(self.root)

    def test_lookup_by_name_address_and_true_range(self):
        ws = self.ws()
        self.assertEqual(ws.lookup("main", "mix").vram, MIX_AT)
        self.assertEqual(ws.lookup("main", f"{MIX_AT:08X}").name, "mix")
        with self.assertRaises(tools.ToolError):
            ws.lookup("main", f"{MIX_AT + 4:08X}")
        fn = ws.lookup("main", f"{MIX_AT + 4:08X}", 8)
        self.assertTrue(fn.true_range)
        self.assertEqual(fn.name, f"func_{MIX_AT + 4:08X}")

    def test_info_lists_the_default_and_sibling_lanes_but_a_unit_its_own(self):
        lanes = tools.run_tool(self.ws(), "info", "main", "mix")["lanes"]
        self.assertEqual([lane.split()[0] for lane in lanes], ["kmc+builtin", "kmc+asn64"])
        self.assertEqual(len(tools.run_tool(self.ws(), "info", "main", "peek")["lanes"]), 1)
        forced = tools.run_tool(self.ws(), "info", "main", "mix", pipe="kmc+asn64")["lanes"]
        self.assertEqual([lane.split()[0] for lane in forced], ["kmc+asn64"])

    def test_dis_try_and_exact(self):
        ws = self.ws()
        self.assertTrue(any("jr $ra" in line for line in tools.run_tool(ws, "dis", "main", "mix")["lines"]))
        tried = tools.run_tool(ws, "try", "main", "mix", [self.good, self.bad])
        self.assertEqual([r["status"] for r in tried["results"]], ["match", "differs"])
        exact = tools.run_tool(ws, "exact", "main", "mix", [self.good, self.bad])
        self.assertEqual([r["accepted"] for r in exact["results"]], [True, False])
        self.assertTrue(any(line.startswith("good.c EXACT") for line in exact["lines"]))
        self.assertTrue(any(line.startswith("bad.c NOT EXACT") for line in exact["lines"]))

    def test_exact_never_credits_asm_or_scaffolding_and_marks_assisted_macros(self):
        folder = self.root / "work"
        (folder / "fix.h").write_text("#define BARRIER() __asm__ volatile(\"\")\n")
        assisted = folder / "assisted.c"
        assisted.write_text('#include "fix.h"\n' + TARGET)
        scaffold = folder / "scaffold.c"
        scaffold.write_text(TARGET + "/* M2C_ERROR */\n")
        res = tools.run_tool(self.ws(), "exact", "main", "mix", [assisted, scaffold])["results"]
        self.assertEqual([(r["accepted"], r["assisted"]) for r in res], [(False, True), (False, False)])
        self.assertTrue(res[1]["rejected"])

    def test_neighbours_and_boundary(self):
        nb = tools.run_tool(self.ws(), "neighbours", "main", "mix")
        self.assertEqual(nb["neighbours"], ["src/peek.c"])
        self.assertIn("Thing", nb["structs"])
        b = tools.run_tool(self.ws(), "boundary", "main", "mix")
        self.assertEqual((b["start"], b["size"]), (MIX_AT, self.sizes["mix"]))
        self.assertTrue(b["agrees"])

    def test_regdump_shows_allocation_dumps(self):
        out = tools.run_tool(self.ws(), "regdump", "main", "mix", [self.good])
        self.assertTrue(any(name.endswith(".lreg") for name in out["dumps"]), out["lines"][:5])
        candidate = self.good.with_name("global.c")
        candidate.write_text(PRELUDE + "extern s32 read_value(s32);\n"
                             "s32 mix(s32 a, s32 b) { while (a > 0) b += read_value(a--); return b; }\n")
        out = tools.run_tool(self.ws(), "regdump", "main", "mix", [candidate], dumps="g")
        self.assertEqual(out["dumps"], ["global.c.greg"])
        allocation, = out["register_allocation"]["global_allocations"]
        self.assertEqual(allocation["function"], "mix")
        self.assertTrue(allocation["allocation_order"])
        self.assertTrue(any(row["hard_register"] is not None for row in allocation["registers"]))
        self.assertIn("==== global allocation order for mix", out["lines"])

    def test_session_calls_are_logged_and_budgeted(self):
        folder = self.root / "sess"
        folder.mkdir(exist_ok=True)
        (folder / "a.c").write_text(TARGET)
        (folder / tools.SESSION).write_text(json.dumps(dict(project=str(self.root), image="main", key=f"{MIX_AT:08X}",
                                                            vram=MIX_AT, size=self.sizes["mix"], tool_calls=1)))
        first = tools.session_call(folder / tools.SESSION, "try", [str(folder / "a.c")])
        self.assertEqual(first["results"][0]["status"], "match")
        second = tools.session_call(folder / tools.SESSION, "try", [str(folder / "a.c")])
        self.assertTrue(second.get("refused"))
        log = [json.loads(line) for line in (folder / "calls.jsonl").read_text().splitlines()]
        self.assertEqual(len(log), 1)
        self.assertIn("a.c", log[0]["sources"])


@unittest.skipUnless(_kmc_ready(), "KMC GCC toolchain not configured (N64DK_TOOLCHAIN)")
class StageLoopTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="n64dk-agent-stage-")
        self.root = Path(self.tmp.name) / "proj"
        self.sizes = make_project(self.root)
        self.ws = tools.Workspace(self.root)
        self.fn = self.ws.lookup("main", "mix")

    def tearDown(self):
        self.tmp.cleanup()

    def run_with(self, steps, budget=None):
        return stage.run_stage(tools.Workspace(self.root), [self.fn], stage.DryRunProvider({"*": steps}),
                               budget or stage.Budget(attempts=1, seconds=600, tool_calls=20))

    def test_work_order_has_recipe_category_playbook_and_neighbours(self):
        order = stage.build_work_order(self.ws, self.fn, Path(self.tmp.name) / "order")
        text = order.render()
        self.assertIn("kmc+builtin", text)
        self.assertIn(order.category, stage.CATEGORIES)
        self.assertIn("Register priority rule", text)          # gcc family section
        self.assertIn("src/peek.c", text)                      # neighbour
        self.assertIn("./kit exact", text)
        if order.draft.get("files"):                          # m2c available: its draft must build as written
            self.assertEqual(order.draft["best_status"], "builds", order.draft)

    def test_exact_final_is_accepted_and_resume_skips_it(self):
        summary = self.run_with([{"write": "final.c", "content": TARGET}, {"tool": "exact", "files": ["final.c"]},
                                 {"write": "LESSON.md", "content": "multiply by a small constant stays a mult\n"}])
        self.assertEqual(summary["exact"], 1)
        done = self.ws.state / "stage" / "done" / f"{self.fn.key}.c"
        self.assertEqual(done.read_text(), TARGET)
        dossier = json.loads((self.ws.state / "stage" / self.fn.key / "dossier.json").read_text())
        self.assertEqual(dossier["pipeline"], "kmc+builtin")       # the compiler, not only the flags
        self.assertEqual(dossier["attempts"][-1]["pipeline"], "kmc+builtin")
        self.assertIn("multiply by a small constant", stage.lessons_path(self.ws).read_text())
        again = self.run_with([{"write": "final.c", "content": WRONG}])
        self.assertEqual((again["skipped"], again["sessions"]), (1, 0))

    def test_claimed_exact_near_miss_is_not_accepted_and_is_recorded(self):
        summary = self.run_with([{"write": "final.c", "content": WRONG}, {"tool": "try", "files": ["final.c"]},
                                 {"write": "NOTES.md", "content": "ruled out: b * 4 + b\nI am sure this is EXACT\n"}])
        self.assertEqual((summary["exact"], summary["near"]), (0, 1))
        dossier = json.loads((self.ws.state / "stage" / self.fn.key / "dossier.json").read_text())
        attempt = dossier["attempts"][0]
        self.assertEqual(attempt["status"], "near")
        self.assertGreater(attempt["hunks"], 0)
        self.assertTrue(any("DIFFERS" in line for line in attempt["tried"]))
        self.assertIn("ruled out", attempt["notes"])
        self.assertTrue((self.ws.state / "stage" / "near" / f"{self.fn.key}.c").is_file())
        # the next attempt's work order shows what was ruled out
        order = stage.build_work_order(self.ws, self.fn, Path(self.tmp.name) / "o2", dossier["attempts"])
        self.assertIn("ruled out: b * 4 + b", order.render())

    def test_budgets_are_respected_across_runs(self):
        budget = stage.Budget(attempts=2, seconds=600, tool_calls=2)
        steps = [{"write": "final.c", "content": WRONG}] + [{"tool": "try", "files": ["final.c"]}] * 4
        first = self.run_with(steps, budget)
        self.assertEqual(first["sessions"], 2)
        second = self.run_with(steps, budget)
        self.assertEqual(second["sessions"], 0)
        dossier = json.loads((self.ws.state / "stage" / self.fn.key / "dossier.json").read_text())
        self.assertEqual([a["calls"] for a in dossier["attempts"]], [2, 2])   # calls past 2 refused, not logged

    def test_assisted_result_is_not_counted_as_exact(self):
        summary = self.run_with([{"write": "fix.h", "content": "#define B() __asm__ volatile(\"\")\n"},
                                 {"write": "final.c", "content": '#include "fix.h"\n' + TARGET}])
        self.assertEqual((summary["exact"], summary["assisted"]), (0, 1))
        self.assertTrue((self.ws.state / "stage" / "assisted" / f"{self.fn.key}.c").is_file())

    def test_without_an_agent_nothing_is_spent(self):
        summary = stage.run_stage(self.ws, [self.fn], stage.NoAgentProvider(), stage.Budget(attempts=1))
        self.assertEqual(summary["sessions"], 0)
        self.assertIn("no agent configured", summary["no_agent"])

    def test_kit_wrapper_runs_the_tool_protocol(self):
        folder = Path(self.tmp.name) / "wrap"
        folder.mkdir()
        (folder / tools.SESSION).write_text(json.dumps(dict(project=str(self.root), image="main", key="mix",
                                                            vram=MIX_AT, size=self.sizes["mix"], tool_calls=5)))
        stage._wrapper(folder)
        out = subprocess.run(["./kit", "info"], cwd=folder, capture_output=True, text=True, timeout=300)
        self.assertEqual(out.returncode, 0, out.stderr[-500:])
        self.assertIn("recipe: kmc+builtin", out.stdout)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(_kmc_ready(), "KMC GCC toolchain not configured (N64DK_TOOLCHAIN)")
class SeedAndBoundaryConfigTests(unittest.TestCase):
    """ks: work orders start from an earlier near miss; [agent] boundaries gives true sizes."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="n64dk-agent-seed-")
        self.root = Path(self.tmp.name) / "proj"
        self.sizes = make_project(self.root)
        self.seed = self.root / "near_mix.c"
        self.seed.write_text(WRONG)

    def tearDown(self):
        self.tmp.cleanup()

    def test_configured_true_boundary_gives_the_size(self):
        (self.root / "true.tsv").write_text(f"image\tstart\tsize\nmain\t0x{MIX_AT + 4:08X}\t8\n")
        with (self.root / "n64dk.toml").open("a") as f:
            f.write('\n[agent]\nboundaries = "true.tsv"\n')
        fn = tools.Workspace(self.root).lookup("main", f"{MIX_AT + 4:08X}")
        self.assertEqual((fn.size, fn.true_range), (8, True))
        self.assertFalse(tools.Workspace(self.root).lookup("main", "mix").true_range)

    def test_missing_boundaries_file_is_an_error_not_silence(self):
        with (self.root / "n64dk.toml").open("a") as f:
            f.write('\n[agent]\nboundaries = "nope.tsv"\n')
        with self.assertRaises(tools.ToolError):
            tools.Workspace(self.root).lookup("main", f"{MIX_AT:08X}")

    def test_work_order_carries_the_seed_and_its_notes(self):
        ws = tools.Workspace(self.root)
        fn = ws.lookup("main", "mix")
        folder = Path(self.tmp.name) / "order"
        order = stage.build_work_order(ws, fn, folder, seed=self.seed, seed_notes="@10 mult operands swapped")
        text = order.render()
        self.assertEqual((folder / "seed.c").read_text(), WRONG)
        self.assertIn("Starting point", text)
        self.assertIn("@10 mult operands swapped", text)
        self.assertIn("NOT a result", text)

    def test_stage_list_rows_pass_seeds_to_the_order(self):
        from n64dk.commands import agent as cmd
        lst = self.root / "list.tsv"
        lst.write_text(f"main\tmix\t\t{self.seed}\tline one\\nline two\n")
        ws = tools.Workspace(self.root)
        args = type("A", (), dict(function=None, list=str(lst), remaining=None))()
        seeds = {}
        fns = cmd._functions(ws, args, seeds)
        self.assertEqual([f.name for f in fns], ["mix"])
        self.assertEqual(seeds[fns[0].key], (str(self.seed), "line one\nline two"))
        summary = stage.run_stage(ws, fns, stage.DryRunProvider({"*": [{"write": "final.c", "content": WRONG}]}),
                                  stage.Budget(attempts=1, seconds=600, tool_calls=5), seeds=seeds)
        self.assertEqual(summary["near"], 1)
        orders = list((ws.state / "stage" / fns[0].key).glob("attempt-*/ORDER.md"))
        self.assertIn("line two", orders[0].read_text())

    def test_macro_header_on_the_include_path_is_assisted_not_plain_c(self):
        # a header found through -Iinclude (not the file's own folder), reached through a nested include
        (self.root / "include").mkdir(exist_ok=True)
        (self.root / "include" / "fixm.h").write_text("#define FM() __asm__ volatile(\"\")\n")
        (self.root / "include" / "outer.h").write_text('#include "fixm.h"\n')
        work = self.root / "w2"
        work.mkdir()
        src = work / "uses_header.c"
        src.write_text('#include "outer.h"\n' + TARGET)
        res = tools.run_tool(tools.Workspace(self.root), "exact", "main", "mix", [src])["results"]
        self.assertEqual((res[0]["accepted"], res[0]["assisted"]), (False, True))

    def test_draft_headers_are_copied_into_the_folder_and_drafts_keep_the_prelude(self):
        (self.root / "include").mkdir(exist_ok=True)
        (self.root / "include" / "fixm.h").write_text("#define FM() __asm__ volatile(\"\")\n")
        with (self.root / "n64dk.toml").open("a") as f:
            f.write('\n[agent]\ndraft_headers = ["include/fixm.h"]\n')
        ws = tools.Workspace(self.root)
        fn = ws.lookup("main", "mix")
        folder = Path(self.tmp.name) / "order_h"
        order = stage.build_work_order(ws, fn, folder)
        self.assertTrue((folder / "fixm.h").is_file())
        self.assertIn("fixm.h", order.render())
        self.assertIn("EXACT-ASSISTED", order.render())
        for draft in order.draft.get("files") or []:
            text = Path(draft).read_text()
            self.assertNotIn('#include "fixm.h"', text)
            self.assertEqual(order.draft["best_status"], "builds", order.draft)

    def test_exact_recipe_of_a_copied_file_is_used_for_final(self):
        # the agent verifies b.c under its own flags, then copies it to final.c: the stage must judge final.c
        # under that recipe too (strictly), not only under the default
        toml = self.root / "n64dk.toml"
        toml.write_text(toml.read_text().replace(f'flags = "{FLAGS}"', 'flags = "-O0 -G0 -mips3 -mgp32 -mfp32"'))
        ws = tools.Workspace(self.root)
        fn = ws.lookup("main", "mix")
        steps = [{"write": "b.c", "content": TARGET}, {"tool": "exact", "files": ["b.c"], "opts": {"flags": FLAGS}},
                 {"write": "final.c", "content": TARGET}]
        summary = stage.run_stage(ws, [fn], stage.DryRunProvider({"*": steps}),
                                  stage.Budget(attempts=1, seconds=600, tool_calls=5))
        self.assertEqual(summary["exact"], 1, summary)
        # a different final.c does not inherit b.c's recipe
        fn2 = fn
        tools.Workspace(self.root)
        steps2 = [{"write": "b.c", "content": TARGET}, {"tool": "exact", "files": ["b.c"], "opts": {"flags": FLAGS}},
                  {"write": "final.c", "content": TARGET + "\n/* other */\n"}]
        st2 = Path(self.tmp.name) / "state2"
        summary2 = stage.run_stage(tools.Workspace(self.root, st2), [fn2], stage.DryRunProvider({"*": steps2}),
                                   stage.Budget(attempts=1, seconds=600, tool_calls=5))
        self.assertEqual(summary2["exact"], 0, summary2)


@unittest.skipUnless(_kmc_ready(), "KMC GCC toolchain not configured (N64DK_TOOLCHAIN)")
class ToolLockTests(unittest.TestCase):
    """ks: the model session never holds the machine lock; each building tool call holds it briefly."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="n64dk-agent-lock-")
        self.root = Path(self.tmp.name) / "proj"
        make_project(self.root)
        self.lock = Path(self.tmp.name) / "machine.lock"
        with (self.root / "n64dk.toml").open("a") as f:
            f.write(f'\n[agent]\ntool_lock = "{self.lock}"\n')

    def tearDown(self):
        self.tmp.cleanup()

    def _held(self) -> bool:
        import fcntl
        with self.lock.open("a+") as h:
            try:
                fcntl.flock(h, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return True
            fcntl.flock(h, fcntl.LOCK_UN)
            return False

    def test_session_does_not_hold_the_lock_but_tool_calls_do(self):
        import os as _os
        seen = {}
        test = self
        real_try = tools.DISPATCH["try"]

        def spying_try(ws, fn, files, opts):
            seen["during_try"] = test._held()
            return real_try(ws, fn, files, opts)

        class Provider:
            identity = {"provider": "test"}

            def run(self, prompt, workdir, timeout):
                seen["during_session"] = test._held()
                (Path(workdir) / "final.c").write_text(TARGET)
                tools.session_call(Path(workdir) / tools.SESSION, "try", [str(Path(workdir) / "final.c")])
                seen["after_try"] = test._held()
                return dict(transcript="", seconds=0.1, error=None)

        _os.environ.pop("N64DK_AGENT_TOOL_LOCK", None)
        tools.DISPATCH["try"] = spying_try
        try:
            ws = tools.Workspace(self.root)
            summary = stage.run_stage(ws, [ws.lookup("main", "mix")], Provider(),
                                      stage.Budget(attempts=1, seconds=600, tool_calls=5))
        finally:
            tools.DISPATCH["try"] = real_try
        self.assertEqual(seen, {"during_session": False, "during_try": True, "after_try": False})
        self.assertEqual(summary["exact"], 1)
        self.assertFalse(self._held())


class SurveyKindRecipeTests(unittest.TestCase):
    """A function the survey labelled ``# O0`` defaults to -O0 (the title's recipe is -O2)."""

    def test_o0_kind_comment_sets_the_default_level(self):
        import tempfile
        from n64dk.match import agenttools as tools
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "game.bin").write_bytes(bytes(0x400))
            (root / "functions.toml").write_text(
                "[[section]]\nname = \".main\"\nvram = 0x80000000\nsize = 0x400\nfunctions = [\n"
                "    { name = \"a\", vram = 0x80000100, size = 0x40 }, # O0\n"
                "    { name = \"b\", vram = 0x80000200, size = 0x40 }, # leaf\n]\n")
            (root / "n64dk.toml").write_text(
                "[images.main]\npath = \"game.bin\"\nvram_delta = 0x80000000\ncatalogue = \"functions.toml\"\n\n"
                "[run]\npipeline = \"kmc+asn64\"\nflags = \"-O2 -G0 -mips3 -mgp32 -mfp32\"\n")
            ws = tools.Workspace(root)
            self.assertEqual(ws.default_recipe("main", 0x80000100), ("kmc+asn64", "-O0 -G0 -mips3 -mgp32 -mfp32"))
            self.assertEqual(ws.default_recipe("main", 0x80000200), ("kmc+asn64", "-O2 -G0 -mips3 -mgp32 -mfp32"))


class BuildHostTests(unittest.TestCase):
    """[agent.build_host]: Workspace.build compiles on the host; never forwarded again there."""

    def _ws(self, root: Path, host: bool):
        from n64dk.match import agenttools as tools
        (root / "game.bin").write_bytes(bytes(0x100))
        (root / "n64dk.toml").write_text(
            "[images.main]\npath = \"game.bin\"\nvram_delta = 0x80000000\n\n"
            "[run]\npipeline = \"kmc+asn64\"\nflags = \"-O2\"\n\n"
            "[agent]\ntool_lock = \"" + str(root / "lock") + "\"\n" +
            ("\n[agent.build_host]\nhost = \"buildbox\"\nrunner = \"job.sh x 1G 60\"\n" if host else ""))
        return tools.Workspace(root)

    def test_configured_and_the_hosts_own_build_stays_local(self):
        import os
        import tempfile
        from unittest import mock
        from n64dk.match import agentremote
        with tempfile.TemporaryDirectory() as tmp:
            ws = self._ws(Path(tmp), host=True)
            self.assertEqual(agentremote.configured(ws.agent)["host"], "buildbox")
            with mock.patch.dict(os.environ, {agentremote.LOCAL: "1"}):
                self.assertIsNone(agentremote.configured(ws.agent))
            self.assertIsNone(agentremote.configured(self._ws(Path(tmp) / "b", host=False).agent)
                              if (Path(tmp) / "b").mkdir() is None else None)

    def test_build_goes_to_the_host_and_skips_the_local_lock(self):
        import tempfile
        from unittest import mock
        from n64dk.match import agentremote, agenttools as tools
        from n64dk.match.pipeline import BuildSpec
        with tempfile.TemporaryDirectory() as tmp:
            ws = self._ws(Path(tmp), host=True)
            with mock.patch.object(agentremote, "remote_build", return_value=Path(tmp) / "x.o") as rb, \
                    mock.patch("n64dk.elf.Elf.load", return_value="elf"):
                self.assertEqual(ws.build(Path(tmp) / "a.c", BuildSpec("kmc+asn64", ["-O0"]), Path(tmp) / "w"), "elf")
            self.assertEqual(rb.call_args[0][0]["host"], "buildbox")
            import contextlib
            self.assertIsInstance(tools.tool_lock(ws), contextlib.nullcontext)

    def test_remote_main_reports_a_build_error_on_its_marked_line(self):
        import base64
        import io
        import json
        import tempfile
        from contextlib import redirect_stdout
        from unittest import mock
        from n64dk.match import agentremote
        with tempfile.TemporaryDirectory() as tmp:
            job = base64.b64encode(json.dumps(dict(project=tmp, source=str(Path(tmp) / "a.c"),
                                                   spec=dict(pipeline="kmc+asn64", flags=["-O0"]))).encode()).decode()
            out = io.StringIO()
            with mock.patch("n64dk.match.pipeline.build", side_effect=RuntimeError("cc1: parse error")), \
                    mock.patch("n64dk.match.toolchain.load_config", return_value=None), redirect_stdout(out):
                agentremote._main([job])
            line = [x for x in out.getvalue().splitlines() if x.startswith(agentremote.MARK)][-1]
            self.assertIn("parse error", json.loads(line[len(agentremote.MARK):])["error"])


class RunQueueTests(unittest.TestCase):
    """agent-stage --from-run: unsettled cases of a run, near first, seeded with the run's best draft."""

    def test_queue_order_seed_notes_and_partitions(self):
        import json
        import sqlite3
        import tempfile
        from n64dk.match import agentstage as stage
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp)
            (run / "state" / "sources").mkdir(parents=True)
            (run / "state" / "sources" / "d1.c").write_text("void f(void) {}\n")
            con = sqlite3.connect(run / "state" / "cases.sqlite")
            con.execute("create table cases (case_id text, target_digest text, status text, top_cause text, size int,"
                        " payload text, updated_ns int)")
            for vram, status, size, digest in ((0x80001000, "open", 0x40, "d0"), (0x80001100, "near", 0x80, "d1"),
                                               (0x80001200, "exact", 0x10, "d2"), (0x80001300, "open", 0x10, "d3")):
                payload = dict(image="main", vram=f"0x{vram:08X}", size=size, best_digest=digest, best_score=3,
                               recipe="kmc+asn64 -O0", causes=[{"cause": "register.permutation", "meaning": "swap",
                                                                "next": "reorder"}])
                con.execute("insert into cases values (?,?,?,?,?,?,?)",
                            (f"main:{vram:08X}:C", "t", status, "x", size, json.dumps(payload), 0))
            con.commit()
            con.close()
            q = stage.run_queue(run)
            self.assertEqual([r["vram"] for r in q], [0x80001100, 0x80001300, 0x80001000])   # near first, then size
            self.assertTrue(q[0]["seed"].endswith("d1.c"))
            self.assertIsNone(q[1]["seed"])                                                  # no draft file
            self.assertIn("register.permutation", q[0]["notes"])
            parts = [stage.run_queue(run, part=i, parts=2) for i in range(2)]
            self.assertEqual(sorted(r["vram"] for p in parts for r in p), sorted(r["vram"] for r in q))


class PragmaTests(unittest.TestCase):
    """A #pragma (IDO's `#pragma intrinsic (sqrtf)`) verifies but is never plain portable C."""

    def test_pragma_in_file_and_header_is_assisted(self):
        import tempfile
        from n64dk.match.agenttools import source_problems
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / "a.c").write_text("#pragma intrinsic (sqrtf)\nfloat f(float x) { return sqrtf(x); }\n")
            (d / "h.h").write_text("  #  pragma once\n")
            (d / "b.c").write_text('#include "h.h"\nint g(void) { return 1; } /* #pragma in a comment */\n')
            (d / "c.c").write_text("int h(void) { return 2; }\n")
            rejected, assisted = source_problems(d / "a.c")
            self.assertEqual(rejected, [])
            self.assertTrue(any("intrinsic (sqrtf)" in a for a in assisted))
            self.assertTrue(any("h.h" in a and "pragma" in a for a in source_problems(d / "b.c")[1]))
            self.assertEqual(source_problems(d / "c.c"), ([], []))


class BuildHostOverrideTests(unittest.TestCase):
    def test_env_picks_the_host_or_local(self):
        import os
        from unittest import mock
        from n64dk.match import agentremote
        agent = {"build_host": {"host": "transfer", "runner": "job.sh x 1G 60"}}
        with mock.patch.dict(os.environ, {agentremote.HOST_ENV: "macbook"}):
            self.assertEqual(agentremote.configured(agent), {"host": "macbook", "runner": "job.sh x 1G 60"})
        with mock.patch.dict(os.environ, {agentremote.HOST_ENV: "local"}):
            self.assertIsNone(agentremote.configured(agent))
        with mock.patch.dict(os.environ, {agentremote.HOST_ENV: "macbook", agentremote.LOCAL: "1"}):
            self.assertIsNone(agentremote.configured(agent))


@unittest.skipUnless(_kmc_ready(), "KMC GCC toolchain not configured (N64DK_TOOLCHAIN)")
class PaddedRowTests(unittest.TestCase):
    """A catalogue row that counts the zero padding after its function: exact at the true size, never at a size
    that cuts a non-zero word."""

    def setUp(self):
        import re
        self.tmp = tempfile.TemporaryDirectory(prefix="n64dk-padded-")
        self.root = Path(self.tmp.name) / "proj"
        sizes = make_project(self.root)
        self.true = sizes["mix"]
        cat = self.root / "functions.toml"
        cat.write_text(re.sub(r'(name = "mix", vram = 0x[0-9a-f]+, size = )0x[0-9a-f]+',
                              lambda m: m.group(1) + hex(self.true + 8), cat.read_text()))
        self.ws = tools.Workspace(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_exact_at_the_true_size_with_padding_released(self):
        fn = self.ws.lookup("main", "mix")
        self.assertEqual(fn.size, self.true + 8)
        src = Path(self.tmp.name) / "final.c"
        src.write_text(TARGET)
        out = tools.tool_exact(self.ws, fn, [str(src)], {})
        r = out["results"][0]
        self.assertTrue(r["accepted"], out["lines"])
        self.assertEqual(r["true_size"], self.true)
        self.assertIn("true size", "\n".join(out["lines"]))

    def test_wrong_source_stays_not_exact(self):
        src = Path(self.tmp.name) / "wrong.c"
        src.write_text(WRONG)
        r = tools.tool_exact(self.ws, self.ws.lookup("main", "mix"), [str(src)], {})["results"][0]
        self.assertFalse(r["accepted"])
        self.assertIsNone(r.get("true_size"))
