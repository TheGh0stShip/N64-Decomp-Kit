"""apply-names: names keyed by ROM offset, resolved through each referring unit's own link delta."""
import tempfile
import unittest
from pathlib import Path

from n64dk.match import unitnames

DIGEST = "0" * 64


class ApplyNamesTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "src").mkdir()
        # two overlays linked at the same address: func_80070000 is a different function in each
        (self.root / "src/ov_a_func_80070000.c").write_text(
            "extern void func_80070100(void);\nextern void func_80001000(void);\n"
            "void func_80070000(void) { func_80070100(); func_80001000(); }\n")
        (self.root / "src/ov_b_func_80070000.c").write_text(
            "extern void func_80070100(void);\nvoid func_80070000(void) { func_80070100(); }\n")
        (self.root / "src/pair.c").write_text("void func_80070100(void) {}\nvoid func_80070140(void) {}\n")
        self.manifest = self.root / "matching_sn.tsv"
        self.manifest.write_text("# rows\n" + "".join("\t".join(row) + "\n" for row in (
            ("0x10000", "0x20", "src/ov_a_func_80070000.c",
             "--symbol=func_80070100:0x80070100 --foreign-symbol=func_80001000:0x80001000 -O2", DIGEST),
            ("0x20000", "0x10", "src/ov_b_func_80070000.c",
             "--section-base=.text:0x80070000 --symbol=func_80070100:0x80070100 -O2", DIGEST),
            ("0x10100", "0x10", "src/pair.c", "-O2", DIGEST),
            ("0x10140", "0x10", "src/pair.c", "-O2", DIGEST))))
        self.layout = unitnames.Layout(segments=[unitnames.Range(0x10000, 0x18000, 0x80060000)],
                                       fixed=[unitnames.Range(0x80000400, 0x80010000, 0x80000000)])
        self.table = {0x10000: ["menu_open", "menu", "high", "Opens the menu."],
                      0x20000: ["race_start", "race", "medium", "Starts the race."],
                      0x10100: ["menu_draw", "menu", "high", "Draws the menu."],
                      0x20100: ["race_draw", "race", "high", "Draws the race."],
                      0x1000: ["heap_reset", "os", "high", "Resets the heap."]}

    def tearDown(self):
        self.tmp.cleanup()

    def test_each_reference_goes_through_its_own_units_delta(self):
        before = self.manifest.read_text()
        dry = unitnames.apply(self.root, [self.manifest], self.table, self.layout, check=True)
        self.assertEqual((dry["units_renamed"], self.manifest.read_text()), (2, before))
        report = unitnames.apply(self.root, [self.manifest], self.table, self.layout)
        self.assertEqual(report["units_renamed"], 2)
        a = (self.root / "src/menu_open.c").read_text()
        self.assertTrue(a.startswith("/* Opens the menu. */\n"))
        self.assertIn("void menu_open(void) { menu_draw(); heap_reset(); }", a)
        b = (self.root / "src/race_start.c").read_text()
        self.assertIn("void race_start(void) { race_draw(); }", b)       # same address, other overlay
        rows = self.manifest.read_text()
        self.assertIn("src/menu_open.c\t--symbol=menu_draw:0x80070100 --foreign-symbol=heap_reset:0x80001000 -O2", rows)
        self.assertIn("src/race_start.c\t--section-base=.text:0x80070000 --symbol=race_draw:0x80070100", rows)
        self.assertEqual(rows.count(DIGEST), 4)                           # addresses and digests untouched
        # a source shared by two rows keeps its name and its functions: one file cannot take two names
        self.assertIn("void func_80070100(void) {}", (self.root / "src/pair.c").read_text())
        # running it again changes nothing
        again = unitnames.apply(self.root, [self.manifest], self.table, self.layout)
        self.assertEqual((again["units_renamed"], again["references_rewritten"]), (0, 0))

    def test_merge_prefers_confidence_and_names_stay_unique(self):
        proposals = self.root / "worker.tsv"
        proposals.write_text("0x10000\tmenu_enter\tmenu\tlow\tx\n0x20000\trace_begin\trace\thigh\tBegins.\n"
                             "0x99999\tnot_ours\t\thigh\tx\n0x10140\tbad name\t\thigh\tx\n0x10140\tmenu_draw\t\tlow\ty\n")
        taken = unitnames.merge(self.table, proposals, {0x10000, 0x20000, 0x10100, 0x10140})
        self.assertEqual(taken, 2)
        self.assertEqual(self.table[0x10000][0], "menu_open")             # low does not replace high
        self.assertEqual(self.table[0x20000][0], "race_begin")            # high replaces medium
        unitnames.unique(self.table)
        self.assertEqual(self.table[0x10140][0], "menu_draw_10140")
        unitnames.save(self.root / "names.tsv", self.table)
        self.assertEqual(unitnames.load(self.root / "names.tsv"), self.table)

    def test_a_manifest_can_carry_the_delta_of_its_rows(self):
        other = self.root / "matching_delta_80050000_sn.tsv"
        (self.root / "src/x.c").write_text("extern void func_80050100(void);\nvoid func_80050000(void) { func_80050100(); }\n")
        other.write_text("\t".join(("0x10000", "0x10", "src/x.c", "--symbol=func_80050100:0x80050100 -O2", DIGEST)) + "\n")
        layout = unitnames.Layout(segments=self.layout.segments, manifests=[("delta_80050000", 0x80040000)])
        report = unitnames.apply(self.root, [other], self.table, layout)
        self.assertEqual(report["units_renamed"], 1)                     # ROM 0x10000 through the manifest's delta
        self.assertIn("void menu_open(void) { menu_draw(); }", (self.root / "src/menu_open.c").read_text())

    def test_a_row_without_a_known_delta_is_reported_not_guessed(self):
        report = unitnames.apply(self.root, [self.manifest], self.table, unitnames.Layout(), check=True)
        self.assertEqual(len(report["skipped"]), 3)


if __name__ == "__main__":
    unittest.main()
