"""issue-receipts records the run's corrected function ranges, not the project's uncorrected ones."""
import json
import tempfile
import unittest
from pathlib import Path

from n64dk.commands.verifyreceipt import Contexts


class RunCatalogueTest(unittest.TestCase):
    def test_run_catalogue_is_the_corrected_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "run"
            (run / "main").mkdir(parents=True)
            (run / "discovery").mkdir()
            corrected = run / "discovery" / "main.boundaries.toml"
            corrected.write_text("[[section]]\nname = \".main\"\nvram = 0x80000000\nsize = 0x400\nfunctions = [\n"
                                 "    { name = \"func_80000100\", vram = 0x80000100, size = 0xe0 },\n]\n")
            (run / "main" / "stage_boundaries.json").write_text(json.dumps({"catalogue": str(corrected)}))
            ctx = Contexts.__new__(Contexts)
            ctx.run = run
            self.assertEqual(ctx.run_catalogue("main"), [("func_80000100", 0x80000100, 0xE0)])
            ctx.run = None
            self.assertIsNone(ctx.run_catalogue("main"))

    def test_moved_run_falls_back_to_its_own_discovery_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            run = Path(tmp) / "run"
            (run / "main").mkdir(parents=True)
            (run / "discovery").mkdir()
            (run / "discovery" / "main.boundaries.toml").write_text(
                "[[section]]\nname = \".main\"\nvram = 0x80000000\nsize = 0x400\nfunctions = [\n"
                "    { name = \"f\", vram = 0x80000200, size = 0x10 },\n]\n")
            (run / "main" / "stage_boundaries.json").write_text(json.dumps({"catalogue": "/elsewhere/main.boundaries.toml"}))
            ctx = Contexts.__new__(Contexts)
            ctx.run = run
            self.assertEqual(ctx.run_catalogue("main"), [("f", 0x80000200, 0x10)])


if __name__ == "__main__":
    unittest.main()
