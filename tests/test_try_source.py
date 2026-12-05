"""try-source: what may be recorded, and what counts as exact."""
import tempfile
import unittest
from pathlib import Path

from n64dk.commands import trial


class RecordRulesTest(unittest.TestCase):
    def test_exact_needs_text_and_every_section(self):
        proof = {"verdict": "exact", "text_equal": True}
        self.assertTrue(trial.is_exact({"proof": proof, "sections": []}))
        self.assertTrue(trial.is_exact({"proof": proof, "sections": [{"name": ".rodata", "match": True}]}))
        self.assertFalse(trial.is_exact({"proof": proof, "sections": [{"name": ".rodata", "match": False}]}))
        self.assertFalse(trial.is_exact({"proof": dict(proof, text_equal=False), "sections": []}))
        self.assertFalse(trial.is_exact({"proof": dict(proof, verdict="assumed"), "sections": []}))
        self.assertFalse(trial.is_exact({"proof": dict(proof, assumptions=["inferred binding"])}))
        self.assertFalse(trial.is_exact({"error": "cc1: parse error"}))

    def test_what_is_refused_before_any_compile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ok.c").write_text("int f(int a, int b) { return a && b; }\n")
            (root / "pin.c").write_text('int f(int a) { register int x asm("$2") = a; return x; }\n')
            (root / "body.inc").write_text('__asm__("nop");\n')
            (root / "wrapped.c").write_text('#include "body.inc"\n')
            (root / "table.c").write_text("extern void *T[];\nvoid f(int i) { goto *T[i]; }\n")
            self.assertEqual(trial.refusal(root / "ok.c", "-O2 -G0 -mips3"), [])
            self.assertTrue(trial.refusal(root / "pin.c", "-O2"))
            self.assertTrue(trial.refusal(root / "wrapped.c", "-O2"))
            self.assertTrue(trial.refusal(root / "table.c", "-O2"))
            self.assertTrue(trial.refusal(root / "ok.c", "-O2 -DVARIANT=2"))
            self.assertTrue(trial.refusal(root / "ok.c", "-O2 -include pins.h"))


if __name__ == "__main__":
    unittest.main()
