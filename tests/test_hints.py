import unittest

from n64dk.match.hints import hints


def entry(kind, compiled, retail, off=0):
    return {"kind": kind, "offset": off, "target_offset": off, "compiled": compiled, "retail": retail}


class HintsTest(unittest.TestCase):
    def test_signedness_and_frame(self):
        rows = hints({"counts": {"instruction": 2}, "entries": [
            entry("instruction", "lh $v0, 0x4($a0)", "lhu $v0, 0x4($a0)", 8),
            entry("immediate", "addiu $sp, $sp, -0x18", "addiu $sp, $sp, -0x20", 0)]})
        self.assertEqual({r["hint"] for r in rows}, {"u16-load", "frame-too-small"})

    def test_missing_s16_cast(self):
        rows = hints({"counts": {"instruction": 2}, "entries": [
            entry("instruction", "", "sll $v0, $v0, 16", 4), entry("instruction", "", "sra $v0, $v0, 16", 8)]})
        self.assertEqual(rows[0]["hint"], "add-s16-cast")

    def test_register_only_is_family_specific(self):
        report = {"counts": {"register": 4}, "register_swap": {"$s0": "$s1", "$s1": "$s0"}, "entries": [
            entry("register", "addu $s0, $a0, $zero", "addu $s1, $a0, $zero")]}
        self.assertEqual([r["hint"] for r in hints(report, "gcc")], ["regalloc-saved-gcc"])
        self.assertEqual([r["hint"] for r in hints(report, "ido")], ["regalloc-saved-ido"])

    def test_return_mask_near_epilogue_suggests_gcc_optimization_level(self):
        report = {"target_size": 336, "entries": [
            entry("instruction", "", "andi $v0, $v0, 0xFFFF", 320)]}
        rows = hints(report, "gcc")
        self.assertEqual(rows[0]["hint"], "narrow-return-mask-gcc")
        self.assertEqual(rows[0]["offsets"], ["0x140"])
        self.assertTrue(all(row["hint"] != "narrow-return-mask-gcc" for row in hints(report, "ido")))

    def test_reload_replacing_register_copy_surfaces_aliasing_check(self):
        report = {"entries": [entry("instruction", "addu $a0, $v1, $zero", "lw $a0, 0x50($a1)", 192),
                              entry("instruction", "addu $a0, $v1, $a2", "lw $a0, 0x50($a1)", 196)]}
        rows = hints(report)
        self.assertEqual([(row["hint"], row["offsets"]) for row in rows],
                         [("reload-replaces-copy", ["0xC0"])])


if __name__ == "__main__":
    unittest.main()
