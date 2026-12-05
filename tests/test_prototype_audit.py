"""prototype-audit: a call that passes what the matched callee does not take."""
import tempfile
import unittest
from pathlib import Path

from n64dk.match import protoaudit


class ScanTest(unittest.TestCase):
    def test_definitions_calls_and_what_is_neither(self):
        definitions, calls = protoaudit.scan(
            "#define CALL(a, b) f(a)\n"
            "extern void g(int, int);\nstatic int h(void);\n"
            "void f(unsigned char *object) { int k(int); if (object) g(1, (2, 3)); h(); }\n"
            "int v(const char *fmt, ...) { return sizeof(int) + f2(fmt, \"a,b\", 'c'); }\n"
            "static int h(void) { return 0; }\n")
        self.assertEqual(definitions, {"f": (1, False), "v": (1, True), "h": (0, False)})
        self.assertEqual([(name, count) for name, count, _line in calls], [("g", 2), ("h", 0), ("f2", 3)])


class AuditTest(unittest.TestCase):
    def test_a_phantom_argument_is_found_and_an_overlay_name_clash_is_not_judged(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "callee.c").write_text("void object_release(unsigned char *object) { }\n"
                                           "int log_line(const char *fmt, ...) { return 0; }\n")
            (root / "ov_a.c").write_text("void func_80070000(int a) { }\n")
            (root / "ov_b.c").write_text("void func_80070000(int a, int b) { }\n")
            (root / "near.c").write_text(
                "extern void object_release();\n"
                "void menu_event(unsigned char *p) {\n    object_release(p, 0x400);\n"
                "    log_line(\"x\");\n    log_line(\"%d %d\", 1, 2);\n    func_80070000(1, 2, 3);\n}\n")
            matched = [root / "callee.c", root / "ov_a.c", root / "ov_b.c"]
            report = protoaudit.audit(matched, [root / "near.c"])
        self.assertEqual(report["ambiguous_names"], 1)
        self.assertEqual([(e["callee"], e["takes"], e["passed"], e["callers_agree"]) for e in report["by_callee"]],
                         [("object_release", 1, {2: 1}, True)])
        self.assertEqual([(m["callee"], m["passed"], m["takes"], m["line"]) for m in report["mismatches"]],
                         [("object_release", 2, 1, 3)])

    def test_an_address_spelled_call_finds_its_renamed_callee(self):
        from n64dk.match.unitnames import Range
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "callee.c").write_text("void object_release(unsigned char *object) { }\nvoid heap_reset(void) { }\n")
            (root / "near.c").write_text("void f(unsigned char *p) { func_800C8500(p, 0x400); func_80001000(1); }\n")
            table = {0x16BDF0: ["object_release", "", "high", ""], 0x1C00: ["heap_reset", "", "high", ""]}
            aliases = protoaudit.aliases_from_names(table, 0x7FF5C710, [Range(0x80000400, 0x80068470, 0x7FFFF400)])
            self.assertEqual(aliases["func_800C8500"], "object_release")
            self.assertEqual(aliases["func_80001000"], "heap_reset")
            report = protoaudit.audit([root / "callee.c"], [root / "near.c"], aliases)
        self.assertEqual([(m["spelled"], m["callee"], m["passed"], m["takes"]) for m in report["mismatches"]],
                         [("func_800C8500", "object_release", 2, 1), ("func_80001000", "heap_reset", 1, 0)])


if __name__ == "__main__":
    unittest.main()
