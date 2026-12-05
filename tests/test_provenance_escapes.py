"""The escape scanner against the tricks a finished-looking project was found to rely on."""
import unittest

from n64dk.match.provenance import Verdict, code_text, scan_c


class EscapeScanTest(unittest.TestCase):
    def forbidden(self, source):
        result = scan_c(source)
        self.assertEqual(result.verdict, Verdict.FORBIDDEN, source)
        return set(result.reasons)

    def genuine(self, source):
        self.assertEqual(scan_c(source).verdict, Verdict.GENUINE_C, source)

    def test_assembly_reached_through_a_macro_or_a_line_splice(self):
        self.assertIn("inline-asm", self.forbidden('#define A __asm__\nA(".set noreorder");\n'))
        self.assertIn("inline-asm", self.forbidden('void f(void) { __as\\\nm__(""); }\n'))

    def test_register_pins_with_either_spelling(self):
        for spelling in ("asm", "__asm__"):
            self.assertIn("register-binding",
                          self.forbidden(f'void f(void) {{ register int x {spelling}("$2"); x = 1; }}\n'))

    def test_unbraced_control_body_is_not_a_symbol_alias(self):
        for control in ("if (x)", "while (x)", "for (; x; x--)"):
            self.assertIn("inline-asm", self.forbidden(f'void f(int x) {{ {control} __asm__("nop"); }}\n'))

    def test_a_jump_table_supplied_from_outside(self):
        source = ("extern void *D_80070C88[];\nvoid f(unsigned i) {\n"
                  "    static void *const unused[] = { &&a, &&b };\n    goto *D_80070C88[i];\na: return;\nb: return;\n}\n")
        self.assertEqual(self.forbidden(source), {"computed-goto"})
        self.assertIn("computed-goto", self.forbidden("void f(void) { void *p = &&done; done: ; }\n"))

    def test_a_symbol_alias_is_not_an_escape_but_its_lookalikes_are(self):
        self.genuine('extern unsigned char queue[] __asm__("D_80044804");\nint f(void) { return queue[0]; }\n')
        self.genuine('#include "t.h"\nextern int state __asm__("D_800F1AE0"), other asm("D_1");\n')
        self.genuine('int f(int) __asm__("func_80001234");\n')
        # an assembly block after a preprocessor line or a function body is a block, not a declarator
        self.assertIn("inline-asm", self.forbidden('#endif\n__asm__(".text\\nf: jr $31");\n'))
        self.assertIn("inline-asm", self.forbidden('#define N 1\nasm("nop");\n'))
        self.assertIn("inline-asm", self.forbidden('void g(void) {}\n__asm__("nop");\n'))
        self.assertIn("inline-asm", self.forbidden('void g(void) { int x; __asm__("nop"); }\n'))

    def test_logical_and_is_not_a_label_address(self):
        self.genuine("int f(int a, int b) { if (a&&b) return 1; return a && (b); }\n")
        self.genuine("int g(int *p) { return (p[0]) && p[1]; }\n")
        self.genuine("int h(int c, int ok) { return (c != 'o' && ok) ? 8 : 1; }\n")

    def test_comments_and_strings_do_not_trigger(self):
        self.genuine('/* this unit used to call asm("...") */\nchar *s = "goto *table[i] asm(x)";\nint asmx;\n')
        self.assertNotIn("asm", code_text('// asm(\nint x; /* __asm__ */ char c = \'"\';\n'))


class IncludedEscapeTest(unittest.TestCase):
    def test_assembly_one_include_away(self):
        import tempfile
        from pathlib import Path
        from n64dk.match.provenance import classify_source
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "body.inc").write_text('__asm__(".text\\nfunc: jr $31\\n");\n')
            (root / "types.h").write_text("typedef int s32;\n")
            (root / "unit.c").write_text('#include "types.h"\n#include "missing.h"\n#include "body.inc"\n')
            (root / "clean.c").write_text('#include "types.h"\n#include "missing.h"\ns32 f(void) { return 1; }\n')
            (root / "opaque.c").write_text('#include "generated/body.inc"\n')
            (root / "loop.h").write_text('#include "loop.h"\n')
            (root / "loop.c").write_text('#include "loop.h"\nint x;\n')
            self.assertEqual(classify_source(root / "unit.c").reasons, ("included:inline-asm",))
            self.assertEqual(classify_source(root / "clean.c").verdict, Verdict.GENUINE_C)
            self.assertEqual(classify_source(root / "opaque.c").reasons, ("unresolved-code-include",))
            self.assertEqual(classify_source(root / "loop.c").verdict, Verdict.GENUINE_C)

    def test_flags_that_bring_code_from_outside(self):
        from n64dk.match.proof import flag_escapes
        self.assertEqual(flag_escapes("-O2 -G0 -DNDEBUG -DVERSION=3 -Iinclude"), [])
        self.assertEqual(len(flag_escapes("-O2 -include pins.h")), 1)
        self.assertEqual(len(flag_escapes(["-O2", "-DPIN=__asm__"])), 1)
        self.assertEqual(len(flag_escapes("-D PIN(x)=asm(x)")), 1)

    def test_angle_include_uses_configured_roots_and_follows_nested_headers(self):
        import tempfile
        from pathlib import Path
        from n64dk.match.provenance import classify_source

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            includes = root / "include"
            includes.mkdir()
            source = root / "unit.c"
            source.write_text('#inc\\\nlude <wrapper.h>\n')
            (root / "wrapper.h").write_text("typedef int clean;\n")
            (includes / "wrapper.h").write_text('#include "body.inc"\n')
            (includes / "body.inc").write_text('__asm__("nop");\n')
            self.assertEqual(classify_source(source, include_dirs=(includes,)).reasons, ("included:inline-asm",))
            (includes / "wrapper.h").write_text('#define BODY "body.inc"\n#include BODY /* selected body */\n')
            self.assertEqual(classify_source(source, include_dirs=(includes,)).verdict, Verdict.FORBIDDEN)
            (includes / "wrapper.h").write_text('#include_next <wrapper.h>\n')
            self.assertEqual(classify_source(source, include_dirs=(includes,)).verdict, Verdict.INSUFFICIENT)


if __name__ == "__main__":
    unittest.main()
