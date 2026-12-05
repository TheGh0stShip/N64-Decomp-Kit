"""``return-self``: a void function with a pointer first parameter rewritten to return it."""
import unittest

from n64dk.match import draftforms

DRAFT = """M2C_UNK func_800ADE10();
void func_800CE3A8(void *arg0);
extern M2C_UNK D_80089AD0;

void func_800CE3A8(void *arg0) {
    func_800ADE10();
    if (arg0 == NULL) {
        return;
    }
    M2C_FIELD(arg0, s32 *, 0) = 0x47;
}
"""


class ReturnSelfTest(unittest.TestCase):
    def test_definition_returns_its_first_parameter_on_every_path(self):
        text, applied = draftforms.return_self(DRAFT, "func_800CE3A8")
        self.assertEqual(applied, ["return arg0"])
        self.assertIn("void *func_800CE3A8(void *arg0) {", text)
        self.assertIn("        return arg0;\n    }", text)
        self.assertTrue(text.rstrip().endswith("M2C_FIELD(arg0, s32 *, 0) = 0x47;\n    return arg0;\n}"))
        self.assertIn("void func_800CE3A8(void *arg0);", text)          # the prototype is not the definition

    def test_listed_among_the_draft_forms(self):
        labels = [label for label, _text, _review in draftforms.drafts(DRAFT, "func_800CE3A8")]
        self.assertIn("return-self", labels)

    def test_non_pointer_and_non_void_functions_are_left_alone(self):
        for source in ("void f(s32 arg0) { g(arg0); }\n", "s32 f(void *arg0) { return 1; }\n",
                       "void f(void) { g(); }\n"):
            self.assertEqual(draftforms.return_self(source, "f"), (source, []))


if __name__ == "__main__":
    unittest.main()
