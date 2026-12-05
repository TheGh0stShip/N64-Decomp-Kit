"""Symbol-file discovery stays inside the project's own program: a nested repository whose
symbols contradict the project's own is another program and is left out whole."""
import tempfile
import unittest
from pathlib import Path

from n64dk.match import symbols


class NestedRepositoryTest(unittest.TestCase):
    def test_a_vendored_checkout_does_not_supply_symbols(self):
        with tempfile.TemporaryDirectory() as tmp:
            project = Path(tmp)
            (project / "config").mkdir()
            own = project / "config" / "symbol_addrs.txt"
            own.write_text("osRecvMesg = 0x80032BB0; // type:func\n")
            donor = project / "tools" / "donor_game"
            (donor / "config").mkdir(parents=True)
            (donor / ".git").write_text("gitdir: ../../.git/modules/donor_game\n")
            (donor / "config" / "symbol_addrs.txt").write_text("osRecvMesg = 0x8010D880; // type:func\n")
            plain = project / "tools" / "notes"
            plain.mkdir()
            (plain / "symbol_addrs_extra.txt").write_text("func_80001000 = 0x80001000;\n")
            reference = project / ".research" / "same_game"
            (reference / "config").mkdir(parents=True)
            (reference / ".git").mkdir()
            (reference / "config" / "symbol_addrs.txt").write_text(
                "osRecvMesg = 0x80032BB0;\nfunc_80001234 = 0x80001234;\n")
            (donor / "config" / "manual_symbols.toml").write_text("")
            found = symbols.discover(project)
            self.assertIn(reference / "config" / "symbol_addrs.txt", found)   # agrees: this game's material
            self.assertIn(own, found)
            self.assertIn(plain / "symbol_addrs_extra.txt", found)
            self.assertFalse([p for p in found if "donor_game" in p.parts])
            loaded = symbols.load(found)
            self.assertEqual(symbols.require_consistent_names(loaded), [])


if __name__ == "__main__":
    unittest.main()
