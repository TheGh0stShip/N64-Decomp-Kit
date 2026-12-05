"""Use a separate retail image only for data the primary image does not contain."""

from pathlib import Path
import tempfile
import unittest

from n64dk.elf import Elf
from n64dk.match.engine import Outcome, Target, _compare_at
from n64dk.match.pipeline import BuildSpec
from n64dk.match.relink import write_elf
from n64dk.match.symbols import SymbolMap


class CompanionDataProofTests(unittest.TestCase):
    text_base = 0x80090000
    data_base = 0x80003000
    text = b"\x03\xe0\x00\x08"
    table = b"pool"

    def compare(self, rom, base):
        blob = write_elf([(".text", self.text, 6, 4, 0), (".rodata", self.table, 2, 4, 0)])
        target = Target(rom, base, (0, len(rom)), self.table, self.data_base)
        spec = BuildSpec("as", [], section_bases={".rodata": self.data_base})
        result = Outcome("unit", self.text_base, len(self.text), spec, proof_required=True)
        with tempfile.TemporaryDirectory() as root:
            source = Path(root) / "unit.s"
            source.write_text("")
            _compare_at(result, Elf(blob), source, spec, target, self.text_base, len(self.text),
                        SymbolMap(), False, None, None, False, True)
        return result

    def test_supplied_companion_can_verify_physically_separate_data(self):
        result = self.compare(self.text, self.text_base)
        self.assertTrue(result.exact)
        self.assertEqual(result.proof.sections[0]["status"], "equal")
        self.assertEqual(result.proof.assumptions, [])

    def test_companion_cannot_hide_an_in_range_primary_mismatch(self):
        primary = bytearray(self.text_base - self.data_base + len(self.text))
        primary[-len(self.text):] = self.text
        primary[:len(self.table)] = b"fail"
        result = self.compare(bytes(primary), self.data_base)
        self.assertFalse(result.exact)
        self.assertEqual(result.proof.sections[0]["status"], "different")

    def test_companion_does_not_replace_partially_covered_primary_data(self):
        base = self.data_base + 2
        primary = bytearray(self.text_base - base + len(self.text))
        primary[-len(self.text):] = self.text
        result = self.compare(bytes(primary), base)
        self.assertFalse(result.exact)
        self.assertEqual(result.proof.sections[0]["status"], "unverified")
