"""A unit of a nested overlay: read at one address, linked at another.

LOCALJUMP is ``beqz $4,1f; nop; j 2f; nop; 1: li $2,1; 2: jr $31; nop`` assembled with GNU as: its
``j`` carries an R_MIPS_26 against ``.text``, so the encoded target depends on the linked base.
"""
import base64
import struct
import tempfile
import unittest
from pathlib import Path

from n64dk.elf import Elf
from n64dk.match import verify
from n64dk.match.symbols import SymbolMap

LOCALJUMP = (
    "f0VMRgECAQAAAAAAAAAAAAABAAgAAAABAAAAAAAAAAAAAADMIAARAQA0AAAAAAAoAAgABwAAAAAAAAAAAAAAABCAAAMAAAAACAAA"
    "BQAAAAAkAgABA+AACAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMAAAEAAAABAAAAAAAAAAAQAAABAGYAAAAA"
    "AAgAAAEEAC5zeW10YWIALnN0cnRhYgAuc2hzdHJ0YWIALnJlbC50ZXh0AC5kYXRhAC5ic3MAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAB8AAAABAAAABgAAAAAAAABAAAAAIAAAAAAAAAAAAAAAEAAAAAAAAAAbAAAACQAAAEAAAAAA"
    "AAAAlAAAAAgAAAAFAAAAAQAAAAQAAAAIAAAAJQAAAAEAAAADAAAAAAAAAGAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAACsAAAAIAAAA"
    "AwAAAAAAAABgAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAABAAAAAgAAAAAAAAAAAAAAYAAAADAAAAAGAAAAAgAAAAQAAAAQAAAACQAA"
    "AAMAAAAAAAAAAAAAAJAAAAADAAAAAAAAAAAAAAABAAAAAAAAABEAAAADAAAAAAAAAAAAAACcAAAAMAAAAAAAAAAAAAAAAQAAAAA=")

# ``lui $2,%hi(D_803AD994); lw $2,%lo(D_803AD994)($2); jr $31; nop``
FOREIGN = (
    "f0VMRgECAQAAAAAAAAAAAAABAAgAAAABAAAAAAAAAAAAAADQIAARAQA0AAAAAAAoAAgABwAAAAAAAAAAAAAAADwCAACMQgAAA+AA"
    "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAQAAAAAAAAAAEAAAAQAAAAMAAAAAAAAAABAAAAAAZgBEXzgwM0FEOTk0AAAAAAAAAAAA"
    "AgUAAAAEAAACBgAuc3ltdGFiAC5zdHJ0YWIALnNoc3RydGFiAC5yZWwudGV4dAAuZGF0YQAuYnNzAAAAAAAAAAAAAAAAAAAAAAAA"
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAfAAAAAQAAAAYAAAAAAAAAQAAAABAAAAAAAAAAAAAAABAAAAAAAAAAGwAAAAkAAABA"
    "AAAAAAAAAJAAAAAQAAAABQAAAAEAAAAEAAAACAAAACUAAAABAAAAAwAAAAAAAABQAAAAAAAAAAAAAAAAAAAAEAAAAAAAAAArAAAA"
    "CAAAAAMAAAAAAAAAUAAAAAAAAAAAAAAAAAAAABAAAAAAAAAAAQAAAAIAAAAAAAAAAAAAAFAAAAAwAAAABgAAAAEAAAAEAAAAEAAA"
    "AAkAAAADAAAAAAAAAAAAAACAAAAADgAAAAAAAAAAAAAAAQAAAAAAAAARAAAAAwAAAAAAAAAAAAAAoAAAADAAAAAAAAAAAAAAAAEA"
    "AAAA")

LINKED = 0x800834B0          # where the nested overlay was linked
READ_AT = 0x80126DB0         # where the container's catalogue places the same bytes
WORDS = [0x10800003, 0, 0x08000000 | ((LINKED + 0x14) >> 2 & 0x03FFFFFF), 0, 0x24020001, 0x03E00008, 0]


class DeclaredTextBaseTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        path = Path(self.tmp.name, "unit.o")
        path.write_bytes(base64.b64decode(LOCALJUMP))
        self.elf = Elf.load(path)
        self.rom = b"".join(struct.pack(">I", word) for word in WORDS)

    def tearDown(self):
        self.tmp.cleanup()

    def compare(self, bases):
        return verify.strict_compare(self.elf, self.rom, lambda vram: vram - READ_AT, READ_AT, len(self.rom),
                                     SymbolMap(), bases)

    def test_declared_linked_base_is_used_for_text_relocations(self):
        verdict = self.compare({".text": LINKED})
        self.assertTrue(verdict.text_equal)
        self.assertEqual(verdict.verdict, "exact")
        self.assertEqual(verdict.assumptions, [])
        self.assertFalse([note for note in verdict.notes if "not corroborated" in note])   # the j confirms it

    def test_a_range_ending_in_alignment_padding_is_the_whole_unit(self):
        padded = self.rom + bytes(8)                       # the next object starts 16-aligned
        refused = verify.strict_compare(self.elf, padded, lambda vram: vram - READ_AT, READ_AT, len(padded),
                                        SymbolMap(), {".text": LINKED})
        self.assertFalse(refused.text_equal)                # off unless the caller verifies a manifest row
        verdict = verify.strict_compare(self.elf, padded, lambda vram: vram - READ_AT, READ_AT, len(padded),
                                        SymbolMap(), {".text": LINKED}, accept_alignment_padding=True)
        self.assertTrue(verdict.text_equal)
        self.assertEqual(verdict.verdict, "exact")
        nonzero = self.rom + bytes(4) + b"\x24\x02\x00\x01"
        verdict = verify.strict_compare(self.elf, nonzero, lambda vram: vram - READ_AT, READ_AT, len(nonzero),
                                        SymbolMap(), {".text": LINKED}, accept_alignment_padding=True)
        self.assertFalse(verdict.text_equal)

    def test_without_the_declaration_the_read_address_is_the_base(self):
        verdict = self.compare({})
        self.assertFalse(verdict.text_equal)
        self.assertEqual(verdict.verdict, "mismatch")


class ForeignSymbolFlagTest(unittest.TestCase):
    """``--foreign-symbol=``: an address-spelled name from another address space."""

    def test_a_copy_keeps_every_field_and_a_declared_text_base_is_written_back(self):
        from n64dk.match.pipeline import split_flags
        spec = split_flags(["--section-base=.text:0x800834B0", "--section-base=.rodata:0x80070C88",
                            "--foreign-symbol=D_803AD994:0x8006B8B4", "--section-size=.data:0xB", "-O2"], "sn")
        twin = spec.copy(flags=["-O1"])
        self.assertEqual((twin.section_bases, twin.symbols, twin.foreign_symbols, twin.section_sizes, twin.flags),
                         (spec.section_bases, spec.symbols, spec.foreign_symbols, spec.section_sizes, ["-O1"]))
        twin.symbols["x"] = 1
        self.assertNotIn("x", spec.symbols)                              # containers are not shared
        self.assertIn("--section-base=.text:0x800834B0", spec.manifest_flags())

    def test_the_flag_binds_the_name_and_survives_a_round_trip(self):
        from n64dk.match.pipeline import split_flags
        spec = split_flags(["--foreign-symbol=D_803AD994:0x8006B8B4", "--symbol=gState:0x80070000",
                            "--section-size=.rodata:0x8", "-O2"], "sn")
        self.assertEqual(spec.section_sizes, {".rodata": 8})
        self.assertEqual(spec.symbols, {"D_803AD994": 0x8006B8B4, "gState": 0x80070000})
        self.assertEqual(spec.foreign_symbols, {"D_803AD994"})
        self.assertEqual(spec.flags, ["-O2"])
        again = split_flags(spec.manifest_flags().split(), "sn")
        self.assertEqual((again.symbols, again.foreign_symbols, again.section_sizes),
                         (spec.symbols, spec.foreign_symbols, spec.section_sizes))

    def test_strict_compare_accepts_a_foreign_name_at_another_address(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp, "unit.o")
            path.write_bytes(base64.b64decode(FOREIGN))
            elf = Elf.load(path)
        vram = 0x80001000
        rom = struct.pack(">4I", 0x3C020000 | 0x8007, 0x8C420000 | 0xB8B4, 0x03E00008, 0)   # 0x8006B8B4
        symbols = SymbolMap({"D_803AD994": 0x8006B8B4})

        def compare(foreign):
            return verify.strict_compare(elf, rom, lambda address: address - vram, vram, len(rom), symbols,
                                         {}, None, None, foreign)
        refused = compare(None)
        self.assertTrue(refused.text_equal)
        self.assertEqual(refused.verdict, "mismatch")
        self.assertIn("not the address its name spells", refused.conflicts[0])
        accepted = compare({"D_803AD994"})
        self.assertEqual(accepted.verdict, "exact")
        self.assertTrue(any("foreign name D_803AD994" in note for note in accepted.notes))


if __name__ == "__main__":
    unittest.main()
