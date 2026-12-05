import struct
import unittest

from n64dk.elf import Elf, R_MIPS_32
from n64dk.match.binding_evidence import observe_data_pointers
from n64dk.match.compare import BindingObservation
from tests.test_small_data import gp_object


def pointer_section() -> Elf:
    source = struct.pack(">III", 4, 0xFFFFFFFC, 0x3F800000)
    obj = Elf(gp_object(source, [(0, R_MIPS_32, 4), (4, R_MIPS_32, 4)]))
    obj.section(".text").name = ".data"
    return obj


class DataBindingEvidenceTests(unittest.TestCase):
    def test_resolves_addends_in_each_pointer_word(self):
        target = struct.pack(">III", 0x80003204, 0x800031FC, 0x3F800000)
        observed = observe_data_pointers(pointer_section(), ".data", target, {}, corroborating=(target,))
        self.assertEqual(observed, (
            BindingObservation("symbol", "small_ext", 0x80003200, ((0, R_MIPS_32),)),
            BindingObservation("symbol", "small_ext", 0x80003200, ((4, R_MIPS_32),)),
        ))
        self.assertEqual(observe_data_pointers(pointer_section(), ".data", target, {"small_ext": 0x80003200}), ())

    def test_rejects_conflicting_or_truncated_pointer_evidence(self):
        target = struct.pack(">III", 0x80003204, 0x800031FC, 0x3F800000)
        conflict = struct.pack(">III", 0x80003204, 0x800032FC, 0x3F800000)
        with self.assertRaisesRegex(ValueError, "pointer views disagree"):
            observe_data_pointers(pointer_section(), ".data", target, {}, corroborating=(conflict,))
        with self.assertRaisesRegex(ValueError, "conflicting pointer evidence"):
            observe_data_pointers(pointer_section(), ".data", conflict, {})
        with self.assertRaisesRegex(ValueError, "uncovered relocation"):
            observe_data_pointers(pointer_section(), ".data", target[:4], {})
