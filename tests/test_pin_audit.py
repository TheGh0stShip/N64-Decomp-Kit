"""pin-audit: rows that each verify and still disagree with one another."""
import tempfile
import unittest
from pathlib import Path

from n64dk.match import pinaudit


class PinAuditTest(unittest.TestCase):
    def test_disagreements_inside_the_fixed_range_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            manifest = Path(tmp) / "matching_sn.tsv"
            manifest.write_text("".join("\t".join(row) + "\n" for row in (
                ("0x1000", "0x10", "a.c", "--symbol=D_800F2724:0x800F2724 --symbol=heapTop:0x80040000 -O2", "x"),
                ("0x1010", "0x10", "b.c", "--symbol=raceStartFlag:0x800F2724 --foreign-symbol=heapTop:0x80040010", "x"),
                ("0x1020", "0x10", "c.c", "--symbol=raceGo:0x800F2724 --symbol=func_80070000:0x80070000", "x"),
                ("0x1030", "0x10", "d.c", "--symbol=func_80070000:0x80071000 --symbol=D_800F0000:0x800F0010", "x"))))
            everything = pinaudit.audit([manifest])
            fixed = pinaudit.audit([manifest], [(0x80000400, 0x80068470), (0x80083D50, 0x80100000)])
        self.assertEqual(len(everything["name_with_several_addresses"]), 2)           # heapTop and the overlay function
        self.assertEqual([item["name"] for item in fixed["name_with_several_addresses"]], ["heapTop"])
        self.assertEqual(len(fixed["address_with_several_names"]), 1)
        self.assertFalse(fixed["address_with_several_names"][0]["only_address_spelled_differs"])
        self.assertEqual([item["name"] for item in fixed["address_spelled_name_elsewhere"]], ["D_800F0000"])


if __name__ == "__main__":
    unittest.main()
