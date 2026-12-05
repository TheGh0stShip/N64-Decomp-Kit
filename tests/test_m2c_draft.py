import struct
import tempfile
import unittest
from argparse import Namespace
from pathlib import Path

from n64dk.commands.accelerate import _draft_inputs
from tests.test_functions import program


class DraftCompanionTests(unittest.TestCase):
    def test_disjoint_resident_switch_table_is_recovered(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "overlay.bin"
            base = 0x80000420
            fixture = program()
            target.write_bytes(struct.pack(">14I", *fixture[0x420]))
            companion = root / "switch.bin"
            table = 0x80000500
            entries = fixture[0x500]
            companion.write_bytes(struct.pack(">3I", *entries))
            args = Namespace(image=str(target), project=str(root), addr=base,
                             vram_delta=base, size=len(target.read_bytes()), name=None,
                             symbols=[], context=None, jump_tables=[], no_auto_jump_tables=False,
                             also=[])

            self.assertEqual(_draft_inputs(args)[3], [])
            args.also = [f"switch.bin:{table:#x}"]
            self.assertEqual(_draft_inputs(args)[3], [(table, entries)])
            companion.write_bytes(struct.pack(">2I", *entries[:2]))
            self.assertEqual(_draft_inputs(args)[3], [])

            wrong = root / "different_overlay.bin"
            wrong.write_bytes(bytes(args.size))
            args.also = [f"{wrong.name}:{base:#x}"]
            with self.assertRaisesRegex(ValueError, "companion image disagrees with target code"):
                _draft_inputs(args)
