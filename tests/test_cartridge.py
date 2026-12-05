"""relink-cartridge: a whole ROM assembled from linked images, exactly repacked segments and
preserved inputs, each counted apart (synthetic: a fake per-image relink, a zlib segment)."""
import json
import tempfile
import unittest
import zlib
from pathlib import Path

from n64dk.match import cartridge as cart

MAIN = bytes(range(16)) * 4                          # 64 bytes at ROM 0x1000
SEGMENT = b"segment code " * 20                       # decoded payload of the compressed segment
STREAM = zlib.compress(SEGMENT, 9)


def rom_with(stream: bytes = STREAM) -> bytes:
    rom = bytearray(0x3000)
    rom[0:4] = b"\x80\x37\x12\x40"
    rom[0x1000:0x1000 + len(MAIN)] = MAIN
    rom[0x2000:0x2000 + len(stream)] = stream
    return bytes(rom)


class Relinks:
    """Stands in for relink.relink: writes relinked.bin (possibly altered) and a minimal report."""

    def __init__(self, altered: dict | None = None, raw_bytes: int = 0):
        self.altered = altered or {}
        self.raw_bytes = raw_bytes

    def __call__(self, tree, image, build, *, data, delta, is_rom, keep_image, **_options):
        linked = self.altered.get(image, data if not is_rom else MAIN)
        Path(build).mkdir(parents=True, exist_ok=True)
        (Path(build) / "relinked.bin").write_bytes(linked)
        expected = MAIN if is_rom else data
        return {"outcome": "identical" if linked == expected else "different", "differing_bytes": 0,
                "coverage": {}, "source_text_bytes": len(linked), "source_data_bytes": 0,
                "raw_bytes": self.raw_bytes, "level_blockers": [],
                "units": {"in_image": 1, "linked": 1}, "data_sources": {"configured": 0, "linked": 0},
                "extent": {"rom_offset": "0x1000"}}


class CartridgeTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.init = self.root / "init"
        (self.init / "survey").mkdir(parents=True)

    def tearDown(self):
        self._tmp.cleanup()

    def run_with(self, rom: bytes, relinks: Relinks, stream_len: int, **options):
        (self.init / "survey" / "layout.json").write_text(json.dumps({"code_segments": [
            {"name": "seg", "rom": "0x2000", "rom_end": f"0x{0x2000 + stream_len:X}", "vram": "0x80100000",
             "codec": "zlib"}]}))
        images = {"main": (rom, 0x80000400 - 0x1000, True), "seg": (SEGMENT, 0x80100000, False)}
        return cart.relink_cartridge(self.root / "tree", self.init, self.root / "build", rom=rom, images=images,
                                     relink_fn=relinks, **options)

    def test_identical_cartridge_with_an_exact_repack(self):
        report = self.run_with(rom_with(), Relinks(), len(STREAM))
        self.assertTrue(report["rom_sha1_match"])
        self.assertTrue(report["declared_program_rebuilt"])
        self.assertEqual(report["bytes_by_provenance"]["linked"], len(MAIN))
        self.assertEqual(report["bytes_by_provenance"]["repacked"], len(STREAM))
        self.assertEqual(report["bytes_by_provenance"]["preserved-compressed"], 0)
        self.assertEqual(report["compressed_payload_reconstructed"], len(SEGMENT))
        self.assertFalse((self.root / "build" / "cartridge.z64").exists())      # no ROM bytes kept by default

    def test_a_stream_no_encoder_reproduces_is_preserved_not_repacked(self):
        stream = zlib.compress(SEGMENT, 1) + b"\0"                                  # trailing byte in the slice
        report = self.run_with(rom_with(stream), Relinks(), len(stream))
        self.assertTrue(report["rom_sha1_match"])                                 # only thanks to the preserved input
        self.assertFalse(report["declared_program_rebuilt"])
        self.assertEqual(report["bytes_by_provenance"]["repacked"], 0)
        self.assertEqual(report["bytes_by_provenance"]["preserved-compressed"], len(stream))
        self.assertGreater(report["preserved_inputs_needed"], 0)

    def test_a_changed_unit_changes_the_cartridge(self):
        changed = bytearray(MAIN)
        changed[5] ^= 0xFF
        report = self.run_with(rom_with(), Relinks({"main": bytes(changed)}), len(STREAM))
        self.assertFalse(report["rom_sha1_match"])
        self.assertEqual(report["first_difference"], {"rom_offset": "0x1005", "owner": "linked:main"})

    def test_a_relinked_payload_that_differs_is_preserved(self):
        report = self.run_with(rom_with(), Relinks({"seg": SEGMENT[:-1] + b"!"}), len(STREAM))
        self.assertEqual(report["bytes_by_provenance"]["repacked"], 0)
        self.assertIn("differs", report["images"]["seg"]["placed"])

    def test_an_identical_image_with_preserved_program_bytes_fails_program_rebuild(self):
        report = self.run_with(rom_with(), Relinks(raw_bytes=4), len(STREAM))
        self.assertTrue(report["rom_sha1_match"])
        self.assertFalse(report["declared_program_rebuilt"])
        self.assertIn("preserved", report["images"]["main"]["program_rebuild_blockers"][0])

    def test_strict_keep_rom_writes_only_for_a_verified_program_rebuild(self):
        rom = rom_with()
        build = self.root / "build"
        refused = self.run_with(rom, Relinks(raw_bytes=4), len(STREAM),
                                keep_rom=True, require_program_rebuild=True)
        self.assertTrue(refused["rom_sha1_match"])
        self.assertFalse(refused["declared_program_rebuilt"])
        self.assertFalse((build / "cartridge.z64").exists())
        self.assertTrue((build / "CARTRIDGE.json").is_file())
        succeeded = self.run_with(rom, Relinks(), len(STREAM), keep_rom=True, require_program_rebuild=True)
        self.assertTrue(succeeded["declared_program_rebuilt"])
        self.assertEqual((build / "cartridge.z64").read_bytes(), rom)

    def test_missing_program_segment_is_reported_even_when_the_rom_matches(self):
        self.run_with(rom_with(), Relinks(), len(STREAM))
        report = cart.relink_cartridge(self.root / "tree", self.init, self.root / "build-missing",
                                       rom=rom_with(), images={"main": (rom_with(), 0x80000400 - 0x1000, True)},
                                       relink_fn=Relinks())
        self.assertTrue(report["rom_sha1_match"])
        self.assertFalse(report["declared_program_rebuilt"])
        self.assertEqual(report["missing_program_segments"], ["seg"])

    def test_rom_override_checks_the_hash_from_the_selected_registry(self):
        import contextlib
        import io
        from n64dk.cli import main

        config = self.init / "portable.toml"
        config.write_text('[images.main]\npath = "unavailable.z64"\n')
        (self.init / "blind.json").write_text(json.dumps({"sha1": "0" * 40}))
        supplied = self.root / "reference.z64"
        supplied.write_bytes(rom_with().ljust(0x101000, b"\0"))
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            status = main(["relink-cartridge", str(self.root / "tree"), "--project", str(config),
                           "--rom", str(supplied), "--build", str(self.root / "build")])
        self.assertEqual(status, 2)
        self.assertIn("SHA-1 is not the one the project describes", stderr.getvalue())
        self.assertFalse((self.root / "build").exists())

    def test_rom_override_supplies_an_unextracted_program_segment(self):
        import contextlib
        import io
        from unittest import mock
        from n64dk.cli import main

        (self.init / "n64dk.toml").write_text('[images.seg]\npath = "unavailable.bin"\nvram_delta = 0x80100000\n')
        (self.init / "survey" / "layout.json").write_text(json.dumps({"code_segments": [
            {"name": "seg", "rom": "0x2000", "rom_end": hex(0x2000 + len(STREAM)), "codec": "zlib"},
        ]}))
        supplied = self.root / "reference.z64"
        supplied.write_bytes(rom_with().ljust(0x101000, b"\0"))
        with mock.patch.object(cart, "relink_cartridge", return_value={"declared_program_rebuilt": True}) as relink, \
                contextlib.redirect_stdout(io.StringIO()):
            status = main(["relink-cartridge", str(self.root / "tree"), "--project", str(self.init),
                           "--rom", str(supplied), "--build", str(self.root / "build"), "--require-program-rebuild"])
        self.assertEqual(status, 0)
        self.assertEqual(relink.call_args.kwargs["images"], {"seg": (SEGMENT, 0x80100000, False)})
        self.assertFalse((self.init / "unavailable.bin").exists())

    def test_unplaced_program_candidate_blocks_strict_rebuild(self):
        unplaced = {"rom": "0x1400", "rom_end": "0x1500", "reason": "unresolved load address"}
        (self.init / "survey" / "layout.json").write_text(json.dumps({"code_not_placed": [unplaced]}))
        rom = rom_with()
        report = cart.relink_cartridge(self.root / "tree", self.init, self.root / "build-unplaced", rom=rom,
                                       images={"main": (rom, 0x80000400 - 0x1000, True)}, relink_fn=Relinks())
        self.assertTrue(report["rom_sha1_match"])
        self.assertFalse(report["declared_program_rebuilt"])
        self.assertEqual(report["unplaced_program_candidates"], [unplaced])

    def test_an_exact_rom_can_still_leave_part_of_the_declared_main_program_unbuilt(self):
        layout = {"main": {"kind": "rom", "rom": "0x1000", "rom_end": "0x1080"}}
        (self.init / "survey" / "layout.json").write_text(json.dumps(layout))
        rom = rom_with()
        report = cart.relink_cartridge(self.root / "tree", self.init, self.root / "build-short", rom=rom,
                                       images={"main": (rom, 0x80000400 - 0x1000, True)}, relink_fn=Relinks())
        self.assertTrue(report["rom_sha1_match"])
        self.assertFalse(report["declared_program_rebuilt"])
        self.assertIn("the relinked image does not cover the declared ROM program range exactly",
                      report["images"]["main"]["program_rebuild_blockers"])

    def test_duplicate_and_out_of_range_segments_are_refused(self):
        segment = {"name": "overlay", "rom": "0x2000", "rom_end": "0x2100"}
        path = self.init / "survey" / "layout.json"
        path.write_text(json.dumps({"code_segments": [segment, segment]}))
        with self.assertRaisesRegex(cart.rl.RelinkError, "duplicate name"):
            cart.program_layout(self.init, 0x3000)
        path.write_text(json.dumps({"code_segments": [{**segment, "rom_end": "0x3100"}]}))
        with self.assertRaisesRegex(cart.rl.RelinkError, "outside the cartridge"):
            cart.program_layout(self.init, 0x3000)

    def test_a_packed_main_without_physical_mapping_is_reported(self):
        layout = {"main": {"kind": "packed", "rom": "0x2000", "rom_end": "0x2400"}}
        (self.init / "survey" / "layout.json").write_text(json.dumps(layout))
        segments, unresolved = cart.program_layout(self.init)
        self.assertEqual(segments, {})
        self.assertEqual(unresolved[0]["name"], "main")
        self.assertIn("no declared cartridge segment", unresolved[0]["reason"])


    def test_an_uncompressed_copied_segment_is_linked_at_its_rom_offset(self):
        rom = bytearray(rom_with())
        rom[0x2000:0x2000 + len(SEGMENT)] = SEGMENT
        (self.init / "survey" / "layout.json").write_text(json.dumps({"code_segments": [
            {"name": "seg", "rom": "0x2000", "rom_end": f"0x{0x2000 + len(SEGMENT):X}", "codec": None}]}))
        images = {"main": (bytes(rom), 0x80000400 - 0x1000, True), "seg": (SEGMENT, 0x80100000, False)}
        report = cart.relink_cartridge(self.root / "tree", self.init, self.root / "build", rom=bytes(rom),
                                       images=images, relink_fn=Relinks())
        self.assertTrue(report["rom_sha1_match"])
        self.assertEqual(report["bytes_by_provenance"]["linked"], len(MAIN) + len(SEGMENT))
        self.assertIn("uncompressed", report["images"]["seg"]["placed"])
        changed = cart.relink_cartridge(self.root / "tree", self.init, self.root / "build2", rom=bytes(rom),
                                        images=images, relink_fn=Relinks({"seg": SEGMENT[:-1] + b"!"}))
        self.assertEqual(changed["first_difference"]["owner"], "linked:seg")


if __name__ == "__main__":
    unittest.main()
