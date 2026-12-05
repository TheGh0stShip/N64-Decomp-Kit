"""A project moved to another machine: its baserom link is broken; the ROM is found by its SHA-1."""
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from n64dk.match import images


class MovedRomTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.proj = root / "proj"
        (self.proj / "survey").mkdir(parents=True)
        self.rom = bytes(range(256)) * 16
        (self.proj / "survey" / "blind.json").write_text(json.dumps({"sha1": hashlib.sha1(self.rom).hexdigest()}))
        (self.proj / "baserom.z64").symlink_to(root / "gone" / "Game (USA).z64")      # the first machine's path
        (self.proj / "n64dk.toml").write_text('[images.main]\npath = "baserom.z64"\nvram_delta = 0x7FFFF400\n')
        self.roms = root / "roms"
        self.roms.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def test_found_by_sha1_in_rom_dirs(self):
        (self.roms / "other.z64").write_bytes(b"\0" * 4096)
        (self.roms / "Game (USA).z64").write_bytes(self.rom)
        with mock.patch.dict(os.environ, {"N64DK_ROM_DIRS": str(self.roms)}):
            spec = images.resolve(self.proj, "main")
        self.assertEqual(spec.path, self.roms / "Game (USA).z64")

    def test_missing_names_the_sha1_and_the_variable(self):
        with mock.patch.dict(os.environ, {"N64DK_ROM_DIRS": str(self.roms)}):
            with self.assertRaises(images.ImageError) as raised:
                images.resolve(self.proj, "main")
        self.assertIn("N64DK_ROM_DIRS", str(raised.exception))
        self.assertIn(hashlib.sha1(self.rom).hexdigest(), str(raised.exception))

    def test_missing_build_does_not_resolve_to_the_reference_rom(self):
        reference = self.roms / "Game (USA).z64"
        reference.write_bytes(self.rom)
        with (self.proj / "n64dk.toml").open("a") as config:
            config.write('\n[images.rebuilt]\npath = "build/rebuilt.z64"\nvram_delta = 0x80000000\n')
        with mock.patch.dict(os.environ, {"N64DK_ROM_DIRS": str(self.roms)}):
            self.assertEqual(images.resolve(self.proj, "main").path, reference)
            with self.assertRaisesRegex(images.ImageError, r"build/rebuilt\.z64"):
                images.resolve(self.proj, "rebuilt")

    def test_explicit_reference_resolves_from_sibling_of_project(self):
        config = self.proj / "n64dk.toml"
        config.write_text('[match]\nrom = "reference.z64"\n'
                          '[images.main]\npath = "reference.z64"\nvram_delta = 0x7FFFF400\n')
        reference = self.proj.parent / "Game (USA).z64"
        reference.write_bytes(self.rom)
        with mock.patch.dict(os.environ, {"N64DK_ROM_DIRS": ""}):
            self.assertEqual(images.resolve(config, "main").path, reference)


if __name__ == "__main__":
    unittest.main()
