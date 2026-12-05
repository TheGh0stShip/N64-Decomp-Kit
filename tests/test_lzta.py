import unittest

from n64dk.assets import codecboundary, lzta


class LztaTests(unittest.TestCase):
    def test_repack_omits_literals_from_recipe_and_supports_overlapping_copies(self):
        stored = lzta.HEADER + b"\x82ab\x05\x02\x00\x81c\x00"
        decoded = lzta.decode(stored + b"padding")
        self.assertEqual(decoded.data, b"abababac")
        self.assertEqual(decoded.consumed, len(stored))
        self.assertEqual(decoded.recipe, b"\x82\x05\x02\x00\x81\x00")
        self.assertEqual(lzta.repack(decoded.data, decoded.recipe), stored)
        self.assertEqual(lzta.decode(lzta.repack(b"xyxyxyxz", decoded.recipe)).data, b"xyxyxyxz")

    def test_rejects_bad_copy_length_and_malformed_recipe(self):
        with self.assertRaisesRegex(lzta.LztaError, "output exceeds limit"):
            lzta.decode(lzta.HEADER + b"\x81a\x04\x01\x00\x00", max_output=4)
        with self.assertRaisesRegex(lzta.LztaError, "copy differs"):
            lzta.repack(b"abcd", b"\x81\x03\x01\x00\x00")
        with self.assertRaisesRegex(lzta.LztaError, "invalid.*distance"):
            lzta.repack(b"abcd", b"\x81\x03\x01")
        with self.assertRaisesRegex(lzta.LztaError, "does not end"):
            lzta.repack(b"a", b"\x81\x00\x00")

    def test_boundary_without_recipe_reports_payload_only(self):
        stored = lzta.HEADER + b"\x81a\x00"
        report = codecboundary.classify_slice(stored, "lzta", expected=b"a")
        self.assertEqual(report.cls, codecboundary.PAYLOAD_ONLY)
        self.assertEqual(report.consumed, len(stored))
