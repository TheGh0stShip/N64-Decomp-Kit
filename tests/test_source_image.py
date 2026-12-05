import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from n64dk.elf import Elf, R_MIPS_26, R_MIPS_32, R_MIPS_GPREL16
from n64dk.match.manifest import Unit
from n64dk.match.pipeline import BuildSpec
from n64dk.match.relink import write_elf
from n64dk.match.source_image import SourceLinkError, SourceSpan, gaps, link_image, link_windows
from n64dk.match.symbols import SymbolMap
from n64dk.match.toolchain import Config


class SourceImageTests(unittest.TestCase):
    base = 0x80000400

    def span(self, name, address, data, section=".text", shared_prefix=0, alignment_padding=0, **bases):
        unit = Unit(name, Path(name), address, len(data),
                    BuildSpec("as", [], section_bases=bases), hashlib.sha256(data).hexdigest())
        return SourceSpan(unit, section, shared_prefix, alignment_padding)

    def run_link(self, spans, objects, size, symbols=None, external_data=(), windows=None):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            cfg = Config(root)
            for name, blob in objects.items():
                (root / name).write_bytes(blob)
            with patch("n64dk.match.source_image.build", side_effect=lambda path, *_: root / path):
                if windows is not None:
                    return link_windows(windows, spans, cfg, symbols or {}, external_data)
                return link_image(self.base, size, spans, cfg, symbols or {}, external_data)

    def test_complete_image_relocates_against_peer_exports(self):
        second = self.base + 4
        pointer = second.to_bytes(4, "big")
        routine = bytes.fromhex("03e00008")
        spans = [self.span("a", self.base, pointer), self.span("b", second, routine)]
        a = write_elf([(".text", bytes(4), 6, 4, 0)],
                      [("callee", 0, 0, None, 1, 2)], {".text": [(0, R_MIPS_32, "callee")]})
        b = write_elf([(".text", routine, 6, 4, 0)], [("callee", 0, 4, ".text", 1, 2)])
        self.assertEqual(self.run_link(spans, {"a": a, "b": b}, 8), pointer + routine)

    def test_shared_prefix_is_checked_and_does_not_own_code(self):
        code = b"code"
        data = code + b"data"
        spans = [self.span("code.o", self.base, code),
                 self.span("data.o", self.base, data, ".rodata", shared_prefix=4)]
        objects = {"code.o": write_elf([(".text", code, 6, 4, 0)]),
                   "data.o": write_elf([(".rodata", data, 2, 4, 0)])}
        self.assertEqual(gaps(self.base, 8, spans), [])
        self.assertEqual(self.run_link(spans, objects, 8), data)
        with self.assertRaisesRegex(SourceLinkError, "uncovered"):
            self.run_link(spans[1:], objects, 8)

    def test_placement_padding_requires_native_section_boundaries(self):
        spans = [self.span("a", self.base, b"alpha", ".rodata"),
                 self.span("b", self.base + 8, b"beta", ".rodata", alignment_padding=3)]
        objects = {"a": write_elf([(".rodata", b"alpha", 2, 1, 0)]),
                   "b": write_elf([(".rodata", b"beta", 2, 8, 0)])}
        self.assertEqual(self.run_link(spans, objects, 12), b"alpha\0\0\0beta")
        with self.assertRaisesRegex(SourceLinkError, "requires an adjacent section"):
            self.run_link(spans[1:], objects, 12)
        with self.assertRaisesRegex(SourceLinkError, "a has a compiled size of 0x6 and a declared size of 0x5"):
            self.run_link(spans, {**objects, "a": write_elf([(".rodata", b"alpha\0", 2, 1, 0)])}, 12)
        with self.assertRaisesRegex(SourceLinkError, "Aligning 0x80000405 to 2 bytes places .rodata at 0x80000406"
                                                  ".*declared start is 0x80000408"):
            self.run_link(spans, {**objects, "b": write_elf([(".rodata", b"beta", 2, 2, 0)])}, 12)
        with self.assertRaisesRegex(SourceLinkError, "invalid ELF alignment 3"):
            self.run_link(spans, {**objects, "b": write_elf([(".rodata", b"beta", 2, 3, 0)])}, 12)

    def test_output_section_boundary_can_override_native_alignment(self):
        before = self.span("cpu", self.base, b"code")
        after = self.span("rsp", self.base + 8, b"boot", alignment_padding=4)
        objects = {"cpu": write_elf([(".text", b"code", 6, 4, 0)]),
                   "rsp": write_elf([(".text", b"boot", 6, 16, 0)])}
        with self.assertRaisesRegex(SourceLinkError, "Aligning 0x80000404 to 16 bytes"):
            self.run_link([before, after], objects, 12)
        rsp = replace(after, output_alignment=8)
        self.assertEqual(self.run_link([before, rsp], objects, 12), b"code\0\0\0\0boot")
        with self.assertRaisesRegex(SourceLinkError, "output alignment requires padding"):
            self.run_link([before, replace(after, output_alignment=3)], objects, 12)
        with self.assertRaisesRegex(SourceLinkError, "output alignment requires padding"):
            self.run_link([before, replace(rsp, alignment_padding=0)], objects, 12)
        extended = {**objects, "cpu": write_elf([(".text", b"code\0\0\0\0", 6, 4, 0)])}
        with self.assertRaisesRegex(SourceLinkError, "compiled size of 0x8 and a declared size of 0x4"):
            self.run_link([before, rsp], extended, 12)

    def test_extra_section_must_match_linked_image_bytes(self):
        code = b"code"
        address = self.base - 16
        span = self.span("a", self.base, code, **{".rodata": address})
        blob = write_elf([(".text", code, 6, 4, 0), (".rodata", b"pool", 2, 4, 0)])
        self.assertEqual(self.run_link([span], {"a": blob}, 4, external_data=((address, b"pool"),)), code)
        with self.assertRaisesRegex(SourceLinkError, "disagrees with linked data"):
            self.run_link([span], {"a": blob}, 4, external_data=((address, b"else"),))

    def test_external_data_cannot_override_bytes_owned_by_the_current_image(self):
        code = b"code"
        address = self.base - 4
        span = self.span("a", self.base, code, **{".rodata": address})
        consistent = write_elf([(".text", code, 6, 4, 0), (".rodata", b"poolcode", 2, 4, 0)])
        inconsistent = write_elf([(".text", code, 6, 4, 0), (".rodata", b"poolfake", 2, 4, 0)])
        self.assertEqual(self.run_link([span], {"a": consistent}, 4, external_data=((address, b"poolcode"),)), code)
        with self.assertRaisesRegex(SourceLinkError, "disagrees with linked data"):
            self.run_link([span], {"a": inconsistent}, 4, external_data=((address, b"poolfake"),))

    def test_external_data_only_needs_to_cover_bytes_outside_the_current_image(self):
        code = b"code"
        address = self.base - 4
        span = self.span("a", self.base, code, **{".rodata": address})
        obj = write_elf([(".text", code, 6, 4, 0), (".rodata", b"poolcodetail", 2, 4, 0)])
        witnesses = ((address, b"pool"), (self.base + 4, b"tail"))
        self.assertEqual(self.run_link([span], {"a": obj}, 4, external_data=witnesses), code)
        with self.assertRaisesRegex(SourceLinkError, "disagrees with linked data"):
            self.run_link([span], {"a": obj}, 4, external_data=witnesses[:1])
        wrong = (witnesses[0], (self.base + 4, b"fake"))
        with self.assertRaisesRegex(SourceLinkError, "disagrees with linked data"):
            self.run_link([span], {"a": obj}, 4, external_data=wrong)

    def test_external_data_can_use_adjacent_source_owners_and_rejects_conflicts(self):
        code = b"code"
        address = self.base - 8
        span = self.span("a", self.base, code, **{".rodata": address})
        blob = write_elf([(".text", code, 6, 4, 0), (".rodata", b"poolpart", 2, 4, 0)])
        witnesses = ((address + 4, b"part"), (address, b"pool"))
        self.assertEqual(self.run_link([span], {"a": blob}, 4, external_data=witnesses), code)
        for invalid in (((address, b"pool"), (address + 5, b"art")),
                        (*witnesses, (address + 2, b"XX"))):
            with self.assertRaisesRegex(SourceLinkError, "disagrees with linked data"):
                self.run_link([span], {"a": blob}, 4, external_data=invalid)

    def test_disjoint_windows_verify_both_sections_of_one_object(self):
        code_address = self.base + 0x1000
        pointer = code_address.to_bytes(4, "big")
        code = bytes.fromhex("03e00008")
        bases = {".text": code_address, ".rodata": self.base}
        spans = [self.span("unit", code_address, code, **bases),
                 self.span("unit", self.base, pointer, ".rodata", **bases)]
        obj = write_elf([(".text", code, 6, 4, 0), (".rodata", bytes(4), 2, 4, 0)],
                        [("entry", 0, 4, ".text", 1, 2)],
                        {".rodata": [(0, R_MIPS_32, "entry")]})
        windows = ((code_address, 4), (self.base, 4))
        self.assertEqual(self.run_link(spans, {"unit": obj}, 0, windows=windows),
                         {self.base: pointer, code_address: code})
        with self.assertRaisesRegex(SourceLinkError, "uncovered"):
            self.run_link(spans[:1], {"unit": obj}, 0, windows=windows)
        with self.assertRaisesRegex(SourceLinkError, "overlapping image windows"):
            self.run_link(spans, {"unit": obj}, 0, windows=(*windows, (self.base + 2, 4)))

    def test_extra_section_crossing_window_gap_requires_external_witness(self):
        next_start = self.base + 8
        spans = [self.span("a", self.base, b"left", **{".rodata": self.base}),
                 self.span("b", next_start, b"rght")]
        objects = {
            "a": write_elf([(".text", b"left", 6, 4, 0), (".rodata", b"leftgap!rght", 2, 4, 0)]),
            "b": write_elf([(".text", b"rght", 6, 4, 0)]),
        }
        windows = ((self.base, 4), (next_start, 4))
        self.assertEqual(self.run_link(spans, objects, 0, windows=windows,
                                       external_data=((self.base + 4, b"gap!"),)),
                         {self.base: b"left", next_start: b"rght"})
        with self.assertRaisesRegex(SourceLinkError, "disagrees with linked data"):
            self.run_link(spans, objects, 0, windows=windows)

    def test_numeric_symbol_name_cannot_bind_itself(self):
        span = self.span("a", self.base, self.base.to_bytes(4, "big"))
        name = f"D_{self.base:08X}"
        blob = write_elf([(".text", bytes(4), 6, 4, 0)],
                         [(name, 0, 0, None, 1, 0)], {".text": [(0, R_MIPS_32, name)]})
        with self.assertRaisesRegex(SourceLinkError, "undefined symbol"):
            self.run_link([span], {"a": blob}, 4, SymbolMap({"other": 1}))

    def test_ambiguous_source_exports_report_both_addresses(self):
        first, second = self.base + 4, self.base + 8
        pointer = second.to_bytes(4, "big")
        body = bytes.fromhex("03e00008")
        spans = [self.span("caller", self.base, pointer), self.span("first", first, body),
                 self.span("second", second, body)]
        caller = write_elf([(".text", bytes(4), 6, 4, 0)],
                           [("shared", 0, 0, None, 1, 2)], {".text": [(0, R_MIPS_32, "shared")]})
        callee = write_elf([(".text", body, 6, 4, 0)], [("shared", 0, 4, ".text", 1, 2)])
        objects = {"caller": caller, "first": callee, "second": callee}
        with self.assertRaisesRegex(SourceLinkError, "ambiguous symbol shared.*0x80000404, 0x80000408"):
            self.run_link(list(reversed(spans)), objects, 12)
        self.assertEqual(self.run_link(spans, objects, 12, {"shared": second}), pointer + body + body)

    def test_direct_jump_rejects_addresses_with_the_same_encoded_bits(self):
        want = bytes.fromhex("0c000110")
        caller = self.span("caller", self.base, want)
        obj = write_elf([(".text", bytes.fromhex("0c000000"), 6, 4, 0)],
                        [("entry", 0, 0, None, 1, 2)], {".text": [(0, R_MIPS_26, "entry")]})
        self.assertEqual(self.run_link([caller], {"caller": obj}, 4, {"entry": 0x80000440}), want)
        with self.assertRaisesRegex(SourceLinkError, "R_MIPS_26.*outside the jump region"):
            self.run_link([caller], {"caller": obj}, 4, {"entry": 0x90000440})
        with self.assertRaisesRegex(SourceLinkError, "R_MIPS_26.*not word-aligned"):
            self.run_link([caller], {"caller": obj}, 4, {"entry": 0x80000442})
        elf = Elf(obj)
        self.assertEqual(elf.relocate(".text", {".text": 0x8FFFFFFC}, {"entry": 0x90000440}), want)

    def test_direct_jump_decodes_a_signed_external_rel_addend(self):
        elf = Elf(write_elf([(".text", bytes.fromhex("0fffffff"), 6, 4, 0)],
                            [("entry", 0, 0, None, 1, 2)], {".text": [(0, R_MIPS_26, "entry")]}))
        self.assertEqual(elf.relocate(".text", {".text": self.base}, {"entry": 0x80000444}),
                         bytes.fromhex("0c000110"))

    def test_reports_missing_bindings_across_sections_and_units(self):
        spans = [self.span("a", self.base, bytes(8), **{".rodata": self.base - 4}),
                 self.span("b", self.base + 8, bytes(4))]
        a = write_elf([(".text", bytes(8), 6, 4, 0), (".rodata", bytes(4), 2, 4, 0)],
                      [("callee", 0, 0, None, 1, 2), ("table", 0, 0, None, 1, 1)],
                      {".text": [(0, R_MIPS_32, "callee"), (4, R_MIPS_32, "callee")],
                       ".rodata": [(0, R_MIPS_32, "table")]})
        b = write_elf([(".text", bytes(4), 6, 4, 0)], [("state", 0, 0, None, 1, 1)],
                      {".text": [(0, R_MIPS_32, "state")]})
        with self.assertRaises(SourceLinkError) as failure:
            self.run_link(spans, {"a": a, "b": b}, 12)
        message = str(failure.exception)
        self.assertEqual(message.count("undefined symbol callee"), 1)
        self.assertIn("undefined symbol callee at relocation sites +0x0 (type 2), +0x4 (type 2)", message)
        self.assertIn("a@0x80000400: .rodata: undefined symbol table", message)
        self.assertIn("b@0x80000408: .text: undefined symbol state", message)
        issues = {issue.target: issue for issue in failure.exception.binding_issues}
        self.assertEqual(issues["callee"].sites, ((0, R_MIPS_32), (4, R_MIPS_32)))
        self.assertEqual(issues["table"].section_base, self.base - 4)
        self.assertEqual(issues["table"].unit_vram, self.base)
        self.assertEqual(issues["state"].unit, "b")

    def test_binding_issues_retain_every_site_in_a_compact_diagnostic(self):
        offsets = tuple(range(0, 40, 4))
        span = self.span("a", self.base, bytes(40))
        blob = write_elf([(".text", bytes(40), 6, 4, 0)], [("table", 0, 0, None, 1, 1)],
                         {".text": [(offset, R_MIPS_32, "table") for offset in offsets]})
        with self.assertRaises(SourceLinkError) as failure:
            self.run_link([span], {"a": blob}, 40)
        issue, = failure.exception.binding_issues
        self.assertEqual(issue.kind, "undefined_symbol")
        self.assertEqual(issue.target, "table")
        self.assertEqual(issue.sites, tuple((offset, R_MIPS_32) for offset in offsets))
        self.assertIn("2 more", str(failure.exception))

    def test_gp_relocation_reports_both_missing_inputs_at_the_same_site(self):
        span = self.span("a", self.base, bytes(4))
        blob = write_elf([(".text", bytes(4), 6, 4, 0)],
                         [("state", 0, 0, None, 1, 1)], {".text": [(0, R_MIPS_GPREL16, "state")]})
        with self.assertRaises(SourceLinkError) as failure:
            self.run_link([span], {"a": blob}, 4)
        for symbol in ("state", "_gp"):
            self.assertIn(f"undefined symbol {symbol} at relocation sites +0x0 (type 7)", str(failure.exception))
        self.assertEqual({issue.target for issue in failure.exception.binding_issues}, {"state", "_gp"})

    def test_short_section_cannot_synthesize_owned_zero_bytes(self):
        span = self.span("a", self.base, b"code" + bytes(4))
        blob = write_elf([(".text", b"code", 6, 4, 0)])
        with self.assertRaisesRegex(SourceLinkError, "disagrees with owned size"):
            self.run_link([span], {"a": blob}, 8)
