"""Apply a table of derived names to a project's matched units, their file names and manifests.

A decompilation is read by people (and ported by them); ``func_800A2A68.c`` tells them where a
function is, not what it does.  Names arrive late and in batches (a naming pass over call
graphs and strings, workers proposing one per match), so applying them has to be mechanical
and repeatable, and it must not move a byte.

The table is keyed by the **ROM offset** of a function's first byte:

    #rom_start  name  class_or_module  confidence  description

That is the only identity that is unique in a program with overlays linked at overlapping
addresses, where ``func_80071234`` is a different function in each overlay.  For every
manifest row (``ROM_START  SIZE  SOURCE  FLAGS ...``) whose source is a C file:

* a reference to an address-spelled function (``func_XXXXXXXX`` pinned by ``--symbol=`` or
  ``--foreign-symbol=``) is resolved to a ROM offset through the *referring unit's* link delta
  (or a fixed address range, for code that is always mapped at one place), and the name
  replaces it in the source and in the flag;
* a row that is the only one of its source and has a name gets its function renamed, its
  description as the file's first comment, and its file renamed to ``<name>.c``.

Addresses and digests are untouched, so the bytes are too; build plans that list sources by
path must be regenerated afterwards, and the project's verification rerun.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

HEADER = "#rom_start\tname\tclass_or_module\tconfidence\tdescription\n"
VALID = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
RANK = {"high": 3, "medium": 2, "low": 1, "": 0}
_TEXT_BASE = re.compile(r"--section-base=\.text:(0x[0-9A-Fa-f]+)")
_PIN = re.compile(r"--(?:foreign-)?symbol=(func_[0-9A-Fa-f]{8}):(0x[0-9A-Fa-f]+)")


@dataclass
class Range:
    """``delta`` (link address minus ROM offset) for the half-open range ``[low, high)``."""
    low: int
    high: int
    delta: int

    @classmethod
    def parse(cls, text: str) -> "Range":
        low, high, delta = (int(part, 0) for part in text.split(":"))
        return cls(low, high, delta)


@dataclass
class Layout:
    """How addresses map to ROM offsets.  ``segments``: ROM ranges and the delta of rows in them
    that declare no ``.text`` base.  ``fixed``: *address* ranges that always map by one delta,
    whoever refers to them (resident code called from every overlay)."""
    segments: list[Range] = field(default_factory=list)
    fixed: list[Range] = field(default_factory=list)
    # ``(substring of a manifest path, delta)``: a manifest that lists code linked at another base
    # than its ROM range's segment, without saying so per row
    manifests: list[tuple[str, int]] = field(default_factory=list)

    def row_delta(self, rom_start: int, flags: str, manifest: str = "") -> int | None:
        """A row's own declaration first, then its manifest's, then its segment's."""
        declared = _TEXT_BASE.search(flags)
        if declared:
            return int(declared.group(1), 16) - rom_start
        for part, delta in self.manifests:
            if part in manifest:
                return delta
        return next((r.delta for r in self.segments if r.low <= rom_start < r.high), None)

    def container_delta(self, rom_start: int) -> int | None:
        return next((r.delta for r in self.segments if r.low <= rom_start < r.high), None)

    def rom_of(self, address: int, delta: int) -> int:
        return next((address - r.delta for r in self.fixed if r.low <= address < r.high),
                    (address - delta) & 0xFFFFFFFF)


def load(path: Path) -> dict[int, list[str]]:
    """``{rom_start: [name, module, confidence, description]}``."""
    table: dict[int, list[str]] = {}
    if Path(path).is_file():
        for line in Path(path).read_text().splitlines():
            parts = line.split("\t")
            if len(parts) >= 2 and parts[0].lower().startswith("0x"):
                table[int(parts[0], 16)] = (parts[1:5] + ["", "", ""])[:4]
    return table


def save(path: Path, table: dict[int, list[str]]) -> None:
    Path(path).write_text(HEADER + "".join(f"0x{rom:X}\t" + "\t".join(value) + "\n"
                                           for rom, value in sorted(table.items())))


def merge(table: dict[int, list[str]], proposals: Path, known_starts: set[int] | None = None) -> int:
    """Fold a proposal file (same columns as the table) in: a name is added, or replaces one of
    lower confidence.  Rows for ROM offsets no manifest owns are ignored when ``known_starts``
    is given.  Returns the number of names taken."""
    taken = 0
    for rom, value in load(proposals).items():
        name, confidence = value[0].strip(), value[2].strip().lower()
        if not VALID.match(name) or (known_starts is not None and rom not in known_starts):
            continue
        current = table.get(rom)
        if current is None or RANK.get(confidence, 0) > RANK.get(current[2].strip().lower(), 0):
            table[rom] = [name, value[1].strip(), confidence, value[3].strip()]
            taken += 1
    return taken


def unique(table: dict[int, list[str]]) -> None:
    """One name, one function: a second function proposed under a taken name gets its ROM
    offset appended (in ROM order, so the result does not depend on the order of merging)."""
    seen: set[str] = set()
    for rom, value in sorted(table.items()):
        if value[0] in seen:
            value[0] = f"{value[0]}_{rom:x}"
        seen.add(value[0])


def _rows(manifests: list[Path]):
    for manifest in manifests:
        lines = Path(manifest).read_text().split("\n")
        for index, line in enumerate(lines):
            parts = line.split("\t")
            if len(parts) >= 4 and parts[0].lower().startswith("0x"):
                yield Path(manifest), lines, index, parts, int(parts[0], 16)


def apply(project: Path, manifests: list[Path], table: dict[int, list[str]], layout: Layout,
          check: bool = False, only: str | None = None, exclude: tuple[str, ...] = ()) -> dict:
    """Rename units and references as the module text describes.  ``check`` changes nothing.
    ``exclude``: path prefixes never touched (vendored donor trees)."""
    project = Path(project)
    rows = list(_rows(manifests))
    uses: dict[str, int] = {}
    for _manifest, _lines, _index, parts, _start in rows:
        uses[parts[2]] = uses.get(parts[2], 0) + 1
    changed: dict[Path, list[str]] = {}
    renamed = references = 0
    skipped: list[str] = []
    for manifest, lines, index, parts, start in rows:
        relative = parts[2]
        if (only and only not in relative) or any(relative.startswith(prefix) for prefix in exclude):
            continue
        source = project / relative
        if not source.is_file() or source.suffix != ".c":
            continue
        flags = parts[3]
        delta = layout.row_delta(start, flags, str(manifest))
        if delta is None:
            skipped.append(f"{relative}: no link delta for ROM 0x{start:X} (declare a segment)")
            continue
        text = original = source.read_text()
        mapping: dict[str, str] = {}
        for spelled, address in _PIN.findall(flags):
            target = table.get(layout.rom_of(int(address, 16), delta))
            if target:
                mapping[spelled] = target[0]
        own, own_old = table.get(start), None
        if own and uses[relative] == 1:
            container = layout.container_delta(start)
            for candidate_delta in dict.fromkeys(d for d in (delta, container) if d is not None):
                candidate = f"func_{(start + candidate_delta) & 0xFFFFFFFF:08X}"
                if re.search(rf"\b{candidate}\s*\(", text):
                    own_old = candidate
                    mapping[candidate] = own[0]
                    break
        for old, new in mapping.items():
            if re.search(rf"\b{re.escape(new)}\b", text):
                continue                                    # the name is already taken inside this unit
            text, count = re.subn(rf"\b{old}\b", new, text)
            if count:
                flags = re.sub(rf"(--(?:foreign-)?symbol=){old}:", rf"\g<1>{new}:", flags)
                references += count
        target = source
        if own and own_old:
            if own[3] and not text.lstrip().startswith(f"/* {own[3]}"):
                text = f"/* {own[3]} */\n" + text
            target = source.with_name(own[0] + ".c")
            if target.exists() and target != source:
                target = source.with_name(f"{own[0]}_{start:x}.c")
        if text == original and target == source:
            continue
        if target != source:
            renamed += 1
        if check:
            continue
        target.write_text(text)
        if target != source:
            source.unlink()
            parts[2] = str(target.relative_to(project))
        parts[3] = flags
        lines[index] = "\t".join(parts)
        changed[manifest] = lines
    for manifest, lines in changed.items():
        manifest.write_text("\n".join(lines))
    return {"names": len(table), "units_renamed": renamed, "references_rewritten": references,
            "manifests_changed": len(changed), "skipped": skipped, "check": check}
