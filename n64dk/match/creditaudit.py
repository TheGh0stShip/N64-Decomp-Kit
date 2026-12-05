"""What a project's matching manifests really credit.

A manifest row says "these ROM bytes are reproduced by this source".  It does not say what the
source *is*.  A project can rebuild its ROM byte for byte while a large part of its "C" is
assembly text inside a file-scope ``__asm__`` block, or C that only matches through a register
pin, a computed ``goto`` into an external jump table, or a rewrite of the compiler's output
selected per unit.  This module classifies every row by its source and its flags, so progress
can be counted by what the source is:

``c``                ordinary C: no assembly, no pins, no computed goto, default lane
``assembly-source``  an assembly file (``.s``); creditable only with hand-written provenance
``assembly-in-c``    a C file whose code is a file-scope assembly block
``c-with-escape``    C with inline assembly in a function, a register pin or a computed goto
``output-rewrite``   any source verified through a per-unit rewrite of the compiler's output
                     (a ``--normalizer-*`` / ``--normalize-*`` flag on the row)
``missing``          the row's source file does not exist

A declaration alias (``extern int gState __asm__("D_80044804");``) names a symbol and emits
nothing; it is reported as a device but does not change the class.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .proof import flag_escapes
from .provenance import FORBIDDEN_C, asm_uses, code_text, scan_c_file

CLASSES = ("c", "assembly-source", "assembly-in-c", "c-with-escape", "output-rewrite", "missing")
_REWRITE_FLAG = re.compile(r"--normaliz(?:er|e)-[\w-]+(?:=\S+)?")
# a unit still named after where it is instead of what it does (``func_800A2A68.c``, ``..._0x1b2c0.c``)
ADDRESS_NAMED = re.compile(r"(?:func|sub|fn|code|unk)_?(?:0x)?[0-9A-Fa-f]{5,8}(?![0-9A-Za-z])|_0x[0-9A-Fa-f]{4,8}(?![0-9A-Za-z])")
_ROW = re.compile(r"^(0x[0-9A-Fa-f]+)\t(0x[0-9A-Fa-f]+)\t([^\t]+)\t([^\t]*)")


@dataclass
class Row:
    manifest: str
    rom_start: int
    size: int
    source: str
    cls: str
    devices: list[str] = field(default_factory=list)
    rewrite_flags: list[str] = field(default_factory=list)      # the row's --normalizer-*/--normalize-* flags

    def as_dict(self) -> dict:
        return {"manifest": self.manifest, "rom_start": f"0x{self.rom_start:X}", "size": self.size,
                "source": self.source, "class": self.cls, "devices": self.devices,
                **({"rewrite_flags": self.rewrite_flags} if self.rewrite_flags else {})}


def classify_text(source: str) -> tuple[str, list[str]]:
    """``(class, devices)`` for the text of a C source (flags are judged by ``classify_row``)."""
    tokens = code_text(source)
    devices: list[str] = []
    uses = asm_uses(tokens)
    if any(kind == "alias" for kind, _depth in uses):
        devices.append("symbol-alias")
    file_scope = any(kind == "code" and depth == 0 for kind, depth in uses)
    function_scope = any(kind == "code" and depth > 0 for kind, depth in uses)
    if FORBIDDEN_C["register-binding"].search(tokens):
        devices.append("register-binding")
    if FORBIDDEN_C["computed-goto"].search(tokens):
        devices.append("computed-goto")
    if function_scope and "register-binding" not in devices:
        devices.append("inline-asm")
    if file_scope:
        devices.insert(0, "file-scope-asm")
        return "assembly-in-c", devices
    if any(device in devices for device in ("register-binding", "computed-goto", "inline-asm")):
        return "c-with-escape", devices
    return "c", devices


def classify_row(project: Path, source: str, flags: str) -> tuple[str, list[str]]:
    path = Path(project) / source
    rewrite = _REWRITE_FLAG.findall(flags)
    if not path.is_file():
        return "missing", []
    if path.suffix.lower() in (".s", ".asm"):
        cls, devices = "assembly-source", []
    else:
        cls, devices = classify_text(path.read_text(errors="replace"))
        if cls == "c":
            # the unit's tokens are not all in its own file, and not all in its files either
            included = [reason for reason in scan_c_file(path).reasons
                        if reason.startswith(("included:", "unresolved"))]
            forced = ["flag-escape"] if flag_escapes(flags) else []
            if included or forced:
                cls, devices = "c-with-escape", devices + included + forced
    if rewrite:
        return "output-rewrite", devices + ["rewrite-flag"]
    return cls, devices


def audit(project: Path, manifests: list[Path]) -> dict:
    """Classify every ``ROM_START SIZE SOURCE FLAGS ...`` row of ``manifests``."""
    project = Path(project)
    rows: list[Row] = []
    for manifest in manifests:
        try:
            label = str(Path(manifest).resolve().relative_to(project.resolve()))
        except ValueError:
            label = str(manifest)
        for line in Path(manifest).read_text(errors="replace").splitlines():
            found = _ROW.match(line)
            if not found:
                continue
            cls, devices = classify_row(project, found.group(3), found.group(4))
            rows.append(Row(label, int(found.group(1), 16), int(found.group(2), 16), found.group(3), cls, devices,
                            [flag.split("=")[0] for flag in _REWRITE_FLAG.findall(found.group(4))]))
    read = {row.manifest for row in rows}
    empty = [str(m) for m in manifests if not any(str(m).endswith(name) or name == str(m) for name in read)]
    units, size = Counter(row.cls for row in rows), Counter()
    for row in rows:
        size[row.cls] += row.size
    by_manifest: dict[str, dict] = {}
    for row in rows:
        entry = by_manifest.setdefault(row.manifest, {"units": Counter(), "bytes": Counter()})
        entry["units"][row.cls] += 1
        entry["bytes"][row.cls] += row.size
    total = sum(size.values())
    # bytes claimed by more than one row: the totals above would count them twice
    overlaps, covered_to, owner = [], -1, None
    for row in sorted(rows, key=lambda r: (r.rom_start, -r.size)):
        if row.size and row.rom_start < covered_to:
            overlaps.append({"rom_start": f"0x{row.rom_start:X}", "source": row.source, "with": owner.source,
                             "bytes": min(covered_to, row.rom_start + row.size) - row.rom_start})
        if row.rom_start + row.size > covered_to:
            covered_to, owner = row.rom_start + row.size, row
    unnamed = [row for row in rows if ADDRESS_NAMED.search(Path(row.source).stem)]
    return {"manifests_without_rows": empty, "overlaps": overlaps, "overlap_bytes": sum(item["bytes"] for item in overlaps),
            "address_named_units": len(unnamed), "address_named_bytes": sum(row.size for row in unnamed),
            "rows": rows, "units": dict(units), "bytes": dict(size), "total_bytes": total,
            "c_bytes": size.get("c", 0),
            "c_percent": round(100.0 * size.get("c", 0) / total, 2) if total else 0.0,
            "by_manifest": {name: {"units": dict(entry["units"]), "bytes": dict(entry["bytes"])}
                            for name, entry in sorted(by_manifest.items())},
            "devices": dict(Counter(device for row in rows for device in row.devices))}
