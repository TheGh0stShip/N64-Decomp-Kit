"""Do the manifests agree with each other about what is at an address?

Every row pins the symbols its source refers to (``--symbol=NAME:ADDR``, ``--foreign-symbol=``).
Each row is verified alone, so nothing checks the rows against one another: one global can be
``D_800F2724`` in a hundred units and ``raceStartFlag`` in ten, and one name can be pinned to
two addresses.  The bytes are right either way.  A linked program, a shared header or a port
needs one name per object.

Addresses mean different things in different overlays, so the comparison is made only inside
address ranges that are mapped the same way for every unit (``fixed``: the resident program,
a runtime that every overlay links against).  Without ``fixed`` every address is compared and
overlapping overlays will show up as conflicts.
"""
from __future__ import annotations

import re
from pathlib import Path

_PIN = re.compile(r"--(?:foreign-)?symbol=([A-Za-z_$.][\w$.]*):(0x[0-9A-Fa-f]+)")
_ROW = re.compile(r"^(0x[0-9A-Fa-f]+)\t(0x[0-9A-Fa-f]+)\t([^\t]+)\t([^\t]*)")
_SPELLED = re.compile(r"(?:func|D|jtbl|L)_([0-9A-Fa-f]{8})\Z")


def audit(manifests: list[Path], fixed: list[tuple[int, int]] | None = None) -> dict:
    names_at: dict[int, dict[str, int]] = {}
    addresses_of: dict[str, dict[int, int]] = {}
    example: dict[tuple[str, int], str] = {}
    rows = pins = 0
    for manifest in manifests:
        for line in Path(manifest).read_text(errors="replace").splitlines():
            found = _ROW.match(line)
            if not found:
                continue
            rows += 1
            for name, text in _PIN.findall(found.group(4)):
                address = int(text, 16)
                if fixed and not any(low <= address < high for low, high in fixed):
                    continue
                pins += 1
                names_at.setdefault(address, {}).setdefault(name, 0)
                names_at[address][name] += 1
                addresses_of.setdefault(name, {}).setdefault(address, 0)
                addresses_of[name][address] += 1
                example.setdefault((name, address), found.group(3))
    many_names = []
    for address, names in sorted(names_at.items()):
        if len(names) > 1:
            ranked = sorted(names.items(), key=lambda item: (-item[1], item[0]))
            many_names.append({"address": f"0x{address:08X}", "names": dict(ranked),
                               # the spelling that says nothing is the one to retire
                               "only_address_spelled_differs": sum(1 for n in names if not _SPELLED.match(n)) <= 1,
                               "example": example[(ranked[-1][0], address)]})
    many_addresses = [{"name": name, "addresses": {f"0x{a:08X}": count for a, count in sorted(places.items())},
                       "example": example[(name, sorted(places)[-1])]}
                      for name, places in sorted(addresses_of.items()) if len(places) > 1]
    spelled_wrong = [{"name": name, "address": f"0x{address:08X}", "example": example[(name, address)]}
                     for name, places in sorted(addresses_of.items()) for address in places
                     if (m := _SPELLED.match(name)) and int(m.group(1), 16) != address]
    return {"rows": rows, "pins": pins, "addresses": len(names_at), "names": len(addresses_of),
            "address_with_several_names": many_names, "name_with_several_addresses": many_addresses,
            "address_spelled_name_elsewhere": spelled_wrong}
