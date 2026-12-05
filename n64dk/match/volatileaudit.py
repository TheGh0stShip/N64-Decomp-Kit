"""Which ``volatile`` qualifiers in matched sources are evidence, and which are devices.

``volatile`` changes code generation (every access is performed, none is combined), so it is the
cheapest way to force a match and the hardest to tell from the real thing: hardware registers
and state shared with an interrupt handler *are* volatile in the original.  One fact separates
the two across a whole program: an object that was volatile in the original is volatile in
every translation unit that touches it, because the qualifier came from one shared header.

For every global named in an ``extern`` declaration this audit counts the files that declare it
with and without the qualifier:

``consistent``    volatile everywhere it is declared (in two files or more): probably original
``single``        volatile in its only declaring file: undecided
``inconsistent``  volatile in some files and plain in others: in the plain files the code matches
                  without it, so either those accesses happen not to be affected or the qualifier
                  is a device where it appears
``local``         a volatile cast, parameter or local (``*(volatile s32 *)&x``): a per-access
                  device unless the object is in the consistent list
"""
from __future__ import annotations

import re
from pathlib import Path

from .provenance import code_text

_EXTERN = re.compile(r"\bextern\b([^;{}()]*);")
_NAME = re.compile(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:=[^,]*)?(?:,|\Z)")
_ASM_ALIAS = re.compile(r"\b(?:__asm__|__asm|asm)\s*\(\s*\"\"\s*\)")


def scan(text: str) -> tuple[dict[str, bool], int]:
    """``({global: declared volatile here}, other volatile uses)`` of one source."""
    tokens = code_text(text)
    tokens = re.sub(r"\b(?:__asm__|__asm|asm)\s+(?:volatile|__volatile__)\b", "asm", tokens)   # asm volatile(...)
    tokens = _ASM_ALIAS.sub("", tokens)                      # ``extern T x __asm__("sym");`` declares x
    declared: dict[str, bool] = {}
    in_externs = 0
    for found in _EXTERN.finditer(tokens):
        body = found.group(1)
        is_volatile = bool(re.search(r"\bvolatile\b", body))
        in_externs += len(re.findall(r"\bvolatile\b", body))
        for name in _NAME.findall(body.strip()):
            declared[name] = declared.get(name, False) or is_volatile
    return declared, len(re.findall(r"\bvolatile\b", tokens)) - in_externs


def audit(files: list[Path]) -> dict:
    with_q: dict[str, list[str]] = {}
    without: dict[str, list[str]] = {}
    local = []
    for path in files:
        declared, other = scan(Path(path).read_text(errors="replace"))
        for name, is_volatile in declared.items():
            (with_q if is_volatile else without).setdefault(name, []).append(str(path))
        if other:
            local.append({"file": str(path), "uses": other})
    rows = []
    for name, volatile_files in sorted(with_q.items()):
        plain = without.get(name, [])
        kind = "inconsistent" if plain else "consistent" if len(volatile_files) > 1 else "single"
        rows.append({"global": name, "class": kind, "volatile_files": len(volatile_files), "plain_files": len(plain),
                     "example_volatile": volatile_files[0], "example_plain": plain[0] if plain else None})
    order = {"inconsistent": 0, "single": 1, "consistent": 2}
    rows.sort(key=lambda row: (order[row["class"]], -row["plain_files"], row["global"]))
    counts = {kind: sum(1 for row in rows if row["class"] == kind) for kind in order}
    return {"files": len(files), "globals": rows, "counts": counts, "local": local,
            "local_uses": sum(item["uses"] for item in local)}
