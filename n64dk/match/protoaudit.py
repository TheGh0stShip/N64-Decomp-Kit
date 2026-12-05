"""Calls that pass a different number of arguments than the callee's matched definition takes.

A draft is written from registers: when ``a1`` happens to hold a value at a ``jal``, the call
gets a second argument.  GCC 2.x compiles a call through an old-style or mismatched ``extern``
without complaint, the phantom argument costs nothing visible where it is passed, and the
function then fails to match for a reason that looks like scheduling (a delay slot filled
with "the wrong" constant, a register that will not move).  On Sydney 2000 two parked near
misses became exact at once when a one-parameter callee stopped being called with two.

Once a callee *is* matched its definition is evidence.  This audit collects every function
definition in a set of sources and reports each call, in matched sources or in candidates still
being worked on, whose argument count differs.  A name defined with different parameter counts
in different files (an address-spelled name reused by overlays linked at one address) is
ambiguous and is left out.  The parser is textual: definitions and calls are found in the
token view (comments and literals blanked), variadic definitions accept any larger count, and
calls through macros are not expanded.
"""
from __future__ import annotations

import re
from pathlib import Path

from .provenance import code_text

_KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "do", "else", "case", "goto", "typedef",
             "__attribute__", "__asm__", "asm", "defined"}
_MACRO = re.compile(r"^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)\(", re.MULTILINE)
_NAME_PAREN = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def _close(text: str, open_at: int) -> int:
    """Index of the ``)`` closing the ``(`` at ``open_at`` (-1 when unbalanced)."""
    depth = 0
    for index in range(open_at, len(text)):
        char = text[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                return index if char == ")" else -1
    return -1


def _count(inner: str) -> tuple[int, bool]:
    """``(arguments, variadic)`` of a parenthesised list's text."""
    stripped = inner.strip()
    if not stripped or stripped == "void":
        return 0, False
    depth, count = 0, 1
    for char in stripped:
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            count += 1
    variadic = stripped.endswith("...")
    return count - (1 if variadic else 0), variadic


def scan(text: str) -> tuple[dict[str, tuple[int, bool]], list[tuple[str, int, int]]]:
    """``(definitions, calls)`` of one source: ``{name: (parameters, variadic)}`` and
    ``[(name, arguments, line)]``.  Declarations (a ``)`` followed by ``;``) are neither."""
    tokens = code_text(text)
    # preprocessor lines hold macro definitions, whose parameter lists are not calls
    tokens = "\n".join("" if line.lstrip().startswith("#") else line for line in tokens.split("\n"))
    definitions: dict[str, tuple[int, bool]] = {}
    calls: list[tuple[str, int, int]] = []
    depth_at = []
    depth = 0
    for char in tokens:
        if char == "{":
            depth += 1
        elif char == "}":
            depth = max(0, depth - 1)
        depth_at.append(depth)
    for found in _NAME_PAREN.finditer(tokens):
        name = found.group(1)
        if name in _KEYWORDS:
            continue
        open_at = found.end() - 1
        close = _close(tokens, open_at)
        if close < 0:
            continue
        count, variadic = _count(tokens[open_at + 1:close])
        after = tokens[close + 1:close + 200].lstrip()
        before = tokens[max(0, found.start() - 1):found.start()]
        if depth_at[found.start()] == 0:
            # file scope: a definition when a body follows (K&R parameter declarations aside)
            if after.startswith("{") and before not in (".", ">"):
                definitions[name] = (count, variadic)
            continue
        # inside a body: a call, unless it is a local declaration (``int f(int);``) or a
        # declarator in parentheses (``(*handler)(...)`` has no name before the paren)
        preceding = tokens[max(0, found.start() - 40):found.start()].rstrip()
        if re.search(r"\b(?:int|void|char|short|long|float|double|unsigned|signed|struct\s+\w+|[A-Za-z_]\w*_t|"
                     r"[us](?:8|16|32|64)|f32|f64)\s*\**\s*\Z", preceding) and after.startswith((";", ",")):
            continue
        calls.append((name, count, tokens.count("\n", 0, found.start()) + 1))
    return definitions, calls


def aliases_from_names(table: dict[int, list[str]], delta: int, fixed=()) -> dict[str, str]:
    """``{func_XXXXXXXX: name}`` as a candidate linked at ``delta`` spells the functions of a names
    table keyed by ROM offset (``unitnames.load``).  Candidates are written before names exist,
    so they call ``func_800C8500`` where the matched tree now defines ``object_release``.
    ``fixed``: ``unitnames.Range`` address ranges mapped by their own delta whoever refers to them.
    Give a fixed range only where no candidate's own overlay is linked: an overlay linked across a
    "fixed" address range has functions of its own at those addresses, and a call to one of them
    would be compared with an unrelated callee (seen on Sydney 2000's event overlays, which
    overlap the runtime's range)."""
    out: dict[str, str] = {}
    for rom, value in table.items():
        out.setdefault(f"func_{(rom + delta) & 0xFFFFFFFF:08X}", value[0])
    for area in fixed:
        for rom, value in table.items():
            address = (rom + area.delta) & 0xFFFFFFFF
            if area.low <= address < area.high:
                out[f"func_{address:08X}"] = value[0]
    return out


def audit(definition_files: list[Path], call_files: list[Path] | None = None,
          aliases: dict[str, str] | None = None) -> dict:
    """Mismatches between calls in ``call_files`` (default: the definition files themselves)
    and the definitions found in ``definition_files``."""
    defined: dict[str, set[tuple[int, bool]]] = {}
    where: dict[str, str] = {}
    scanned: dict[Path, tuple[dict, list]] = {}
    macros: set[str] = set()
    for path in definition_files:
        text = Path(path).read_text(errors="replace")
        macros.update(_MACRO.findall(text))
        scanned[path] = scan(text)
        for name, shape in scanned[path][0].items():
            defined.setdefault(name, set()).add(shape)
            where.setdefault(name, str(path))
    for name in macros:                 # ``DEFINE_READER(name) { ... }`` is not a function called NAME
        defined.pop(name, None)
    ambiguous = sorted(name for name, shapes in defined.items() if len(shapes) > 1)
    mismatches = []
    for path in (call_files if call_files is not None else definition_files):
        definitions, calls = scanned.get(path) or scan(Path(path).read_text(errors="replace"))
        for spelled, count, line in calls:
            name = spelled if spelled in defined else (aliases or {}).get(spelled, spelled)
            shapes = defined.get(name)
            if not shapes or len(shapes) > 1:
                continue
            parameters, variadic = next(iter(shapes))
            if count == parameters or (variadic and count >= parameters):
                continue
            if spelled in definitions and definitions[spelled] != (parameters, variadic):
                continue                                 # the file's own (static) function of that name
            mismatches.append({"file": str(path), "line": line, "callee": name, "spelled": spelled, "passed": count,
                               "takes": parameters, "defined_in": where[name]})
    # per callee: how its callers disagree.  Callers that agree with each other and not with the
    # definition point at the definition (a parameter it does not use was left out).
    by_callee: dict[str, dict] = {}
    for row in mismatches:
        entry = by_callee.setdefault(row["callee"], {"callee": row["callee"], "takes": row["takes"],
                                                     "defined_in": row["defined_in"], "passed": {}})
        entry["passed"][row["passed"]] = entry["passed"].get(row["passed"], 0) + 1
    for entry in by_callee.values():
        entry["calls"] = sum(entry["passed"].values())
        entry["callers_agree"] = len(entry["passed"]) == 1
    ranked = sorted(by_callee.values(), key=lambda e: (-e["calls"], e["callee"]))
    return {"definitions": len(defined), "ambiguous_names": len(ambiguous), "mismatches": mismatches,
            "by_callee": ranked}
