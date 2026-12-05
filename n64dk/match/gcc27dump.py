"""Parsers and explainers for GCC 2.7.x allocator dumps.

The module reads diagnostics only.  It never changes the production compiler or
manufactures final output.
"""
from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass


LOCAL = re.compile(
    r"^Register (?P<pseudo>\d+) used (?P<refs>\d+) times across (?P<span>\d+) "
    r"insns in block (?P<block>\d+);(?P<tail>.*)$", re.MULTILINE)
LOCAL_ASSIGN = re.compile(r"^;; Register (?P<pseudo>\d+) in (?P<hard>\d+)\.$", re.MULTILINE)
GLOBAL_SECTION = re.compile(r"^;; Register dispositions:\s*$", re.MULTILINE)
GLOBAL_ASSIGN = re.compile(r"(?P<pseudo>\d+) in (?P<hard>\d+)")
FUNCTION = re.compile(r"^;; Function (?P<name>[^\n]+)$", re.MULTILINE)
GLOBAL_ORDER = re.compile(r"^;; \d+ regs? to allocate:[ \t]*([0-9 \t]*)$", re.MULTILINE)
GLOBAL_CONSTRAINT = re.compile(
    r"^;; (?P<pseudo>\d+) (?P<kind>conflicts|preferences):[ \t]*(?P<registers>[0-9 \t]*)$",
    re.MULTILINE,
)


@dataclass(frozen=True)
class Pseudo:
    number: int
    references: int
    live_span: int
    block: int
    hard_register: int | None
    pointer: bool
    assumed_size_words: int = 1

    @property
    def priority(self) -> int:
        if self.references <= 1 or self.live_span <= 0:
            return 0
        return int(math.floor(math.log2(self.references)) * self.references
                   * self.assumed_size_words / self.live_span * 10000)

    def as_dict(self) -> dict:
        result = asdict(self)
        result["priority"] = self.priority
        return result


def _global_assignments(text: str) -> dict[int, int]:
    match = GLOBAL_SECTION.search(text)
    if not match:
        return {}
    tail = text[match.end():]
    end = tail.find("\n\n\n")
    if end >= 0:
        tail = tail[:end]
    return {int(m.group("pseudo")): int(m.group("hard"))
            for m in GLOBAL_ASSIGN.finditer(tail)}


def _function_sections(text: str) -> dict[str | None, str]:
    headings = list(FUNCTION.finditer(text))
    if not headings:
        return {None: text} if text.strip() else {}
    ends = [heading.start() for heading in headings[1:]] + [len(text)]
    return {heading.group("name"): text[heading.end():end] for heading, end in zip(headings, ends)}


def _global_allocations(text: str) -> list[dict]:
    result = []
    for name, block in _function_sections(text).items():
        constraints: dict[int, dict[str, list[int]]] = {}
        order = GLOBAL_ORDER.search(block)
        allocation_order = list(map(int, order.group(1).split())) if order else []
        for match in GLOBAL_CONSTRAINT.finditer(block):
            pseudo = int(match.group("pseudo"))
            registers = map(int, match.group("registers").split())
            constraints.setdefault(pseudo, {})[match.group("kind")] = [r for r in registers if r != pseudo]
        if not (allocation_order or constraints):
            continue
        assignments = _global_assignments(block)
        result.append({
            "function": name,
            "allocation_order": allocation_order,
            "registers": [
                {"number": pseudo, "hard_register": assignments.get(pseudo),
                 "conflicting_registers": constraints.get(pseudo, {}).get("conflicts", []),
                 "preferred_hard_registers": constraints.get(pseudo, {}).get("preferences", [])}
                for pseudo in sorted(set(allocation_order) | constraints.keys())
            ],
        })
    return result


def function_allocations(local_dump: str, global_dump: str = "") -> dict[
        str | None, tuple[list[Pseudo], dict[int, int]]]:
    """Keep pseudo numbers, which GCC reuses, local to each function."""
    local_sections = _function_sections(local_dump)
    global_sections = _function_sections(global_dump)
    names = dict.fromkeys([*local_sections, *global_sections])
    named = [name for name in names if name is not None]
    if None in names and len(named) == 1:
        name = named[0]
        for sections in (local_sections, global_sections):
            if None in sections:
                sections[name] = sections.pop(None)
        del names[None]
    result = {}
    for name in names:
        local = local_sections.get(name, "")
        assignments = {int(match.group("pseudo")): int(match.group("hard"))
                       for match in LOCAL_ASSIGN.finditer(local)}
        assignments.update(_global_assignments(global_sections.get(name, "")))
        pseudos = []
        for match in LOCAL.finditer(local):
            number = int(match.group("pseudo"))
            pseudos.append(Pseudo(number, int(match.group("refs")), int(match.group("span")),
                                  int(match.group("block")), assignments.get(number),
                                  "pointer" in match.group("tail")))
        result[name] = (pseudos, assignments)
    return result


def parse(local_dump: str, global_dump: str = "") -> list[Pseudo]:
    return [pseudo for pseudos, _ in function_allocations(local_dump, global_dump).values()
            for pseudo in pseudos]


def explain(local_dump: str, global_dump: str = "") -> dict:
    functions = {}
    for name, (pseudos, assignments) in function_allocations(local_dump, global_dump).items():
        by_priority = sorted(pseudos, key=lambda item: (-item.priority, item.number))
        ties: dict[int, list[int]] = {}
        for item in by_priority:
            ties.setdefault(item.priority, []).append(item.number)
        functions[name] = {
            "pseudos": [item.as_dict() for item in by_priority],
            "assignments": {str(pseudo): hard for pseudo, hard in assignments.items()},
            "priority_ties": {str(priority): numbers for priority, numbers in ties.items()
                              if len(numbers) > 1},
        }
    if len(functions) == 1:
        summary = next(iter(functions.values()))
    else:
        summary = {
            "pseudos": [dict(row, function=name) for name, allocation in functions.items()
                        for row in allocation["pseudos"]],
            "assignments": {},
            "priority_ties": {},
        }
    return {
        **summary,
        "functions": {name: row for name, row in functions.items() if name is not None},
        "global_allocations": _global_allocations(global_dump),
        "diagnostics": [
            "priority assumes a one-word quantity because the standard dump omits qty_size",
            "pseudo numbering alone does not establish source declaration order or local quantity order",
            "hard-register assignment is diagnostic evidence, not proof of source semantics",
            "global dump dispositions may already include reload effects; inspect the pinned pass driver",
        ],
    }
