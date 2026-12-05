"""Credit policy for genuine C and positively proven handwritten assembly."""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class Verdict(str, Enum):
    GENUINE_C = "genuine-c"
    HANDWRITTEN_ASM = "handwritten-assembly-proven"
    GENERATED_ASM = "generated-or-reference-assembly"
    INSUFFICIENT = "insufficient-provenance"
    FORBIDDEN = "forbidden-matching-escape"


FORBIDDEN_C = {
    # the keyword anywhere, not only before "(": ``#define A __asm__`` followed by ``A("...")``
    # has no call-shaped use to find
    "inline-asm": re.compile(r"\b(?:__asm__|__asm|asm)\b"),
    "register-binding": re.compile(r"\bregister\b[^;{}]*\b(?:__asm__|__asm|asm)\b"),
    # a jump through a pointer table with labels taken by address: a switch whose jump table is
    # supplied from outside instead of being compiled (and compared)
    # (a unary ``&&label`` follows an operator or an opening bracket; a logical AND follows an operand)
    "computed-goto": re.compile(r"\bgoto\s*\*|(?:[=,({\[?:]|\breturn)\s*&&\s*[A-Za-z_]\w*"),
    "incbin": re.compile(r"\.incbin\b", re.IGNORECASE),
    "instruction-directive": re.compile(r"^\s*\.(?:word|long|byte)\b", re.MULTILINE),
}

_COMMENT_OR_LITERAL = re.compile(
    r"/\*.*?\*/|//[^\n]*|\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'", re.DOTALL)


def code_text(source: str) -> str:
    """``source`` as the compiler's parser sees its tokens: line splices joined, comments and
    string/character literals blanked.  A comment that mentions ``asm(`` is not an escape, and an
    identifier split by a backslash-newline is still that identifier."""
    joined = source.replace("\\\r\n", "").replace("\\\n", "")
    # a comment becomes a space; a literal keeps its place as an operand ("" or 0), so that
    # ``c != 'x' && ok`` does not read as ``c != && ok``
    return _COMMENT_OR_LITERAL.sub(
        lambda m: " " if m.group().startswith("/") else "0" if m.group().startswith("'") else '""', joined)


_ASM_WORD = re.compile(r"[{}]|\b(?:__asm__|__asm|asm)\b")
_ALIAS_TAIL = re.compile(r"\s*\(\s*\"\"\s*\)\s*(?=[;,=])")
_STATEMENT_START = re.compile(r"[;{}]")
_CONTROL_STATEMENT = re.compile(r"\b(?:if|else|for|while|switch|do|register)\b")


def asm_uses(tokens: str) -> list[tuple[str, int]]:
    """Every assembly keyword in a token view (``code_text``) as ``(kind, brace depth)``.

    ``alias``: the keyword ends a declarator (``extern u8 queue[] __asm__("D_80044804");``); it
    gives a C name to a link symbol and emits nothing.  ``code``: anything else: a statement, a
    file-scope block, a use in a preprocessor line (``#define A __asm__``), or a keyword whose
    declaration cannot be seen on its own statement."""
    out, depth = [], 0
    for found in _ASM_WORD.finditer(tokens):
        word = found.group()
        if word == "{":
            depth += 1
            continue
        if word == "}":
            depth = max(0, depth - 1)
            continue
        line_start = tokens.rfind("\n", 0, found.start()) + 1
        kind = "code"
        if not tokens[line_start:found.start()].lstrip().startswith("#") and _ALIAS_TAIL.match(tokens, found.end()):
            starts = [m.end() for m in _STATEMENT_START.finditer(tokens, 0, found.start())]
            statement = tokens[starts[-1] if starts else 0:found.start()]
            # preprocessor lines before the declaration are not part of it
            statement = "\n".join(line for line in statement.split("\n") if not line.lstrip().startswith("#"))
            if (re.search(r"[\w\])]\s*\Z", statement) and not _CONTROL_STATEMENT.search(statement)
                    and statement.count("(") == statement.count(")")):
                kind = "alias"
        out.append((kind, depth))
    return out


@dataclass(frozen=True)
class ProvenanceResult:
    verdict: Verdict
    reasons: tuple[str, ...]
    evidence: tuple[str, ...] = ()

    @property
    def creditable(self) -> bool:
        return self.verdict in (Verdict.GENUINE_C, Verdict.HANDWRITTEN_ASM)


def scan_c(source: str) -> ProvenanceResult:
    # ``.incbin`` and data directives only ever appear inside assembly text, i.e. inside the string
    # of an asm statement: those two are searched in the raw source, the C-level escapes in the
    # token view (a comment or a string that merely says "asm" is not an escape).
    raw_only = ("incbin", "instruction-directive")
    tokens = code_text(source)
    # a declaration alias names a symbol and emits nothing: only other uses of the keyword count
    code_asm = any(kind == "code" for kind, _depth in asm_uses(tokens))
    hits = tuple(name for name, pattern in FORBIDDEN_C.items()
                 if (code_asm if name == "inline-asm" else pattern.search(source if name in raw_only else tokens)))
    if hits:
        return ProvenanceResult(Verdict.FORBIDDEN, hits)
    return ProvenanceResult(Verdict.GENUINE_C, ("no forbidden assembly escape found",))


HEADER_SUFFIXES = (".h", ".hpp", ".hh", ".def")
_ASSEMBLY_DEPENDENCY = re.compile(r"(?:^|[;:])[ \t]*\.(?:include|incbin)\b", re.MULTILINE | re.IGNORECASE)


def scan_c_file(path: Path, include_dirs: tuple[Path, ...] = (), _seen: set | None = None) -> ProvenanceResult:
    """``scan_c`` over ``path`` and the files it includes.

    The escape scan reads tokens, and the tokens of a unit are not all in its own file: a source
    that is one ``#include "body.inc"`` away from an assembly block is that assembly block. Quoted
    includes also search beside the including file, and both forms search ``include_dirs``. One that cannot be
    found is no finding when it is a header by name (project include paths are not always known
    here); any other file included as code and not found is reported, because its content decides
    what the unit is. A dependency expression that cannot be resolved leaves provenance unknown."""
    from .pipeline import include_directives

    seen = _seen if _seen is not None else set()
    path = Path(path)
    key = str(path.resolve())
    if key in seen:
        return ProvenanceResult(Verdict.GENUINE_C, ("no forbidden assembly escape found",))
    if len(seen) > 400:
        return ProvenanceResult(Verdict.INSUFFICIENT, ("include scan exceeded its file limit",))
    seen.add(key)
    data = path.read_bytes()
    local = scan_c(data.decode(errors="replace"))
    reasons = list(local.reasons) if local.verdict is Verdict.FORBIDDEN else []
    unresolved = []
    for delimiter, raw_name in include_directives(data):
        if delimiter is None:
            unresolved.append("unresolved-computed-include")
            continue
        name = raw_name.decode(errors="surrogateescape")
        roots = (path.parent, *include_dirs) if delimiter == b'"' else include_dirs
        found = next((base / name for base in roots if (base / name).is_file()), None)
        if found is None:
            if not name.lower().endswith(HEADER_SUFFIXES):
                reasons.append("unresolved-code-include")
            continue
        inner = scan_c_file(found, include_dirs, seen)
        if inner.verdict is Verdict.FORBIDDEN:
            reasons += [reason if reason.startswith(("included:", "unresolved")) else f"included:{reason}"
                        for reason in inner.reasons]
        elif inner.verdict is Verdict.INSUFFICIENT:
            unresolved.extend(inner.reasons)
    if reasons:
        return ProvenanceResult(Verdict.FORBIDDEN, tuple(dict.fromkeys(reasons)))
    if unresolved:
        return ProvenanceResult(Verdict.INSUFFICIENT, tuple(dict.fromkeys(unresolved)))
    return ProvenanceResult(Verdict.GENUINE_C, ("no forbidden assembly escape found",))


def classify_source(path: str | Path, handwritten_evidence: tuple[str, ...] = (),
                    include_dirs: tuple[Path, ...] = ()) -> ProvenanceResult:
    path = Path(path)
    if path.suffix.lower() == ".c":
        return scan_c_file(path, tuple(Path(d) for d in include_dirs))
    if path.suffix.lower() not in (".s", ".asm"):
        return ProvenanceResult(Verdict.INSUFFICIENT, ("unsupported source type",))
    if handwritten_evidence:
        text = path.read_text(errors="replace")
        if "raw words: this range does not assemble from mnemonics" in text:
            return ProvenanceResult(Verdict.GENERATED_ASM, ("generated raw-word listing",))
        if _ASSEMBLY_DEPENDENCY.search(code_text(text)):
            return ProvenanceResult(Verdict.INSUFFICIENT, ("assembler dependency is outside the proof closure",))
        return ProvenanceResult(Verdict.HANDWRITTEN_ASM,
                                ("positive handwritten provenance supplied",),
                                handwritten_evidence)
    return ProvenanceResult(Verdict.INSUFFICIENT,
                            ("assembly existence is not handwritten provenance",))


def credit_bytes(size: int, provenance: ProvenanceResult, exact: bool,
                 ownership_verified: bool, normalizer_specific: bool = False) -> int:
    if size < 0:
        raise ValueError("size must be non-negative")
    if not exact or not ownership_verified or normalizer_specific:
        return 0
    return size if provenance.creditable else 0
