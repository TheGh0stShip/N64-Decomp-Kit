"""Proof-grade policy kept separate from a matcher's exploratory capabilities."""
from __future__ import annotations

import re

from dataclasses import dataclass

from .pipeline import BuildSpec
from .provenance import ProvenanceResult
from .provenance import Verdict as ProvenanceVerdict


ASSEMBLER_PIPELINES = frozenset({"as", "gnu-as", "rsp-as"})


@dataclass(frozen=True)
class ToolchainEmulation:
    name: str
    implementation_digest: str
    cross_project_fixtures: int
    evidence: tuple[str, ...]

    @property
    def validated(self) -> bool:
        return (len(self.implementation_digest) == 64
                and self.cross_project_fixtures >= 2
                and bool(self.evidence))


@dataclass(frozen=True)
class ProofVerdict:
    proof_grade: bool
    reasons: tuple[str, ...]


def flag_escapes(flags) -> list[str]:
    """Compiler flags that put code into the unit from outside its source: a forced include, or a
    macro whose replacement is an assembly keyword.  The source scan cannot see either."""
    words = flags.split() if isinstance(flags, str) else list(flags or ())
    out = []
    for index, word in enumerate(words):
        if word in ("-include", "-imacros") or word.startswith(("-include=", "-imacros=")):
            out.append(f"compiler flag {word} adds source the provenance scan does not read")
        value = word[2:] if word.startswith("-D") and len(word) > 2 else \
            words[index + 1] if word == "-D" and index + 1 < len(words) else ""
        if re.search(r"\b(?:__asm__|__asm|asm)\b", value.partition("=")[2]):
            out.append(f"compiler flag defines a macro as an assembly keyword ({value.partition('=')[0]})")
    return out


def evaluate(spec: BuildSpec, provenance: ProvenanceResult, exact: bool,
             ownership_verified: bool,
             emulations: dict[str, ToolchainEmulation] | None = None) -> ProofVerdict:
    reasons: list[str] = []
    if not exact:
        reasons.append("owned target bytes are not exact")
    if not ownership_verified:
        reasons.append("section ownership is not verified")
    if not provenance.creditable:
        reasons.append(f"source provenance is {provenance.verdict.value}")
    reasons += flag_escapes(spec.flags)
    if spec.pipeline == "kmc+hook":
        reasons.append("arbitrary project normalizer hooks are diagnostic-only")
    if spec.pipeline == "kmc+builtin":
        reasons.append("the legacy built-in normalizer has no proof-grade profile")
    validated = emulations or {}
    for arg in spec.normalizer_args:
        key = arg.removeprefix("--enable-")
        evidence = validated.get(key)
        if evidence is None or not evidence.validated:
            reasons.append(f"normalizer/emulation {key!r} lacks cross-project validation")
    if spec.pipeline in ASSEMBLER_PIPELINES and provenance.verdict is not ProvenanceVerdict.HANDWRITTEN_ASM:
        reasons.append("assembly pipeline lacks positive handwritten provenance")
    if provenance.verdict is ProvenanceVerdict.HANDWRITTEN_ASM and spec.pipeline not in ASSEMBLER_PIPELINES:
        reasons.append("handwritten assembly proof requires a direct assembler pipeline")
    return ProofVerdict(not reasons, tuple(reasons))
