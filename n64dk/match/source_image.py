"""Link declared MIPS object spans without a retail image or inferred relocations."""

from __future__ import annotations

import hashlib
from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from ..elf import Elf, GP_RELATIVE, GP_SYMBOL, Section
from .compare import ALIASES, COMPARED
from .manifest import Unit
from .pipeline import BuildError, build
from .toolchain import Config


@dataclass(frozen=True)
class BindingIssue:
    unit: str
    unit_vram: int
    section: str
    section_base: int | None
    kind: str
    target: str
    sites: tuple[tuple[int, int], ...] = ()
    candidate_addresses: tuple[int, ...] = ()

    def __str__(self) -> str:
        owner = f"{self.unit}@0x{self.unit_vram:X}"
        if self.kind == "unplaced_section":
            return f"{owner}: unplaced initialized {self.section}"
        if self.kind == "unplaced_reference":
            reason = f"refers to an unplaced {self.target}"
        elif self.candidate_addresses:
            owners = ", ".join(f"0x{address:08X}" for address in self.candidate_addresses)
            reason = f"ambiguous symbol {self.target} has source definitions at {owners}"
        else:
            reason = f"undefined symbol {self.target}"
        locations = ", ".join(f"+0x{offset:X} (type {kind})" for offset, kind in self.sites[:8])
        if len(self.sites) > 8:
            locations += f", {len(self.sites) - 8} more"
        return f"{owner}: {self.section}: {reason} at relocation sites {locations}"


class SourceLinkError(ValueError):
    def __init__(self, message: str, *, binding_issues: tuple[BindingIssue, ...] = ()):
        super().__init__(message)
        self.binding_issues = binding_issues


@dataclass(frozen=True)
class SourceSpan:
    unit: Unit
    section: str = ".text"
    shared_prefix: int = 0
    alignment_padding: int = 0
    # A declared output-section boundary can differ from the input ELF alignment.
    output_alignment: int | None = None

    @property
    def owned_start(self) -> int:
        return self.unit.vram + self.shared_prefix - self.alignment_padding


def gaps(start: int, size: int, spans: list[SourceSpan]) -> list[tuple[int, int]]:
    """Validate primary ownership and return uncovered half-open ranges."""
    end = start + size
    if start < 0 or size <= 0 or end > 1 << 32:
        raise SourceLinkError("invalid image extent")
    cursor = start
    uncovered = []
    previous = None
    for span in sorted(spans, key=lambda s: s.owned_start):
        unit = span.unit
        owned = span.owned_start
        if (not 0 <= span.shared_prefix < unit.size or unit.vram < start or
                owned < cursor or unit.vram + unit.size > end):
            raise SourceLinkError(f"{unit.name}: overlapping or out-of-bounds span at 0x{unit.vram:X}")
        if span.alignment_padding and (span.alignment_padding < 0 or span.shared_prefix or previous is None
                                       or previous.section != span.section or owned != cursor):
            raise SourceLinkError(f"{unit.name}: alignment padding requires an adjacent section of the same kind")
        if span.output_alignment is not None:
            alignment = span.output_alignment
            if not span.alignment_padding or alignment < 2 or alignment & (alignment - 1):
                raise SourceLinkError(f"{unit.name}: output alignment requires padding and a power-of-two boundary")
        if cursor < owned:
            uncovered.append((cursor, owned))
        cursor = unit.vram + unit.size
        previous = span
    if cursor < end:
        uncovered.append((cursor, end))
    return uncovered


def _prepare(span: SourceSpan, cfg: Config, work: Path) -> tuple[Elf, dict[str, int], str]:
    unit = span.unit
    elf = Elf.load(build(unit.source, unit.spec, cfg, work))
    section = elf.section(span.section)
    if (section is None or not section.size) and span.section in ALIASES:
        section = elf.section(ALIASES[span.section])
    if section is None or not section.data:
        raise SourceLinkError(f"{unit.name}: missing initialized {span.section}")
    declared = unit.spec.section_bases.copy()
    declared.setdefault(span.section, unit.vram)
    bases = {s.name: declared[s.name] if s.name in declared else declared[ALIASES[s.name]]
             for s in elf.sections if s.name in declared or ALIASES.get(s.name) in declared}
    if bases[section.name] != unit.vram:
        raise SourceLinkError(f"{unit.name}: conflicting address for {section.name}")
    return elf, bases, section.name


def _binding_issues(unit: Unit, elf: Elf, section: Section, bases: dict[str, int],
                    symbols: dict[str, int], ambiguous: dict[str, tuple[int, ...]]) -> list[BindingIssue]:
    errors: dict[tuple[str, str], set[tuple[int, int]]] = {}
    for offset, relocation_type, index, _ in elf.relocations(section):
        symbol = elf.symbols[index]
        site = (offset, relocation_type)
        if 0 < symbol.section < len(elf.sections):
            name = elf.sections[symbol.section].name
            if name not in bases:
                errors.setdefault(("unplaced_reference", name), set()).add(site)
        elif symbol.section != 0xFFF1 and symbol.name not in symbols:
            issue_kind = "ambiguous_symbol" if symbol.name in ambiguous else "undefined_symbol"
            errors.setdefault((issue_kind, symbol.name), set()).add(site)
        if relocation_type in GP_RELATIVE and GP_SYMBOL not in symbols:
            errors.setdefault(("undefined_symbol", GP_SYMBOL), set()).add(site)

    return [BindingIssue(unit.name, unit.vram, section.name, bases[section.name], kind, target,
                         tuple(sorted(sites)), ambiguous.get(target, ()) if kind == "ambiguous_symbol" else ())
            for (kind, target), sites in sorted(errors.items())]


def _agrees_with_external_data(start: int, data: bytes, witnesses: list[tuple[int, bytes]]) -> bool:
    """Require complete coverage and agreement from each overlapping linked span."""
    end = start + len(data)
    cursor = start
    for address, payload in witnesses:
        left, right = max(address, start), min(address + len(payload), end)
        if left >= right:
            continue
        if left > cursor or data[left - start:right - start] != payload[left - address:right - address]:
            return False
        cursor = max(cursor, right)
    return cursor == end


def link_image(start: int, size: int, spans: list[SourceSpan], cfg: Config,
               symbols: dict[str, int], external_data: tuple[tuple[int, bytes], ...] = ()) -> bytes:
    """Build an exact flat image from a complete primary span list and declared addresses.

    Additional initialized sections must agree with this image where they
    overlap. Already linked spans of the companion image can verify bytes
    outside this image. Every primary slot has an expected digest, so object
    padding cannot silently stand in for missing source bytes.
    """
    return link_windows(((start, size),), spans, cfg, symbols, external_data)[start]


def link_windows(windows: tuple[tuple[int, int], ...], spans: list[SourceSpan], cfg: Config,
                 symbols: dict[str, int], external_data: tuple[tuple[int, bytes], ...] = ()) -> dict[int, bytes]:
    """Link disjoint ranges of one logical image, sharing source exports and section proofs.

    Each window is an address and byte length and must have complete primary
    ownership. A compiler-emitted section can be checked against another
    window in this call. Bytes between windows require an external witness
    wherever an emitted section covers them.
    """
    ordered = sorted(windows)
    if not ordered:
        raise SourceLinkError("no image windows")
    for (start, size), (next_start, _) in zip(ordered, ordered[1:]):
        if start + size > next_start or start == next_start:
            raise SourceLinkError(f"overlapping image windows at 0x{next_start:X}")
    starts = [start for start, _ in ordered]
    owners: dict[int, list[SourceSpan]] = {start: [] for start in starts}
    for span in spans:
        index = bisect_right(starts, span.unit.vram) - 1
        if index < 0:
            raise SourceLinkError(f"{span.unit.name}: out-of-bounds span at 0x{span.unit.vram:X}")
        owners[starts[index]].append(span)
    for start, size in ordered:
        missing = gaps(start, size, owners[start])
        if missing:
            left, right = missing[0]
            raise SourceLinkError(f"{len(missing)} uncovered ranges, first 0x{left:X}..0x{right:X}")
    images = {start: bytearray(size) for start, size in ordered}
    extra = []
    # Converting to a plain dict deliberately disables address-shaped inference.
    known = dict(symbols)
    with TemporaryDirectory(prefix="n64dk-source-image-") as scratch:
        objects = []
        definitions: dict[str, set[int]] = {}
        for index, span in enumerate(spans):
            unit = span.unit
            try:
                elf, bases, primary = _prepare(span, cfg, Path(scratch) / str(index))
            except (BuildError, OSError, ValueError) as error:
                raise SourceLinkError(f"{unit.name}: {error}") from error
            objects.append((span, elf, bases, primary))
            primary_index = elf.section(primary).index
            for symbol in elf.symbols:
                if (symbol.bind == 1 and symbol.name and symbol.section == primary_index
                        and span.shared_prefix <= symbol.value < unit.size):
                    definitions.setdefault(symbol.name, set()).add(unit.vram + symbol.value)
        if any(span.alignment_padding for span in spans):
            by_end = {span.unit.vram + span.unit.size: (span.unit, elf.section(primary).size)
                      for span, elf, _, primary in objects}
            for span, elf, _, primary in objects:
                if not span.alignment_padding:
                    continue
                predecessor, native_size = by_end[span.owned_start]
                native_alignment = elf.section(primary).align
                alignment = span.output_alignment if span.output_alignment is not None else native_alignment
                error = f"{span.unit.name}: compiled sections do not account for alignment padding"
                if native_size != predecessor.size:
                    raise SourceLinkError(f"{error}. {predecessor.name} has a compiled size of 0x{native_size:X} "
                                          f"and a declared size of 0x{predecessor.size:X}")
                if native_alignment <= 0 or native_alignment & (native_alignment - 1):
                    raise SourceLinkError(f"{error}. {primary} has invalid ELF alignment {native_alignment}")
                aligned_start = span.owned_start + (-span.owned_start % alignment)
                if aligned_start != span.unit.vram:
                    raise SourceLinkError(f"{error}. Aligning 0x{span.owned_start:08X} to {alignment} bytes "
                                          f"places {primary} at 0x{aligned_start:08X}. "
                                          f"The declared start is 0x{span.unit.vram:08X}")
            # The verified placement gaps retain the output buffer's initial zeros.
        ambiguous = {}
        for name, addresses in definitions.items():
            if len(addresses) == 1:
                known.setdefault(name, next(iter(addresses)))
            else:
                ambiguous[name] = tuple(sorted(addresses))

        errors = []
        for span, elf, bases, primary in objects:
            unit = span.unit
            pinned = {**known, **unit.spec.symbols}
            for section in elf.sections:
                if not section.data or section.name not in (primary, *COMPARED, ".rdata", ".text"):
                    continue
                if section.name not in bases:
                    errors.append(BindingIssue(unit.name, unit.vram, section.name, None,
                                               "unplaced_section", section.name))
                    continue
                errors.extend(_binding_issues(unit, elf, section, bases, pinned, ambiguous))
        if errors:
            raise SourceLinkError("incomplete relocation declarations:\n  " + "\n  ".join(map(str, errors)),
                                  binding_issues=tuple(errors))

        for span, elf, bases, primary in objects:
            unit = span.unit
            pinned = {**known, **unit.spec.symbols}
            try:
                data = elf.relocate(primary, bases, pinned)
                difference = len(data) - unit.size
                if not 0 <= difference <= 15 or any(data[unit.size:]):
                    raise SourceLinkError(f"{primary} length 0x{len(data):X} disagrees with owned size")
                data = data[:unit.size]
                if hashlib.sha256(data).hexdigest() != unit.digest:
                    raise SourceLinkError(f"{primary} digest disagrees with manifest")
                start = starts[bisect_right(starts, unit.vram) - 1]
                offset = unit.vram - start
                prefix = span.shared_prefix
                if prefix:
                    extra.append((unit.name, primary, unit.vram, data[:prefix]))
                images[start][offset + prefix:offset + unit.size] = data[prefix:]
                for section in elf.sections:
                    if section.name == primary or not section.data:
                        continue
                    if section.name not in (*COMPARED, ".rdata", ".text"):
                        continue
                    owned = unit.section_sizes.get(
                        section.name, unit.section_sizes.get(ALIASES.get(section.name), section.size)
                    )
                    if not 0 < owned <= section.size:
                        raise SourceLinkError(f"invalid ownership size for {section.name}")
                    section_data = elf.relocate(section.name, bases, pinned)
                    if any(section_data[owned:]):
                        raise SourceLinkError(f"nonzero bytes beyond owned {section.name}")
                    extra.append((unit.name, section.name, bases[section.name], section_data[:owned]))
            except (KeyError, ValueError) as error:
                raise SourceLinkError(f"{unit.name}: {error}") from error

    witnesses = sorted(external_data, key=lambda span: span[0])
    for unit, section, address, data in extra:
        end = address + len(data)
        disagreement = f"{unit}: {section} disagrees with linked data at 0x{address:X}"
        cursor = address
        for index in range(max(0, bisect_right(starts, address) - 1), len(ordered)):
            start, size = ordered[index]
            if start >= end:
                break
            left, right = max(address, start), min(end, start + size)
            if left >= right:
                continue
            if cursor < left and not _agrees_with_external_data(cursor, data[cursor - address:left - address], witnesses):
                raise SourceLinkError(disagreement)
            if data[left - address:right - address] != images[start][left - start:right - start]:
                raise SourceLinkError(disagreement)
            cursor = right
        if cursor < end and not _agrees_with_external_data(cursor, data[cursor - address:], witnesses):
            raise SourceLinkError(disagreement)
    return {start: bytes(image) for start, image in images.items()}
