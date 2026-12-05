"""Link declared MIPS object spans without a retail image or inferred relocations."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from ..elf import Elf
from .compare import ALIASES, COMPARED
from .manifest import Unit
from .pipeline import BuildError, build
from .toolchain import Config


class SourceLinkError(ValueError):
    pass


@dataclass(frozen=True)
class SourceSpan:
    unit: Unit
    section: str = ".text"
    shared_prefix: int = 0


def gaps(start: int, size: int, spans: list[SourceSpan]) -> list[tuple[int, int]]:
    """Validate primary ownership and return uncovered half-open ranges."""
    end = start + size
    if start < 0 or size <= 0 or end > 1 << 32:
        raise SourceLinkError("invalid image extent")
    cursor = start
    uncovered = []
    for span in sorted(spans, key=lambda s: s.unit.vram + s.shared_prefix):
        unit = span.unit
        owned = unit.vram + span.shared_prefix
        if (not 0 <= span.shared_prefix < unit.size or unit.vram < start or
                owned < cursor or unit.vram + unit.size > end):
            raise SourceLinkError(f"{unit.name}: overlapping or out-of-bounds span at 0x{unit.vram:X}")
        if cursor < owned:
            uncovered.append((cursor, owned))
        cursor = unit.vram + unit.size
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


def _relocate(elf: Elf, section: str, bases: dict[str, int], symbols: dict[str, int]) -> bytes:
    for _, _, index, _ in elf.relocations(elf.section(section)):
        symbol = elf.symbols[index]
        if 0 < symbol.section < len(elf.sections):
            name = elf.sections[symbol.section].name
            if name not in bases:
                raise SourceLinkError(f"{section} refers to an unplaced {name}")
    return elf.relocate(section, bases, symbols)


def link_image(start: int, size: int, spans: list[SourceSpan], cfg: Config,
               symbols: dict[str, int], external_data: tuple[tuple[int, bytes], ...] = ()) -> bytes:
    """Build an exact flat image from a complete primary span list and declared addresses.

    Additional initialized sections must agree with an owned part of this image
    or data from an already linked image. Every primary slot has an expected
    digest, so object padding cannot silently stand in for missing source bytes.
    """
    missing = gaps(start, size, spans)
    if missing:
        left, right = missing[0]
        raise SourceLinkError(f"{len(missing)} uncovered ranges, first 0x{left:X}..0x{right:X}")
    image = bytearray(size)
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
        for name, addresses in definitions.items():
            if len(addresses) == 1:
                known.setdefault(name, next(iter(addresses)))

        for span, elf, bases, primary in objects:
            unit = span.unit
            pinned = {**known, **unit.spec.symbols}
            try:
                data = _relocate(elf, primary, bases, pinned)
                difference = len(data) - unit.size
                if not -15 <= difference <= 15 or any(data[unit.size:]):
                    raise SourceLinkError(f"{primary} length 0x{len(data):X} disagrees with owned size")
                data = data[:unit.size].ljust(unit.size, b"\0")
                if hashlib.sha256(data).hexdigest() != unit.digest:
                    raise SourceLinkError(f"{primary} digest disagrees with manifest")
                offset = unit.vram - start
                prefix = span.shared_prefix
                if prefix:
                    extra.append((unit.name, primary, unit.vram, data[:prefix]))
                image[offset + prefix:offset + unit.size] = data[prefix:]
                for section in elf.sections:
                    if section.name == primary or not section.data:
                        continue
                    if section.name not in (*COMPARED, ".rdata", ".text"):
                        continue
                    if section.name not in bases:
                        raise SourceLinkError(f"unplaced initialized {section.name}")
                    owned = unit.section_sizes.get(
                        section.name, unit.section_sizes.get(ALIASES.get(section.name), section.size)
                    )
                    if not 0 < owned <= section.size:
                        raise SourceLinkError(f"invalid ownership size for {section.name}")
                    section_data = _relocate(elf, section.name, bases, pinned)
                    if any(section_data[owned:]):
                        raise SourceLinkError(f"nonzero bytes beyond owned {section.name}")
                    extra.append((unit.name, section.name, bases[section.name], section_data[:owned]))
            except (KeyError, ValueError) as error:
                raise SourceLinkError(f"{unit.name}: {error}") from error

    for unit, section, address, data in extra:
        if not any(base <= address and address + len(data) <= base + len(payload)
                   and payload[address - base:address - base + len(data)] == data
                   for base, payload in [(start, image), *external_data]):
            raise SourceLinkError(f"{unit}: {section} disagrees with linked data at 0x{address:X}")
    return bytes(image)
