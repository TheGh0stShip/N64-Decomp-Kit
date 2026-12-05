"""Collect review evidence for external pointers emitted by a data owner."""

from collections.abc import Mapping
from struct import unpack_from

from ..elf import Elf, R_MIPS_32
from .compare import COMPARED, BindingObservation, find_section


def observe_data_pointers(elf: Elf, section_name: str, reference: bytes,
                          symbols: Mapping[str, int], *,
                          corroborating: tuple[bytes, ...] = ()) -> tuple[BindingObservation, ...]:
    """Recover a candidate address per unresolved initialized-data relocation.

    Each reference starts at the physical placement of this section. All
    views must agree at every observed relocation. The caller must still
    link with the reviewed bindings and verify the entire emitted section.
    """
    if section_name not in (*COMPARED, ".rdata"):
        raise ValueError(f"{section_name}: expected an initialized data section")
    section = find_section(elf, section_name)
    if section is None or not 0 < len(reference) <= len(section.data):
        raise ValueError(f"{section_name}: reference is outside initialized data")
    if any(len(view) != len(reference) for view in corroborating):
        raise ValueError(f"{section_name}: corroborating views cover different extents")

    observations = []
    addresses = {}
    for offset, kind, index, addend in elf.relocations(section):
        symbol = elf.symbols[index]
        if symbol.section != 0 or not symbol.name or symbol.name in symbols:
            continue
        site = f"{section_name}+0x{offset:X}"
        if kind != R_MIPS_32 or not 0 <= offset <= len(reference) - 4:
            raise ValueError(f"{site}: unsupported or uncovered relocation for {symbol.name}")
        word, = unpack_from(">I", reference, offset)
        if any(unpack_from(">I", view, offset)[0] != word for view in corroborating):
            raise ValueError(f"{site}: pointer views disagree for {symbol.name}")
        if addend is None:
            addend, = unpack_from(">I", section.data, offset)
        address = (word - addend) & 0xFFFFFFFF
        if addresses.setdefault(symbol.name, address) != address:
            raise ValueError(f"{site}: conflicting pointer evidence for {symbol.name}")
        observations.append(BindingObservation("symbol", symbol.name, address, ((offset, kind),)))
    return tuple(observations)
