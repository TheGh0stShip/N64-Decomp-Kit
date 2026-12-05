"""Core commands: ROM information and disassembly."""
from __future__ import annotations

from pathlib import Path
import sys

from .. import boot, mips
from ..cli import command
from ..rom import Rom
from ..match.images import ImageError, resolve
from ..match.inventory import build as build_inventory
from ..match.layout import from_inventory, resolve_image_map


def _rom_arg(p):
    p.add_argument("rom", help="ROM image (z64, v64 or n64 byte order)")


@command("info", "ROM header, boot code, checksum and entry/BSS analysis")
def info(args):
    rom = Rom.load(args.rom)
    b = boot.analyse(rom)
    out = rom.summary()
    out.update({"main_segment": f"ROM 0x{b.main_rom:X} -> 0x{b.main_vram:08X} (0x{b.copy_size:X} bytes)",
                "stack_top": b.stack_top and f"0x{b.stack_top:08X}",
                "bss": b.bss_start and f"0x{b.bss_start:08X}..0x{b.bss_end:08X}",
                "hand_over": b.main_call and f"0x{b.main_call:08X}",
                "staged": b.staged})
    if b.entry_source:
        out["entry_source"] = b.entry_source
    return out


info.arguments = _rom_arg


@command("disasm", "Disassemble a VRAM range from a ROM or configured logical image")
def disasm(args):
    start = int(args.vram, 16)
    size = int(args.size, 16)
    if args.linked:
        try:
            if not args.project or not args.image_name:
                raise ValueError("--linked requires --project and --image-name")
            image = resolve(args.project, args.image_name)
            if Path(args.rom).resolve() != image.path.resolve():
                raise ValueError(f"logical image {image.name} uses {image.path}; pass that image file")
            if size <= 0 or start % 4 or size % 4:
                raise ValueError("linked MIPS range must be nonempty and word-aligned")
            low, high = image.span()
            data = image.load()
            offset = start - image.delta
            if not low <= start < start + size <= high or not 0 <= offset <= len(data) - size:
                raise ValueError(f"range is outside logical image {image.name} (0x{low:X}..0x{high:X})")
        except (ImageError, OSError, ValueError) as error:
            print(f"error: {error}", file=sys.stderr)
            return 2
        return "\n".join(mips.disassemble(data[offset:offset + size], start))
    rom = Rom.load(args.rom)
    off = None
    if args.project:
        rows = [row for row in build_inventory(args.project)["functions"]
                if int(row["vram"], 0) == start and int(row["size"]) == size]
        if args.image_name: rows = [row for row in rows if row["image"] == args.image_name]
        if len(rows) != 1: raise ValueError("project disassembly target must resolve to one catalogue interval")
        off = resolve_image_map(args.rom, from_inventory(rows[0]))["selected"]["offset"]
    if off is None:
        b = boot.analyse(rom); off = b.vram_to_rom(start)
    return "\n".join(mips.disassemble(rom.data[off:off + size], start))


def _disasm_args(p):
    _rom_arg(p)
    p.add_argument("vram", help="start VRAM (hex)")
    p.add_argument("size", help="byte count (hex)")
    p.add_argument("--project")
    p.add_argument("--image-name")
    p.add_argument("--linked", action="store_true",
                   help="interpret VRAM as a physical linked address in the named project image")


disasm.arguments = _disasm_args
