"""``try-source``: the one-line loop a person or a model worker runs hundreds of times a day.

    n64dk try-source cand.c --rom baserom.z64 --project . --rom-start 0x17A2DC --size 0x6C \\
          --delta 0x7FF5C710 --pipeline sn --flags="-O2 -G0 ..." [--record out --name NAME]

compiles one candidate, compares it with the ROM range and prints ``EXACT`` or a short
instruction diff.  The range is given the way a work list has it (ROM offset, size, and the
link delta of *this* function, which in a nested overlay is not its container's), so no caller
computes addresses by hand.  ``--record DIR`` is the only way a result counts: the source is
first refused if it holds an assembly escape (``provenance.scan_c_file``: inline assembly, a
register pin, a computed goto, in the file or in one it includes) or if code-injecting flags
were passed, then verified again, then stored as ``DIR/NAME.c`` with a line in
``DIR/matched.tsv`` (``NAME  ROM_START  SIZE  DELTA  FLAGS``).

Every title that used remote workers grew these as shell scripts around ``match``; each copy
had its own escape check (a ``grep`` for ``asm``) and its own hex/decimal size bug.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import shlex
import shutil
import sys
from pathlib import Path

from ..cli import COMMANDS, command


def _number(text: str) -> int:
    return int(text, 0)


def _args(p):
    p.add_argument("source", help="candidate C source")
    p.add_argument("--rom", required=True)
    p.add_argument("--project", default=".")
    p.add_argument("--rom-start", type=_number, required=True, help="ROM offset of the function (0x... or decimal)")
    p.add_argument("--size", type=_number, required=True, help="bytes (0x... or decimal)")
    p.add_argument("--delta", type=_number, required=True,
                   help="link address minus ROM offset of this function (its own, not its container's)")
    p.add_argument("--pipeline", default=None)
    p.add_argument("--flags", default=None, help="compiler flags (default: the lane's)")
    p.add_argument("--symbols", action="append", default=[], help="symbol file (repeatable)")
    p.add_argument("--lines", type=int, default=60, help="diff lines shown when not exact")
    p.add_argument("--record", metavar="DIR", help="store an exact, escape-free source in DIR and log it")
    p.add_argument("--name", help="name recorded with --record (default: the source's stem)")


def _run_match(argv: list[str], fmt: str):
    fn = COMMANDS["match"][0]
    parser = argparse.ArgumentParser(prog="n64dk match")
    fn.arguments(parser)
    ns = parser.parse_args(argv)
    ns.format = fmt
    return fn(ns)


def is_exact(result: dict) -> bool:
    """Text equal and every compared data section equal (a jump table or literal pool that
    differs is a different function)."""
    proof = result.get("proof") or {}
    sections = result.get("sections") or []
    return (proof.get("verdict") == "exact" and proof.get("text_equal") is True
            and not proof.get("assumptions") and not proof.get("conflicts")
            and all(section.get("match") for section in sections))


def refusal(source: Path, flags: str | None, include_dirs: tuple[Path, ...] = ()) -> list[str]:
    """Why ``source`` may not be recorded, whatever its bytes."""
    from ..match.proof import flag_escapes
    from ..match.provenance import Verdict, scan_c_file
    reasons = []
    found = scan_c_file(source, include_dirs)
    if found.verdict is Verdict.FORBIDDEN:
        reasons.append("source holds " + ", ".join(found.reasons))
    words = shlex.split(flags or "")
    reasons += flag_escapes(words)
    if any(word.startswith(("-D", "-U")) for word in words):
        reasons.append("-D/-U flags: a recorded source must be self-contained")
    return reasons


@command("try-source", "Compile one candidate and compare it with a ROM range given as ROM offset, size and "
         "the function's own link delta; print EXACT or a diff; --record stores it only if it is exact "
         "and free of assembly escapes")
def try_source(args):
    source = Path(args.source).resolve()
    address = (args.rom_start + args.delta) & 0xFFFFFFFF
    argv = [str(source), "--rom", args.rom, "--project", args.project, "--vram-delta", hex(args.delta),
            "--addr", f"{address:X}", "--size", hex(args.size)]
    if args.pipeline:
        argv += ["--pipeline", args.pipeline]
    if args.flags is not None:
        argv += [f"--flags={args.flags}"]
    for path in args.symbols:
        argv += ["--symbols", path]
    out = {"source": str(source), "rom_start": f"0x{args.rom_start:X}", "size": f"0x{args.size:X}",
           "vram": f"0x{address:08X}", "exact": False, "recorded": None}
    if args.record:
        from ..match.toolchain import load_config

        project = Path(args.project).resolve()
        name = args.name or source.stem
        reasons = refusal(source, args.flags, tuple(load_config(project).include))
        if Path(name).name != name or name in (".", "..") or any(c in name for c in "\\\t\r\n"):
            reasons.append("the record name must be a single filename stem")
        if reasons:
            out["refused"] = reasons
            if args.format != "json":
                print("REFUSED: " + "; ".join(reasons))
            out["ok"] = False
            return _finish(out, args)
        argv += ["--no-infer"]
    sink = io.StringIO()
    try:
        with contextlib.redirect_stdout(sink):
            result = _run_match(argv, "json") or {}
    except SystemExit as stop:                       # the match command's own usage/config errors
        result = {"error": f"match exited ({stop.code}): {sink.getvalue()[-1500:]}"}
    except Exception as error:  # noqa: BLE001 - a candidate that does not compile is a result, not a crash
        result = {"error": f"{type(error).__name__}: {error}"}
    out["exact"] = is_exact(result)
    out["compiled_size"] = result.get("compiled_text_size")
    out["sections"] = [{"name": s.get("name"), "vram": s.get("vram"), "size": s.get("size"), "match": s.get("match")}
                       for s in result.get("sections") or []]
    if result.get("error"):
        out["error"] = str(result["error"])[:1500]
    if out["exact"]:
        if args.record:
            folder = Path(args.record)
            folder.mkdir(parents=True, exist_ok=True)
            name = args.name or source.stem
            shutil.copyfile(source, folder / f"{name}.c")
            line = f"{name}\t0x{args.rom_start:X}\t0x{args.size:X}\t0x{args.delta:X}\t{args.flags or ''}\n"
            log = folder / "matched.tsv"
            # recording the same function twice (a cleaned-up source) keeps one log line
            if not log.is_file() or line not in log.read_text().splitlines(keepends=True):
                with open(log, "a") as handle:
                    handle.write(line)
            out["recorded"] = str(folder / f"{name}.c")
        if args.format != "json":
            print(f"EXACT 0x{args.size:X} sections: " +
                  ", ".join(f"{s['name']}@{s['vram']}+{s['size']}" for s in out["sections"]) +
                  (f"; stored {out['recorded']}" if out["recorded"] else ""))
    elif args.format != "json":
        print(f"DIFF: compiled {out['compiled_size']} target {args.size}"
              + (f" error: {out['error']}" if out.get("error") else "")
              + " sections: " + ", ".join(f"{s['name']}={'equal' if s['match'] else 'DIFFERENT'}" for s in out["sections"]))
        if not out.get("error"):
            text, shown = io.StringIO(), None
            with contextlib.suppress(Exception, SystemExit), contextlib.redirect_stdout(text):
                shown = _run_match(argv + ["--lines", str(args.lines)], "text")
            report = text.getvalue() + (shown if isinstance(shown, str) else "")
            print("\n".join(report.splitlines()[-args.lines:]))
    out["ok"] = out["exact"]
    return _finish(out, args)


def _finish(out: dict, args):
    if not out["ok"]:
        if args.format == "json":
            import json
            print(json.dumps(out, indent=1))
        sys.stdout.flush()
        raise SystemExit(1)
    return out if args.format == "json" else None


try_source.arguments = _args
