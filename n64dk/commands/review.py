"""``review-queue RUN``, ``review-show RUN CASE``, ``review-decide RUN CASE ACTION``: the human
review and acceptance workflow over a finished ``decompile-run`` (``n64dk.match.review``).

The run is read-only apart from ``RUN/review/`` (the append-only transaction log and exports).
Project source is never written.  ``review-show --diff`` and ``review-decide accept-exact --verify``
rebuild the stored candidate with the project the run used (``solver/invocation.json``): the
first for the target-versus-candidate assembly diff, the second for the strict verifier's
verdict; without ``--verify`` an accept is recorded as ``requested`` only."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from ..cli import command
from ..match import review as reviewmod


def _builder(run: Path, toolchain_dir=None):
    """``build(case, text) -> (outcome, target code)`` with the run's project and default recipe."""
    from ..match import images as imagemod
    from ..match import symbols as symmod
    from ..match.engine import Target, match_source
    from ..match.pipeline import split_flags
    from ..match.toolchain import load_config
    invocation = json.loads((run / "solver" / "invocation.json").read_text())
    project = Path(invocation["project"])
    cfg = load_config(project, None, toolchain_dir or os.environ.get("N64DK_TOOLCHAIN"))
    files = [Path(p) for p in (cfg.symbols or symmod.discover(project))]
    survey = project / "survey"
    if survey.is_dir():                       # the declarations the run itself added (as the solver does)
        extra = sorted(survey.glob("symbol_addrs*.txt")) + [survey / "sdk_symbols.txt"]
        files += [p for p in extra if p.is_file() and p not in files]
    syms = symmod.load(files)
    default = f"{invocation.get('pipeline') or 'kmc+builtin'} {invocation.get('flags') or ''}".strip()
    loaded = {}

    def build(case, text):
        if case.image not in loaded:
            spec = imagemod.resolve(project, case.image)
            data = spec.load()
            loaded[case.image] = (data, spec.delta)
        data, delta = loaded[case.image]
        code = data[case.vram - delta:case.vram - delta + case.size]
        pipeline, _, flags = (case.recipe or default).partition(" ")
        with tempfile.TemporaryDirectory(prefix="n64dk-review-") as work:
            path = Path(work) / f"{case.name}.c"
            path.write_text(text)
            outcome = match_source(path, split_flags(flags.split(), pipeline), cfg,
                                   Target(data, delta, (0, len(data))), case.vram, case.size, syms, Path(work), None,
                                   strict_verification=True)
        return outcome, code
    return build


def differ_for(run: Path, toolchain_dir=None):
    from ..match import diff as diffmod
    build = _builder(run, toolchain_dir)

    def differ(case, text):
        outcome, code = build(case, text)
        if outcome.error or outcome.result is None:
            return [f"does not build: {(outcome.error or 'no comparison')[-300:]}"]
        report = diffmod.diff(outcome.result.compiled_text or b"", code, case.vram)
        return [f"score {report.score}; counts {dict(report.counts)}"] + report.lines(80)
    return differ


def verifier_for(run: Path, toolchain_dir=None):
    build = _builder(run, toolchain_dir)

    def verify(case, text):
        outcome, _code = build(case, text)
        if outcome.error or outcome.result is None:
            return {"verdict": "does-not-build", "error": (outcome.error or "no comparison")[-300:]}
        verdict = "exact" if outcome.exact else ("byte-identical-unproven" if outcome.exploratory_exact else "different")
        proof = outcome.proof
        return {"verdict": verdict, "digest": outcome.digest,
                "assumptions": len(getattr(proof, "assumptions", []) or []) if proof is not None else None}
    return verify


def maintainable_for(run: Path, names_path=None, use_egraph: bool = False):
    from ..match import twotrack
    names = {}
    if names_path and Path(names_path).is_file():
        names = twotrack.read_names(Path(names_path).read_text())

    def make(text, case):
        return twotrack.build(text, case.name, names=names,
                              provenance={"case": case.case_id, "status": case.status, "recipe": case.recipe},
                              rewriter=twotrack.egraph_rewriter if use_egraph else None)
    return make


# ------------------------------------------------------------------------------ commands
@command("review-queue", "Review queue of a decompile-run: assumed, near and donor items not yet decided")
def review_queue(args):
    run = Path(args.run)
    items = reviewmod.queue(run, include_decided=args.all)
    state = reviewmod.replay(run)
    result = {"run": run.name, "items": [i.as_dict() for i in items[:args.limit or None]], "total": len(items),
              "by_kind": {k: sum(1 for i in items if i.kind == k) for k in ("assumed", "near", "donor")},
              "transactions": state["transactions"], "log_problems": state["problems"]}
    if getattr(args, "format", "text") == "text":
        print(f"{result['total']} item(s): {result['by_kind']}; {result['transactions']} transaction(s)"
              + (f"; LOG PROBLEMS: {result['log_problems']}" if result["log_problems"] else ""))
        for i in result["items"]:
            print(f"  {i['id']:<28} {i['kind']:<8} {i['name']:<24} size {i['size']:<6} score {i['score']} "
                  f"{i['cause']}" + (f"  [{i['decision']}]" if i["decision"] else ""))
        return 0
    return result


def _queue_args(p):
    p.add_argument("run", help="the --out directory of a decompile-run")
    p.add_argument("--all", action="store_true", help="include decided items")
    p.add_argument("--limit", type=int, default=0)


review_queue.arguments = _queue_args


@command("review-show", "One review item in full: source, diff, residual, receipt, assumptions, provenance, view")
def review_show(args):
    run = Path(args.run)
    differ = differ_for(run, args.toolchain_dir) if args.diff else None
    view = maintainable_for(run, args.names, args.egraph) if args.view else None
    try:
        result = reviewmod.show(run, args.case, differ=differ, maintainable=view)
    except reviewmod.ReviewError as error:
        raise SystemExit(str(error)) from None
    if getattr(args, "format", "text") == "text":
        item = result["item"]
        print(f"{item['id']} {item['name']} ({item['kind']}) size {item['size']} score {item['score']}")
        for key in ("status", "recipe", "proof_verdict", "decision", "residual", "assumptions", "provenance",
                    "transform_classes", "receipt", "behaviour", "history", "note"):
            if result.get(key) not in (None, [], {}):
                print(f"{key}: {json.dumps(result[key], default=str)}")
        for line in result.get("diff") or []:
            print(line)
        if result.get("source"):
            print("---- candidate source ----")
            print(result["source"])
        if result.get("maintainable", {}).get("view"):
            print(f"---- maintainable view ({result['maintainable']['class']}) ----")
            print(result["maintainable"]["view"])
        return 0
    return result


def _show_args(p):
    p.add_argument("run")
    p.add_argument("case", help="case id (image:VRAM:SIZE), donor item id or function name")
    p.add_argument("--diff", action="store_true", help="rebuild the candidate and show the assembly diff")
    p.add_argument("--view", action="store_true", help="add the maintainable view (two-track source)")
    p.add_argument("--names", help="NAMES.tsv for the maintainable view's names")
    p.add_argument("--egraph", action="store_true", help="normalise statement forms in the view (e-graph)")
    p.add_argument("--toolchain-dir")


review_show.arguments = _show_args


@command("review-decide", "Append a review transaction (accept-exact needs --verify to be more than a request)")
def review_decide(args):
    run = Path(args.run)
    payload = {}
    for item in args.set or []:
        key, _, value = item.partition("=")
        payload[key.strip()] = value.strip()
    verify = verifier_for(run, args.toolchain_dir) if args.verify and args.action == "accept-exact" else None
    try:
        record = reviewmod.decide(run, args.case, args.action, payload=payload, reviewer=args.reviewer,
                                  note=args.note, verify=verify)
    except reviewmod.ReviewError as error:
        raise SystemExit(str(error)) from None
    if getattr(args, "format", "text") == "text":
        print(f"#{record['seq']} {record['action']} {record['case']}: {record['status']}"
              + (f" ({record['reason']})" if record.get("reason") else "") + f"  id {record['id'][:16]}")
        return 0
    return record


def _decide_args(p):
    p.add_argument("run")
    p.add_argument("case")
    p.add_argument("action", choices=sorted(reviewmod.ACTIONS))
    p.add_argument("--set", action="append", metavar="KEY=VALUE",
                   help="action payload, e.g. reason=..., stage=..., symbol=... type=..., vram=... size=...")
    p.add_argument("--reviewer")
    p.add_argument("--note")
    p.add_argument("--verify", action="store_true", help="accept-exact: rebuild and ask the strict verifier")
    p.add_argument("--toolchain-dir")


review_decide.arguments = _decide_args


def _audit_args(p):
    p.add_argument("paths", nargs="+", help="C/C++ sources or folders of them")
    p.add_argument("--show", type=int, default=20, help="files listed in text output")


@command("source-audit", "List the devices in sources that match bytes without being plausible original source "
         "(volatile, pinned registers, empty arms, byte-offset casts, addresses held in integers, gotos, "
         "decompiler placeholders); a label for cleanup, never a verdict on exactness")
def source_audit(args):
    from collections import Counter
    from pathlib import Path
    from ..match import walls
    files = []
    for given in args.paths:
        path = Path(given)
        files += sorted(p for p in path.rglob("*") if p.suffix in (".c", ".cpp", ".cc")) if path.is_dir() else [path]
    rows, devices = [], Counter()
    for path in files:
        found = walls.scaffolding(path.read_text(errors="replace"))
        for item in found:
            devices[item["device"]] += 1
        if found:
            rows.append({"file": str(path), "devices": found})
    if args.format != "json":
        print(f"source-audit: {len(files)} file(s), {len(rows)} with scaffolding")
        for name, count in devices.most_common():
            print(f"  {name}: {count} file(s)")
        for row in rows[:args.show]:
            print(f"  {row['file']}: " + ", ".join(f"{d['device']} x{d['count']} (line {d['first_line']})"
                                                   for d in row["devices"]))
    return {"files": len(files), "with_scaffolding": len(rows), "by_device": dict(devices), "rows": rows}


source_audit.arguments = _audit_args


def _credit_args(p):
    p.add_argument("manifests", nargs="+", help="matching manifests (ROM_START SIZE SOURCE FLAGS ... rows) or "
                                               "folders searched for matching*.tsv")
    p.add_argument("--project", default=".", help="project root the manifest source paths are relative to")
    p.add_argument("--show", type=int, default=12, help="non-C rows listed in text output")
    p.add_argument("--fail-below", type=float, default=None, metavar="PERCENT",
                   help="exit with status 1 when ordinary C covers less than PERCENT of the credited bytes")


@command("credit-audit", "Classify what matching manifests credit: ordinary C, assembly wrapped in a C file, "
         "C that relies on a register pin / inline assembly / computed goto, or a per-unit rewrite of the "
         "compiler's output; a byte-exact rebuild is not a finished decompilation until this says so")
def credit_audit(args):
    from pathlib import Path
    from ..match import creditaudit
    project = Path(args.project)
    manifests = []
    for given in args.manifests:
        path = Path(given)
        manifests += sorted(path.rglob("matching*.tsv")) if path.is_dir() else [path]
    report = creditaudit.audit(project, manifests)
    rows = report.pop("rows")
    report["non_c"] = [row.as_dict() for row in rows if row.cls != "c"]
    if args.format != "json":
        total = report["total_bytes"] or 1
        print(f"credit-audit: {len(rows)} unit(s), {report['total_bytes']:,} credited bytes in {len(manifests)} manifest(s)")
        for cls in creditaudit.CLASSES:
            if report["units"].get(cls):
                print(f"  {cls:16} {report['units'][cls]:6,} unit(s) {report['bytes'].get(cls, 0):10,} bytes "
                      f"{100.0 * report['bytes'].get(cls, 0) / total:6.2f}%")
        for name in report["manifests_without_rows"]:
            print(f"  no rows read from {name} (expected ROM_START<TAB>SIZE<TAB>SOURCE<TAB>FLAGS with 0x numbers)")
        if report["overlaps"]:
            print(f"  credited more than once: {report['overlap_bytes']:,} bytes in {len(report['overlaps'])} row(s), "
                  f"first {report['overlaps'][0]['source']} over {report['overlaps'][0]['with']}")
        if report["address_named_units"]:
            print(f"  named after an address, not a purpose: {report['address_named_units']:,} unit(s), "
                  f"{report['address_named_bytes']:,} bytes")
        if report["devices"]:
            print("  devices: " + ", ".join(f"{name} x{count}" for name, count in sorted(report["devices"].items())))
        for row in report["non_c"][:args.show]:
            print(f"  {row['class']}: {row['source']} ({row['size']} bytes" +
                  (", " + ", ".join(row["devices"]) if row["devices"] else "") + ")")
    report["ok"] = args.fail_below is None or report["c_percent"] >= args.fail_below
    if not report["ok"]:
        import sys
        print(f"credit-audit: ordinary C covers {report['c_percent']}% of the credited bytes, below "
              f"{args.fail_below}%", file=sys.stderr)
        raise SystemExit(1)
    return report


credit_audit.arguments = _credit_args


def _names_args(p):
    p.add_argument("names", help="names table: ROM_START<TAB>name<TAB>class_or_module<TAB>confidence<TAB>description")
    p.add_argument("manifests", nargs="+", help="matching manifests, or folders searched for matching*.tsv")
    p.add_argument("--project", default=".")
    p.add_argument("--segment", action="append", default=[], metavar="ROM_LO:ROM_HI:DELTA",
                   help="link delta of rows in a ROM range that declare no .text base (repeatable)")
    p.add_argument("--fixed", action="append", default=[], metavar="ADDR_LO:ADDR_HI:DELTA",
                   help="address range that always maps by one delta, whoever refers to it (repeatable)")
    p.add_argument("--manifest-delta", action="append", default=[], metavar="PATH_PART:DELTA",
                   help="link delta of every row of manifests whose path contains PATH_PART (repeatable); a "
                        "row's own --section-base=.text still wins")
    p.add_argument("--merge", action="append", default=[], metavar="FILE",
                   help="fold a proposal file (same columns) into the table first; higher confidence wins")
    p.add_argument("--exclude", action="append", default=[], metavar="PREFIX", help="source path prefix left alone")
    p.add_argument("--only", help="substring of a source path")
    p.add_argument("--check", action="store_true", help="report what would change, write nothing")


@command("apply-names", "Apply a names table keyed by ROM offset to matched units: rename each function, its "
         "file and its manifest row, add its description, and replace address-spelled references through "
         "each referring unit's own link delta; addresses and digests do not change")
def apply_names(args):
    from pathlib import Path
    from ..match import unitnames
    project = Path(args.project)
    manifests = []
    for given in args.manifests:
        path = Path(given)
        manifests += sorted(path.rglob("matching*.tsv")) if path.is_dir() else [path]
    layout = unitnames.Layout([unitnames.Range.parse(text) for text in args.segment],
                              [unitnames.Range.parse(text) for text in args.fixed],
                              [(text.rsplit(":", 1)[0], int(text.rsplit(":", 1)[1], 0)) for text in args.manifest_delta])
    table = unitnames.load(Path(args.names))
    starts = {start for *_rest, start in unitnames._rows(manifests)}
    merged = {path: unitnames.merge(table, Path(path), starts) for path in args.merge}
    unitnames.unique(table)
    if args.merge and not args.check:
        unitnames.save(Path(args.names), table)
    report = unitnames.apply(project, manifests, table, layout, args.check, args.only, tuple(args.exclude))
    report["merged"] = merged
    if args.format != "json":
        for path, count in merged.items():
            print(f"merged {count} names from {path}")
        print(f"{report['names']} names; {report['units_renamed']} units renamed, "
              f"{report['references_rewritten']} references rewritten" + (" (check only)" if args.check else ""))
        for line in report["skipped"][:10]:
            print(f"  skipped {line}")
        return None
    return report


apply_names.arguments = _names_args


def _proto_args(p):
    p.add_argument("paths", nargs="+", help="matched C sources or folders of them (their definitions are the evidence)")
    p.add_argument("--candidates", action="append", default=[], metavar="PATH",
                   help="sources still being worked on (near misses): only their calls are checked (repeatable)")
    p.add_argument("--show", type=int, default=30, help="mismatches listed in text output")
    p.add_argument("--by-callee", action="store_true",
                   help="list callees instead of calls: what each takes and what its callers pass")
    p.add_argument("--names", help="names table keyed by ROM offset (apply-names): lets address-spelled calls "
                                   "in candidates find callees that have since been renamed")
    p.add_argument("--delta", type=lambda s: int(s, 0), help="link delta of the candidates (with --names)")
    p.add_argument("--fixed", action="append", default=[], metavar="ADDR_LO:ADDR_HI:DELTA",
                   help="address range that maps by its own delta (with --names; repeatable)")


@command("prototype-audit", "List calls that pass a different number of arguments than the callee's matched "
         "definition takes: a phantom argument read off a register is silent in GCC 2.x and makes the "
         "caller fail to match for what looks like a scheduling reason")
def prototype_audit(args):
    from pathlib import Path
    from ..match import protoaudit

    def gather(names):
        files = []
        for given in names:
            path = Path(given)
            files += sorted(p for p in path.rglob("*.c")) if path.is_dir() else [path]
        return files
    matched = gather(args.paths)
    aliases = None
    if args.names:
        from ..match import unitnames
        if args.delta is None:
            raise SystemExit("prototype-audit: --names needs --delta (the candidates' link delta)")
        aliases = protoaudit.aliases_from_names(unitnames.load(Path(args.names)), args.delta,
                                                [unitnames.Range.parse(text) for text in args.fixed])
    report = protoaudit.audit(matched, gather(args.candidates) if args.candidates else None, aliases)
    if args.format != "json":
        print(f"prototype-audit: {report['definitions']} definition(s) in {len(matched)} file(s), "
              f"{report['ambiguous_names']} ambiguous name(s) left out, {len(report['mismatches'])} mismatch(es)")
        if args.by_callee:
            for entry in report["by_callee"][:args.show]:
                passed = ", ".join(f"{count} with {n}" for n, count in sorted(entry["passed"].items()))
                print(f"  {entry['callee']} takes {entry['takes']}; called {passed}"
                      + ("" if entry["callers_agree"] else "  (callers disagree)") + f"  [{entry['defined_in']}]")
            return None
        for row in report["mismatches"][:args.show]:
            print(f"  {row['file']}:{row['line']}: {row['spelled']}"
                  + (f" (= {row['callee']})" if row["spelled"] != row["callee"] else "") + f" called with {row['passed']}, "
                  f"takes {row['takes']} ({row['defined_in']})")
        return None
    return report


prototype_audit.arguments = _proto_args


def _volatile_args(p):
    p.add_argument("paths", nargs="+", help="C sources or folders of them")
    p.add_argument("--show", type=int, default=25, help="globals listed in text output")


@command("volatile-audit", "Separate volatile qualifiers that are probably original (a global volatile in every "
         "unit that declares it) from devices (volatile in some units and plain in others, or a per-access "
         "volatile cast)")
def volatile_audit(args):
    from pathlib import Path
    from ..match import volatileaudit
    files = []
    for given in args.paths:
        path = Path(given)
        files += sorted(path.rglob("*.c")) if path.is_dir() else [path]
    report = volatileaudit.audit(files)
    if args.format != "json":
        counts = report["counts"]
        print(f"volatile-audit: {report['files']} file(s); globals declared volatile: {counts['consistent']} consistent, "
              f"{counts['single']} in a single file, {counts['inconsistent']} inconsistent; "
              f"{report['local_uses']} volatile cast/parameter/local use(s) in {len(report['local'])} file(s)")
        for row in report["globals"][:args.show]:
            print(f"  {row['class']:12} {row['global']}: volatile in {row['volatile_files']}, plain in {row['plain_files']}"
                  + (f"  (plain: {row['example_plain']})" if row["example_plain"] else ""))
        return None
    return report


volatile_audit.arguments = _volatile_args


def _pin_args(p):
    p.add_argument("manifests", nargs="+", help="matching manifests, or folders searched for matching*.tsv")
    p.add_argument("--fixed", action="append", default=[], metavar="ADDR_LO:ADDR_HI",
                   help="compare only addresses in this range, mapped the same way for every unit (repeatable)")
    p.add_argument("--show", type=int, default=15)


@command("pin-audit", "Compare the symbol pins of all manifest rows with one another: an address pinned under "
         "several names, a name pinned to several addresses, an address-spelled name pinned elsewhere; each "
         "row verifies alone, so only this sees them")
def pin_audit(args):
    from pathlib import Path
    from ..match import pinaudit
    manifests = []
    for given in args.manifests:
        path = Path(given)
        manifests += sorted(path.rglob("matching*.tsv")) if path.is_dir() else [path]
    fixed = [tuple(int(part, 0) for part in text.split(":")[:2]) for text in args.fixed]
    report = pinaudit.audit(manifests, fixed or None)
    if args.format != "json":
        several, moved, wrong = (report["address_with_several_names"], report["name_with_several_addresses"],
                                 report["address_spelled_name_elsewhere"])
        print(f"pin-audit: {report['pins']} pin(s) in {report['rows']} row(s); {report['addresses']} address(es), "
              f"{report['names']} name(s)")
        print(f"  addresses pinned under several names: {len(several)} "
              f"({sum(1 for item in several if not item['only_address_spelled_differs'])} with two real names)")
        for item in [i for i in several if not i["only_address_spelled_differs"]][:args.show]:
            print(f"    {item['address']}: " + ", ".join(f"{n} x{c}" for n, c in item["names"].items()))
        print(f"  names pinned to several addresses: {len(moved)}")
        for item in moved[:args.show]:
            print(f"    {item['name']}: " + ", ".join(f"{a} x{c}" for a, c in item["addresses"].items()))
        print(f"  address-spelled names pinned to another address: {len(wrong)}")
        for item in wrong[:args.show]:
            print(f"    {item['name']} at {item['address']}  ({item['example']})")
        return None
    return report


pin_audit.arguments = _pin_args


def _finish_args(p):
    p.add_argument("--project", default=".")
    p.add_argument("--manifests", nargs="+", required=True, help="matching manifests or folders of them")
    p.add_argument("--sources", nargs="+", required=True, help="source folders the project owns (not vendored donors)")
    p.add_argument("--fixed", action="append", default=[], metavar="ADDR_LO:ADDR_HI",
                   help="address range mapped the same way for every unit (for the pin comparison; repeatable)")
    p.add_argument("--strict", action="store_true", help="exit with status 1 unless every line is clean")


@command("finish-audit", "One page on whether a byte-exact project is a finished decompilation: what the "
         "manifests credit, names, volatile devices, call signatures and symbol pins that disagree "
         "(credit-audit, volatile-audit, prototype-audit and pin-audit together)")
def finish_audit(args):
    from pathlib import Path
    from ..match import creditaudit, pinaudit, protoaudit, volatileaudit
    project = Path(args.project)

    def gather(names, pattern):
        files = []
        for given in names:
            path = Path(given)
            files += sorted(path.rglob(pattern)) if path.is_dir() else [path]
        return files
    manifests, sources = gather(args.manifests, "matching*.tsv"), gather(args.sources, "*.c")
    credit = creditaudit.audit(project, manifests)
    credit.pop("rows")
    volatile = volatileaudit.audit(sources)
    proto = protoaudit.audit(sources)
    pins = pinaudit.audit(manifests, [tuple(int(part, 0) for part in text.split(":")[:2]) for text in args.fixed] or None)
    total = credit["total_bytes"] or 1
    not_c = total - credit["c_bytes"]
    devices = volatile["counts"]["single"] + volatile["counts"]["inconsistent"]
    two_names = sum(1 for item in pins["address_with_several_names"] if not item["only_address_spelled_differs"])
    lines = [
        ("ordinary C", f"{credit['c_percent']}% of {credit['total_bytes']:,} credited bytes "
                       f"({not_c:,} bytes are assembly, pinned, or behind an output rewrite)", not_c == 0),
        ("credited once", f"{credit['overlap_bytes']:,} bytes credited by more than one row", credit["overlap_bytes"] == 0),
        ("named", f"{credit['address_named_units']:,} unit(s) still named after an address", credit["address_named_units"] == 0),
        ("volatile", f"{devices} global(s) volatile in some units only, {volatile['local_uses']} per-access use(s); "
                     f"{volatile['counts']['consistent']} consistent", devices + volatile["local_uses"] == 0),
        ("signatures", f"{len(proto['mismatches'])} call(s) to {len(proto['by_callee'])} callee(s) pass another argument "
                       "count than the definition takes", not proto["mismatches"]),
        ("one name per address", f"{two_names} shared address(es) under two real names, "
                                 f"{len(pins['name_with_several_addresses'])} name(s) at several addresses",
         two_names + len(pins["name_with_several_addresses"]) == 0),
    ]
    clean = all(ok for _label, _text, ok in lines)
    if args.format != "json":
        print(f"finish-audit: {len(manifests)} manifest(s), {len(sources)} source file(s)")
        for label, text, ok in lines:
            print(f"  {'ok  ' if ok else 'OPEN'} {label}: {text}")
    if args.strict and not clean:
        raise SystemExit(1)
    if args.format != "json":
        return None
    return {"clean": clean, "lines": [{"check": label, "result": text, "ok": ok} for label, text, ok in lines],
            "credit": {k: v for k, v in credit.items() if k not in ("by_manifest", "overlaps")},
            "volatile": volatile["counts"], "signature_mismatches": len(proto["mismatches"]),
            "pins": {"two_real_names": two_names, "names_at_several_addresses": len(pins["name_with_several_addresses"])}}


finish_audit.arguments = _finish_args
