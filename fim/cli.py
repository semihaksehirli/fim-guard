"""Command-line interface for FIM-Guard.

Exit codes: 0 = clean, 1 = changes or indicators found, 2 = usage/runtime error.
"""

import argparse
import logging
import os
import sys
import time

from . import __version__
from .baseline import BaselineError, create_baseline, load_baseline, save_baseline, scan_directory
from .compare import Finding, check
from .indicators import analyze_file
from .report import FORMATS, build_report, write_reports

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
log = logging.getLogger("fim")


def _existing_dir(value: str) -> str:
    if not os.path.isdir(value):
        raise argparse.ArgumentTypeError(f"not a directory: {value}")
    return value


def _formats(value: str):
    chosen = [v.strip().lower() for v in value.split(",") if v.strip()]
    bad = [v for v in chosen if v not in FORMATS]
    if bad or not chosen:
        raise argparse.ArgumentTypeError(f"formats must be from {','.join(FORMATS)}; got {value!r}")
    return chosen


def _positive_float(value: str) -> float:
    try:
        number = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}") from None
    if not 0.1 <= number <= 86400:
        raise argparse.ArgumentTypeError("interval must be between 0.1 and 86400 seconds")
    return number


def _positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number: {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError("cycles must be at least 1")
    return number


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="fim", description="File integrity monitoring and malware-indicator detection.")
    p.add_argument("--version", action="version", version=f"FIM-Guard {__version__}")
    p.add_argument("--log", default="fim.log", help="alert log file (default: fim.log)")
    sub = p.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="create a trusted baseline of a directory")
    init.add_argument("directory", type=_existing_dir)
    init.add_argument("-b", "--baseline", default="baseline.json")
    init.add_argument("-x", "--exclude", action="append", default=[], metavar="GLOB",
                      help="glob to skip (repeatable), e.g. '*.log'")

    chk = sub.add_parser("check", help="compare a directory with its baseline")
    chk.add_argument("directory", type=_existing_dir)
    chk.add_argument("-b", "--baseline", default="baseline.json")
    chk.add_argument("-o", "--outdir", default="reports")
    chk.add_argument("-f", "--formats", type=_formats, default=["json"], help="json,csv,html")
    chk.add_argument("--scan-all", action="store_true", help="run indicators on unchanged files too")

    watch = sub.add_parser("watch", help="re-check a directory on a timer and alert on new changes")
    watch.add_argument("directory", type=_existing_dir)
    watch.add_argument("-b", "--baseline", default="baseline.json")
    watch.add_argument("-i", "--interval", type=_positive_float, default=5.0,
                       help="seconds between checks (default 5)")
    watch.add_argument("--cycles", type=_positive_int, default=None,
                       help="stop after N checks (default: run until Ctrl+C)")
    watch.add_argument("-o", "--outdir", default="reports")
    watch.add_argument("-f", "--formats", type=_formats, default=["json"])

    scan = sub.add_parser("scan", help="indicator scan only (no baseline needed)")
    scan.add_argument("directory", type=_existing_dir)
    scan.add_argument("-o", "--outdir", default="reports")
    scan.add_argument("-f", "--formats", type=_formats, default=["json"])
    return p


def _setup_logging(path: str) -> None:
    handlers = [logging.StreamHandler(sys.stderr)]
    try:
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        handlers.append(logging.FileHandler(path, encoding="utf-8"))
    except OSError as exc:
        print(f"warning: cannot open log file {path}: {exc}", file=sys.stderr)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s", handlers=handlers, force=True)


def _log_findings(findings) -> None:
    for f in findings:
        level = logging.WARNING if f.risk in ("HIGH", "MEDIUM") else logging.INFO
        rules = ",".join(i.rule for i in f.indicators) or "-"
        log.log(level, "ALERT %-11s %-6s %s [%s]", f.change, f.risk, f.path, rules)


def cmd_init(args) -> int:
    baseline = create_baseline(args.directory, args.exclude)
    save_baseline(baseline, args.baseline)
    log.info("baseline created: %d files from %s -> %s", len(baseline["files"]), baseline["root"], args.baseline)
    for err in baseline["scan_errors"]:
        log.warning("could not read %s (%s)", err["path"], err["error"])
    return EXIT_OK


def cmd_check(args) -> int:
    baseline = load_baseline(args.baseline)
    findings, errors, current = check(args.directory, baseline, args.scan_all)
    report = build_report(args.directory, findings, errors, len(current))
    paths = write_reports(report, args.outdir, args.formats)
    _log_findings(findings)
    for err in errors:
        log.warning("could not read %s (%s)", err["path"], err["error"])
    s = report["summary"]
    log.info("check done: %d files, %d findings (H=%d M=%d L=%d); reports: %s",
             len(current), len(findings), s["HIGH"], s["MEDIUM"], s["LOW"], ", ".join(paths))
    return EXIT_FINDINGS if findings else EXIT_OK


def _event_key(finding) -> tuple:
    """Identity of a finding across watch cycles (same change, file and content)."""
    return (finding.change, finding.path, finding.new_sha256)


def cmd_watch(args, sleep=time.sleep) -> int:
    """Poll the directory and alert only on findings not seen in earlier cycles.

    The baseline is loaded (and its digest verified) once, so an attacker who
    edits the baseline while the watcher runs cannot hide changes from it.
    """
    baseline = load_baseline(args.baseline)
    seen = set()
    any_findings = False
    cycle = 0
    log.info("watching %s every %.1fs (Ctrl+C to stop)", args.directory, args.interval)
    try:
        while args.cycles is None or cycle < args.cycles:
            cycle += 1
            findings, errors, current = check(args.directory, baseline)
            new = [f for f in findings if _event_key(f) not in seen]
            current_keys = {_event_key(f) for f in findings}
            resolved = seen - current_keys
            seen = current_keys
            if new:
                any_findings = True
                _log_findings(new)
                report = build_report(args.directory, findings, errors, len(current))
                write_reports(report, args.outdir, args.formats)
            for change, path, _ in sorted(resolved):
                log.info("RESOLVED %-11s %s (back to baseline state)", change, path)
            log.info("cycle %d: %d files, %d current findings, %d new", cycle, len(current), len(findings), len(new))
            if args.cycles is None or cycle < args.cycles:
                sleep(args.interval)
    except KeyboardInterrupt:
        log.info("watch stopped by user after %d cycle(s)", cycle)
    return EXIT_FINDINGS if any_findings else EXIT_OK


def cmd_scan(args) -> int:
    files, errors = scan_directory(args.directory)
    findings = []
    for rel in files:
        inds = analyze_file(os.path.join(args.directory, rel), rel)
        if inds:
            findings.append(Finding("SUSPICIOUS", rel, "", files[rel]["sha256"], inds))
    findings.sort(key=lambda f: (-f.score, f.path))
    report = build_report(args.directory, findings, errors, len(files))
    paths = write_reports(report, args.outdir, args.formats)
    _log_findings(findings)
    log.info("scan done: %d files, %d flagged; reports: %s", len(files), len(findings), ", ".join(paths))
    return EXIT_FINDINGS if findings else EXIT_OK


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    _setup_logging(args.log)
    try:
        return {"init": cmd_init, "check": cmd_check, "watch": cmd_watch, "scan": cmd_scan}[args.command](args)
    except BaselineError as exc:
        log.error("baseline problem: %s", exc)
        return EXIT_ERROR
    except OSError as exc:
        log.error("file system error: %s", exc)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
