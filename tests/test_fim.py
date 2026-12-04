"""Automated tests for FIM-Guard. Run with:  python -m pytest -v

Test-case IDs (TC1..TC5) map to the five required categories in the report.
"""

import csv
import hashlib
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "samples"))
import make_samples  # noqa: E402

from fim import baseline as bl  # noqa: E402
from fim.cli import main  # noqa: E402
from fim.compare import diff_states  # noqa: E402
from fim.hashing import sha256_file, shannon_entropy  # noqa: E402
from fim.indicators import analyze_file  # noqa: E402


def run(tmp_path, *args):
    """Run the CLI with the log kept inside tmp_path; returns the exit code."""
    return main(["--log", str(tmp_path / "fim.log"), *map(str, args)])


def report_of(tmp_path, name="reports"):
    with open(tmp_path / name / "fim_report.json", encoding="utf-8") as handle:
        return json.load(handle)


@pytest.fixture
def clean_tree(tmp_path):
    root = tmp_path / "tree"
    make_samples.build_clean_tree(str(root))
    return root


# ---------------------------------------------------------------- TC1: normal
def test_tc1_baseline_then_unchanged_check_is_clean(tmp_path, clean_tree):
    base = tmp_path / "base.json"
    assert run(tmp_path, "init", clean_tree, "-b", base) == 0
    assert run(tmp_path, "check", clean_tree, "-b", base, "-o", tmp_path / "reports") == 0
    rep = report_of(tmp_path)
    assert rep["total_findings"] == 0
    assert rep["files_scanned"] == 7


def test_tc1b_detects_added_modified_deleted(tmp_path, clean_tree):
    base = tmp_path / "base.json"
    run(tmp_path, "init", clean_tree, "-b", base)
    (clean_tree / "README.txt").write_bytes(b"tampered\n")        # modify
    (clean_tree / "src" / "config.json").unlink()                  # delete
    (clean_tree / "new_file.txt").write_bytes(b"hello")            # add
    assert run(tmp_path, "check", clean_tree, "-b", base, "-o", tmp_path / "reports") == 1
    kinds = {(f["change"], f["path"]) for f in report_of(tmp_path)["findings"]}
    assert kinds == {("MODIFIED", "README.txt"), ("DELETED", "src/config.json"), ("ADDED", "new_file.txt")}


# --------------------------------------------------------- TC2: invalid input
def test_tc2_missing_directory_rejected(tmp_path):
    with pytest.raises(SystemExit) as exc:
        run(tmp_path, "init", tmp_path / "does_not_exist")
    assert exc.value.code == 2


def test_tc2b_missing_and_corrupt_baseline_rejected(tmp_path, clean_tree):
    assert run(tmp_path, "check", clean_tree, "-b", tmp_path / "nope.json") == 2
    bad = tmp_path / "bad.json"
    bad.write_text("{ this is not json", encoding="utf-8")
    assert run(tmp_path, "check", clean_tree, "-b", bad) == 2
    wrong = tmp_path / "wrong.json"
    wrong.write_text('{"hello": "world"}', encoding="utf-8")
    assert run(tmp_path, "check", clean_tree, "-b", wrong) == 2


def test_tc2c_bad_report_format_rejected(tmp_path, clean_tree):
    with pytest.raises(SystemExit) as exc:
        run(tmp_path, "check", clean_tree, "-f", "pdf")
    assert exc.value.code == 2


# ------------------------------------------------- TC3: security-relevant case
def test_tc3_dropper_with_double_extension_is_high_risk(tmp_path, clean_tree):
    base = tmp_path / "base.json"
    run(tmp_path, "init", clean_tree, "-b", base)
    (clean_tree / "invoice.pdf.exe").write_bytes(b"MZ" + b"\x00" * 64 + b"SIMULATED\n")
    assert run(tmp_path, "check", clean_tree, "-b", base, "-o", tmp_path / "reports") == 1
    top = report_of(tmp_path)["findings"][0]
    assert top["path"] == "invoice.pdf.exe" and top["risk"] == "HIGH"
    assert "DOUBLE_EXTENSION" in {i["rule"] for i in top["indicators"]}


def test_tc3b_tampered_baseline_is_detected(tmp_path, clean_tree):
    """Attacker edits the baseline to hide a change -> digest check must fail."""
    base = tmp_path / "base.json"
    run(tmp_path, "init", clean_tree, "-b", base)
    data = json.loads(base.read_text())
    data["files"]["README.txt"]["sha256"] = "0" * 64
    base.write_text(json.dumps(data))
    assert run(tmp_path, "check", clean_tree, "-b", base, "-o", tmp_path / "reports") == 2


def test_tc3c_hmac_key_protects_baseline(tmp_path, clean_tree, monkeypatch):
    base = tmp_path / "base.json"
    monkeypatch.setenv("FIM_HMAC_KEY", "lab-secret")
    run(tmp_path, "init", clean_tree, "-b", base)
    assert run(tmp_path, "check", clean_tree, "-b", base, "-o", tmp_path / "reports") == 0
    monkeypatch.setenv("FIM_HMAC_KEY", "wrong-key")
    assert run(tmp_path, "check", clean_tree, "-b", base, "-o", tmp_path / "reports") == 2


def test_tc3d_permission_change_detected(tmp_path, clean_tree):
    if os.name != "posix":
        pytest.skip("POSIX permissions only")
    base = tmp_path / "base.json"
    run(tmp_path, "init", clean_tree, "-b", base)
    os.chmod(clean_tree / "src" / "app.py", 0o777)
    assert run(tmp_path, "check", clean_tree, "-b", base, "-o", tmp_path / "reports") == 1
    assert report_of(tmp_path)["findings"][0]["change"] == "PERMISSIONS"


# ------------------------------------------------------------- TC4: edge cases
def test_tc4_empty_file_and_unicode_and_spaces(tmp_path):
    root = tmp_path / "edge"
    root.mkdir()
    (root / "empty.txt").write_bytes(b"")
    (root / "résumé café.txt").write_bytes(b"unicode name")
    (root / "name with spaces.txt").write_bytes(b"spaces")
    files, errors = bl.scan_directory(str(root))
    assert errors == []
    assert files["empty.txt"]["sha256"] == hashlib.sha256(b"").hexdigest()
    assert set(files) == {"empty.txt", "résumé café.txt", "name with spaces.txt"}


def test_tc4b_large_file_hash_matches_reference(tmp_path):
    big = tmp_path / "big.bin"
    payload = os.urandom(1024) * 5000          # ~5 MB, spans several read chunks
    big.write_bytes(payload)
    assert sha256_file(str(big)) == hashlib.sha256(payload).hexdigest()


def test_tc4c_symlinks_not_followed_and_excludes_honoured(tmp_path):
    if os.name != "posix":
        pytest.skip("symlinks need POSIX")
    outside = tmp_path / "outside.txt"
    outside.write_text("secret outside the scan root")
    root = tmp_path / "root"
    root.mkdir()
    (root / "keep.txt").write_text("keep")
    (root / "skip.log").write_text("skip me")
    os.symlink(outside, root / "link.txt")
    files, _ = bl.scan_directory(str(root), exclude=["*.log"])
    assert set(files) == {"keep.txt"}


def test_tc4d_entropy_values():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"aaaa") == 0.0
    assert shannon_entropy(bytes(range(256)) * 4) == pytest.approx(8.0)


# -------------------------------------------- TC5: failure handling / limitation
def test_tc5_unreadable_file_recorded_not_fatal(tmp_path):
    if os.name != "posix" or os.geteuid() == 0:
        pytest.skip("needs a non-root POSIX user to make a file unreadable")
    root = tmp_path / "perm"
    root.mkdir()
    (root / "ok.txt").write_text("fine")
    locked = root / "locked.txt"
    locked.write_text("nope")
    os.chmod(locked, 0o000)
    try:
        files, errors = bl.scan_directory(str(root))
    finally:
        os.chmod(locked, 0o600)
    assert "ok.txt" in files and "locked.txt" not in files
    assert errors and errors[0]["path"] == "locked.txt"


def test_tc5b_known_limitation_xor_obfuscated_pe_is_missed(tmp_path):
    """Documented false negative: a 1-byte-XOR'd PE has no magic bytes and low entropy."""
    sample = tmp_path / "notes_backup.dat"
    sample.write_bytes(bytes(b ^ 0x5A for b in (b"MZ" + make_samples.PAD)))
    assert analyze_file(str(sample), "notes_backup.dat") == []


def test_tc5c_detection_metrics_on_labeled_set(tmp_path):
    labels = make_samples.build_labeled_set(str(tmp_path / "labeled"))
    code = run(tmp_path, "scan", tmp_path / "labeled", "-o", tmp_path / "reports")
    assert code == 1
    flagged = {f["path"] for f in report_of(tmp_path)["findings"]}
    tp = sum(1 for p, mal in labels.items() if mal and p in flagged)
    fp = sum(1 for p, mal in labels.items() if not mal and p in flagged)
    fn = sum(1 for p, mal in labels.items() if mal and p not in flagged)
    tn = sum(1 for p, mal in labels.items() if not mal and p not in flagged)
    precision, recall = tp / (tp + fp), tp / (tp + fn)
    print(f"\nMETRICS TP={tp} FP={fp} FN={fn} TN={tn} "
          f"precision={precision:.3f} recall={recall:.3f} accuracy={(tp + tn) / len(labels):.3f}")
    assert (tp, fp, fn, tn) == (10, 2, 2, 23)


# ---------------------------------------------------------------- unit tests
def test_diff_states_pure_function():
    old = {"a": {"sha256": "1", "mode": 0o644}, "b": {"sha256": "2", "mode": 0o644},
           "c": {"sha256": "3", "mode": 0o644}, "d": {"sha256": "4", "mode": 0o644}}
    new = {"a": {"sha256": "1", "mode": 0o644}, "b": {"sha256": "X", "mode": 0o644},
           "d": {"sha256": "4", "mode": 0o755}, "e": {"sha256": "5", "mode": 0o644}}
    assert diff_states(old, new) == (["e"], ["b"], ["c"], ["d"])


def test_csv_formula_injection_neutralised(tmp_path):
    out = tmp_path / "out"
    from fim.report import write_reports
    report = {"findings": [{"change": "ADDED", "path": "=cmd|calc", "risk": "LOW", "score": 1,
                            "indicators": [], "old_sha256": "", "new_sha256": ""}]}
    write_reports(report, str(out), ["csv"])
    with open(out / "fim_report.csv", newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    assert rows[1][1].startswith("'=")


def test_html_report_escapes_hostile_filenames(tmp_path):
    from fim.report import write_reports
    report = {"generated": "now", "root": "/r", "files_scanned": 1, "total_findings": 1,
              "summary": {"HIGH": 0, "MEDIUM": 0, "LOW": 1}, "scan_errors": [],
              "findings": [{"change": "ADDED", "path": "<script>alert(1)</script>.txt", "risk": "LOW",
                            "score": 1, "indicators": [], "old_sha256": "", "new_sha256": ""}]}
    write_reports(report, str(tmp_path), ["html"])
    page = (tmp_path / "fim_report.html").read_text(encoding="utf-8")
    assert "<script>alert(1)" not in page and "&lt;script&gt;" in page


# ---------------------------------------------------------------- watch mode
def test_tc6_watch_alerts_once_per_new_change_and_reports_resolution(tmp_path, clean_tree):
    """Watch mode: alert when a dropper appears, do not repeat the alert, note when it is removed."""
    import logging
    from fim.cli import build_parser, cmd_watch

    base = tmp_path / "base.json"
    run(tmp_path, "init", clean_tree, "-b", base)
    dropper = clean_tree / "docs" / "invoice.pdf.exe"

    def fake_sleep(_seconds, _state={"n": 0}):
        # Simulated attacker activity between cycles instead of real waiting.
        _state["n"] += 1
        if _state["n"] == 1:
            dropper.write_bytes(b"MZ\0\0SIMULATED BENIGN SAMPLE\n")
        elif _state["n"] == 3:
            dropper.unlink()

    args = build_parser().parse_args(["watch", str(clean_tree), "-b", str(base), "-i", "0.1",
                                      "--cycles", "4", "-o", str(tmp_path / "reports")])
    # Capture the "fim" logger directly (main() resets the root logging handlers).
    lines = []
    handler = logging.Handler()
    handler.emit = lambda record: lines.append(record.getMessage())
    logger = logging.getLogger("fim")
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    try:
        code = cmd_watch(args, sleep=fake_sleep)
    finally:
        logger.removeHandler(handler)
    text = "\n".join(lines)
    assert code == 1
    assert text.count("ALERT ADDED") == 1            # cycles 2 and 3 see it; alerted only once
    assert "DOUBLE_EXTENSION" in text
    assert "RESOLVED ADDED" in text and "docs/invoice.pdf.exe" in text
    assert "cycle 4:" in text


def test_tc6b_watch_rejects_bad_interval_and_cycles(tmp_path, clean_tree):
    for bad in (["-i", "0"], ["-i", "abc"], ["--cycles", "0"]):
        with pytest.raises(SystemExit) as exc:
            run(tmp_path, "watch", clean_tree, *bad)
        assert exc.value.code == 2


def test_tc6c_watch_refuses_tampered_baseline(tmp_path, clean_tree):
    base = tmp_path / "base.json"
    run(tmp_path, "init", clean_tree, "-b", base)
    data = json.loads(base.read_text())
    data["files"]["README.txt"]["sha256"] = "0" * 64
    base.write_text(json.dumps(data))
    assert run(tmp_path, "watch", clean_tree, "-b", base, "--cycles", "1") == 2
