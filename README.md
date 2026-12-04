# FIM-Guard: File Integrity Monitoring and Malware-Indicator Detection

CS 4066/5066 Programming Project (Fall 2026), Project 6.
Team: Semih Aksehirli and Mohammed Nakib Bin Mostofa.

FIM-Guard builds a trusted SHA-256 baseline of a directory, later detects added,
modified, deleted and permission-changed files, and flags files that carry common
malware *indicators* (double extensions, disguised executables, high entropy, ...).
It is read-only: it never executes, moves or deletes the files it inspects.

## Requirements

- Python 3.9 or newer (tested on 3.13). **No third-party runtime dependencies.**
- `pytest` only if you want to run the tests (`pip install -r requirements.txt`).
- Works on Linux/macOS; also runs on Windows (the POSIX permission checks are skipped there).

## Installation

```bash
unzip fim_guard_project.zip && cd fim_project
python3 -m venv .venv && source .venv/bin/activate     # optional
pip install -r requirements.txt                          # only needed for the tests
```

## Quick start (safe demo, about one minute)

```bash
python samples/make_samples.py demo            # creates demo/clean and demo/labeled (benign files only)

# 1. Create the trusted baseline
python -m fim init demo/clean -b demo/baseline.json

# 2. Check with no changes -> exit code 0
python -m fim check demo/clean -b demo/baseline.json -o demo/reports

# 3. Simulate an intrusion with harmless files, then check again -> exit code 1
echo tampered > demo/clean/README.txt
rm demo/clean/src/config.json
printf 'MZ\0\0SIMULATED BENIGN SAMPLE\n' > demo/clean/docs/invoice.pdf.exe
python -m fim check demo/clean -b demo/baseline.json -o demo/reports -f json,csv,html

# 4. Watch mode: re-check every 2 seconds; in a second terminal, drop or edit a file
python -m fim watch demo/clean -b demo/baseline.json -i 2       # Ctrl+C to stop

# 5. Indicator scan only (no baseline needed) on the labeled sample set
python -m fim scan demo/labeled -o demo/scan_reports -f html
```

Open `demo/reports/fim_report.html` in a browser to see the report.

## Commands

| Command | Purpose |
|---|---|
| `python -m fim init DIR [-b baseline.json] [-x GLOB ...]` | Hash every regular file under DIR and save the baseline. |
| `python -m fim check DIR [-b baseline.json] [-o outdir] [-f json,csv,html] [--scan-all]` | Compare DIR with the baseline and run indicator rules on new/changed files (`--scan-all` also checks unchanged files). |
| `python -m fim watch DIR [-b baseline.json] [-i SECONDS] [--cycles N] [-o outdir] [-f ...]` | Re-check DIR on a timer; alert only on *new* changes and log when a change is undone. Runs until Ctrl+C unless `--cycles` is given. |
| `python -m fim scan DIR [-o outdir] [-f ...]` | Indicator rules only, no baseline. |
| `--log FILE` (before the command) | Alert log location (default `fim.log`). |

Exit codes: `0` clean, `1` changes or indicators found, `2` usage or runtime error.

### Protecting the baseline

A baseline carries a digest of its file table. Set an HMAC key to make it
tamper-evident even against an attacker who can edit the file:

```bash
export FIM_HMAC_KEY='choose-a-long-secret'
python -m fim init ...      # create and check with the same key
```

Store the baseline (and key) somewhere the monitored system cannot write.

## Running the tests

```bash
python -m pytest -v        # or simply: pytest -v
```

22 tests cover the five required categories (normal, invalid input, security
scenario, edge case, failure/limitation) plus watch mode. The unreadable-file test needs a
non-root user and is skipped when run as root.

## Project layout

```
fim/            hashing.py  baseline.py  indicators.py  compare.py  report.py  cli.py
samples/        make_samples.py   (generates benign sample data and labels)
tests/          test_fim.py
docs/           report source/PDF, AI_USAGE_LOG.md, TEAM_CONTRIBUTION_LOG.md, evidence/
requirements.txt  pytest.ini  conftest.py
```

## Ethics and safety

Everything runs locally on files you own. The "simulated malicious" samples only
imitate surface traits (names, header bytes, entropy); none is executable or harmful.
Do not point this tool at systems you are not authorized to examine.

## Known limitations

- Polling, not real-time: `watch` re-checks on a timer, so a file changed and
  restored between two cycles is missed. Event-based monitoring is future work.
- Heuristics can be evaded (e.g. XOR-obfuscated payloads) and can false-alarm
  (e.g. legitimately compressed `.dat` files). See the report, Sections 6 and 7.
- Detects *that* a file changed, not *why*; no signature matching (YARA/antivirus).
