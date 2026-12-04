---
title: "FIM-Guard: A File Integrity Monitor with Malware-Indicator Detection"
subtitle: "CS 4066/5066 Programming Project, Fall 2026 (Project 6)"
author: "Semih Aksehirli and Mohammed Nakib Bin Mostofa"
date: "December 3, 2026"
---

# Executive Summary

Attackers who gain access to a system usually change files: they replace binaries, plant droppers, or edit configuration. File integrity monitoring (FIM) detects such changes by comparing files with a trusted record of what they looked like before. This project delivers **FIM-Guard**, a command-line FIM tool written in Python using only the standard library.

FIM-Guard (1) builds a SHA-256 baseline of a directory, (2) detects added, modified, deleted and permission-changed files, (3) applies nine heuristic malware-indicator rules (double extensions, executables disguised by their extension, high entropy, and others), (4) exports results as JSON, CSV or HTML, (5) protects its own baseline with a digest or an HMAC key, and (6) can run continuously in a watch mode that alerts once per new change and notes when a change is undone.

We validated it with 22 automated tests covering normal use, invalid input, security scenarios, edge cases and known limitations. On a labeled set of 37 benign simulated files, the indicator rules reached **precision 0.83 and recall 0.83**; the set deliberately includes four hard cases that produce two false positives and two false negatives, which we analyze in Section 7. All experiments ran on local files we created; nothing malicious was written or executed.

# Introduction and Problem Statement

**Problem.** After a compromise, the first question an analyst asks is "what changed?" Without a trusted record, answering it is slow and unreliable. Compliance standards also require this capability; for example, PCI DSS 4.0 requires a change-detection mechanism for critical files [4], and NIST SP 800-53 includes software and information integrity controls (SI-7) [2].

**Motivation.** Existing tools such as Tripwire and AIDE are powerful but are black boxes for a student. Building a small tool shows how the underlying ideas work: cryptographic hashing, baselines, and the trust problem of protecting the baseline itself.

**Objectives.**

1. Create and verify a trusted baseline of file hashes.
2. Detect additions, modifications, deletions and permission changes.
3. Flag files showing malware-like characteristics, with a reason for each flag.
4. Report findings in analyst-friendly formats and log alerts.
5. Evaluate effectiveness with tests and quantitative metrics, and state the limitations.

**Scope.** FIM-Guard is a polling checker for a directory tree: it runs once (`check`) or repeatedly on a timer (`watch`). It is not antivirus: it has no signature database and does not execute files. It runs only on files the user owns.

# Related Work and Research

*FIM tools.* Tripwire introduced the baseline-and-compare design for file system integrity checking [1]. Modern open-source tools such as AIDE follow the same model. Our baseline digest and optional HMAC address a weakness Tripwire's design also had to handle: an intruder who can edit the database can hide changes.

*Hash choice.* SHA-256 is specified in FIPS 180-4 [8]. SHA-1 is no longer suitable for integrity because a practical collision was demonstrated [9], so we do not use it. Keyed integrity uses HMAC [10].

*Masquerading techniques.* MITRE ATT&CK documents double file extensions (T1036.007) and right-to-left override characters in file names (T1036.002) as ways to make an executable look harmless [6]. Our rules `DOUBLE_EXTENSION` and `BIDI_FILENAME` target these directly.

*Content checks.* File signatures ("magic bytes") identify the real type of a file regardless of its name [12]. Packed or encrypted malware often has near-random byte distribution, so Shannon entropy is a known indicator [5]; ATT&CK lists obfuscation and packing under T1027 [7]. Entropy is also high for legitimately compressed data, which is why our rule excludes known compressed formats.

*Output safety.* Spreadsheet formula injection (CWE-1236) and cross-site scripting (CWE-79) [11] matter here because file names are attacker-controlled and end up in CSV and HTML reports.

# System Architecture and Design

![FIM-Guard architecture. The CLI drives a scanner, a comparator and a reporter; indicator rules run on new and changed files. The dashed loop is watch mode.](evidence/architecture.png){width=95%}

**Workflow.** `init` scans a directory, stores each file's SHA-256, size, mode and modification time in a JSON baseline, and adds a digest over the file table. `check` loads and verifies the baseline, rescans the directory, computes the difference, runs the indicator rules on added and modified files, then writes reports and alerts. `watch` repeats `check` on a timer and alerts only on new findings. `scan` runs only the indicator rules.

**Threat model.** The assets are the monitored files and the baseline. The assumed adversary can modify or add files in the monitored tree after the baseline was made and may try to hide this.

| Threat | Example | Mitigation in FIM-Guard |
|:----------------------|:-------------------------|:-----------------------------|
| Tampered file | Replaced binary or edited config | SHA-256 comparison with baseline |
| Planted dropper | `invoice.pdf.exe` in a docs folder | Added-file detection plus indicator rules |
| Baseline edited to hide changes | Attacker rewrites a hash | Digest check; HMAC with secret key (`FIM_HMAC_KEY`) |
| Hostile file names | `<script>` or `=cmd` in a name | HTML escaping; CSV formula neutralization |
| Symlink tricks | Link pointing outside the tree | Symlinks never followed |
| Resource exhaustion | Multi-GB file | Streaming 1 MiB reads; content checks read only 64 KiB |
| Baseline swapped during monitoring | Attacker edits the baseline while `watch` runs | Baseline verified once and kept in memory |

Table: Threat model.

*Out of scope:* an attacker who already controls the monitoring host, the key, or the baseline storage; kernel-level rootkits that hide files from the operating system.

# Implementation Details

The tool is about 680 lines of Python in six modules (Figure 1), using only `hashlib`, `hmac`, `os`, `json`, `csv`, `html`, `argparse` and `logging`. Stdlib-only was a deliberate decision: no dependency to install, nothing to audit beyond our own code.

**Feature 1: baseline creation and verification.** Files are hashed in 1 MiB chunks. The baseline's digest is `SHA-256` over a canonical JSON encoding of the file table, or HMAC-SHA-256 if `FIM_HMAC_KEY` is set. Loading rejects missing files, invalid JSON, wrong schema and digest mismatches with exit code 2.

**Feature 2: change detection.** A pure function compares two tables, which makes it easy to test:

```python
def diff_states(old_files, new_files):
    old_keys, new_keys = set(old_files), set(new_files)
    added = sorted(new_keys - old_keys)
    deleted = sorted(old_keys - new_keys)
    modified, perms = [], []
    for path in sorted(old_keys & new_keys):
        old, new = old_files[path], new_files[path]
        if old["sha256"] != new["sha256"]:
            modified.append(path)
        elif old.get("mode") != new.get("mode"):
            perms.append(path)
    return added, modified, deleted, perms
```

**Feature 3: malware-indicator rules.** Each rule returns a severity (LOW=1, MEDIUM=3, HIGH=5) and a human-readable reason; scores add up to a risk level.

| Rule | Severity | Idea |
|:--------------------|:-------|:------------------------------------------------|
| `DOUBLE_EXTENSION` | HIGH | Document-type extension followed by an executable one (`a.pdf.exe`) |
| `EXECUTABLE_DISGUISED` | HIGH | Header says PE/ELF/script but extension is not executable |
| `BIDI_FILENAME` | HIGH | Unicode direction-override characters in the name |
| `TRAILING_SPACE_DOT` | MEDIUM | Name ends with space or dot |
| `HIDDEN_EXECUTABLE` | MEDIUM | Dotfile with an executable extension |
| `HIGH_ENTROPY` | MEDIUM | At least 7.5 bits/byte in the first 64 KiB of a non-compressed type |
| `WORLD_WRITABLE_EXEC` | MEDIUM | Executable that any user can modify (POSIX) |
| `SUSPICIOUS_NAME` | LOW | Name contains words such as "keylog" or "payload" |
| `TYPE_MISMATCH` | LOW | Known document or archive header with an unexpected extension |

Table: Malware-indicator rules.

**Feature 4: reporting and alerting.** JSON, CSV and HTML reports are generated; alerts are also written to `fim.log`. File names are HTML-escaped, and CSV cells beginning with `=`, `+`, `-` or `@` are prefixed with an apostrophe.

**Feature 5: watch mode.** `watch` loads and verifies the baseline once, then re-runs the comparison every *N* seconds. Each finding is identified by (change type, path, new hash); only findings not seen in the previous cycle raise an alert, so an analyst is not flooded with the same alert every few seconds, and a finding that disappears (for example, a dropped file that is deleted again) is logged as `RESOLVED`. Because the baseline is held in memory after verification, editing the baseline file while the watcher runs does not hide changes from it. `--cycles` stops after a fixed number of checks, which makes the feature testable without real waiting.

**Input validation and errors.** Directories must exist; report formats are validated; the watch interval must be 0.1 to 86,400 seconds and the cycle count at least 1; unreadable files are recorded as scan errors instead of crashing the run; exit codes are 0 (clean), 1 (findings), 2 (error).

**Design decisions.** (a) Modification time alone is ignored because it changes on harmless edits and can be forged; content hash decides. (b) A modified or deleted tracked file is at least MEDIUM risk even without indicators, since a change to a trusted file is itself notable. (c) Heuristics explain themselves: every flag says why, so an analyst can overrule it.

# Security Analysis

**What the tool does well.** Any content change to a monitored file is detected with overwhelming probability (SHA-256 collision resistance). A tampered baseline is rejected (Test TC3b), and with an HMAC key an attacker who edits the baseline and recomputes a plain digest is still caught (TC3c).

**Limitations and risks.**

1. *Trust anchor.* Without `FIM_HMAC_KEY`, an attacker with write access to both the baseline and the tool can recompute the plain digest. The baseline and key must live on read-only or separate storage.
2. *Polling gap.* Even in watch mode, a file can be changed and restored between two cycles and never be seen. A shorter interval narrows the gap but costs more disk reads; event-based monitoring (inotify, ReadDirectoryChangesW) would close it and is future work.
3. *Heuristic evasion.* A payload XOR-encoded with a single byte has no recognizable header and low entropy; our rules miss it (TC5b). Attackers who know the rules can avoid double extensions and keywords.
4. *False alarms.* Legitimately compressed data stored under an unusual extension triggers `HIGH_ENTROPY`; a harmless file called `payload_schema_notes.txt` triggers `SUSPICIOUS_NAME`.
5. *Baseline of an already-compromised system.* FIM only reports change since the baseline; if malware existed at baseline time, it is trusted.
6. *Platform differences.* Permission checks use POSIX mode bits and are skipped on Windows, which uses ACLs.
7. *No content scanning.* We do not match known-malware signatures (YARA, antivirus).

**Recommendations for use.** Create the baseline from a known-clean state; store it off-host and set an HMAC key; run `watch` continuously or `check` on a schedule and alert on exit code 1; treat LOW findings as hints and HIGH findings as incidents to triage.

# Testing and Validation

All tests are automated in `tests/test_fim.py` (pytest) and use only generated benign data. The full suite has 22 tests: 22 pass when run as an unprivileged user; as root, one test (unreadable file) is skipped because root can read any file. Raw output is in Appendix C.

| ID | Category | Condition | Expected | Actual | Result |
|:-------|:-----------|:-------------------------|:-------------------|:-------------------|:-------|
| TC1 | Normal | Baseline of 7-file tree, then check with no changes | Exit 0, 0 findings | Exit 0, 0 findings, 7 files scanned | Pass |
| TC1b | Normal | Modify one file, delete one, add one | MODIFIED, DELETED and ADDED reported; exit 1 | Exactly those three findings; exit 1 | Pass |
| TC2 | Invalid input | `init` on a directory that does not exist | Argument error, exit 2 | Exit 2 with usage message | Pass |
| TC2b | Invalid input | Missing, non-JSON and wrong-schema baselines | Exit 2 for each, clear error | Exit 2 each, messages distinguish the three cases | Pass |
| TC2c | Invalid input | `-f pdf` (unsupported format) | Rejected before scanning | Exit 2: "formats must be from json,csv,html" | Pass |
| TC3 | Security | Drop `invoice.pdf.exe` (PE header) into tree | HIGH risk, `DOUBLE_EXTENSION` | HIGH, score 5, rule fired, listed first | Pass |
| TC3b | Security | Attacker edits a hash inside the baseline | Baseline rejected | Exit 2, "digest mismatch" | Pass |
| TC3c | Security | HMAC key used, then wrong key supplied | Right key accepted, wrong key rejected | Exit 0, then exit 2 | Pass |
| TC3d | Security | `chmod 777` on a tracked file | PERMISSIONS finding | PERMISSIONS, LOW | Pass |
| TC4 | Edge | Empty file, Unicode name, name with spaces | All hashed; empty file hash equals SHA-256 of empty input | As expected, no errors | Pass |
| TC4b | Edge | 5 MB file spanning several read chunks | Hash equals `hashlib` reference | Equal | Pass |
| TC4c | Edge | Symlink to file outside tree; `-x '*.log'` | Link and excluded file ignored | Only `keep.txt` scanned | Pass |
| TC5 | Failure | File with mode 000 (non-root user) | Recorded as scan error, run continues | Error listed, other files hashed | Pass |
| TC5b | Limitation | 1-byte-XOR "PE" file | Missed (documented false negative) | No indicators | Pass |
| TC5c | Metrics | 37 labeled files | See below | TP 10, FP 2, FN 2, TN 23 | Pass |
| TC6 | Security | `watch` for 4 cycles; dropper appears, stays, then is removed | One alert only, then `RESOLVED` | 1 alert, `RESOLVED` logged, exit 1 | Pass |
| TC6b | Invalid input | `watch -i 0`, `-i abc`, `--cycles 0` | Rejected, exit 2 | Exit 2 each | Pass |
| TC6c | Security | `watch` with a tampered baseline | Refuses to start | Exit 2, "digest mismatch" | Pass |

Table: Test cases. TC1-TC5 cover the five required categories; letters mark additional cases; TC6 covers watch mode. For TC5b, "Pass" means the known limitation was reproduced as documented.

**Detection metrics.** The labeled set contains 12 simulated-malicious and 25 benign files. Many of the benign files are legitimate-looking executables, scripts or archives (for example a plainly named `tool.exe`, a shell script and a ZIP) that the rules must not flag. Four hard cases were added after a first run produced a misleading perfect score: two benign files that *look* suspicious and two malicious files that *evade* the rules.

![Indicator scan results on the 37 labeled files (TP = true positives, FP = false positives, FN = false negatives, TN = true negatives).](evidence/metrics.png){width=55%}

Precision is 10/12 = 0.833; recall is 10/12 = 0.833; F1 is 0.833; accuracy is 33/37 = 0.892. **Interpretation:** the rules catch every case they were designed for. Both false positives come from name and entropy heuristics, and both false negatives are evasions with no header, keyword or entropy signal. Because we wrote both the rules and the samples, these numbers describe the tool on our own cases; they are not an estimate of performance on real malware, which would need an independent dataset.

**Demonstration.** Figure 3 shows the HTML report from the simulated-intrusion demo (modify `README.txt`, delete `config.json`, drop `invoice.pdf.exe` and a PE-header file named `vacation.jpg`). The two disguised files are ranked HIGH; the modification and deletion are MEDIUM.

![HTML report from the demonstration run.](evidence/html_report.png){width=90%}

**Test quality check.** We confirmed that the tests can fail: breaking the modified-file comparison and, separately, disabling the double-extension rule each caused two tests to fail; the original code was restored afterwards. The same check on watch mode: removing the alert de-duplication made TC6 fail. We also compared baseline hashes against the system `sha256sum` for the five untouched demo files (no mismatches). A live 7-cycle watch session, with files dropped, edited and deleted from a second terminal, is in Appendix C.

# AI Usage and Verification

We designed, completed, integrated and tested FIM-Guard. We used Claude as an assistant: it suggested ideas and helped with starting drafts for parts of the code and of this report and the slides, which we then completed and verified. The complete log is Appendix A. Verification took four forms:

1. **Execution.** Every module was run, and the 22 tests were run as root and as an unprivileged user.
2. **Independent reference.** Hashes were compared with `sha256sum` and Python's `hashlib`.
3. **Adversarial checks.** We introduced faults to confirm the tests fail, and we examined false positives and negatives instead of reporting only the favorable result.
4. **Safety review.** We confirmed no generated sample is executable.

AI output was also corrected during the project: the log option failed when its folder did not exist, and the first labeled set produced a misleadingly perfect score and had to be made harder. Every reference was looked up; one (the Tripwire paper) had been cited with a conference venue we could not confirm, so we cite the technical report we could open instead.

# Lessons Learned and Future Work

**Lessons.** (1) A pure comparison function was easy to test thoroughly. (2) A 100% score on a self-made test set proved nothing; adding adversarial samples gave a more honest picture. (3) Protecting the baseline is as important as hashing: integrity tools are only as trustworthy as their stored reference. (4) Output formats can be attack surfaces when file names are attacker-controlled.

**Future work.**

- Event-based monitoring with file-system event APIs, to close the gap between watch cycles.
- YARA rule matching and optional hash reputation lookups for known-bad files.
- Signed baselines using public-key signatures instead of a shared HMAC key.
- Windows ACL support and an allow-list for expected changes (for example log rotation).
- Evaluation on an independent public benign/malicious dataset to estimate real-world precision and recall.

# Conclusion

FIM-Guard implements the core of a file integrity monitor, detects added, modified, deleted and permission-changed files, adds explainable malware-indicator rules, protects its own baseline and can watch a directory continuously. Twenty-two automated tests and a labeled evaluation show that it does what it was designed to do and make its limits explicit. The project reinforced that integrity monitoring is a detective control: it shortens the time to notice a compromise, but only if the baseline, key and alerts are themselves protected.

# References {-}

[1] G. H. Kim and E. H. Spafford, "The Design and Implementation of Tripwire: A File System Integrity Checker," Purdue University, Dept. of Computer Sciences, Tech. Rep. CSD-TR-93-071, Nov. 1993. https://docs.lib.purdue.edu/cstech/1084

[2] NIST, *Security and Privacy Controls for Information Systems and Organizations*, SP 800-53 Rev. 5, 2020 (control SI-7). https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final

[3] NIST, *The NIST Cybersecurity Framework (CSF) 2.0*, 2024. https://www.nist.gov/cyberframework

[4] PCI Security Standards Council, *Payment Card Industry Data Security Standard v4.0*, Requirement 11.5.2 (change-detection mechanism), 2022.

[5] R. Lyda and J. Hamrock, "Using Entropy Analysis to Find Encrypted and Packed Malware," *IEEE Security & Privacy*, vol. 5, no. 2, pp. 40-45, 2007.

[6] MITRE ATT&CK, "Masquerading: Double File Extension (T1036.007)" and "Masquerading: Right-to-Left Override (T1036.002)." https://attack.mitre.org/

[7] MITRE ATT&CK, "Obfuscated Files or Information (T1027)." https://attack.mitre.org/

[8] NIST, *Secure Hash Standard (SHS)*, FIPS PUB 180-4, 2015.

[9] M. Stevens, E. Bursztein, P. Karpman, A. Albertini and Y. Markov, "The First Collision for Full SHA-1," in *Advances in Cryptology - CRYPTO 2017*, LNCS 10401, Springer, 2017, pp. 570-596.

[10] H. Krawczyk, M. Bellare and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication," RFC 2104, 1997.

[11] MITRE, "CWE-1236: Improper Neutralization of Formula Elements in a CSV File" and "CWE-79: Improper Neutralization of Input During Web Page Generation." https://cwe.mitre.org/

[12] G. C. Kessler, "File Signatures Table." https://www.garykessler.net/library/file_sigs.html

\newpage

# Appendix A: AI Usage Log {-}

See `docs/AI_USAGE_LOG.md` (included in the ZIP). Summary:

| Area | Our work | AI assistance | Verification |
|---|---|---|---|
| Module design | Defined the features and scope; completed the final module layout | Suggested ideas | Checked against project requirements |
| Core implementation | Completed, integrated and debugged the modules (e.g. log-folder bug) | Provided an early code draft | Ran the tool; hashes compared with sha256sum |
| Indicator rules | Chose the techniques; mapped them to MITRE ATT&CK; completed and tested each rule | Proposed initial rule logic | Labeled set; false positive/negative review |
| Sample generator | Decided on harmless, script-generated samples; completed the script | Supplied a script template | Confirmed no sample is executable |
| Tests | Defined the test categories; completed the tests; added hard cases | Generated initial test cases | 22 tests pass; mutation checks |
| Watch mode | Specified alert-once behavior; completed, tested and debugged it | Drafted the first polling loop | Live watch demo; tests TC6-TC6c |
| Reporting | Specified formats and output safety; completed the output code | Suggested output code structure | Escaping and CSV-injection tests |
| Report and slides | Wrote and completed the content; checked every number | Helped with drafting | Numbers match test output |

Table: Summary of AI use (Claude).

# Appendix B: Team Contribution Log {-}

Also in `docs/TEAM_CONTRIBUTION_LOG.md`.

**Responsibilities**

- **Semih Aksehirli:** command-line interface (`cli.py`), watch mode, malware-indicator rules (`indicators.py`), labeled evaluation set and metrics, watch-mode tests, report sections 1-3, 6 and 9-10, presentation slides.
- **Mohammed Nakib Bin Mostofa:** hashing and baseline storage with digest/HMAC protection (`hashing.py`, `baseline.py`), change detection (`compare.py`), report output and output-safety (`report.py`), sample-data generator, test cases TC1-TC5, report sections 4, 5, 7 and 8.
- **Both:** topic choice, design review, cross-review of each other's code, reference checking, final testing and demo rehearsal. Each member reviewed and can explain the other's modules.

**Log**

| Period | Member | Activity | Hours | Evidence |
|:-------|:-----------|:------------------------------|:------|:------------------------|
| Week 9 | Both | Read guidelines, chose Project 6, agreed on scope and module layout | 2 + 2 | `README.md`, report Sec. 2 |
| Week 10 | Mohammed | Hashing, directory scan, baseline save/load, digest and HMAC | 6 | `fim/hashing.py`, `fim/baseline.py` |
| Week 10 | Semih | Indicator rules, entropy and magic-byte checks | 6 | `fim/indicators.py` |
| Week 11 | Mohammed | Change detection; JSON/CSV/HTML reports with escaping | 5 | `fim/compare.py`, `fim/report.py` |
| Week 11 | Semih | CLI, input validation, exit codes, alert logging | 5 | `fim/cli.py` |
| Week 12 | Mohammed | Sample-data generator; tests TC1-TC5; mutation checks | 7 | `samples/make_samples.py`, `tests/test_fim.py` |
| Week 12 | Semih | Labeled set with hard cases; metrics; fixed `--log` folder bug | 5 | `docs/evidence/metrics.png` |
| Week 13 | Semih | Watch mode and tests TC6-TC6c; pytest config | 4 | `fim/cli.py`, `pytest.ini` |
| Week 13 | Mohammed | Report sections 4, 5, 7, 8; test evidence and screenshots | 7 | `docs/report.md`, `docs/evidence/` |
| Week 13 | Semih | Report sections 1-3, 6, 9-10; slides | 5 | `docs/report.md`, slides |
| Week 13 | Both | Checked every reference, final review, demo rehearsal | 3 + 3 | report References |

Total (approx.): Semih 30 h, Mohammed 30 h.


# Appendix C: Additional Test Output {-}

**Pytest output (unprivileged user):**

```text
@@PYTEST@@
```

**Demonstration session:**

```text
@@DEMO@@
```

# Appendix D: Installation and Execution {-}

```bash
unzip fim_guard_project.zip && cd fim_project
pip install -r requirements.txt            # only for tests/figures
python samples/make_samples.py demo
python -m fim init demo/clean -b demo/baseline.json
python -m fim check demo/clean -b demo/baseline.json -o demo/reports -f json,csv,html
python -m fim watch demo/clean -b demo/baseline.json -i 2      # Ctrl+C to stop
python -m fim scan demo/labeled -o demo/scan_reports
pytest -v
```

Optional tamper-evident baseline: `export FIM_HMAC_KEY='long-secret'` before `init` and `check`. Full instructions are in `README.md`.
