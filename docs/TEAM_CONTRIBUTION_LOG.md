# Team Contribution Log (Appendix B)

Project: FIM-Guard (CS 4066/5066, Project 6)
Team: Semih Aksehirli and Mohammed Nakib Bin Mostofa

## Responsibilities

- **Semih Aksehirli:** command-line interface (`cli.py`), watch mode, malware-indicator rules (`indicators.py`), labeled evaluation set and metrics, watch-mode tests, report sections 1-3, 6 and 9-10, presentation slides.
- **Mohammed Nakib Bin Mostofa:** hashing and baseline storage with digest/HMAC protection (`hashing.py`, `baseline.py`), change detection (`compare.py`), report output and output-safety (`report.py`), sample-data generator, test cases TC1-TC5, report sections 4, 5, 7 and 8.
- **Both:** topic choice, design review, cross-review of each other's code, reference checking, final testing and demo rehearsal. Each member reviewed and can explain the other's modules.

## Log

| Period | Member | Activity | Hours (approx.) | Evidence |
|---|---|---|---|---|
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
