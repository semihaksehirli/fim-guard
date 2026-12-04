"""Compare a baseline against the current state of a directory."""

import os
from dataclasses import dataclass, field

from .baseline import scan_directory
from .indicators import analyze_file, risk_level, risk_score


@dataclass
class Finding:
    change: str                 # ADDED | MODIFIED | DELETED | PERMISSIONS | SUSPICIOUS
    path: str
    old_sha256: str = ""
    new_sha256: str = ""
    indicators: list = field(default_factory=list)

    @property
    def score(self) -> int:
        return risk_score(self.indicators)

    @property
    def risk(self) -> str:
        level = risk_level(self.score)
        # A deleted or modified tracked file is notable even with no indicators.
        if level == "NONE" and self.change in ("MODIFIED", "DELETED"):
            return "MEDIUM"
        if level == "NONE" and self.change in ("ADDED", "PERMISSIONS"):
            return "LOW"
        return level

    def to_dict(self) -> dict:
        return {
            "change": self.change,
            "path": self.path,
            "risk": self.risk,
            "score": self.score,
            "old_sha256": self.old_sha256,
            "new_sha256": self.new_sha256,
            "indicators": [i.to_dict() for i in self.indicators],
        }


def diff_states(old_files: dict, new_files: dict):
    """Pure comparison of two {path: entry} tables -> (added, modified, deleted, perms)."""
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


def check(root: str, baseline: dict, scan_all: bool = False):
    """Compare `root` with `baseline`; returns (findings, errors, current_files)."""
    current, errors = scan_directory(root, baseline.get("exclude", []))
    old = baseline["files"]
    added, modified, deleted, perms = diff_states(old, current)

    findings = []
    for path in added:
        findings.append(Finding("ADDED", path, "", current[path]["sha256"],
                                analyze_file(os.path.join(root, path), path)))
    for path in modified:
        findings.append(Finding("MODIFIED", path, old[path]["sha256"], current[path]["sha256"],
                                analyze_file(os.path.join(root, path), path)))
    for path in deleted:
        findings.append(Finding("DELETED", path, old[path]["sha256"], ""))
    for path in perms:
        findings.append(Finding("PERMISSIONS", path, old[path]["sha256"], current[path]["sha256"]))

    if scan_all:  # also run indicators on files that did not change
        already = {f.path for f in findings}
        for path in sorted(set(current) - already):
            inds = analyze_file(os.path.join(root, path), path)
            if inds:
                findings.append(Finding("SUSPICIOUS", path, "", current[path]["sha256"], inds))

    order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "NONE": 3}
    findings.sort(key=lambda f: (order[f.risk], f.path))
    return findings, errors, current
