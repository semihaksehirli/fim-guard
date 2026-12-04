"""Heuristic malware indicators for individual files.

These are *indicators*, not verdicts: each rule has a severity and a reason so
an analyst can triage. All checks are read-only and never execute the file.
"""

import os
import stat
from dataclasses import dataclass

from .hashing import shannon_entropy

EXECUTABLE_EXTS = {
    ".exe", ".dll", ".scr", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jar", ".msi", ".sh", ".elf", ".bin", ".so", ".app",
}
DOCUMENT_EXTS = {
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg",
    ".jpeg", ".png", ".gif", ".csv", ".rtf", ".mp3", ".mp4",
}
# Formats that are legitimately high-entropy; skip the entropy rule for them.
COMPRESSED_EXTS = {
    ".zip", ".gz", ".bz2", ".xz", ".7z", ".rar", ".png", ".jpg", ".jpeg",
    ".gif", ".mp3", ".mp4", ".pdf", ".docx", ".xlsx", ".pptx", ".jar",
}
SUSPICIOUS_NAME_WORDS = (
    "keylog", "backdoor", "payload", "ransom", "stealer", "mimikatz", "rootkit",
)
# (leading bytes, label, is_executable)
MAGIC_SIGNATURES = (
    (b"MZ", "Windows PE executable", True),
    (b"\x7fELF", "ELF executable", True),
    (b"#!", "script with shebang", True),
    (b"%PDF", "PDF document", False),
    (b"PK\x03\x04", "ZIP container", False),
    (b"\x89PNG", "PNG image", False),
    (b"\xff\xd8\xff", "JPEG image", False),
)
BIDI_OVERRIDES = {"‮", "‭", "‫", "‪", "⁦", "⁧", "⁨"}

ENTROPY_THRESHOLD = 7.5      # bits/byte; random or encrypted data is ~7.9+
ENTROPY_MIN_SIZE = 1024      # tiny files give meaningless entropy
SAMPLE_BYTES = 64 * 1024     # only the first 64 KiB are read for content checks

SEVERITY_SCORE = {"LOW": 1, "MEDIUM": 3, "HIGH": 5}


@dataclass
class Indicator:
    rule: str
    severity: str
    detail: str

    def to_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "detail": self.detail}


def detect_magic(head: bytes):
    """Return (label, is_executable) for known signatures, else (None, False)."""
    for signature, label, is_exec in MAGIC_SIGNATURES:
        if head.startswith(signature):
            return label, is_exec
    return None, False


def analyze_file(full_path: str, rel_path: str) -> list:
    """Run every indicator rule against one file; returns a list of Indicator."""
    found = []
    name = os.path.basename(rel_path)
    lower = name.lower()
    stem, ext = os.path.splitext(lower)
    _, prev_ext = os.path.splitext(stem)

    # 1. Double extension, e.g. "report.pdf.exe"
    if ext in EXECUTABLE_EXTS and prev_ext in DOCUMENT_EXTS:
        found.append(Indicator(
            "DOUBLE_EXTENSION", "HIGH",
            f"'{name}' looks like a {prev_ext} file but is really {ext}"))

    # 2. Right-to-left override / bidi tricks and trailing spaces/dots in name
    if any(ch in BIDI_OVERRIDES for ch in name):
        found.append(Indicator(
            "BIDI_FILENAME", "HIGH", "filename contains a Unicode direction-override character"))
    if name != name.rstrip(" ."):
        found.append(Indicator(
            "TRAILING_SPACE_DOT", "MEDIUM", "filename ends with a space or dot (extension spoofing)"))

    # 3. Suspicious keywords in the name
    for word in SUSPICIOUS_NAME_WORDS:
        if word in lower:
            found.append(Indicator("SUSPICIOUS_NAME", "LOW", f"name contains '{word}'"))
            break

    # 4. Hidden executable (dotfile with executable extension)
    if name.startswith(".") and ext in EXECUTABLE_EXTS:
        found.append(Indicator("HIDDEN_EXECUTABLE", "MEDIUM", "hidden file with executable extension"))

    # --- content-based checks (read a bounded sample) ---
    try:
        info = os.lstat(full_path)
        with open(full_path, "rb") as handle:
            head = handle.read(SAMPLE_BYTES)
    except OSError as exc:
        found.append(Indicator("UNREADABLE", "LOW", f"could not inspect content: {exc.strerror or exc}"))
        return found

    # 5. Content/extension mismatch via magic bytes
    label, is_exec = detect_magic(head)
    if label:
        if is_exec and ext not in EXECUTABLE_EXTS:
            found.append(Indicator(
                "EXECUTABLE_DISGUISED", "HIGH",
                f"content is a {label} but extension is '{ext or 'none'}'"))
        elif not is_exec and ext in EXECUTABLE_EXTS:
            found.append(Indicator(
                "TYPE_MISMATCH", "LOW", f"content is a {label} but extension is '{ext}'"))
        elif not is_exec and ext in DOCUMENT_EXTS | COMPRESSED_EXTS:
            expected = {"PDF document": ".pdf", "PNG image": ".png", "ZIP container": ".zip"}.get(label)
            if expected and ext != expected and ext not in {".docx", ".xlsx", ".pptx", ".jar"}:
                found.append(Indicator(
                    "TYPE_MISMATCH", "LOW", f"content is a {label} but extension is '{ext}'"))

    # 6. High entropy in a file type that should not be compressed
    if (len(head) >= ENTROPY_MIN_SIZE and ext not in COMPRESSED_EXTS
            and shannon_entropy(head) >= ENTROPY_THRESHOLD):
        found.append(Indicator(
            "HIGH_ENTROPY", "MEDIUM",
            f"entropy {shannon_entropy(head):.2f} bits/byte suggests packed or encrypted data"))

    # 7. World-writable executable (POSIX only)
    if os.name == "posix" and (is_exec or ext in EXECUTABLE_EXTS) and info.st_mode & stat.S_IWOTH:
        found.append(Indicator("WORLD_WRITABLE_EXEC", "MEDIUM", "executable file is writable by every user"))

    return found


def risk_score(indicators) -> int:
    return sum(SEVERITY_SCORE[i.severity] for i in indicators)


def risk_level(score: int) -> str:
    if score >= 5:
        return "HIGH"
    if score >= 3:
        return "MEDIUM"
    if score >= 1:
        return "LOW"
    return "NONE"
