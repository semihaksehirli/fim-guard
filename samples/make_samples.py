"""Generate SAFE, benign sample data for demonstrating FIM-Guard.

Nothing here is real malware. "Simulated malicious" files only imitate the
*surface characteristics* detectors look at (names, header bytes, entropy):
- fake PE/ELF files are a magic header followed by harmless ASCII text,
- scripts only call `echo`, and no file is made executable,
- the high-entropy file is seeded pseudo-random bytes.

Usage:
    python samples/make_samples.py demo/        # creates demo/clean/ and demo/labeled/
"""

import json
import os
import random
import sys

PAD = b"\x00" * 64 + b"BENIGN SIMULATED SAMPLE - NOT EXECUTABLE\n"


def _write(root, rel, data: bytes):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)


def build_clean_tree(root: str) -> None:
    """A small, normal-looking project folder used for baseline demos."""
    _write(root, "README.txt", b"Quarterly notes\n" * 20)
    _write(root, "docs/report.pdf", b"%PDF-1.4\n" + b"sample pdf body\n" * 50)
    _write(root, "docs/budget.csv", b"item,cost\nrent,1200\nfood,400\n")
    _write(root, "src/app.py", b"print('hello world')\n")
    _write(root, "src/config.json", json.dumps({"debug": False}).encode())
    _write(root, "images/logo.png", b"\x89PNG\r\n\x1a\n" + b"fakepngdata" * 40)
    _write(root, "tools/run.sh", b"#!/bin/sh\necho 'backup done'\n")


def build_labeled_set(root: str) -> dict:
    """Create a labeled set. Returns {relative_path: True if simulated-malicious}."""
    rng = random.Random(4066)  # deterministic: same files every run
    labels = {}

    def add(rel, data, malicious):
        _write(root, rel, data)
        labels[rel] = malicious

    # ---- benign files (label False) ----
    for i in range(12):
        add(f"benign/notes_{i}.txt", f"meeting notes {i}\n".encode() * 30, False)
    add("benign/paper.pdf", b"%PDF-1.4\n" + b"text\n" * 100, False)
    add("benign/photo.png", b"\x89PNG\r\n\x1a\n" + bytes(rng.randrange(256) for _ in range(4096)), False)
    add("benign/archive.zip", b"PK\x03\x04" + bytes(rng.randrange(256) for _ in range(4096)), False)
    add("benign/setup.sh", b"#!/bin/sh\necho installing\n", False)
    add("benign/data.csv", b"a,b,c\n1,2,3\n" * 100, False)
    add("benign/tool.exe", b"MZ" + PAD, False)               # a genuinely-named exe is not suspicious by itself
    add("benign/.gitignore", b"*.pyc\n", False)
    add("benign/readme.md", b"# Project\nSome documentation.\n" * 10, False)
    add("benign/data.json", b'{"ok": true}\n' * 20, False)
    add("benign/image.jpg", b"\xff\xd8\xff\xe0" + bytes(rng.randrange(256) for _ in range(2048)), False)
    add("benign/key_notes.txt", b"keyboard shortcuts list\n" * 10, False)

    # ---- simulated malicious (label True) ----
    add("mal/invoice.pdf.exe", b"MZ" + PAD, True)                              # double extension
    add("mal/photo.jpg.scr", b"MZ" + PAD, True)                                # double extension
    add("mal/resume.docx.bat", b"@echo off\r\necho simulated\r\n", True)       # double extension
    add("mal/update.txt", b"MZ" + PAD, True)                                   # PE disguised as text
    add("mal/readme.dat", b"\x7fELF" + PAD, True)                              # ELF disguised as data
    add("mal/holiday.jpg", b"#!/bin/sh\necho simulated\n", True)               # script disguised as image
    add("mal/blob.bin.txt", bytes(rng.randrange(256) for _ in range(8192)), True)  # high entropy 'packed' data
    add("mal/.hidden_loader.exe", b"MZ" + PAD, True)                           # hidden executable
    add("mal/my_keylogger.txt", b"notes\n" * 5, True)                          # suspicious name
    add("mal/exe‮fdp.txt", b"MZ" + PAD, True)                             # bidi override in name
    # ---- hard cases: benign files that LOOK suspicious (expected false positives) ----
    add("benign/payload_schema_notes.txt", b"JSON payload schema documentation\n" * 10, False)
    add("benign/compressed_export.dat", bytes(rng.randrange(256) for _ in range(8192)), False)

    # ---- hard cases: simulated malicious that EVADE the rules (expected false negatives) ----
    xor_pe = bytes(b ^ 0x5A for b in (b"MZ" + PAD))          # header hidden by a 1-byte XOR
    add("mal/notes_backup.dat", xor_pe, True)
    add("mal/script_notes.txt", b"powershell -enc SIMULATED-STRING-ONLY\n" * 3, True)  # text-only 'loader'
    return labels


if __name__ == "__main__":
    dest = sys.argv[1] if len(sys.argv) > 1 else "demo"
    build_clean_tree(os.path.join(dest, "clean"))
    labels = build_labeled_set(os.path.join(dest, "labeled"))
    with open(os.path.join(dest, "labels.json"), "w", encoding="utf-8") as handle:
        json.dump(labels, handle, indent=2)
    print(f"created {dest}/clean and {dest}/labeled ({len(labels)} labeled files)")
