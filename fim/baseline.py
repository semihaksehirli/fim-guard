"""Directory scanning plus baseline creation, storage and verification."""

import fnmatch
import hashlib
import hmac
import json
import os
import stat
from datetime import datetime, timezone

from .hashing import sha256_file

BASELINE_VERSION = 1
HMAC_ENV_VAR = "FIM_HMAC_KEY"


class BaselineError(Exception):
    """Raised for a missing, malformed or tampered baseline file."""


def is_excluded(rel_path: str, patterns) -> bool:
    """True if the relative path (posix style) matches any glob pattern."""
    name = rel_path.rsplit("/", 1)[-1]
    return any(
        fnmatch.fnmatch(rel_path, p) or fnmatch.fnmatch(name, p) for p in patterns
    )


def scan_directory(root: str, exclude=()):
    """Walk `root` and hash every regular file.

    Returns (files, errors):
      files  -> {relative_posix_path: {"sha256", "size", "mtime", "mode"}}
      errors -> [{"path", "error"}] for files that could not be read
    Symlinks are never followed (avoids loops and escaping the scan root).
    """
    files, errors = {}, []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if is_excluded(rel, exclude):
                continue
            try:
                info = os.lstat(full)
                if not stat.S_ISREG(info.st_mode):
                    continue  # skip symlinks, sockets, devices, fifos
                files[rel] = {
                    "sha256": sha256_file(full),
                    "size": info.st_size,
                    "mtime": info.st_mtime,
                    "mode": stat.S_IMODE(info.st_mode),
                }
            except OSError as exc:
                errors.append({"path": rel, "error": f"{type(exc).__name__}: {exc.strerror or exc}"})
    return files, errors


def _digest_of(files: dict) -> str:
    """Integrity digest of the file table. HMAC-SHA256 if FIM_HMAC_KEY is set."""
    canonical = json.dumps(files, sort_keys=True, separators=(",", ":")).encode()
    key = os.environ.get(HMAC_ENV_VAR)
    if key:
        return "hmac-sha256:" + hmac.new(key.encode(), canonical, hashlib.sha256).hexdigest()
    return "sha256:" + hashlib.sha256(canonical).hexdigest()


def create_baseline(root: str, exclude=()) -> dict:
    files, errors = scan_directory(root, exclude)
    return {
        "version": BASELINE_VERSION,
        "created": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "root": os.path.abspath(root),
        "algorithm": "sha256",
        "exclude": list(exclude),
        "files": files,
        "scan_errors": errors,
        "digest": _digest_of(files),
    }


def save_baseline(baseline: dict, path: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(baseline, handle, indent=2, sort_keys=True)


def load_baseline(path: str) -> dict:
    """Load and validate a baseline; raise BaselineError on any problem."""
    if not os.path.isfile(path):
        raise BaselineError(f"baseline file not found: {path}")
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BaselineError(f"baseline is not valid JSON: {exc}") from exc
    except OSError as exc:
        raise BaselineError(f"cannot read baseline: {exc}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("files"), dict):
        raise BaselineError("baseline has no 'files' table (wrong or corrupted file)")
    if data.get("version") != BASELINE_VERSION:
        raise BaselineError(f"unsupported baseline version: {data.get('version')!r}")
    for rel, entry in data["files"].items():
        if not isinstance(entry, dict) or "sha256" not in entry:
            raise BaselineError(f"malformed baseline entry for {rel!r}")
    if not hmac.compare_digest(str(data.get("digest", "")), _digest_of(data["files"])):
        raise BaselineError(
            "baseline digest mismatch: the baseline file was modified, or the "
            f"{HMAC_ENV_VAR} key differs from the one used at creation"
        )
    return data
