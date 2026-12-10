"""SHA-256 file integrity monitoring: baseline creation and change detection.

The baseline is a JSON map of relative path -> sha256 hex digest for every
regular file under a monitored root (the synthetic PHI tree and its config
files in this lab). ``check_baseline`` reports modified, added and deleted
files relative to that baseline.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

CHUNK_SIZE = 65536


def hash_file(path: str | Path) -> str:
    """SHA-256 hex digest of a file's bytes."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def scan_tree(root: str | Path) -> dict[str, str]:
    """Hash every regular file under *root*; keys are POSIX relative paths."""
    root = Path(root)
    result: dict[str, str] = {}
    for item in sorted(root.rglob("*")):
        if item.is_file() and not item.is_symlink():
            result[item.relative_to(root).as_posix()] = hash_file(item)
    return result


def build_baseline(root: str | Path) -> dict[str, str]:
    """Build a baseline digest map for *root*."""
    return scan_tree(root)


def save_baseline(baseline: dict[str, str], path: str | Path) -> None:
    Path(path).write_text(
        json.dumps(baseline, indent=2, sort_keys=True), encoding="utf-8"
    )


def load_baseline(path: str | Path) -> dict[str, str]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Baseline file {path} is not a JSON object")
    return {str(k): str(v) for k, v in data.items()}


@dataclass
class FIMChange:
    """One file that differs from the baseline."""

    kind: str  # modified | added | deleted
    path: str  # relative path inside the monitored root
    old_hash: str | None = None
    new_hash: str | None = None


@dataclass
class FIMResult:
    """Outcome of a baseline comparison."""

    root: str
    baseline_files: int
    current_files: int
    changes: list[FIMChange] = field(default_factory=list)

    @property
    def modified(self) -> list[FIMChange]:
        return [c for c in self.changes if c.kind == "modified"]

    @property
    def added(self) -> list[FIMChange]:
        return [c for c in self.changes if c.kind == "added"]

    @property
    def deleted(self) -> list[FIMChange]:
        return [c for c in self.changes if c.kind == "deleted"]

    @property
    def is_clean(self) -> bool:
        return not self.changes


def check_baseline(root: str | Path, baseline: dict[str, str]) -> FIMResult:
    """Compare the current tree under *root* against *baseline*."""
    root = Path(root)
    current = scan_tree(root)
    changes: list[FIMChange] = []
    for rel, old_hash in sorted(baseline.items()):
        if rel not in current:
            changes.append(FIMChange("deleted", rel, old_hash=old_hash))
        elif current[rel] != old_hash:
            changes.append(
                FIMChange("modified", rel, old_hash=old_hash, new_hash=current[rel])
            )
    for rel, new_hash in sorted(current.items()):
        if rel not in baseline:
            changes.append(FIMChange("added", rel, new_hash=new_hash))
    return FIMResult(
        root=str(root),
        baseline_files=len(baseline),
        current_files=len(current),
        changes=changes,
    )
