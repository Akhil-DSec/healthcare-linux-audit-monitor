"""Tests for SHA-256 file integrity monitoring."""

from __future__ import annotations

import pytest

from src.fim import (
    build_baseline,
    check_baseline,
    hash_file,
    load_baseline,
    save_baseline,
)


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / "root"
    (root / "phi" / "patients").mkdir(parents=True)
    (root / "config").mkdir()
    (root / "phi" / "patients" / "a.txt").write_text("record A\n")
    (root / "phi" / "patients" / "b.txt").write_text("record B\n")
    (root / "config" / "auditd.conf").write_text("log_format = RAW\n")
    return root


def test_hash_file_is_deterministic_and_sensitive_to_content(tmp_path):
    f1 = tmp_path / "a.txt"
    f2 = tmp_path / "b.txt"
    f1.write_text("same\n")
    f2.write_text("same\n")
    assert hash_file(f1) == hash_file(f2)
    assert len(hash_file(f1)) == 64
    f2.write_text("different\n")
    assert hash_file(f1) != hash_file(f2)


def test_clean_tree_has_no_changes(tree):
    result = check_baseline(tree, build_baseline(tree))
    assert result.is_clean
    assert result.changes == []
    assert result.baseline_files == 3
    assert result.current_files == 3


def test_modified_file_detected(tree):
    baseline = build_baseline(tree)
    (tree / "phi" / "patients" / "a.txt").write_text("ALTERED\n")
    result = check_baseline(tree, baseline)
    assert len(result.modified) == 1
    assert result.modified[0].path == "phi/patients/a.txt"
    assert result.modified[0].old_hash != result.modified[0].new_hash
    assert not result.is_clean


def test_added_file_detected(tree):
    baseline = build_baseline(tree)
    (tree / "phi" / "patients" / "new.txt").write_text("untracked\n")
    result = check_baseline(tree, baseline)
    assert len(result.added) == 1
    assert result.added[0].path == "phi/patients/new.txt"


def test_deleted_file_detected(tree):
    baseline = build_baseline(tree)
    (tree / "config" / "auditd.conf").unlink()
    result = check_baseline(tree, baseline)
    assert len(result.deleted) == 1
    assert result.deleted[0].path == "config/auditd.conf"


def test_baseline_save_load_round_trip(tree, tmp_path):
    baseline = build_baseline(tree)
    out = tmp_path / "baseline.json"
    save_baseline(baseline, out)
    loaded = load_baseline(out)
    assert loaded == baseline


def test_load_baseline_rejects_non_object(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2, 3]")
    with pytest.raises(ValueError):
        load_baseline(bad)


def test_empty_directory_baseline_is_empty(tmp_path):
    root = tmp_path / "empty"
    root.mkdir()
    assert build_baseline(root) == {}
    assert check_baseline(root, {}).is_clean


def test_seeded_fim_incident_tree_has_three_changes():
    from pathlib import Path

    project = Path(__file__).resolve().parent.parent
    baseline = load_baseline(project / "data" / "baseline.json")
    result = check_baseline(project / "data" / "fim_incident", baseline)
    assert len(result.changes) == 3
    assert len(result.modified) == 1
    assert len(result.added) == 1
    assert len(result.deleted) == 1
    assert result.baseline_files == 14


def test_seeded_fim_clean_tree_has_no_changes():
    from pathlib import Path

    project = Path(__file__).resolve().parent.parent
    baseline = load_baseline(project / "data" / "baseline.json")
    assert check_baseline(project / "data" / "fim_root", baseline).is_clean
