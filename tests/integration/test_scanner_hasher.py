"""Integration tests verifying end-to-end directory scanning and SHA-256 hashing."""

import hashlib
from pathlib import Path

from file_scanner.hasher import CHUNK_SIZE
from file_scanner.scanner import scan_directory


def _snapshot_tree(root: Path) -> dict[str, tuple[bytes, int]]:
    """Capture relative paths, exact bytes, and mtime_ns for non-modification checks."""
    snapshot: dict[str, tuple[bytes, int]] = {}
    for item in sorted(root.rglob("*")):
        if item.is_file():
            rel = item.relative_to(root).as_posix()
            snapshot[rel] = (item.read_bytes(), item.stat().st_mtime_ns)
    return snapshot


def test_scanner_and_hasher_nested_integration_preserves_files(tmp_path: Path) -> None:
    (tmp_path / "empty.txt").write_bytes(b"")
    (tmp_path / "readme.md").write_text("# Benign README\n", encoding="utf-8")

    nested_a = tmp_path / "docs" / "2026"
    nested_b = tmp_path / "assets"
    nested_a.mkdir(parents=True)
    nested_b.mkdir(parents=True)

    (nested_a / "notes.txt").write_bytes(b"Audit notes\r\nLine 2")
    (nested_b / "large_payload.bin").write_bytes(b"X" * (CHUNK_SIZE * 2 + 512))

    before = _snapshot_tree(tmp_path)

    result = scan_directory(tmp_path, compute_hashes=True)

    after = _snapshot_tree(tmp_path)

    # Guarantee zero side effects on scanned files
    assert before == after
    assert result.errors == []
    assert len(result.files) == len(before)

    expected_paths = sorted(before.keys())
    assert [item.path for item in result.files] == expected_paths

    for file_meta in result.files:
        raw_bytes, _ = before[file_meta.path]
        expected_sha256 = hashlib.sha256(raw_bytes).hexdigest().lower()
        assert file_meta.sha256 == expected_sha256
        assert file_meta.size_bytes == len(raw_bytes)
