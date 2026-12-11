"""Unit tests for the safe, read-only recursive directory scanner."""

import os
import stat
from datetime import UTC
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from file_scanner.exceptions import FileReadError, InvalidTargetError
from file_scanner.scanner import scan_directory


def _try_symlink(link_path: Path, target: Path, *, target_is_directory: bool = False) -> None:
    """Create a symlink or skip if the current OS/user lacks symlink privileges."""
    try:
        link_path.symlink_to(target, target_is_directory=target_is_directory)
    except OSError as exc:
        pytest.skip(f"Symbolic links not supported in this environment: {exc}")


def test_scan_empty_directory(tmp_path: Path) -> None:
    result = scan_directory(tmp_path)
    assert result.files == []
    assert result.errors == []
    assert result.total_bytes == 0


def test_scan_single_file_collects_metadata(tmp_path: Path) -> None:
    sample = tmp_path / "Report.PDF"
    sample.write_bytes(b"hello world")

    result = scan_directory(tmp_path)
    assert len(result.files) == 1
    meta = result.files[0]
    assert meta.path == "Report.PDF"
    assert meta.name == "Report.PDF"
    assert meta.extension == ".pdf"
    assert meta.size_bytes == 11
    assert meta.modified_at.tzinfo is UTC
    assert meta.sha256 is not None
    assert meta.is_symlink is False


def test_scan_nested_directories_multiple_and_hidden_files(tmp_path: Path) -> None:
    (tmp_path / ".env").write_bytes(b"KEY=VALUE")
    (tmp_path / ".hidden.log").write_bytes(b"log")
    sub = tmp_path / "nested" / "deep"
    sub.mkdir(parents=True)
    (tmp_path / "nested" / "alpha.txt").write_bytes(b"alpha")
    (sub / "beta.bin").write_bytes(b"\x00\x01\x02")

    result = scan_directory(tmp_path)
    paths = [item.path for item in result.files]
    assert paths == [
        ".env",
        ".hidden.log",
        "nested/alpha.txt",
        "nested/deep/beta.bin",
    ]
    by_path = {item.path: item for item in result.files}
    assert by_path[".env"].extension == ""
    assert by_path[".hidden.log"].extension == ".log"
    assert by_path["nested/deep/beta.bin"].extension == ".bin"


def test_scan_missing_and_non_directory_targets(tmp_path: Path) -> None:
    with pytest.raises(InvalidTargetError, match="does not exist"):
        scan_directory(tmp_path / "missing_dir")

    regular_file = tmp_path / "file.txt"
    regular_file.write_text("not a dir", encoding="utf-8")
    with pytest.raises(InvalidTargetError, match="not a directory"):
        scan_directory(regular_file)


def test_scan_skips_symlinks_and_broken_symlinks_by_default(tmp_path: Path) -> None:
    real_file = tmp_path / "real.txt"
    real_file.write_bytes(b"real content")
    sub_dir = tmp_path / "real_dir"
    sub_dir.mkdir()
    (sub_dir / "inside.txt").write_bytes(b"inside")

    _try_symlink(tmp_path / "link_to_file.txt", real_file)
    _try_symlink(tmp_path / "link_to_dir", sub_dir, target_is_directory=True)
    _try_symlink(tmp_path / "broken_link.txt", tmp_path / "nonexistent.txt")

    result = scan_directory(tmp_path)
    discovered = [item.path for item in result.files]
    assert discovered == ["real.txt", "real_dir/inside.txt"]
    assert result.skipped_symlinks == 3
    assert result.errors == []


def test_scan_skips_symlinks_portable_mock(tmp_path: Path) -> None:
    real_file = tmp_path / "normal.txt"
    real_file.write_bytes(b"ok")

    fake_symlink_entry = SimpleNamespace(
        name="mock_symlink.txt",
        path=str(tmp_path / "mock_symlink.txt"),
        is_symlink=lambda: True,
    )
    real_entry = SimpleNamespace(
        name="normal.txt",
        path=str(real_file),
        is_symlink=lambda: False,
        stat=lambda follow_symlinks=False: real_file.stat(),
    )

    class _FakeScandir:
        def __enter__(self) -> list[SimpleNamespace]:
            return [fake_symlink_entry, real_entry]

        def __exit__(self, *args: object) -> None:
            return None

    with patch("file_scanner.scanner.os.scandir", return_value=_FakeScandir()):
        result = scan_directory(tmp_path)

    assert [item.path for item in result.files] == ["normal.txt"]
    assert result.skipped_symlinks == 1
    assert result.errors == []


def test_scan_handles_permission_errors_without_crashing(tmp_path: Path) -> None:
    readable = tmp_path / "ok.txt"
    readable.write_bytes(b"good")
    locked_file = tmp_path / "locked.txt"
    locked_file.write_bytes(b"secret")
    locked_dir = tmp_path / "restricted_dir"
    locked_dir.mkdir()

    real_scandir = os.scandir

    def _mock_scandir(path: Path | str) -> object:
        if Path(path) == locked_dir:
            raise PermissionError("Directory access denied")
        return real_scandir(path)

    def _mock_hash(file_path: Path | str, **kwargs: object) -> str:
        if Path(file_path) == locked_file:
            raise FileReadError("Permission denied") from PermissionError("Access denied")
        return "0" * 64

    with (
        patch("file_scanner.scanner.os.scandir", side_effect=_mock_scandir),
        patch("file_scanner.scanner.calculate_sha256", side_effect=_mock_hash),
    ):
        result = scan_directory(tmp_path)

    assert [item.path for item in result.files] == ["ok.txt"]
    assert len(result.errors) == 2
    error_by_path = {err.path: err for err in result.errors}
    assert error_by_path["locked.txt"].error_type == "PermissionError"
    assert error_by_path["restricted_dir"].error_type == "PermissionError"


def test_scan_skips_special_files_portable_mock(tmp_path: Path) -> None:
    regular = tmp_path / "good.txt"
    regular.write_bytes(b"safe")

    fifo_stat = SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=0, st_mtime=0.0, st_ino=0)
    fifo_entry = SimpleNamespace(
        name="pipe.fifo",
        path=str(tmp_path / "pipe.fifo"),
        is_symlink=lambda: False,
        stat=lambda follow_symlinks=False: fifo_stat,
    )
    regular_entry = SimpleNamespace(
        name="good.txt",
        path=str(regular),
        is_symlink=lambda: False,
        stat=lambda follow_symlinks=False: regular.stat(),
    )

    class _FakeScandir:
        def __enter__(self) -> list[SimpleNamespace]:
            return [fifo_entry, regular_entry]

        def __exit__(self, *args: object) -> None:
            return None

    with patch("file_scanner.scanner.os.scandir", return_value=_FakeScandir()):
        result = scan_directory(tmp_path)

    assert [item.path for item in result.files] == ["good.txt"]
    assert result.skipped_special_files == 1
    assert result.errors == []


def test_scan_skips_linux_fifo_when_supported(tmp_path: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("os.mkfifo not available on this platform")

    fifo_path = tmp_path / "named_pipe"
    os.mkfifo(fifo_path)  # type: ignore[attr-defined]
    regular = tmp_path / "normal.txt"
    regular.write_bytes(b"ok")

    result = scan_directory(tmp_path)
    assert [item.path for item in result.files] == ["normal.txt"]
    assert result.skipped_special_files == 1


def test_scan_prevents_recursive_directory_loops(tmp_path: Path) -> None:
    root_stat = tmp_path.stat()
    loop_stat = SimpleNamespace(
        st_mode=stat.S_IFDIR | 0o755,
        st_dev=root_stat.st_dev,
        st_ino=root_stat.st_ino if root_stat.st_ino != 0 else 99999,
    )
    loop_entry = SimpleNamespace(
        name="loop_dir",
        path=str(tmp_path / "loop_dir"),
        is_symlink=lambda: False,
        stat=lambda follow_symlinks=False: loop_stat,
    )

    class _LoopScandir:
        def __enter__(self) -> list[SimpleNamespace]:
            return [loop_entry]

        def __exit__(self, *args: object) -> None:
            return None

    with (
        patch("file_scanner.scanner._validate_target_directory", return_value=loop_stat),
        patch("file_scanner.scanner.os.scandir", return_value=_LoopScandir()),
    ):
        result = scan_directory(tmp_path)

    assert result.files == []
    assert len(result.errors) == 1
    assert "loop" in result.errors[0].message.lower()
