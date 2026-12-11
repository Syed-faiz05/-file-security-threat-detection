"""Unit tests for the read-only chunked SHA-256 hasher."""

import hashlib
from pathlib import Path
from unittest.mock import patch

import pytest

from file_scanner.exceptions import FileReadError
from file_scanner.hasher import CHUNK_SIZE, calculate_sha256

EMPTY_FILE_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def test_calculate_sha256_empty_file(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.txt"
    empty_file.write_bytes(b"")

    digest = calculate_sha256(empty_file)
    assert digest == EMPTY_FILE_SHA256
    assert digest == digest.lower()


def test_calculate_sha256_small_text_file(tmp_path: Path) -> None:
    text_file = tmp_path / "hello.txt"
    payload = b"Defensive security scanning test.\n"
    text_file.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    assert calculate_sha256(text_file) == expected


def test_calculate_sha256_binary_file(tmp_path: Path) -> None:
    bin_file = tmp_path / "sample.bin"
    payload = bytes(range(256)) * 17
    bin_file.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    assert calculate_sha256(bin_file) == expected


def test_calculate_sha256_large_file_over_64kib(tmp_path: Path) -> None:
    large_file = tmp_path / "large.dat"
    payload = (b"0123456789abcdef" * 10_000) + b"tail"  # > 160 KiB
    assert len(payload) > CHUNK_SIZE * 2
    large_file.write_bytes(payload)

    expected = hashlib.sha256(payload).hexdigest()
    assert calculate_sha256(large_file) == expected


def test_calculate_sha256_reads_multiple_chunks(tmp_path: Path) -> None:
    target = tmp_path / "chunked.bin"
    payload = b"A" * (CHUNK_SIZE * 2 + 123)
    target.write_bytes(payload)

    read_sizes: list[int] = []
    original_open = Path.open

    class _TrackingReader:
        def __init__(self, inner: object) -> None:
            self._inner = inner

        def read(self, size: int = -1) -> bytes:
            read_sizes.append(size)
            return self._inner.read(size)  # type: ignore[attr-defined]

        def __enter__(self) -> "_TrackingReader":
            return self

        def __exit__(self, *args: object) -> None:
            self._inner.__exit__(*args)  # type: ignore[attr-defined]

    def _wrapped_open(self: Path, mode: str = "r", *args: object, **kwargs: object) -> object:
        assert mode == "rb"
        return _TrackingReader(original_open(self, mode, *args, **kwargs))

    with patch.object(Path, "open", _wrapped_open):
        digest = calculate_sha256(target)

    assert digest == hashlib.sha256(payload).hexdigest()
    assert read_sizes == [CHUNK_SIZE, CHUNK_SIZE, CHUNK_SIZE, CHUNK_SIZE]


def test_calculate_sha256_missing_file_raises_file_read_error(tmp_path: Path) -> None:
    missing = tmp_path / "missing.txt"
    with pytest.raises(FileReadError, match="Unable to inspect"):
        calculate_sha256(missing)


def test_calculate_sha256_permission_error_raises_file_read_error(tmp_path: Path) -> None:
    locked = tmp_path / "locked.txt"
    locked.write_bytes(b"secret")

    with (
        patch.object(Path, "open", side_effect=PermissionError("Access denied")),
        pytest.raises(FileReadError, match="Unable to read") as exc_info,
    ):
        calculate_sha256(locked)
    assert isinstance(exc_info.value.__cause__, PermissionError)


def test_calculate_sha256_rejects_directory_and_invalid_chunk_size(tmp_path: Path) -> None:
    with pytest.raises(FileReadError, match="non-regular"):
        calculate_sha256(tmp_path)

    sample = tmp_path / "file.txt"
    sample.write_bytes(b"data")
    with pytest.raises(ValueError, match="chunk_size"):
        calculate_sha256(sample, chunk_size=0)
    with pytest.raises(ValueError, match="chunk_size"):
        calculate_sha256(sample, chunk_size=True)
