"""Read-only, chunked SHA-256 file hashing utilities."""

from __future__ import annotations

import hashlib
import stat
from pathlib import Path

from file_scanner.exceptions import FileReadError
from file_scanner.models import sanitize_text

CHUNK_SIZE: int = 65_536  # 64 KiB fixed streaming buffer


def calculate_sha256(
    file_path: Path | str,
    *,
    chunk_size: int = CHUNK_SIZE,
    follow_symlinks: bool = False,
) -> str:
    """Compute the lowercase SHA-256 hex digest of a regular file without modifying it.

    Reads the file strictly in binary read-only mode (``"rb"``) using fixed-size chunks
    so memory usage remains constant regardless of file size.

    Args:
        file_path: Path to the file to hash.
        chunk_size: Number of bytes to read per chunk (defaults to 64 KiB).
        follow_symlinks: Whether to follow symbolic links (defaults to ``False``).

    Returns:
        64-character lowercase hexadecimal SHA-256 digest.

    Raises:
        ValueError: If ``chunk_size`` is not a positive integer.
        FileReadError: If the target is missing, inaccessible, a symlink (when
            ``follow_symlinks=False``), or not a regular file.
    """
    if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")

    path = Path(file_path)
    safe_label = sanitize_text(str(path))

    try:
        st = path.stat() if follow_symlinks else path.lstat()
    except (OSError, ValueError) as exc:
        raise FileReadError(f"Unable to inspect file '{safe_label}': {exc}") from exc

    if not follow_symlinks and stat.S_ISLNK(st.st_mode):
        raise FileReadError(f"Refusing to hash symbolic link: '{safe_label}'.")
    if not stat.S_ISREG(st.st_mode):
        raise FileReadError(f"Refusing to hash non-regular file: '{safe_label}'.")

    digest = hashlib.sha256()
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(chunk_size):
                digest.update(chunk)
    except OSError as exc:
        raise FileReadError(f"Unable to read file '{safe_label}': {exc}") from exc

    return digest.hexdigest().lower()
