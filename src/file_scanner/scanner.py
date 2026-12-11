"""Safe, read-only recursive directory scanner for regular file discovery."""

from __future__ import annotations

import logging
import os
import stat
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from file_scanner.exceptions import FileReadError, InvalidTargetError
from file_scanner.hasher import calculate_sha256
from file_scanner.models import FileMetadata, ScanErrorRecord, sanitize_text


@dataclass(slots=True)
class ScanResult:
    """Container for files discovered and non-fatal errors encountered during a scan."""

    target_path: str
    files: list[FileMetadata] = field(default_factory=list)
    errors: list[ScanErrorRecord] = field(default_factory=list)
    skipped_symlinks: int = 0
    skipped_special_files: int = 0

    @property
    def total_bytes(self) -> int:
        """Total size in bytes of all discovered regular files."""
        return sum(file_meta.size_bytes for file_meta in self.files)


def _relative_posix_path(path: Path, root: Path) -> str:
    """Return a normalized relative POSIX path string, or '.' for the scan root."""
    rel = path.relative_to(root).as_posix()
    return rel if rel else "."


def _validate_target_directory(target: Path, *, follow_symlinks: bool) -> os.stat_result:
    """Validate that the scan target exists, is not a disallowed symlink, and is a directory."""
    safe_target = sanitize_text(str(target))
    if "\x00" in str(target):
        raise InvalidTargetError("Target path contains an unsafe null byte.")
    try:
        lstat_res = target.lstat()
    except FileNotFoundError as exc:
        raise InvalidTargetError(f"Target directory does not exist: '{safe_target}'.") from exc
    except (OSError, ValueError) as exc:
        raise InvalidTargetError(
            f"Unable to inspect target directory '{safe_target}': {sanitize_text(str(exc))}"
        ) from exc

    if not follow_symlinks and stat.S_ISLNK(lstat_res.st_mode):
        raise InvalidTargetError(
            f"Target path is a symbolic link and follow_symlinks is disabled: '{safe_target}'."
        )

    try:
        target_stat = target.stat() if follow_symlinks else lstat_res
    except OSError as exc:
        raise InvalidTargetError(
            f"Unable to access target directory '{safe_target}': {sanitize_text(str(exc))}"
        ) from exc

    if not stat.S_ISDIR(target_stat.st_mode):
        raise InvalidTargetError(f"Target path is not a directory: '{safe_target}'.")

    return target_stat


def _record_error(
    result: ScanResult,
    rel_path: str,
    exc: Exception,
    logger: logging.Logger | None,
) -> None:
    """Record a non-fatal scanning error without exposing file contents."""
    root_exc = exc.__cause__ if isinstance(exc, FileReadError) and exc.__cause__ else exc
    error_type = type(root_exc).__name__
    safe_message = sanitize_text(str(exc))
    safe_rel = sanitize_text(rel_path)

    result.errors.append(
        ScanErrorRecord(
            path=safe_rel,
            error_type=error_type,
            message=safe_message,
        )
    )
    if logger is not None:
        logger.warning("Scan error on '%s' (%s): %s", safe_rel, error_type, safe_message)


def _scan_dir_recursive(
    current_dir: Path,
    root_dir: Path,
    *,
    compute_hashes: bool,
    follow_symlinks: bool,
    visited_dirs: set[tuple[int, int]],
    result: ScanResult,
    logger: logging.Logger | None,
) -> None:
    """Recursively walk ``current_dir`` using ``os.scandir`` while isolating errors."""
    rel_dir = _relative_posix_path(current_dir, root_dir)
    try:
        scandir_ctx = os.scandir(current_dir)
    except OSError as exc:
        _record_error(result, rel_dir, exc, logger)
        return

    with scandir_ctx as entries:
        for entry in entries:
            entry_path = Path(entry.path)
            rel_path = _relative_posix_path(entry_path, root_dir)

            try:
                is_symlink = entry.is_symlink()
            except OSError as exc:
                _record_error(result, rel_path, exc, logger)
                continue

            if is_symlink and not follow_symlinks:
                result.skipped_symlinks += 1
                if logger is not None:
                    logger.debug("Skipping symbolic link: '%s'", sanitize_text(rel_path))
                continue

            try:
                entry_stat = entry.stat(follow_symlinks=follow_symlinks)
            except OSError as exc:
                _record_error(result, rel_path, exc, logger)
                continue

            mode = entry_stat.st_mode

            if stat.S_ISDIR(mode):
                dir_key = (entry_stat.st_dev, entry_stat.st_ino)
                if entry_stat.st_ino != 0 and dir_key in visited_dirs:
                    _record_error(
                        result,
                        rel_path,
                        OSError("Recursive directory loop detected; skipping directory."),
                        logger,
                    )
                    continue
                if entry_stat.st_ino != 0:
                    visited_dirs.add(dir_key)
                _scan_dir_recursive(
                    entry_path,
                    root_dir,
                    compute_hashes=compute_hashes,
                    follow_symlinks=follow_symlinks,
                    visited_dirs=visited_dirs,
                    result=result,
                    logger=logger,
                )
                continue

            if not stat.S_ISREG(mode):
                result.skipped_special_files += 1
                if logger is not None:
                    logger.debug("Skipping non-regular file: '%s'", sanitize_text(rel_path))
                continue

            sha256_digest: str | None = None
            if compute_hashes:
                try:
                    sha256_digest = calculate_sha256(entry_path, follow_symlinks=follow_symlinks)
                except FileReadError as exc:
                    _record_error(result, rel_path, exc, logger)
                    continue

            modified_at = datetime.fromtimestamp(entry_stat.st_mtime, tz=UTC)
            result.files.append(
                FileMetadata(
                    path=rel_path,
                    name=entry.name,
                    extension=Path(entry.name).suffix.lower(),
                    size_bytes=entry_stat.st_size,
                    modified_at=modified_at,
                    sha256=sha256_digest,
                    is_symlink=is_symlink,
                )
            )


def scan_directory(
    target_dir: Path | str,
    *,
    compute_hashes: bool = True,
    follow_symlinks: bool = False,
    logger: logging.Logger | None = None,
) -> ScanResult:
    """Safely and recursively scan ``target_dir`` for regular files in read-only mode.

    Args:
        target_dir: Root directory to scan.
        compute_hashes: Whether to calculate SHA-256 digests for discovered regular files.
        follow_symlinks: Whether to follow symbolic links (disabled by default for safety).
        logger: Optional logger for scan progress and warnings.

    Returns:
        ``ScanResult`` containing sorted ``FileMetadata`` entries and any ``ScanErrorRecord``
        entries captured during traversal.

    Raises:
        InvalidTargetError: If ``target_dir`` does not exist, is not a directory, or is a
            symbolic link when ``follow_symlinks=False``.
    """
    root_path = Path(target_dir)
    root_stat = _validate_target_directory(root_path, follow_symlinks=follow_symlinks)
    resolved_root = root_path.resolve() if follow_symlinks else root_path

    result = ScanResult(target_path=str(resolved_root))
    visited_dirs: set[tuple[int, int]] = set()
    if root_stat.st_ino != 0:
        visited_dirs.add((root_stat.st_dev, root_stat.st_ino))

    if logger is not None:
        logger.info("Starting read-only directory scan: '%s'", sanitize_text(str(resolved_root)))

    _scan_dir_recursive(
        resolved_root,
        resolved_root,
        compute_hashes=compute_hashes,
        follow_symlinks=follow_symlinks,
        visited_dirs=visited_dirs,
        result=result,
        logger=logger,
    )

    result.files.sort(key=lambda item: item.path)
    if logger is not None:
        logger.info(
            "Scan finished: %d file(s) discovered, %d error(s), %d symlink(s) skipped",
            len(result.files),
            len(result.errors),
            result.skipped_symlinks,
        )
    return result
