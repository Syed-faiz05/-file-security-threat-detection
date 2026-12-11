"""Reproducible performance benchmark for the read-only file security scanner."""

from __future__ import annotations

import os
import platform
import sys
import tempfile
import time
import tracemalloc
from dataclasses import dataclass
from pathlib import Path

from file_scanner.classifier import classify_scan
from file_scanner.config import load_rules
from file_scanner.reporter import format_json_report
from file_scanner.scanner import scan_directory


@dataclass(frozen=True, slots=True)
class BenchmarkResult:
    """Measured performance metrics for a single synthetic dataset run."""

    target_count: int
    files_discovered: int
    files_hashed: int
    suspicious_files: int
    total_bytes: int
    avg_file_bytes: float
    duration_seconds: float
    files_per_second: float
    peak_traced_mib: float


def _populate_synthetic_dataset(root: Path, file_count: int) -> None:
    """Create deterministic, harmless synthetic files across nested directories."""
    benign_payload = b"Harmless benchmark text line for SHA-256 streaming throughput.\n" * 64
    larger_payload = b"Benign structured audit record data.\n" * 256
    marker_payload = (
        b"Synthetic wrapper header\nSIMULATED-THREAT-TEST-SIGNATURE-V1\n"
        + benign_payload
    )

    subdirs = [root / f"dir_{idx}" for idx in range(10)]
    for subdir in subdirs:
        subdir.mkdir(parents=True, exist_ok=True)

    for idx in range(file_count):
        folder = subdirs[idx % len(subdirs)]
        if idx % 50 == 0:
            path = folder / f"sim_marker_{idx:04d}.txt"
            path.write_bytes(marker_payload)
        elif idx % 33 == 0:
            path = folder / f"invoice_{idx:04d}.pdf.exe"
            path.write_bytes(benign_payload)
        elif idx % 10 == 0:
            path = folder / f"script_{idx:04d}.ps1"
            path.write_bytes(benign_payload)
        elif idx % 4 == 0:
            path = folder / f"data_{idx:04d}.json"
            path.write_bytes(larger_payload)
        else:
            path = folder / f"doc_{idx:04d}.txt"
            path.write_bytes(benign_payload)


def run_benchmark(file_count: int) -> BenchmarkResult:
    """Generate ``file_count`` harmless synthetic files and measure scan performance."""
    rules = load_rules()
    with tempfile.TemporaryDirectory(prefix=f"fstd_bench_{file_count}_") as tmp_dir:
        target = Path(tmp_dir)
        _populate_synthetic_dataset(target, file_count)

        tracemalloc.start()
        start = time.perf_counter()

        scan_result = scan_directory(target, compute_hashes=True, follow_symlinks=False)
        report = classify_scan(scan_result, rules)
        _ = format_json_report(report)

        elapsed = time.perf_counter() - start
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    hashed_count = sum(1 for item in report.scanned_files if item.sha256 is not None)
    avg_bytes = (
        report.total_bytes_scanned / report.total_files_scanned
        if report.total_files_scanned > 0
        else 0.0
    )
    throughput = report.total_files_scanned / elapsed if elapsed > 0 else 0.0

    return BenchmarkResult(
        target_count=file_count,
        files_discovered=report.total_files_scanned,
        files_hashed=hashed_count,
        suspicious_files=report.flagged_file_count,
        total_bytes=report.total_bytes_scanned,
        avg_file_bytes=avg_bytes,
        duration_seconds=elapsed,
        files_per_second=throughput,
        peak_traced_mib=peak_bytes / (1024 * 1024),
    )


def main() -> None:
    """Run benchmarks for 100, 1,000, and 5,000 synthetic files and print results."""
    print(f"Python: {sys.version.split()[0]} | OS: {platform.platform()} | CPUs: {os.cpu_count()}")
    print(
        f"{'Dataset':>8} | {'Discovered':>10} | {'Hashed':>8} | {'Avg Bytes':>10} | "
        f"{'Duration (s)':>12} | {'Files/sec':>10} | {'Peak Mem (MiB)':>14}"
    )
    print("-" * 88)
    for size in (100, 1000, 5000):
        res = run_benchmark(size)
        print(
            f"{res.target_count:>8} | {res.files_discovered:>10} | {res.files_hashed:>8} | "
            f"{res.avg_file_bytes:>10.1f} | {res.duration_seconds:>12.3f} | "
            f"{res.files_per_second:>10.1f} | {res.peak_traced_mib:>14.2f}"
        )


if __name__ == "__main__":
    main()
