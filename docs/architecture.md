# System Architecture & Security Design

This document describes the architecture, data flow, detection pipeline, risk classification model, and defensive security boundaries of the **Automated File Security & Threat Detection System**.

---

## 1. System Architecture

The application follows a **layered, pipeline-driven modular architecture** packaged under a standard `src/` layout with zero third-party runtime dependencies:

```text
+-------------------------------------------------------------------+
| CLI & Configuration Layer (cli.py, __main__.py, config.py)        |
| - Parses arguments, validates output paths, loads JSON rules      |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| Safe File Discovery & Hashing Layer (scanner.py, hasher.py)       |
| - Read-only os.scandir walk, loop & special-file guards           |
| - Fixed 64 KiB chunked SHA-256 hashing                            |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| Stateless Detection Engine (detectors/base.py, extension.py,      |
|                             signature.py)                         |
| - Uniform Detector Protocol returning DetectionFinding lists      |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| Risk Classifier (classifier.py)                                   |
| - Aggregates findings per file, computes deterministic Severity   |
| - Tallies LOW / MEDIUM / HIGH / CRITICAL summary counts           |
+-------------------------------------------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
| Reporting & Audit Logging Layer (reporter.py, logger.py)          |
| - Schema-versioned JSON + sanitized human-readable text reports   |
| - ISO-8601 UTC logging without duplicate handlers                 |
+-------------------------------------------------------------------+
```

### Design Principles
- **Strict Separation of I/O, Detection, and Reporting:** Detectors never perform directory traversal or report formatting, making every layer independently unit-testable.
- **Zero Heavy Runtime Dependencies:** The core engine uses only Python 3.11+ standard library modules (`pathlib`, `hashlib`, `dataclasses`, `json`, `argparse`, `logging`, `stat`).
- **Immutable Core Findings & Metadata:** `FileMetadata`, `DetectionFinding`, and `ScanErrorRecord` are frozen dataclasses validated on construction.

---

## 2. Data Flow

1. **Pre-flight Validation (`cli.py`, `reporter.py`, `config.py`):**
   - Output paths (`--output-json`, `--output-text`, `--log-file`) are resolved and verified **not** to reside inside `--target` or target a symbolic link.
   - Logging initializes with ISO-8601 UTC timestamps (`logger.py`).
   - Rule JSON is loaded strictly with `json.loads` (`config.py`), enforcing a `1 MiB` config size cap, strict field types, and normalized extensions/hashes.
2. **Directory Traversal & Hashing (`scanner.py`, `hasher.py`):**
   - `scan_directory` validates the root directory and walks recursively via `os.scandir`.
   - Regular files (`stat.S_ISREG`) are hashed in `"rb"` mode using 64 KiB chunks (`CHUNK_SIZE = 65_536`).
   - Any `PermissionError`, `FileNotFoundError`, `FileReadError`, or `OSError` is captured in `ScanErrorRecord` without aborting the scan.
3. **Detection Pipeline (`detectors/`):**
   - Each `FileMetadata` (plus bounded disk path) passes sequentially through `ExtensionDetector` and `SignatureDetector`.
4. **Classification & Aggregation (`classifier.py`):**
   - `classify_scan` computes each flagged file's final `Severity` and produces a `ScanReport` with per-level summary counts.
5. **Report Emission (`reporter.py`):**
   - Generates UTF-8 JSON and human-readable text summaries with control-character sanitization.

---

## 3. Detection Pipeline

All detectors conform to the `@runtime_checkable` `Detector` `Protocol` (`detectors/base.py`):

* **Extension Analysis (`detectors/extension.py`):**
  - Inspects `Path(filename.lower()).suffixes`.
  - Ignores dotfiles (`.gitignore`, `.env.local`) and configured benign compound extensions (`.tar.gz`, `.tar.bz2`, `.tar.xz`, `.tar.zst`).
  - Flags deceptive double extensions (`EXT-DOUBLE-001`) where a benign document/media extension precedes a high-risk executable/script extension (e.g., `invoice.pdf.exe`).
  - Flags single high-risk (`EXT-HIGH-001`) and medium-risk (`EXT-MED-001`) extensions.
* **Simulated Signature Analysis (`detectors/signature.py`):**
  - Matches SHA-256 digests against configured synthetic indicator hashes (`SIM-HASH-001`).
  - Performs a bounded, chunked read-only scan up to `rules.max_file_scan_bytes` (maintaining a rolling `max_pattern_len - 1` overlap across chunks) for harmless test markers such as `SIMULATED-THREAT-TEST-SIGNATURE-V1` (`SIM-PAT-001`).

---

## 4. Risk Classification

`classifier.py` maps each file's findings deterministically:

| Condition | Default Severity | Notes |
| :--- | :--- | :--- |
| Zero findings | `None` (Clean) | File is listed in `clean_files`, not `suspicious_files`. |
| Medium-risk archive/macro extension | `LOW` | Informational indicator (e.g., `.zip`, `.docm`). |
| High-risk script/executable extension | `MEDIUM` | Single suspicious extension (e.g., `.exe`, `.ps1`). |
| Deceptive double extension | `HIGH` | Masquerading pattern (e.g., `.pdf.exe`, `.jpg.vbs`). |
| Harmless simulated signature match | `CRITICAL` | Exact synthetic SHA-256 or marker match. |

When `multi_finding_escalation` is enabled and multiple findings co-occur on the same file:
- `LOW` + additional finding(s) escalates to `MEDIUM`.
- `MEDIUM` + additional finding(s) escalates to `HIGH`.
- Two or more `HIGH` findings escalate to `CRITICAL`.

---

## 5. Security Boundaries

1. **Strictly Read-Only Posture:** Target files are only opened in `"rb"` mode; no code paths delete, rename, quarantine, or execute scanned files.
2. **Symlink & Loop Isolation:** `follow_symlinks=False` skips both valid and broken symlinks; `(st_dev, st_ino)` tracking prevents recursive directory loops.
3. **Special-File Exclusion:** Only `stat.S_ISREG` files are opened; FIFOs, sockets, and device nodes are skipped after `lstat`.
4. **Bounded Memory:** 64 KiB streaming reads for SHA-256 and `max_file_scan_bytes` caps prevent OOM exhaustion on multi-gigabyte files.
5. **Injection & Path Guards:** Null-byte paths are rejected, ANSI/CRLF characters are stripped by `sanitize_text()`, and reports/logs are blocked from writing inside the scanned directory or onto symlinks.
6. **Container Least Privilege:** The Docker image runs as non-root `appuser` and documents `:ro` target mounts with `--cap-drop=ALL --security-opt=no-new-privileges`.
