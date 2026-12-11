# Automated File Security & Threat Detection System

A defensive, strictly read-only Python 3.11+ CLI application that recursively scans directories, calculates streaming SHA-256 hashes, evaluates configurable file-extension and harmless simulated signature rules, classifies risks (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`), and generates structured JSON and human-readable security reports.

> **Important Security Disclaimer:**
> Reported findings indicate **suspicious characteristics or harmless simulated test indicators only**. They are **not proof of active malware**, and clean scan results do not guarantee a directory is free of threats. The scanner never executes, deletes, quarantines, or modifies scanned files.

---

## Architecture

The project is built as a modular, pipeline-driven Python package under `src/file_scanner/`:

1. **CLI & Config (`cli.py`, `config.py`):** Validates CLI arguments, rejects unsafe output paths, sets up logging, and validates JSON rule files without `eval` or `pickle`.
2. **Discovery & Hashing (`scanner.py`, `hasher.py`):** Performs safe recursive `os.scandir` traversal of regular files only and computes SHA-256 digests in 64 KiB read-only binary chunks.
3. **Detection Engine (`detectors/`):** Runs stateless `Detector` plugins (`ExtensionDetector` and `SignatureDetector`).
4. **Risk Classifier (`classifier.py`):** Aggregates findings per file into deterministic `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` severities.
5. **Reporting & Logging (`reporter.py`, `logger.py`):** Outputs schema-versioned JSON reports, sanitized terminal/text reports, and ISO-8601 UTC logs.

See [docs/architecture.md](docs/architecture.md) for the complete architecture, data flow, and security boundary documentation.

---

## Technology Stack

- **Language:** Python 3.11+ (zero external runtime dependencies)
- **Testing & Coverage:** `pytest`, `pytest-cov`
- **Linting & Formatting:** `ruff`
- **Containerization:** Docker (`python:3.11-slim` multi-stage build, non-root `appuser`)
- **CI/CD:** GitHub Actions (Python 3.11 & 3.12 matrix, Ruff, Pytest + 85% coverage gate, Docker smoke test)

---

## Core Features

- Recursively scans nested directories while skipping symlinks, broken symlinks, and special files (FIFOs, sockets, devices).
- Prevents infinite directory loops using `(st_dev, st_ino)` tracking.
- Computes SHA-256 digests with constant `O(1)` memory usage (64 KiB chunks).
- Detects configurable high/medium-risk extensions and deceptive double extensions (e.g., `invoice.pdf.exe`) while ignoring dotfiles (`.gitignore`, `.env.local`) and benign compound extensions (`.tar.gz`).
- Matches harmless simulated SHA-256 hashes and bounded content markers (`SIMULATED-THREAT-TEST-SIGNATURE-V1`).
- Classifies findings into `LOW`, `MEDIUM`, `HIGH`, and `CRITICAL` with deterministic escalation rules.
- Generates JSON and human-readable reports plus timestamped ISO-8601 UTC logs.
- Isolates `PermissionError` and `OSError` per entry so scans complete without crashing.

---

## Folder Structure

```text
file-security-threat-detection/
├── .github/workflows/
│   └── ci.yml                       # GitHub Actions CI pipeline
├── benchmarks/
│   └── benchmark_scan.py            # Reproducible synthetic throughput & memory benchmark
├── config/
│   └── default_rules.json           # Configurable detection & classification rules
├── docs/
│   └── architecture.md              # Architecture & threat model documentation
├── src/
│   └── file_scanner/
│       ├── detectors/
│       │   ├── __init__.py
│       │   ├── base.py              # Detector Protocol
│       │   ├── extension.py         # Suspicious & double-extension detector
│       │   └── signature.py         # Harmless simulated hash & marker detector
│       ├── __init__.py
│       ├── __main__.py              # `python -m file_scanner` entry point
│       ├── classifier.py            # Risk classification & pipeline orchestration
│       ├── cli.py                   # Argparse CLI & exit code handling
│       ├── config.py                # Strict JSON rule loader & validator
│       ├── default_rules.json       # Packaged copy of default rules for wheels/Docker
│       ├── exceptions.py            # Custom exception hierarchy
│       ├── hasher.py                # 64 KiB read-only SHA-256 hasher
│       ├── logger.py                # ISO-8601 UTC logger with no duplicate handlers
│       ├── models.py                # Typed dataclasses, Severity enum, sanitize_text
│       ├── reporter.py              # JSON & text formatters + path safety checks
│       └── scanner.py               # Safe recursive directory scanner
├── tests/
│   ├── fixtures/                    # Harmless synthetic test fixtures
│   ├── integration/                 # Pipeline, scanner/hasher, and CLI integration tests
│   └── unit/                        # Unit & security-hardening regression tests
├── .dockerignore
├── .gitignore
├── Dockerfile
├── pyproject.toml
└── README.md
```

---

## Installation

### Local Setup (Python 3.11+)

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

If running directly from source without installing via `pip`:

```bash
# Linux / macOS:
PYTHONPATH=src python -m file_scanner --help

# Windows PowerShell:
$env:PYTHONPATH="src"; python -m file_scanner --help
```

---

## Local Execution Examples

Show CLI options:

```bash
file-scanner --help
```

Scan a directory and emit JSON, text, and log files:

```bash
file-scanner \
  --target ./tests/fixtures \
  --rules ./config/default_rules.json \
  --output-json ./reports/scan.json \
  --output-text ./reports/scan.txt \
  --log-file ./logs/scan.log \
  --verbose
```

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Scan completed cleanly with zero suspicious findings. |
| `1` | Configuration, target validation, scanning, or report-writing error. |
| `2` | Scan completed with one or more suspicious findings. |

### Custom JSON Rules Configuration

By default, the scanner loads [config/default_rules.json](config/default_rules.json) (and its packaged copy [src/file_scanner/default_rules.json](src/file_scanner/default_rules.json) inside installed wheels/containers). You can pass a custom JSON file via `--rules` with the following validated schema:

```json
{
  "schema_version": "1.0",
  "max_file_scan_bytes": 1048576,
  "suspicious_extensions": {
    "high_risk": [".exe", ".ps1", ".bat", ".sh", ".vbs"],
    "medium_risk": [".zip", ".docm", ".xlsm"]
  },
  "benign_document_extensions": [".pdf", ".docx", ".txt", ".jpg"],
  "benign_compound_extensions": [".tar.gz", ".tar.bz2"],
  "simulated_signatures": {
    "hashes": [
      {
        "id": "SIM-HASH-001",
        "sha256": "<64-char lowercase hex sha256>",
        "description": "Harmless synthetic test fixture signature",
        "severity": "CRITICAL"
      }
    ],
    "patterns": [
      {
        "id": "SIM-PAT-001",
        "pattern": "SIMULATED-THREAT-TEST-SIGNATURE-V1",
        "description": "Harmless synthetic marker string",
        "severity": "CRITICAL"
      }
    ]
  },
  "classification": {
    "double_extension_severity": "HIGH",
    "high_risk_extension_severity": "MEDIUM",
    "medium_risk_extension_severity": "LOW",
    "multi_finding_escalation": true
  }
}
```

> Configuration files are loaded exclusively with `json.loads` (bounded to 1 MiB) and strictly validated for types, extension safety, non-overlapping risk lists, and 64-character SHA-256 format.

---

## Docker Build & Safe Read-Only Execution

Build the hardened multi-stage image (runs as non-root `appuser`):

```bash
docker build -t file-security-scanner .
```

Run a read-only scan mounting the target directory as `:ro` and writing reports to a separate `/reports` mount, with all Linux capabilities dropped:

```bash
mkdir -p reports
docker run --rm \
  --cap-drop=ALL \
  --security-opt=no-new-privileges \
  -v "$(pwd)/tests/fixtures:/scan:ro" \
  -v "$(pwd)/reports:/reports" \
  file-security-scanner \
  --target /scan \
  --output-json /reports/scan.json \
  --output-text /reports/scan.txt
```

> **Container Security Rules:** Never run the scanner container with `--privileged`, root user overrides, or a mounted Docker socket (`/var/run/docker.sock`).

---

## GitHub Actions CI/CD

The workflow in [.github/workflows/ci.yml](.github/workflows/ci.yml) runs automatically on `push` and `pull_request` targeting `main`:

1. Tests across Python `3.11` and `3.12` on `ubuntu-latest`.
2. Enforces `ruff check src tests` and `ruff format --check src tests`.
3. Runs `pytest --cov=file_scanner --cov-report=term-missing --cov-fail-under=85`.
4. Builds the Docker image, verifies the container runs as `appuser`, executes a read-only `:ro` smoke scan against `tests/fixtures/`, and validates the generated JSON report.

---

## Testing & Linting Commands

```bash
# Run complete test suite
pytest

# Run unit or integration tests separately
pytest tests/unit
pytest tests/integration

# Run tests with coverage enforcement
pytest --cov=file_scanner --cov-report=term-missing --cov-fail-under=85

# Run Ruff lint and format checks
ruff check src tests
ruff format --check src tests
```

---

## Performance Benchmarks

Reproducible benchmark executed with [benchmarks/benchmark_scan.py](benchmarks/benchmark_scan.py) (`scan_directory` + `classify_scan` + `format_json_report`, with Python `tracemalloc` active):

- **Environment:** Python `3.13.7`, `Windows-11-10.0.26300-SP0`, `12` CPUs
- **Synthetic dataset:** Harmless generated `.txt`, `.json`, `.ps1`, `.pdf.exe`, and `SIMULATED-THREAT-TEST-SIGNATURE-V1` files distributed across 10 subdirectories (`~5.1 KiB` average file size)

| Dataset Size | Files Discovered | Files Hashed | Avg File Size (bytes) | Duration (s) | Throughput (files/sec) | Peak Traced Memory (MiB) |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 100 | 100 | 100 | 5,121.2 | 0.472 | 211.8 | 0.23 |
| 1,000 | 1,000 | 1,000 | 5,088.6 | 4.296 | 232.8 | 3.09 |
| 5,000 | 5,000 | 5,000 | 5,088.6 | 21.556 | 232.0 | 11.74 |

Reproduce locally:

```bash
PYTHONPATH=src python benchmarks/benchmark_scan.py
```

---

## Sample Reports

### Sample Terminal Output

```text
========================================================================
FILE SECURITY & THREAT DETECTION REPORT
========================================================================
Scan ID        : 3d21f45f-875f-4e40-8c2d-e3ed607eb9ab
Schema Version : 1.0
Target         : /scan
Started (UTC)  : 2026-12-11T14:13:42+00:00
Completed (UTC): 2026-12-11T14:13:42+00:00

SUMMARY
------------------------------------------------------------------------
Total entries discovered : 3
Files scanned            : 3
Clean files              : 1
Suspicious files         : 2
Skipped symlinks         : 0
Skipped special files    : 0
Scan errors              : 0
Total bytes scanned      : 231

SEVERITY BREAKDOWN
------------------------------------------------------------------------
  LOW     : 0
  MEDIUM  : 0
  HIGH    : 1
  CRITICAL: 1

FINDINGS
------------------------------------------------------------------------
  [HIGH] invoice.pdf.exe
    SHA-256: ...
    - (HIGH) EXT-DOUBLE-001 [extension]: Deceptive double extension '.pdf.exe' detected; extension pattern is suspicious but does not confirm malware.
  [CRITICAL] simulated_signature.txt
    SHA-256: ...
    - (CRITICAL) SIM-PAT-001 [signature]: Simulated test indicator matched via bounded content marker (SIM-PAT-001: Harmless synthetic marker string used for defensive signature tests). Safe synthetic fixture indicator only.

ERRORS & WARNINGS
------------------------------------------------------------------------
  None.

Notice: Reported findings indicate suspicious characteristics or harmless simulated test indicators only; they are not proof of active malware.
========================================================================
```

### Sample JSON Report

```json
{
  "schema_version": "1.0",
  "scan_id": "3d21f45f-875f-4e40-8c2d-e3ed607eb9ab",
  "started_at_utc": "2026-12-11T14:13:42+00:00",
  "completed_at_utc": "2026-12-11T14:13:42+00:00",
  "target_directory": "/scan",
  "notice": "Notice: Reported findings indicate suspicious characteristics or harmless simulated test indicators only; they are not proof of active malware.",
  "summary": {
    "total_files_discovered": 3,
    "files_scanned_successfully": 3,
    "clean_files_count": 1,
    "suspicious_files_count": 2,
    "total_findings_count": 2,
    "total_bytes_scanned": 231,
    "highest_severity": "CRITICAL",
    "severity_counts": {
      "LOW": 0,
      "MEDIUM": 0,
      "HIGH": 1,
      "CRITICAL": 1
    },
    "skipped": {
      "symlinks": 0,
      "special_files": 0
    },
    "error_count": 0
  },
  "clean_files": ["benign_readme.txt"],
  "suspicious_files": [],
  "files": [],
  "errors": []
}
```

---

## Security Design

- **Read-Only File Access:** Every file read uses `"rb"` mode; there are no delete, move, quarantine, or `subprocess` execution paths for scanned files.
- **Symlink & Special-File Safety:** Symbolic links and special files (FIFOs, sockets, block/character devices) are skipped via `lstat()`/`os.scandir()` before opening.
- **Safe Output Path Validation:** Reports and log files are blocked from writing inside `--target` or onto symbolic links.
- **Control-Character Sanitization:** Paths and error messages are stripped of ANSI escape sequences, `\r`, `\n`, `\t`, and null bytes before entering logs, console output, or reports.
- **Safe Config Parsing:** Uses `json.loads` only with a 1 MiB file size cap and strict schema validation.

---

## Known Limitations

- **Does not detect real malware:** Signatures are strictly harmless synthetic indicators (`SIMULATED-THREAT-TEST-SIGNATURE-V1` and test SHA-256 hashes), not live antivirus threat feeds.
- **No magic-byte or archive inspection:** Does not inspect file headers (ELF/PE) or unpack `.zip`/`.tar.gz` archives.
- **Bounded content inspection:** Content marker matching stops at `max_file_scan_bytes` (default `1 MiB`).
- **Windows vs. POSIX permissions:** Symlink and FIFO integration tests run natively on Linux/Ubuntu and use portable mocks on unprivileged Windows environments.

---

## Future Improvements

- Magic-byte / MIME mismatch detector (comparing file header bytes against extension).
- Shannon entropy calculation for detecting packed/obfuscated binaries.
- Optional SARIF report output for native GitHub Code Scanning integration.
- Configurable ignore/exclusion globs (e.g., skipping `.git/` or `node_modules/`).
