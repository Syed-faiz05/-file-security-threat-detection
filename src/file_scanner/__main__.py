"""Module execution entry point for ``python -m file_scanner``."""

import sys

from file_scanner.cli import main

if __name__ == "__main__":
    sys.exit(main())
