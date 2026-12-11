"""Stateless detection plugins for the file security scanner."""

from file_scanner.detectors.base import Detector
from file_scanner.detectors.extension import ExtensionDetector
from file_scanner.detectors.signature import SignatureDetector

__all__ = [
    "Detector",
    "ExtensionDetector",
    "SignatureDetector",
]
