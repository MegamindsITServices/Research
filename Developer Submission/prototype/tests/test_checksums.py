"""The artifact manifest has to mean the same thing on every platform."""

from __future__ import annotations

from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from build_checksums import ARTIFACTS, BINARY_SUFFIXES, sha256  # noqa: E402


def test_text_hashes_the_same_whatever_the_line_endings(tmp_path: Path) -> None:
    """CRLF and LF of identical content must hash alike.

    This is the bug the manifest shipped with. Git hands text to the working
    tree in the platform's line endings, so the pinned OWASP ground truth was
    CRLF on Windows and LF on Linux. Hashing raw bytes recorded two different
    values for one file, and a Linux reviewer running --check saw what looked
    like tampering.
    """
    crlf = tmp_path / "a.csv"
    crlf.write_bytes(b"name,expected\r\nBenchmarkTest00001,true\r\n")
    lf = tmp_path / "b.csv"
    lf.write_bytes(b"name,expected\nBenchmarkTest00001,true\n")

    assert sha256(crlf) == sha256(lf)


def test_binaries_are_hashed_byte_for_byte(tmp_path: Path) -> None:
    """Normalising a binary would corrupt it, so byte sequences must stay distinct."""
    one = tmp_path / "a.png"
    one.write_bytes(b"\x89PNG\r\n\x1a\n\x00\r\n")
    two = tmp_path / "b.png"
    two.write_bytes(b"\x89PNG\n\x1a\n\x00\n")

    assert sha256(one) != sha256(two)
    assert ".png" in BINARY_SUFFIXES


def test_every_listed_artifact_exists() -> None:
    """A manifest that names a missing file is a manifest nobody can verify."""
    root = Path(__file__).resolve().parents[1]
    missing = [rel for paths in ARTIFACTS.values() for rel in paths if not (root / rel).exists()]
    assert missing == []
