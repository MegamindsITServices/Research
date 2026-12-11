"""The delivered folder must not cite a document it does not contain.

The submission shipped only `docs/claims.md` while `prototype/README.md` and
claims.md itself pointed at six other pages. Every one of those was a dead link
for a reviewer reading the delivery, and an auditor found them before we did.

The fix was to ship the transitive closure. This keeps it closed: add a
reference to a new page without adding the page, and this fails.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from build_submission import DOCS  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DOCS_DIR = ROOT / "docs"

REFERENCE = re.compile(r"`(?:\.\./)?docs/([a-z0-9-]+\.md)`|`([a-z0-9-]+-(?:result|brief|bug)\.md)`")


def referenced_by(text: str) -> set[str]:
    return {m.group(1) or m.group(2) for m in REFERENCE.finditer(text)}


def test_every_shipped_doc_exists() -> None:
    missing = [name for name in DOCS if not (DOCS_DIR / name).exists()]
    assert missing == [], f"build_submission would copy files that are not there: {missing}"


def test_shipped_docs_are_closed_under_reference() -> None:
    """Anything a shipped page cites must itself be shipped."""
    shipped = set(DOCS)
    dangling: list[tuple[str, str]] = []

    for name in DOCS:
        for ref in referenced_by((DOCS_DIR / name).read_text(encoding="utf-8")):
            if ref not in shipped:
                dangling.append((name, ref))

    assert dangling == [], (
        "shipped docs cite pages the submission does not include, so the link is "
        f"dead in the delivered folder: {dangling}. Add them to DOCS."
    )


def test_prototype_docs_references_are_shipped() -> None:
    """The prototype's own pages travel with the delivery, so their links count too."""
    prototype = ROOT / "prototype"
    shipped = set(DOCS)
    dangling: list[tuple[str, str]] = []

    for page in (prototype / "README.md", prototype / "DEVELOPMENT.md"):
        for ref in referenced_by(page.read_text(encoding="utf-8")):
            if ref not in shipped:
                dangling.append((page.name, ref))

    assert dangling == [], f"prototype pages cite unshipped docs: {dangling}"
