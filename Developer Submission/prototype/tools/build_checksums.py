"""Write a SHA-256 manifest of every artifact a published number depends on.

The point is tamper-evidence, not backup. Any file listed here can change the
results, so a changed hash should be a deliberate act somebody can point at,
rather than something a reviewer discovers by finding two copies that disagree.

The ground truth is listed by hash but is not in Git: it is GPL-2.0 and fetched
by commit, so its entry is recorded only when it is present locally. Everything
else is tracked and always hashable.

Run:
    python tools/build_checksums.py            # write results/checksums.json
    python tools/build_checksums.py --check     # verify, write nothing
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "results" / "checksums.json"

# Grouped the way a reader thinks about them, not the way the filesystem does.
ARTIFACTS: dict[str, list[str]] = {
    "inputs frozen before the arms ran": [
        "prompts/stride-system.txt",
        "prompts/benchmark-architecture.md",
        "prompts/benchmark-architecture-coverage.md",
        "prompts/benchmark-architecture-menu.md",
        "schemas/threat-model.schema.json",
        "rules/catalog.json",
        "rules/cwe-equivalence.json",
        "configs/experiment.toml",
    ],
    "the scan every number reconstructs from": [
        "results/armB/full-catalogue.json",
    ],
    "captured model samples": [
        "results/armC1/samples.json",
        "results/armC2/samples.json",
        "results/armE/samples.json",
    ],
    "provenance freezes": [
        "results/armC1/prompt-freeze.json",
        "results/armC2/prompt-freeze.json",
        "results/armE/prompt-freeze.json",
    ],
    "derived results": [
        "results/armC1/selection.json",
        "results/armC2/selection.json",
        "results/armE/selection.json",
        "results/armB/all-subsets.json",
        "results/runtime.json",
    ],
    "figures": [
        "figures/fig1-cost-distribution.png",
        "figures/fig2-alert-cost.png",
        "figures/fig3-selection-vs-chance.png",
        "figures/fig4-runtime.png",
    ],
}

# Not in Git, so hashed only when a local fetch has put it there.
OPTIONAL = ["data/raw/owasp-benchmark-java/expectedresults-1.2.csv"]


# Hashed byte-for-byte. Everything else is text and gets its line endings
# normalised first, because git hands text to the working tree in the platform's
# own line endings and the raw bytes then differ by platform.
BINARY_SUFFIXES = {".png", ".pdf", ".zip", ".gz"}


def sha256(path: Path) -> str:
    """Hash a file, collapsing CRLF to LF on text so the manifest is portable.

    Hashing raw working-tree bytes made this platform-dependent and it showed:
    the pinned OWASP ground truth checked out CRLF on Windows and LF on Linux,
    the same commit hashed two different ways, and a Linux reviewer running
    --check saw a mismatch that read as tampering. The file was identical. Text
    is now hashed with CRLF collapsed to LF, so the manifest describes content
    rather than checkout settings. Binaries are hashed as they are.
    """
    data = path.read_bytes()
    if path.suffix.lower() not in BINARY_SUFFIXES:
        data = data.replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def collect() -> dict[str, dict[str, str]]:
    manifest: dict[str, dict[str, str]] = {}
    for group, paths in ARTIFACTS.items():
        manifest[group] = {rel: sha256(ROOT / rel) for rel in paths}
    present = {rel: sha256(ROOT / rel) for rel in OPTIONAL if (ROOT / rel).exists()}
    if present:
        manifest["fetched, not in git"] = present
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify without writing")
    args = parser.parse_args()

    current = collect()

    if not args.check:
        document = {
            "_hashing": (
                "SHA-256. Text files are hashed with CRLF collapsed to LF so the manifest is "
                "the same on Windows and Linux; a git checkout changes line endings and would "
                "otherwise change the hash of an identical file. Binaries "
                f"({', '.join(sorted(BINARY_SUFFIXES))}) are hashed as-is."
            ),
            **current,
        }
        MANIFEST.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
        total = sum(len(group) for group in current.values())
        print(f"Wrote {total} hashes to {MANIFEST.relative_to(ROOT)}")
        return 0

    if not MANIFEST.exists():
        print(f"No manifest at {MANIFEST.relative_to(ROOT)}. Run without --check to write one.")
        return 2

    recorded = json.loads(MANIFEST.read_text(encoding="utf-8"))
    drifted: list[str] = []
    for group, entries in current.items():
        for rel, digest in entries.items():
            was = recorded.get(group, {}).get(rel)
            if was is None:
                drifted.append(f"{rel}: not in the manifest")
            elif was != digest:
                drifted.append(f"{rel}: {was[:12]} -> {digest[:12]}")

    if drifted:
        print("Artifacts changed since the manifest was written:")
        for line in drifted:
            print(f"  {line}")
        print("\nIf the change was deliberate, rerun without --check and commit both.")
        return 1

    total = sum(len(group) for group in current.values())
    print(f"All {total} artifact hashes match the manifest.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
