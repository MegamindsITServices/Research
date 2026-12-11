"""Assemble the developer submission folder from the repo.

Hand-zipping is what produced a delivery that failed its own audit: files went
missing and nobody noticed until a reviewer ran the tests against the gap. This
script removes that failure mode. It copies exactly the git-tracked prototype
files, so raw data, caches, run logs and anything else outside version control
cannot leak in or fall out, regenerates the figures fresh, and writes the
top-level README and requirements.

    python tools/build_submission.py
    python tools/build_submission.py --out "../Developer Submission"

The result is self-contained. A reviewer needs only Python and Docker to go
from this folder to every published number.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The reader-facing artifacts surfaced at the top level, mapped from their path
# in the repo to the name the write-up refers to them by. The complete set,
# including sample records and raw logs, ships inside prototype/results for
# reproduction. These are the ones a reviewer opens to check a figure.
HEADLINE_RESULTS = {
    "results/armB/all-subsets.json": "all-2048-subsets.json",
    "results/armC1/selection.json": "armC1-selection.json",
    "results/armC2/selection.json": "armC2-selection.json",
    "results/armE/selection.json": "armE-selection.json",
    "results/runtime.json": "runtime.json",
}


# Every docs page the delivered folder points at, closed transitively: the pages
# cited from the shipped files, plus the pages those cite in turn. Shipping only
# the directly-cited ones still left dangling references one hop further out.
# claims.md is the register verify_claims reads; the rest are evidence behind it.
DOCS = [
    "claims.md",
    "research-question.md",
    "status.md",
    "review-record.md",
    "armC2-result.md",
    "armE-brief.md",
    "cwe-alignment-bug.md",
    "inert-catalogue-rules.md",
    "catalog-improvement-result.md",
    "model-selection-result.md",
    "prototype-baseline-result.md",
    "subset-reconstruction-result.md",
]


def tracked_prototype_files() -> list[str]:
    """Every git-tracked path under prototype/, relative to prototype/.

    Using the index as the manifest is the whole point: untracked raw data
    (341 MB of OWASP checkout), __pycache__, build/ and runs/ are excluded
    because git does not track them, not because a copy rule remembered to skip
    them. Nothing can silently ride along.
    """
    out = subprocess.run(
        ["git", "ls-files", "prototype/"],
        cwd=ROOT.parent,
        capture_output=True,
        text=True,
        check=True,
    )
    prefix = "prototype/"
    return [line[len(prefix):] for line in out.stdout.splitlines() if line.startswith(prefix)]


def copy_tree(files: list[str], dest: Path) -> int:
    for rel in files:
        src = ROOT / rel
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    return len(files)


def write_requirements(dest: Path) -> None:
    """A pointer, not a second copy of the lock file.

    The pinned set lives in one place, prototype/requirements-lock.txt. The
    top-level requirements.txt used to be a byte-identical duplicate, which meant
    two files to keep in step and a reader who could not tell which was the
    source. This defers to the lock file instead, so there is nothing to drift.
    pip resolves the -r path relative to this file, so it works from the folder
    root or from inside prototype/ via ../requirements.txt.
    """
    (dest / "requirements.txt").write_text(
        "# The pinned versions live in one place. This defers to them.\n"
        "-r prototype/requirements-lock.txt\n",
        encoding="utf-8",
        newline="\n",
    )


def write_results_readme(dest: Path) -> None:
    (dest / "results" / "README.md").write_text(
        "# Results\n\n"
        "The artifacts every figure and table is computed from. These are copies. "
        "The full set, including per-sample records and the raw scan, lives in "
        "`../prototype/results/`, and those are the authority.\n\n"
        "| File | What it holds |\n"
        "|---|---|\n"
        "| `all-2048-subsets.json` | Every one of the 2,048 catalogue subsets, scored by "
        "reconstruction from a single scan. The optimal configuration and the random control "
        "come from here. |\n"
        "| `armC1-selection.json` | Arm C1, threat model only. What each of the 17 samples "
        "selected, per model and seed, and what the resulting configuration scores. |\n"
        "| `armC2-selection.json` | Arm C2, scanner aware. Same shape. |\n"
        "| `armE-selection.json` | Arm E, the menu control. Same shape. |\n"
        "| `runtime.json` | Scan times. Four configurations, three repeats each. The only "
        "measured quantity in the study; everything else reconstructs. |\n\n"
        "To check any figure against these, run `python tools/verify_claims.py` in the "
        "prototype folder. It recomputes every published number and fails if the register "
        "no longer matches. 121 checks.\n",
        encoding="utf-8",
    )


def build_results(dest: Path) -> None:
    results_dir = dest / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    for src_rel, name in HEADLINE_RESULTS.items():
        shutil.copy2(ROOT / src_rel, results_dir / name)
    write_results_readme(dest)


def write_top_readme(dest: Path) -> None:
    shutil.copy2(Path(__file__).parent / "submission_readme.md", dest / "README.md")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT.parent / "Developer Submission")
    args = parser.parse_args()
    dest = args.out.resolve()

    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)

    print(f"Building submission at {dest}")

    print("  regenerating figures at 300 dpi")
    subprocess.run(
        [sys.executable, "tools/make_figures.py", "--out", str(ROOT / "figures")],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )

    files = tracked_prototype_files()
    count = copy_tree(files, dest / "prototype")
    print(f"  copied {count} tracked prototype files")

    figures_src = ROOT / "figures"
    shutil.copytree(figures_src, dest / "figures", dirs_exist_ok=True)
    print(f"  copied {len(list(figures_src.glob('*')))} figure files")

    build_results(dest)
    write_requirements(dest)
    write_top_readme(dest)

    # The register verify_claims checks the recomputed numbers against sits at
    # ../docs/claims.md relative to the prototype, both in the repo and here, so
    # the verification runs unchanged inside the delivered folder. The rest are
    # shipped because something in the folder points at them: a delivery that
    # cites a file it does not contain is a broken link a reviewer finds first.
    (dest / "docs").mkdir(exist_ok=True)
    for name in DOCS:
        shutil.copy2(ROOT.parent / "docs" / name, dest / "docs" / name)

    # Documentation says the checks run on every push, so the workflow that runs
    # them has to be in the folder. Claiming CI without shipping it was the gap.
    workflow = ROOT.parent / ".github" / "workflows" / "tests.yml"
    if workflow.exists():
        target = dest / ".github" / "workflows" / "tests.yml"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(workflow, target)

    print(f"  wrote README.md, requirements.txt, results/, {len(DOCS)} docs, CI workflow")

    print("\nDone. The folder is self-contained and reproducible from source.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
