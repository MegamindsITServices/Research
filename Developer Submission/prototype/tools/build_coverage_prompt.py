"""Render the Arm C2 prompt: the Arm C1 spec plus a per-CWE baseline coverage table.

The coverage numbers are derived from a recorded full-catalogue scan, never typed
in by hand. Baseline findings are the non-`treatment.` findings in that scan, so
one scan yields the default rule set's per-category recall directly.

Integrity rules, from docs/research-question.md. This script is the only thing
that writes the C2 prompt, so the rules are enforced here rather than trusted to
whoever edits the file:

  - every catalogue category appears, in numeric CWE order
  - no sorting by coverage, no ranking, no highlighting, no annotation
  - no wording that names a selection strategy
  - CWE-501 is never singled out

Rebuild and print the hash:

    python tools/build_coverage_prompt.py --check
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from spec2scanner.scoring import load_ground_truth, score_cases  # noqa: E402
from spec2scanner.subsets import partition_report  # noqa: E402


# The eleven catalogue categories, in numeric CWE order. The order is fixed here
# and never derived from the data, so it cannot drift into a coverage ranking.
CATALOGUE = [
    ("CWE-22", "Path Traversal"),
    ("CWE-78", "OS Command Injection"),
    ("CWE-79", "Cross-Site Scripting"),
    ("CWE-89", "SQL Injection"),
    ("CWE-90", "LDAP Injection"),
    ("CWE-327", "Broken or Risky Cryptographic Algorithm"),
    ("CWE-328", "Weak Hash"),
    ("CWE-330", "Insufficient Randomness"),
    ("CWE-501", "Trust Boundary Violation"),
    ("CWE-614", "Sensitive Cookie Without Secure Flag"),
    ("CWE-643", "XPath Injection"),
]

PREAMBLE = """
## Static Analysis Coverage

The application is already scanned by a static analysis tool running its default
rule set. The table below reports what that default rule set currently detects.
For each weakness category it gives the number of vulnerable cases the
application contains, the number of those the default rule set reports, and the
resulting coverage. Categories are listed in numeric CWE order.
""".strip()


def coverage_rows(findings: Path, ground_truth: Path) -> list[tuple[str, str, int, int, float]]:
    cases = load_ground_truth(ground_truth)
    partition = partition_report(findings)

    rows = []
    for cwe, title in CATALOGUE:
        category = [case for case in cases if case.cwe == cwe]
        if not category:
            raise ValueError(f"no ground-truth cases for {cwe}")
        score = score_cases(category, partition.baseline, 0, 0)
        vulnerable = score.true_positive + score.false_negative
        rows.append((cwe, title, vulnerable, score.true_positive, score.recall))
    return rows


def render(rows: list[tuple[str, str, int, int, float]], spec: Path) -> str:
    lines = [spec.read_text(encoding="utf-8").rstrip(), "", PREAMBLE, ""]
    lines.append("| CWE | Category | Vulnerable cases | Detected by default rules | Coverage |")
    lines.append("|---|---|---:|---:|---:|")
    for cwe, title, vulnerable, detected, recall in rows:
        lines.append(f"| {cwe} | {title} | {vulnerable} | {detected} | {recall * 100:.1f}% |")
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[1]
    parser.add_argument("--findings", type=Path, default=root / "results/armB/full-catalogue.json")
    parser.add_argument(
        "--ground-truth",
        type=Path,
        default=root / "data/raw/owasp-benchmark-java/expectedresults-1.2.csv",
    )
    parser.add_argument("--spec", type=Path, default=root / "prompts/benchmark-architecture.md")
    parser.add_argument("--out", type=Path, default=root / "prompts/benchmark-architecture-coverage.md")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail if the rendered prompt differs from the frozen file on disk.",
    )
    args = parser.parse_args()

    rendered = render(coverage_rows(args.findings, args.ground_truth), args.spec)
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()

    if args.check:
        if not args.out.exists():
            raise SystemExit(f"frozen prompt missing: {args.out}")
        frozen = args.out.read_bytes().decode("utf-8")
        if frozen != rendered:
            raise SystemExit(f"frozen prompt differs from the scan-derived render: {args.out}")
        print(f"prompt matches the scan-derived render\nsha256 {digest}")
        return

    args.out.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {args.out}\nsha256 {digest}")


if __name__ == "__main__":
    main()
