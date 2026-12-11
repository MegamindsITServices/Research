"""Render the Arm E prompt: the Arm C1 spec plus the bare list of catalogue categories.

Arm E is the menu control. It differs from C2 by exactly one thing, which is that
the coverage numbers are gone, and from C1 by exactly one thing, which is that the
categories are named. So this renderer never opens the scan or the ground truth at
all. It cannot leak a coverage number because it never has one.

The category order comes from `CATALOGUE` in build_coverage_prompt.py, the same
constant C2 uses. Numeric CWE order is fixed in code, so it cannot drift into a
ranking.

Integrity rules, from docs/armE-brief.md. This script is the only thing that writes
the E prompt, so the rules are enforced here rather than trusted to whoever edits
the file:

  - every catalogue category appears, once, in numeric CWE order
  - no digits anywhere except inside the CWE identifiers themselves
  - no counts, no percentages, nothing quantitative
  - no wording that names a selection strategy or a target count
  - CWE-501 is never singled out

Rebuild and print the hash:

    python tools/build_menu_prompt.py --check
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from build_coverage_prompt import CATALOGUE  # noqa: E402


PREAMBLE = """
## Weakness Categories

The application is already scanned by a static analysis tool running its default
rule set. The table below names the weakness categories that tool's rules cover.
Categories are listed in numeric CWE order.
""".strip()


def render(spec: Path) -> str:
    lines = [spec.read_text(encoding="utf-8").rstrip(), "", PREAMBLE, ""]
    lines.append("| CWE | Category |")
    lines.append("|---|---|")
    for cwe, title in CATALOGUE:
        lines.append(f"| {cwe} | {title} |")
    return "\n".join(lines) + "\n"


def check_integrity(text: str) -> None:
    """Fail loudly rather than render an arm that is quietly worthless.

    The digit rule is the one that matters here. Arm E is defined by the absence of
    quantities, so a stray number of any kind destroys the only thing that separates
    it from C2.
    """
    rows = re.findall(r"^\| (CWE-\d+) \|", text, re.MULTILINE)
    expected = [cwe for cwe, _ in CATALOGUE]
    if rows != expected:
        raise SystemExit(f"categories are missing or out of numeric order: {rows}")

    for cwe in expected:
        if len(re.findall(rf"{cwe}\b", text)) != 1:
            raise SystemExit(f"{cwe} appears more than once, which singles it out")

    stripped = re.sub(r"CWE-\d+", "", text)
    stray = re.findall(r"\d", stripped)
    if stray:
        raise SystemExit(f"the prompt carries digits outside the CWE identifiers: {stray}")

    banned = [
        "gap",
        "miss",
        "uncovered",
        "weakest",
        "lowest",
        "highest",
        "prioriti",
        "focus on",
        "look for",
        "underperform",
        "improve coverage",
        "subset",
        "choose",
        "select",
        "pick",
        "relevant",
        "matter",
    ]
    lowered = text.lower()
    for phrase in banned:
        if phrase in lowered:
            raise SystemExit(f"the prompt names a strategy or a target: {phrase!r}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[1]
    parser.add_argument("--spec", type=Path, default=root / "prompts/benchmark-architecture.md")
    parser.add_argument("--out", type=Path, default=root / "prompts/benchmark-architecture-menu.md")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail if the frozen prompt on disk differs from the render.",
    )
    args = parser.parse_args()

    rendered = render(args.spec)
    check_integrity(rendered)
    digest = hashlib.sha256(rendered.encode("utf-8")).hexdigest()

    if args.check:
        if not args.out.exists():
            raise SystemExit(f"frozen prompt missing: {args.out}")
        frozen = args.out.read_bytes().decode("utf-8")
        if frozen != rendered:
            raise SystemExit(f"frozen prompt differs from the render: {args.out}")
        print(f"prompt matches the render\nsha256 {digest}")
        return

    args.out.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"wrote {args.out}\nsha256 {digest}")


if __name__ == "__main__":
    main()
