"""No paper-facing number may be typed into figure text.

The figures were described as fully computed while their titles and annotations
still carried the numbers as literals: "Same 22 detections, 29 alerts or 887",
"0 detections, 794 alerts", "59s below". The plotted bars were derived, so the
claim looked true and the text could still go stale on its own.

This walks the source and fails if any of those values reappears as a literal in
text that reaches a figure or its caption file. Values must come from the
artifacts.
"""

from __future__ import annotations

import ast
from pathlib import Path
import re

SOURCE = Path(__file__).resolve().parents[1] / "tools" / "make_figures.py"

# Values that appear in the write-up and must always be read from an artifact.
FORBIDDEN = [
    r"1,?024", r"\b22\b", r"\b29\b", r"\b887\b", r"\b794\b",
    r"30\.6", r"40\.3", r"\b1\.3\b", r"2,?048", r"\b1248\b", r"\b1270\b",
    r"\b2438\b", r"\b3296\b", r"\b3203\b", r"\b59\b", r"\b2\.8\b",
]
PATTERN = re.compile("|".join(FORBIDDEN))

# Text that reaches a reader: figure titles, labels, annotations, captions.
RENDERING = re.compile(r"^(figure_.*|captions)$")


def rendered_string_literals() -> list[tuple[str, str]]:
    """Every string literal inside a rendering function, docstrings excluded.

    Docstrings explain the reasoning and legitimately discuss the numbers. They
    are never drawn, so they are not the risk.
    """
    tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
    found: list[tuple[str, str]] = []

    for node in tree.body:
        if not isinstance(node, ast.FunctionDef) or not RENDERING.match(node.name):
            continue
        body = node.body[1:] if ast.get_docstring(node) else node.body
        for statement in body:
            for inner in ast.walk(statement):
                if isinstance(inner, ast.Constant) and isinstance(inner.value, str):
                    found.append((node.name, inner.value))
    return found


def test_rendering_functions_exist() -> None:
    """Guard the guard: a rename must not silently empty this test."""
    names = {name for name, _ in rendered_string_literals()}
    assert "captions" in names
    assert sum(1 for n in names if n.startswith("figure_")) == 4


def test_no_paper_number_is_typed_into_figure_text() -> None:
    offenders = [
        (function, text, PATTERN.search(text).group(0))
        for function, text in rendered_string_literals()
        if PATTERN.search(text)
    ]
    assert offenders == [], (
        "paper-facing numbers are typed into figure text rather than read from "
        f"the artifacts: {offenders}"
    )
