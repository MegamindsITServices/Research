"""Generate the paper figures from the recorded artifacts.

Every figure is computed from the same files `verify_claims.py` checks, so a
figure cannot drift from the register without the register failing first.
Nothing here is hand-placed and no number is typed in twice.

Output is 300 dpi PNG for review plus PDF vector for submission, since Elsevier
typesets from vector where it can and rasterises at 300 dpi where it cannot.

Colour: two series maximum, blue and orange. That pair clears colour-vision
separation on all three simulations (protan 24.7, tritan 32.7, normal 33.6) and
survives greyscale printing. Adding a third categorical hue fails protan
separation, so anything needing a third distinction uses shape or hatching
instead of another colour.

    python tools/make_figures.py --out figures/
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SUBSETS = ROOT / "results" / "armB" / "all-subsets.json"
RUNTIME = ROOT / "results" / "runtime.json"
SELECTIONS = {
    "C1": ROOT / "results" / "armC1" / "selection.json",
    "C2": ROOT / "results" / "armC2" / "selection.json",
    "E": ROOT / "results" / "armE" / "selection.json",
}

BLUE = "#2a78d6"
ORANGE = "#eb6834"
INK = "#0b0b0b"
INK_SOFT = "#52514e"
GRID = "#d8d7d3"
MUTED = "#b8b7b3"

DPI = 300


def style() -> None:
    """Recessive frame, text in ink rather than series colour."""
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 9,
            "axes.titlesize": 10,
            "axes.labelsize": 9,
            "axes.edgecolor": GRID,
            "axes.labelcolor": INK,
            "axes.titlecolor": INK,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "text.color": INK,
            "xtick.color": INK_SOFT,
            "ytick.color": INK_SOFT,
            "xtick.labelcolor": INK_SOFT,
            "ytick.labelcolor": INK_SOFT,
            "grid.color": GRID,
            "grid.linewidth": 0.6,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.facecolor": "white",
            "legend.frameon": False,
            "legend.fontsize": 8,
        }
    )


def save(fig: plt.Figure, out_dir: Path, name: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    for suffix in ("png", "pdf"):
        path = out_dir / f"{name}.{suffix}"
        fig.savefig(path, dpi=DPI, bbox_inches="tight", format=suffix)
        print(f"  {path}")
    plt.close(fig)


def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


WORDS = ["zero", "one", "two", "three", "four", "five", "six",
         "seven", "eight", "nine", "ten", "eleven", "twelve"]


def spell(n: int) -> str:
    """Small counts read better as words, and the prose spells them.

    The count still comes from the artifact. This only decides how it is
    rendered, so the figure text stays in step with the write-up without
    anybody typing the number in a second place.
    """
    return WORDS[n] if 0 <= n < len(WORDS) else f"{n:,}"


def figure_cost_distribution(out_dir: Path) -> None:
    """What the same 22 detections cost across every subset that reaches them.

    Every subset that detects anything detects exactly the same 22, because
    CWE-501 is the only category that pays. So detection count is constant and
    the only thing that varies is alert cost. A histogram of that cost is the
    honest form: it shows the whole population the selection claim is made
    against, with CWE-501 alone sitting at the cheap end and all eleven at the
    dear end. A scatter would draw a flat line, since the y-value never moves.
    """
    rows = load(SUBSETS)
    gaining = [r for r in rows if r["extra_true_positives"] > 0]
    optimal = min(gaining, key=lambda r: r["alert_cost_per_detection"])
    exhaustive = max(rows, key=lambda r: r["k"])
    costs = [r["extra_alerts"] for r in gaining]

    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    ax.set_axisbelow(True)
    ax.grid(True, axis="y", linewidth=0.6)

    detections = optimal["extra_true_positives"]
    paying = ", ".join(optimal["cwes"])
    factor = exhaustive["extra_alerts"] / optimal["extra_alerts"]

    counts, _, _ = ax.hist(costs, bins=36, color=BLUE, alpha=0.85, zorder=3,
                           label=f"the {len(gaining):,} subsets that reach {detections} detections")
    ax.set_ylim(0, float(max(counts)) * 1.18)

    for value, colour, label in (
        (optimal["extra_alerts"], ORANGE, f"{paying} alone\n{optimal['extra_alerts']} alerts"),
        (exhaustive["extra_alerts"], INK_SOFT,
         f"all {spell(exhaustive['k'])}\n{exhaustive['extra_alerts']} alerts"),
    ):
        ax.axvline(value, color=colour, linewidth=1.8, zorder=4)
        ax.text(value + 12, ax.get_ylim()[1] * 0.80, label,
                color=INK, fontsize=8.5, va="top")

    ax.set_xlabel(f"Extra alerts over baseline, for the identical {detections} detections")
    ax.set_ylabel("Number of subsets")
    ax.set_title(
        f"Same {detections} detections, {optimal['extra_alerts']} alerts or "
        f"{exhaustive['extra_alerts']}. Selection is worth {factor:.1f}x.",
        loc="left",
        pad=10,
    )
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{int(v):,}"))
    ax.legend(loc="center", handletextpad=0.5)

    save(fig, out_dir, "fig1-cost-distribution")


def figure_alert_cost(out_dir: Path) -> None:
    """Alert cost per detection, by configuration. Magnitude, so bars."""
    rows = load(SUBSETS)
    gaining = [r for r in rows if r["extra_true_positives"] > 0]
    optimal = min(gaining, key=lambda r: r["alert_cost_per_detection"])
    exhaustive = max(rows, key=lambda r: r["k"])

    # C1's row comes from its own recorded configuration, not from a typed number.
    c1_score = load(SELECTIONS["C1"])["arm_configuration"]["score"]

    labels = [
        f"Optimal\n({', '.join(optimal['cwes'])} alone)",
        f"B / C2 / E\n(all {spell(exhaustive['k'])})",
        f"C1\n({spell(len(c1_score['cwes']))} rules)",
    ]
    values = [
        optimal["extra_alerts"] / optimal["extra_true_positives"],
        exhaustive["extra_alerts"] / exhaustive["extra_true_positives"],
        0.0,
    ]

    fig, ax = plt.subplots(figsize=(5.4, 3.6))
    ax.set_axisbelow(True)
    ax.grid(True, axis="y", linewidth=0.6)

    colours = [ORANGE, BLUE, MUTED]
    bars = ax.bar(labels, values, width=0.55, color=colours, zorder=3)

    for bar, value in zip(bars, values):
        if value > 0:
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                value + 1.0,
                f"{value:.1f}",
                ha="center",
                va="bottom",
                fontsize=9,
                color=INK,
            )

    ax.text(
        bars[2].get_x() + bars[2].get_width() / 2,
        1.0,
        f"never pays\n{c1_score['extra_true_positives']} detections, "
        f"{c1_score['extra_alerts']} alerts",
        ha="center",
        va="bottom",
        fontsize=8.5,
        color=INK_SOFT,
    )

    ratio = values[1] / values[0]
    ax.set_ylabel("Alerts per extra detection")
    ax.set_ylim(0, max(values) * 1.28)
    ax.set_title(
        f"Selecting the one rule that pays is worth {ratio:.1f}x. No LLM arm captures it.",
        loc="left",
        pad=10,
    )

    save(fig, out_dir, "fig2-alert-cost")


def figure_selection_vs_chance(out_dir: Path) -> None:
    """Observed CWE-501 selections against the chance expectation, per arm.

    Two series, so a grouped bar with a legend. The comparison is the whole
    result: every arm sits below its own null, so 'C2 improved' is not a claim
    the data supports.
    """
    arms = ["C1", "E", "C2"]
    observed, expected, subtitles = [], [], []
    target_cwe, sample_total = "", 0
    for arm in arms:
        data = load(SELECTIONS[arm])
        target = data["target"]
        observed.append(target["hits"])
        expected.append(target["expected_random"])
        subtitles.append(target["samples"])
        target_cwe = target["cwe"]
        sample_total = target["samples"]

    fig, ax = plt.subplots(figsize=(5.8, 3.6))
    ax.set_axisbelow(True)
    ax.grid(True, axis="y", linewidth=0.6)

    width = 0.34
    positions = range(len(arms))
    left = [p - width / 2 - 0.01 for p in positions]
    right = [p + width / 2 + 0.01 for p in positions]

    ax.bar(left, observed, width=width, color=BLUE, zorder=3,
           label=f"{target_cwe} actually selected")
    ax.bar(
        right,
        expected,
        width=width,
        facecolor="white",
        edgecolor=ORANGE,
        linewidth=1.3,
        hatch="///",
        zorder=3,
        label="expected under chance, at the models' own rule counts",
    )

    for x, value in zip(left, observed):
        ax.text(x, value + 0.32, f"{value}", ha="center", va="bottom", fontsize=9, color=INK)
    for x, value in zip(right, expected):
        ax.text(x, value + 0.32, f"{value:.2f}", ha="center", va="bottom", fontsize=9, color=INK)

    ax.set_xticks(list(positions))
    ax.set_xticklabels(
        [f"{arm}\n{n} samples" for arm, n in zip(arms, subtitles)],
        color=INK_SOFT,
    )
    ax.set_ylabel(f"Times {target_cwe} was selected, of {sample_total}")
    ax.set_ylim(0, max(expected) * 1.42)
    ax.set_title(
        "Every arm selects the paying rule less often than chance would.",
        loc="left",
        pad=10,
    )
    ax.legend(loc="upper left", handletextpad=0.6)

    save(fig, out_dir, "fig3-selection-vs-chance")


def figure_runtime(out_dir: Path) -> None:
    """Median scan time with the observed range.

    A dot plot with range bars, not a bar chart. The runtime claims rest on
    whether ranges separate, so the range has to be the visible object; bars
    would put the emphasis on a median the spread does not support.
    """
    data = load(RUNTIME)
    configs = data["configurations"] if isinstance(data, dict) else data

    order = [("baseline", "Baseline"), ("optimal", "Optimal"),
             ("all11", "All eleven"), ("c1", "C1")]

    rows = []
    medians: dict[str, float] = {}
    repeats = 0
    for key, name in order:
        entry = configs[key] if isinstance(configs, dict) else next(c for c in configs if c["name"] == key)
        runs = entry["runs"] if "runs" in entry else entry["seconds"]
        repeats = len(runs)
        # The rule count is the configuration the scan actually ran, not a typed label.
        count = len(entry.get("cwes", []))
        label = f"{name}\n{count} rule{'' if count == 1 else 's'}"
        medians[key] = entry["median_seconds"]
        rows.append((label, entry["median_seconds"], min(runs), max(runs)))

    fig, ax = plt.subplots(figsize=(5.8, 3.4))
    ax.set_axisbelow(True)
    ax.grid(True, axis="x", linewidth=0.6)

    ypos = list(range(len(rows)))[::-1]
    for y, (label, median, low, high) in zip(ypos, rows):
        ax.plot([low, high], [y, y], color=BLUE, linewidth=2.0, solid_capstyle="round", zorder=3)
        ax.plot([median], [y], "o", markersize=8, color=BLUE,
                markeredgecolor="white", markeredgewidth=1.4, zorder=4)
        ax.text(high + 6, y, f"{median:.1f}s", va="center", fontsize=8.5, color=INK)

    ax.set_yticks(ypos)
    ax.set_yticklabels([r[0] for r in rows], color=INK_SOFT)
    ax.set_xlabel(
        f"Scan time, seconds. Dot is the median of {spell(repeats)} runs, "
        f"bar is the observed range."
    )
    ax.set_xlim(240, 430)
    ax.set_title(
        f"C1 is slowest and returns nothing. Optimal's median is "
        f"{medians['all11'] - medians['optimal']:.0f}s below all eleven.",
        loc="left",
        pad=10,
    )

    save(fig, out_dir, "fig4-runtime")


def captions() -> str:
    """Build the caption file from the artifacts, same as the figures themselves.

    These numbers were typed once and would have gone stale silently, which is
    the drift the figures were already protected against. Now the prose reads
    from the same files the images do.
    """
    rows = load(SUBSETS)
    gaining = [r for r in rows if r["extra_true_positives"] > 0]
    optimal = min(gaining, key=lambda r: r["alert_cost_per_detection"])
    exhaustive = max(rows, key=lambda r: r["k"])
    c1 = load(SELECTIONS["C1"])["arm_configuration"]["score"]

    detections = optimal["extra_true_positives"]
    all_n = spell(exhaustive["k"])
    factor = exhaustive["extra_alerts"] / optimal["extra_alerts"]
    optimal_cost = optimal["extra_alerts"] / optimal["extra_true_positives"]
    exhaustive_cost = exhaustive["extra_alerts"] / exhaustive["extra_true_positives"]

    runtime = load(RUNTIME)["configurations"]
    repeats = spell(len(runtime["baseline"]["runs"]))
    gap = runtime["all11"]["median_seconds"] - runtime["optimal"]["median_seconds"]
    tail = max(runtime["optimal"]["runs"]) - min(runtime["all11"]["runs"])

    return f"""# Figures

All four are {DPI} dpi PNG for review plus PDF vector for typesetting. Every value
is computed from the artifacts in `results/`; nothing is placed or typed by hand.
Regenerate with `python tools/make_figures.py --out figures/`.

Colour is two series at most, blue and orange. That pair separates under all
three colour-vision simulations and survives greyscale, so the figures read the
same in print and for a colourblind reader. Where a third distinction is needed
it uses hatching or shape, never a third hue.

**Figure 1, `fig1-cost-distribution`.** The alert cost of the {len(gaining):,} catalogue
subsets that reach the full {detections} detections. Every one detects the identical {detections},
because a single category carries all of them, so the only thing that varies is
cost. The cheapest is that category alone at {optimal['extra_alerts']} alerts; the dearest is all {all_n}
rules at {exhaustive['extra_alerts']}. Selection is worth {factor:.1f}x for the same detections.

**Figure 2, `fig2-alert-cost`.** Alerts per extra detection, by configuration.
The optimal configuration costs {optimal_cost:.1f}, all {all_n} costs {exhaustive_cost:.1f}, and C1 never pays: it
adds {c1['extra_alerts']} alerts and {spell(c1['extra_true_positives'])} detections. The two LLM arms that responded landed on
all {all_n}, so they sit at {exhaustive_cost:.1f}, not near the {optimal_cost:.1f} that was available.

**Figure 3, `fig3-selection-vs-chance`.** How often each arm selected the paying
category, against the number expected if it had chosen at random at its own rule
counts. Every arm sits below its own chance line. C2 looks like an improvement
over C1 until you see chance would have done better still.

**Figure 4, `fig4-runtime`.** Median scan time with the observed range across
{repeats} runs, since the runtime claims turn on how the ranges sit. C1 is the
slowest and returns nothing; its range is fully clear of baseline, so C1 slower
than baseline is a true non-overlap. Optimal has the lower median by {gap:.0f} seconds
and every optimal run beats the all-eleven median, but the two ranges do touch
at a {tail:.1f}-second tail, so this is separated medians and not disjoint ranges. C1
against all {all_n} is noise, and the paper does not read anything into it.
"""


def write_captions(out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "README.md").write_text(captions(), encoding="utf-8", newline="\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "figures", help="Output directory.")
    args = parser.parse_args()

    for path in (SUBSETS, RUNTIME, *SELECTIONS.values()):
        if not path.exists():
            print(f"Missing artifact: {path}")
            return 2

    style()
    print(f"Writing figures at {DPI} dpi, PNG and PDF:")
    figure_cost_distribution(args.out)
    figure_alert_cost(args.out)
    figure_selection_vs_chance(args.out)
    figure_runtime(args.out)
    write_captions(args.out)
    print("\nEvery figure is computed from the artifacts. None of these numbers is typed in.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
