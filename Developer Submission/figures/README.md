# Figures

All four are 300 dpi PNG for review plus PDF vector for typesetting. Every value
is computed from the artifacts in `results/`; nothing is placed or typed by hand.
Regenerate with `python tools/make_figures.py --out figures/`.

Colour is two series at most, blue and orange. That pair separates under all
three colour-vision simulations and survives greyscale, so the figures read the
same in print and for a colourblind reader. Where a third distinction is needed
it uses hatching or shape, never a third hue.

**Figure 1, `fig1-cost-distribution`.** The alert cost of the 1,024 catalogue
subsets that reach the full 22 detections. Every one detects the identical 22,
because a single category carries all of them, so the only thing that varies is
cost. The cheapest is that category alone at 29 alerts; the dearest is all eleven
rules at 887. Selection is worth 30.6x for the same detections.

**Figure 2, `fig2-alert-cost`.** Alerts per extra detection, by configuration.
The optimal configuration costs 1.3, all eleven costs 40.3, and C1 never pays: it
adds 794 alerts and zero detections. The two LLM arms that responded landed on
all eleven, so they sit at 40.3, not near the 1.3 that was available.

**Figure 3, `fig3-selection-vs-chance`.** How often each arm selected the paying
category, against the number expected if it had chosen at random at its own rule
counts. Every arm sits below its own chance line. C2 looks like an improvement
over C1 until you see chance would have done better still.

**Figure 4, `fig4-runtime`.** Median scan time with the observed range across
three runs, since the runtime claims turn on how the ranges sit. C1 is the
slowest and returns nothing; its range is fully clear of baseline, so C1 slower
than baseline is a true non-overlap. Optimal has the lower median by 59 seconds
and every optimal run beats the all-eleven median, but the two ranges do touch
at a 2.8-second tail, so this is separated medians and not disjoint ranges. C1
against all eleven is noise, and the paper does not read anything into it.
