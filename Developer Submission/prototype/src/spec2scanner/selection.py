"""Score a sampled arm: what the models selected, and what that configuration buys.

Two separate questions, kept separate here.

*Did the models select the category that pays?* Under random selection of k of the
eleven catalogue categories, a given category is included with probability k/11.
So across samples the expected number of hits is the sum of k_i/11, and the
probability a random selector misses it every time is the product of (1 - k_i/11).
Samples that return nothing usable have k = 0. They still count as samples and
they contribute a factor of 1, which is the conservative choice: a selector that
picks nothing cannot be said to have avoided anything.

*What does the selection buy?* The arm's configuration is the union of the
catalogue categories the primary model selected across its seeds. That union is
scored by subset reconstruction against a single full-catalogue scan, exactly and
without rescanning.

Which category pays is derived from the scan, never hardcoded, so the statistic
is computed the same way whichever way the arm lands.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any, Iterable

from .scoring import GroundTruthCase
from .subsets import Partition, score_subset


CATALOG_PATH = Path(__file__).resolve().parents[2] / "rules" / "catalog.json"


def load_catalogue_cwes(catalog_path: Path | None = None) -> list[str]:
    """Every category the catalogue offers, whether or not its rule fires."""
    data = json.loads((catalog_path or CATALOG_PATH).read_text(encoding="utf-8"))
    return sorted({rule["cwe"] for rule in data["rules"]}, key=cwe_number)


def cwe_number(cwe: str) -> int:
    return int(cwe.split("-")[1])


def paying_cwes(partition: Partition, ground_truth: list[GroundTruthCase]) -> list[str]:
    """The categories whose rule, enabled alone, detects something the baseline missed."""
    baseline = score_subset(partition, ground_truth, [])
    paying = []
    for cwe in partition.catalogue_cwes:
        score = score_subset(partition, ground_truth, [cwe])
        if score.true_positive > baseline.true_positive:
            paying.append(cwe)
    return sorted(paying, key=cwe_number)


def poisson_binomial(probabilities: list[float]) -> list[float]:
    """Exact distribution of the number of hits under independent, unequal p_i.

    The samples select different numbers of categories, so a random selector hits
    the target with a different probability in each one. That makes the null a
    Poisson binomial rather than a binomial, and it is small enough to convolve
    exactly instead of approximating.
    """
    distribution = [1.0]
    for p in probabilities:
        updated = [0.0] * (len(distribution) + 1)
        for hits, mass in enumerate(distribution):
            updated[hits] += mass * (1 - p)
            updated[hits + 1] += mass * p
        distribution = updated
    return distribution


@dataclass(frozen=True)
class SelectionSummary:
    samples: int
    hits: int
    expected_random: float
    p_all_missed: float
    p_at_least_observed: float
    p_at_most_observed: float
    ks: list[int]


def summarise_target(
    samples: list[dict[str, Any]],
    catalogue: list[str],
    target: str,
) -> SelectionSummary:
    """Is the target selected more, or less, often than chance would select it?

    The null is a selector taking k_i of the eleven categories at random, where
    k_i is the number the model itself selected in that sample. Holding k_i fixed
    is what makes the comparison fair: a model that names ten of eleven
    categories is not selecting, and it should not be credited for including the
    target on the way through.

    p_all_missed is the C1 statistic, the probability chance misses the target in
    every sample. It is only informative when the observed hit count is zero, and
    it is reported alongside the tail probabilities rather than in place of them.
    """
    n = len(catalogue)
    ks: list[int] = []
    hits = 0
    for sample in samples:
        selected = in_catalogue(sample, catalogue)
        ks.append(len(selected))
        if target in selected:
            hits += 1

    probabilities = [k / n for k in ks]
    distribution = poisson_binomial(probabilities)

    p_all_missed = distribution[0]
    p_at_least = sum(distribution[hits:])
    p_at_most = sum(distribution[: hits + 1])

    return SelectionSummary(
        samples=len(samples),
        hits=hits,
        expected_random=sum(probabilities),
        p_all_missed=p_all_missed,
        p_at_least_observed=p_at_least,
        p_at_most_observed=p_at_most,
        ks=ks,
    )


def in_catalogue(sample: dict[str, Any], catalogue: list[str]) -> list[str]:
    selected = {cwe for cwe in sample.get("cwes", []) if cwe in set(catalogue)}
    return sorted(selected, key=cwe_number)


def pick_frequency(samples: list[dict[str, Any]], catalogue: list[str]) -> dict[str, int]:
    freq = {cwe: 0 for cwe in catalogue}
    for sample in samples:
        for cwe in in_catalogue(sample, catalogue):
            freq[cwe] += 1
    return freq


def arm_selection(samples: list[dict[str, Any]], catalogue: list[str], model: str) -> list[str]:
    """The arm's compiled configuration: what the primary model asked for, over its seeds.

    A union rather than a single seed, because the primary model is sampled at a
    non-zero temperature and no single seed is privileged. This rule reproduces
    the published Arm C1 row exactly, which is what licenses using it for C2.
    """
    chosen: set[str] = set()
    for sample in samples:
        if sample.get("model") == model:
            chosen.update(in_catalogue(sample, catalogue))
    return sorted(chosen, key=cwe_number)


def score_row(
    partition: Partition,
    ground_truth: list[GroundTruthCase],
    cwes: Iterable[str],
) -> dict[str, Any]:
    baseline = score_subset(partition, ground_truth, [])
    score = score_subset(partition, ground_truth, cwes)
    extra_tp = score.true_positive - baseline.true_positive
    extra_alerts = score.alert_count - baseline.alert_count
    return {
        "cwes": sorted(cwes, key=cwe_number),
        "true_positive": score.true_positive,
        "false_positive": score.false_positive,
        "recall": score.recall,
        "precision": score.precision,
        "f1": score.f1,
        "youdens_j": score.youdens_j,
        "alert_count": score.alert_count,
        "extra_true_positives": extra_tp,
        "extra_alerts": extra_alerts,
        "alert_cost_per_detection": (extra_alerts / extra_tp) if extra_tp > 0 else None,
    }


def random_control(
    partition: Partition,
    ground_truth: list[GroundTruthCase],
    k: int,
    catalogue: Iterable[str],
) -> dict[str, Any]:
    """Arm D at one rule count: the mean over every C(catalogue, k) subset.

    ``catalogue`` is the full eleven categories and is required. It was once
    optional and fell back to the firing rules, which made this meaningless: the
    domain shrank to seven, any k above that yielded no combinations, and a
    caller clamping k to fit got the single all-firing-rules subset back and
    mistook it for a random control. The footgun is gone; the caller states the
    domain.
    """
    from itertools import combinations

    domain = sorted(set(catalogue))
    if not 0 <= k <= len(domain):
        raise ValueError(f"k={k} is outside the catalogue of {len(domain)} categories")
    rows = [score_row(partition, ground_truth, combo) for combo in combinations(domain, k)]
    if not rows:
        return {}
    return {
        "k": k,
        "domain": len(domain),
        "subsets": len(rows),
        "mean_extra_true_positives": sum(row["extra_true_positives"] for row in rows) / len(rows),
        "mean_extra_alerts": sum(row["extra_alerts"] for row in rows) / len(rows),
    }


def write_json(data: Any, output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
