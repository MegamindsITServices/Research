"""Recompute every published number and check the docs still say it.

The claims register and the results directory used to be two things a human had to
keep in sync by hand, and twice they drifted apart. This closes the loop in both
directions:

    artifacts  ->  recomputed numbers  ->  compared to EXPECTED  ->  found in docs/claims.md

If the code changes and the numbers move, the recompute check fails. If the numbers
stay put but somebody edits a figure in the prose, the document check fails. Either
way the repo says so instead of a reviewer saying so.

EXPECTED is the published record. Do not edit a value here to make the script pass.
A number moving means either the code changed or the artifacts did, and the thing to
do is find out which, not to update the constant.

Run:
    python tools/verify_claims.py            # everything
    python tools/verify_claims.py --docs-only   # no dataset needed

The full run needs the OWASP checkout, which is not in Git. Fetch it once:
    python -m spec2scanner dataset fetch
"""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import statistics
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from spec2scanner.scoring import load_cwe_aliases, load_ground_truth  # noqa: E402
from spec2scanner.selection import (  # noqa: E402
    arm_selection,
    load_catalogue_cwes,
    paying_cwes,
    pick_frequency,
    random_control,
    score_row,
    summarise_target,
)
from spec2scanner.nvidia import file_sha256  # noqa: E402
from spec2scanner.subsets import (  # noqa: E402
    TREATMENT_PREFIX,
    enumerate_subsets,
    partition_report,
    score_subset,
)

from collections import Counter  # noqa: E402
import json  # noqa: E402
import math  # noqa: E402


# The published record. Every figure here appears in docs/claims.md.
EXPECTED = {
    "paying_cwes": ["CWE-501"],
    "ceiling_true_positives": 22,
    "selection_factor": 30.6,
    "arms": {
        # arm: (true_positive, false_positive, alert_count, recall, f1, youdens_j)
        "A. Baseline": (1248, 552, 2409, 88.20, 77.64, 0.4654),
        "B. Exhaustive": (1270, 562, 3296, 89.75, 78.23, 0.4734),
        "C1. Threat-model-only": (1248, 555, 3203, 88.20, 77.56, 0.4631),
        "E. Menu control": (1270, 562, 3296, 89.75, 78.23, 0.4734),
        "C2. Scanner-aware": (1270, 562, 3296, 89.75, 78.23, 0.4734),
        "Optimal: CWE-501 alone": (1270, 559, 2438, 89.75, 78.30, 0.4756),
    },
    "selection": {
        # arm: (hits, samples, expected_random, p_at_most_observed)
        "c1": (0, 17, 7.18, None),
        "c2": (12, 17, 14.45, 0.0069),
        "e": (7, 17, 12.09, 0.00017),
    },
    # The CWE alignment fix. Recomputed by scoring the same scan twice, once with
    # exact label matching and once through the equivalence map. The published share
    # is 130/297, not 134/297: 134 misses carried a differing scanner CWE, but the 4
    # CWE-501 to CWE-79 cases are rejected as a different weakness and stay misses.
    # Quoting 134 credits the fix with cases it deliberately declined to correct.
    "alignment": {
        "false_negatives_exact": 297,
        "false_negatives_aligned": 167,
        "corrected": 130,
        "share_of_misses": 43.8,
        "recall_exact": 79.01,
        "recall_aligned": 88.20,
    },
    # Eleven catalogue categories, so the enumeration domain is 2^11. Four rules are
    # inert on this benchmark. Deriving the domain from the scan instead of the
    # catalogue drops them and silently yields 2^7 = 128 rows.
    "subset_rows": 2048,
    "catalogue_size": 11,
    # Arm D at C1's own rule count, over the full catalogue rather than the firing rules.
    "random_control_c1": {"k": 7, "subsets": 330, "mean_tp": 14.0, "mean_alerts": 564.5},
    # Scanner health on the one scan every number reconstructs from. The 53 fixpoint
    # timeouts are real and disclosed. They all come from a single BASELINE taint rule
    # for SQL injection, so they cannot touch a catalogue rule or CWE-501, and every
    # arm carries the same baseline, so they shift every arm identically or not at all.
    "scan_health": {
        "errors": 0,
        "skipped_rules": 0,
        "fixpoint_timeouts": 53,
        "timeout_rule": "rules.java.lang.security.audit.formatted-sql-string",
        "scanned_paths": 2766,
        "semgrep_version": "1.168.0",
    },
    "c1_p_all_missed": 0.000014,
    "alerts_per_detection": {"exhaustive": 40.3, "optimal": 1.3},
    # How many categories each arm actually compiled to. The scores alone do not pin
    # this: C1's row was correct while the register said it selected eight categories
    # and the artifact said seven, because a wrong count still scores right if the
    # score came from the real configuration. Checked separately now.
    "configuration_size": {"c1": 7, "e": 11, "c2": 11},
    # C12. Measured, not reconstructed: runtime is a property of the scan.
    # config: (median_seconds, overhead_seconds)
    "runtime": {
        "baseline": (269.0, 0.0),
        "c1": (372.8, 103.8),
        "all11": (362.7, 93.7),
        "optimal": (304.0, 35.0),
    },
}

# Figures that must appear literally in docs/claims.md. This is the half of the check
# that catches prose drift rather than code drift.
CLAIMS_MUST_CONTAIN = [
    "1,248", "1,270", "2,409", "3,296", "3,203", "2,438",
    "88.20%", "89.75%", "77.64%", "78.23%", "77.56%", "78.30%",
    "0.4654", "0.4734", "0.4631", "0.4756",
    "40.3", "1.3", "30.6",
    # The alert figures the 30.6x selection cost is built from. "29" alone would
    # match too much, so the distinctive phrasing is guarded instead.
    "29 extra alerts", "887", "794",
    "0.000014", "7.18", "14.45", "0.0069", "12.09", "0.00017",
    "4.65", "9.35", "7.82", "9.50",
    "7 categories",
    # C12, runtime. Measured, not reconstructed.
    "269.0s", "372.8s", "362.7s", "304.0s", "103.8s", "93.7s", "35.0s",
]

CATALOG = ROOT / "rules" / "catalog.json"
SCAN = ROOT / "results" / "armB" / "full-catalogue.json"
GROUND_TRUTH = ROOT / "data" / "raw" / "owasp-benchmark-java" / "expectedresults-1.2.csv"
CLAIMS = ROOT.parent / "docs" / "claims.md"
RUNTIME = ROOT / "results" / "runtime.json"
ARMS = {"c1": "armC1", "c2": "armC2", "e": "armE"}
PRIMARY_MODEL = "meta/llama-3.1-70b-instruct"

failures: list[str] = []
checks = 0


def check(label: str, actual: object, expected: object, tolerance: float = 0.0) -> None:
    """Compare one recomputed figure against the published one."""
    global checks
    checks += 1
    if isinstance(expected, float) and isinstance(actual, (int, float)):
        ok = abs(float(actual) - expected) <= tolerance
    else:
        ok = actual == expected
    if ok:
        print(f"  ok    {label}: {actual}")
    else:
        print(f"  FAIL  {label}: recomputed {actual}, published {expected}")
        failures.append(f"{label}: recomputed {actual}, published {expected}")


def verify_documents() -> None:
    print("\nDocument check: every published figure still appears in docs/claims.md")
    text = CLAIMS.read_text(encoding="utf-8")
    missing = [figure for figure in CLAIMS_MUST_CONTAIN if figure not in text]
    global checks
    checks += 1
    if missing:
        print(f"  FAIL  figures no longer in the register: {missing}")
        failures.append(f"docs/claims.md is missing published figures: {missing}")
    else:
        print(f"  ok    all {len(CLAIMS_MUST_CONTAIN)} published figures present")

    # The three arms must all still be named. Dropping C1 from a table is the specific
    # failure the naming rule exists to prevent, so it is worth a machine check.
    for arm in ("C1", "C2", "E"):
        checks += 1
        if re.search(rf"\b{arm}\b", text):
            print(f"  ok    arm {arm} is still named in the register")
        else:
            print(f"  FAIL  arm {arm} has vanished from the register")
            failures.append(f"arm {arm} is no longer named in docs/claims.md")


def verify_alignment() -> None:
    """Recompute the CWE alignment correction by scoring the same scan both ways.

    This is the figure the paper leans on hardest, and it went unchecked for long
    enough to drift into the register as 45%. Score once with exact matching and
    once through the equivalence map; the gap is the correction, and nothing else
    is allowed to define it.
    """
    ground_truth = load_ground_truth(GROUND_TRUTH)
    expected = EXPECTED["alignment"]

    exact = score_subset(partition_report(SCAN, aliases={}), ground_truth, [])
    aligned = score_subset(partition_report(SCAN), ground_truth, [])

    print("\nCWE alignment: the same scan scored exactly, then through the equivalence map")
    check("false negatives under exact matching", exact.false_negative, expected["false_negatives_exact"])
    check("false negatives after alignment", aligned.false_negative, expected["false_negatives_aligned"])

    corrected = exact.false_negative - aligned.false_negative
    check("misses recovered by the map", corrected, expected["corrected"])
    check(
        "recovered true positives match the recall move",
        aligned.true_positive - exact.true_positive,
        expected["corrected"],
    )
    check(
        "share of recorded misses that were label mismatches (%)",
        round(corrected / exact.false_negative * 100, 1),
        expected["share_of_misses"],
        tolerance=0.05,
    )
    check("baseline recall under exact matching (%)", round(exact.recall * 100, 2), expected["recall_exact"], 0.01)
    check("baseline recall after alignment (%)", round(aligned.recall * 100, 2), expected["recall_aligned"], 0.01)

    aliases = load_cwe_aliases()
    check("the map merges exactly one class pair", sorted(aliases.items()), [("CWE-326", "CWE-327")])


def verify_scan_health() -> None:
    """The scan the whole study reconstructs from reported warnings. Check them.

    A scan that errored, skipped rules, or timed out on the catalogue would make
    every reconstructed number suspect, and nothing was checking. This asserts the
    scan was clean where it matters and pins the one warning it did emit: 53
    fixpoint timeouts, every one of them from a single baseline SQL-injection taint
    rule. No catalogue rule appears, so the timeouts cannot change which categories
    fire, and since every arm runs the same baseline they cannot move an arm
    relative to another. If a timeout ever names a treatment rule, this fails.
    """
    report = json.loads(SCAN.read_text(encoding="utf-8"))
    expected = EXPECTED["scan_health"]
    timeouts = report["time"]["fixpoint_timeouts"]

    print("\nScanner health on the full-catalogue scan")
    check("semgrep version", report["version"], expected["semgrep_version"])
    check("scan errors", len(report["errors"]), expected["errors"])
    check("skipped rules", len(report["skipped_rules"]), expected["skipped_rules"])
    check("paths scanned", len(report["paths"]["scanned"]), expected["scanned_paths"])
    check("fixpoint timeouts", len(timeouts), expected["fixpoint_timeouts"])

    rules = {re.search(r"first: (\S+?)\]", entry["message"]).group(1) for entry in timeouts}
    check("every timeout comes from one rule", rules, {expected["timeout_rule"]})
    check("no timeout involves a catalogue rule", any(TREATMENT_PREFIX in r for r in rules), False)
    check("every timeout is a warning, not an error", {e["severity"] for e in timeouts}, {"warn"})


def verify_provenance() -> None:
    """Every arm records the same frozen system prompt and schema, by real hash.

    The controlled-comparison claim is that the arms differ only in the user
    message. That only holds if each arm demonstrably used the same system prompt
    and schema. C1's record once carried the placeholder "x" for both, which
    proved nothing; this rejects any placeholder and asserts all three arms agree
    on one value, which is the hash of the single frozen file each arm loads.
    """
    system_prompt = file_sha256(ROOT / "prompts" / "stride-system.txt")
    schema = file_sha256(ROOT / "schemas" / "threat-model.schema.json")

    print("\nProvenance: every arm used the same frozen system prompt and schema")
    seen_system: set[str] = set()
    seen_schema: set[str] = set()
    for arm, folder in ARMS.items():
        record = json.loads((ROOT / "results" / folder / "samples.json").read_text("utf-8"))
        sp = record.get("system_prompt_sha256", "")
        sc = record.get("schema_sha256", "")
        check(f"{arm}: system prompt hash is a real sha256", bool(re.fullmatch(r"[0-9a-f]{64}", sp)), True)
        check(f"{arm}: schema hash is a real sha256", bool(re.fullmatch(r"[0-9a-f]{64}", sc)), True)
        seen_system.add(sp)
        seen_schema.add(sc)

    check("all arms agree on the system prompt hash", seen_system, {system_prompt})
    check("all arms agree on the schema hash", seen_schema, {schema})

    # C1 has its own freeze manifest now, written after the run rather than before
    # it, so the anchor is C2's pre-run freeze: every artifact C1 used has to equal
    # the value C2 pinned before the C2 run. If the two ever disagree, C1's
    # provenance is no longer anchored to anything immutable.
    c1_freeze = json.loads((ROOT / "results" / "armC1" / "prompt-freeze.json").read_text("utf-8"))
    c2_freeze = json.loads((ROOT / "results" / "armC2" / "prompt-freeze.json").read_text("utf-8"))
    c1_hashes = c1_freeze["prompt_sha256"]
    c2_hashes = c2_freeze["prompt_sha256"]
    current = {
        "application_spec_c1": file_sha256(ROOT / "prompts" / "benchmark-architecture.md"),
        "system_prompt": system_prompt,
        "schema": schema,
        "catalog": file_sha256(ROOT / "rules" / "catalog.json"),
        "cwe_equivalence": file_sha256(ROOT / "rules" / "cwe-equivalence.json"),
    }
    for key, value in current.items():
        check(f"C1 freeze pins the current {key}", c1_hashes.get(key), value)
        check(f"C1 and C2 freezes agree on {key}", c1_hashes.get(key), c2_hashes.get(key))


def verify_enumeration() -> None:
    """The subset domain is the catalogue, not the rules that fired."""
    ground_truth = load_ground_truth(GROUND_TRUTH)
    partition = partition_report(SCAN)
    catalogue = load_catalogue_cwes(CATALOG)

    print("\nSubset enumeration: the domain is the catalogue, inert rules included")
    check("catalogue categories", len(catalogue), EXPECTED["catalogue_size"])

    rows = enumerate_subsets(partition, ground_truth, catalogue=catalogue)
    check("subsets enumerated", len(rows), EXPECTED["subset_rows"])

    counts = Counter(row["k"] for row in rows)
    check(
        "subset counts per k are binomial",
        dict(sorted(counts.items())),
        {k: math.comb(len(catalogue), k) for k in range(len(catalogue) + 1)},
    )

    inert = sorted(set(catalogue) - set(partition.catalogue_cwes))
    check("inert categories enumerated as zero-yield", len(inert), len(catalogue) - len(partition.catalogue_cwes))
    for cwe in inert:
        row = next(r for r in rows if r["cwes"] == [cwe])
        check(f"{cwe} alone adds nothing", (row["extra_true_positives"], row["extra_alerts"]), (0, 0))

    print("\nRandom control at C1's own rule count, over the full catalogue")
    expected_rc = EXPECTED["random_control_c1"]
    control = random_control(partition, ground_truth, expected_rc["k"], catalogue=catalogue)
    check("subsets averaged", control["subsets"], expected_rc["subsets"])
    check("mean extra true positives", control["mean_extra_true_positives"], expected_rc["mean_tp"], 0.01)
    check("mean extra alerts", control["mean_extra_alerts"], expected_rc["mean_alerts"], 0.05)


def verify_numbers() -> None:
    ground_truth = load_ground_truth(GROUND_TRUTH)
    partition = partition_report(SCAN)
    catalogue = load_catalogue_cwes(CATALOG)

    print("\nCeiling: which categories pay, and how much")
    paying = paying_cwes(partition, ground_truth)
    check("paying categories", paying, EXPECTED["paying_cwes"])

    baseline = score_row(partition, ground_truth, [])
    exhaustive = score_row(partition, ground_truth, partition.catalogue_cwes)
    optimal = score_row(partition, ground_truth, paying)
    check(
        "detection ceiling (extra true positives)",
        exhaustive["extra_true_positives"],
        EXPECTED["ceiling_true_positives"],
    )
    check(
        "the paying rule alone reaches the same ceiling",
        optimal["extra_true_positives"],
        EXPECTED["ceiling_true_positives"],
    )

    factor = exhaustive["alert_cost_per_detection"] / optimal["alert_cost_per_detection"]
    check("selection is worth this factor", round(factor, 1), EXPECTED["selection_factor"], 0.05)
    check(
        "exhaustive alerts per detection",
        round(exhaustive["alert_cost_per_detection"], 1),
        EXPECTED["alerts_per_detection"]["exhaustive"],
        0.05,
    )
    check(
        "optimal alerts per detection",
        round(optimal["alert_cost_per_detection"], 1),
        EXPECTED["alerts_per_detection"]["optimal"],
        0.05,
    )

    # Each LLM arm's configuration is recompiled from its own samples, never hardcoded.
    rows = {"A. Baseline": baseline, "B. Exhaustive": exhaustive, "Optimal: CWE-501 alone": optimal}
    samples_by_arm = {}
    for arm, folder in ARMS.items():
        samples = json.loads((ROOT / "results" / folder / "samples.json").read_text("utf-8"))
        samples = samples["samples"] if isinstance(samples, dict) else samples
        samples_by_arm[arm] = samples
        selected = arm_selection(samples, catalogue, PRIMARY_MODEL)
        label = {
            "c1": "C1. Threat-model-only",
            "c2": "C2. Scanner-aware",
            "e": "E. Menu control",
        }[arm]
        rows[label] = score_row(partition, ground_truth, selected)
        check(
            f"{arm}: categories in the compiled configuration",
            len(selected),
            EXPECTED["configuration_size"][arm],
        )

    print("\nArm table: recompiled from the samples, rescored by reconstruction")
    for label, (tp, fp, alerts, recall, f1, j) in EXPECTED["arms"].items():
        row = rows[label]
        check(f"{label} true positives", row["true_positive"], tp)
        check(f"{label} false positives", row["false_positive"], fp)
        check(f"{label} alerts", row["alert_count"], alerts)
        check(f"{label} recall", round(row["recall"] * 100, 2), recall, 0.005)
        check(f"{label} F1", round(row["f1"] * 100, 2), f1, 0.005)
        check(f"{label} Youden's J", round(row["youdens_j"], 4), j, 0.00005)

    print("\nSelection statistic: is the paying rule chosen more often than chance?")
    target = paying[0]
    for arm, (hits, n, expected_random, p_at_most) in EXPECTED["selection"].items():
        summary = summarise_target(samples_by_arm[arm], catalogue, target)
        check(f"{arm}: samples", summary.samples, n)
        check(f"{arm}: times the paying rule was selected", summary.hits, hits)
        check(f"{arm}: expected under chance", round(summary.expected_random, 2), expected_random, 0.005)
        if p_at_most is not None:
            check(
                f"{arm}: P(chance <= observed)",
                float(f"{summary.p_at_most_observed:.2g}"),
                p_at_most,
                abs(p_at_most) * 0.05,
            )

    c1 = summarise_target(samples_by_arm["c1"], catalogue, target)
    check(
        "c1: P(chance misses it in all 17)",
        float(f"{c1.p_all_missed:.2g}"),
        EXPECTED["c1_p_all_missed"],
        EXPECTED["c1_p_all_missed"] * 0.05,
    )

    # The mechanism claim (C10) rests on rule counts, so recompute those too.
    print("\nRule counts: the C1 -> E -> C2 ladder")
    for arm in ("c1", "e", "c2"):
        summary = summarise_target(samples_by_arm[arm], catalogue, target)
        responding = [k for k in summary.ks if k > 0]
        mean_all = sum(summary.ks) / len(summary.ks)
        mean_responding = sum(responding) / len(responding)
        print(
            f"  ..    {arm}: mean {mean_all:.2f} of eleven over all {len(summary.ks)}, "
            f"{mean_responding:.2f} over the {len(responding)} that responded, "
            f"{sum(1 for k in summary.ks if k == 11)} named all eleven"
        )

    # C11: the paying rule only ever arrives as a passenger on an enumeration.
    e_samples = samples_by_arm["e"]
    hit_ks = [
        len([c for c in s.get("cwes", []) if c in catalogue])
        for s in e_samples
        if target in s.get("cwes", [])
    ]
    checks_before = len(failures)
    check("E: every sample naming the paying rule named at least ten", min(hit_ks) >= 10, True)
    if len(failures) == checks_before:
        print(f"        rule counts of the samples that named it: {sorted(hit_ks)}")

    frequency = pick_frequency(e_samples, catalogue)
    least_picked = min(frequency, key=lambda cwe: frequency[cwe])
    check("E: the least-selected category of the eleven", least_picked, target)
    print(f"        selection frequency across E: {frequency}")

    valid = sum(1 for a in samples_by_arm.values() for s in a if s.get("schema_valid"))
    print(f"\n  (schema-valid samples, all three arms: {valid} of 51. "
          f"Expected: guided_json is advisory on this endpoint, so none validate; "
          f"the CWE lists are recovered by coercion. See docs/claims.md.)")


def verify_runtime() -> None:
    """C12. The only measured quantity here, so the only one that cannot be recomputed.

    Checking the medians is the easy half. The half that matters is the two range
    separations the claims actually rest on, because with three repeats and up to 21%
    spread the medians alone do not license an ordering. If a rerun on a busier machine
    widened the spreads enough to overlap, the medians could still match while the claim
    quietly stopped being true. So the separation is asserted, not the number.
    """
    if not RUNTIME.exists():
        print(f"\nRuntime: not measured yet ({RUNTIME} absent). Skipping C12.")
        print("    python tools/measure_runtime.py --out results/runtime.json    (needs Docker, ~70 min)")
        return

    print("\nRuntime (C12): measured, three repeats per configuration")
    report = json.loads(RUNTIME.read_text(encoding="utf-8"))
    configurations = report["configurations"]

    for name, (median, overhead) in EXPECTED["runtime"].items():
        row = configurations[name]
        check(f"{name}: median seconds", row["median_seconds"], median, 0.05)
        check(f"{name}: overhead over baseline", row["overhead_seconds"], overhead, 0.05)

    runs = {name: row["runs"] for name, row in configurations.items()}

    # Claim 1: C1 is slower than baseline. Ranges must not overlap.
    check(
        "C1 is unambiguously slower than baseline (ranges do not overlap)",
        min(runs["c1"]) > max(runs["baseline"]),
        True,
    )
    print(f"        baseline [{min(runs['baseline']):.1f}, {max(runs['baseline']):.1f}] "
          f"vs c1 [{min(runs['c1']):.1f}, {max(runs['c1']):.1f}]")

    # Claim 2: the optimal configuration is faster than the exhaustive one, for the
    # same 22 detections. State it at the strength the data supports and no higher.
    # The medians are 59 seconds apart and every optimal run beats the all-eleven
    # median, but the two three-run ranges are NOT disjoint: they overlap at a small
    # tail, max(optimal) 337.0 above min(all11) 334.3. So the claim is "medians
    # clearly separated", never "ranges do not overlap", which was the original
    # wording and was false on this data.
    opt_median = statistics.median(runs["optimal"])
    all_median = statistics.median(runs["all11"])
    check("optimal has the lower runtime median", opt_median < all_median, True)
    check("every optimal run is faster than the all-eleven median", max(runs["optimal"]) < all_median, True)
    overlap = round(max(runs["optimal"]) - min(runs["all11"]), 1)
    check("optimal and all-eleven ranges overlap only at the tail (seconds)", overlap, 2.8, 0.05)
    print(f"        optimal [{min(runs['optimal']):.1f}, {max(runs['optimal']):.1f}] median {opt_median:.1f} "
          f"vs all11 [{min(runs['all11']):.1f}, {max(runs['all11']):.1f}] median {all_median:.1f}")

    # The claim we must NOT make. C1's median is above all11's, which would be an odd
    # result given C1 runs fewer rules. It is noise: the ranges overlap heavily. This
    # asserts the overlap, so that if a future run ever separated them, someone would
    # have to look at it rather than silently inheriting the "indistinguishable" wording.
    overlapping = min(runs["c1"]) < max(runs["all11"]) and min(runs["all11"]) < max(runs["c1"])
    check("C1 and all eleven remain indistinguishable in runtime (ranges overlap)", overlapping, True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--docs-only",
        action="store_true",
        help="check the register against the published record without recomputing (no dataset needed)",
    )
    args = parser.parse_args()

    print("Verifying the claims register against the artifacts it was built from.")

    if not args.docs_only:
        if not GROUND_TRUTH.exists():
            print(f"\nThe OWASP ground truth is not here: {GROUND_TRUTH}")
            print("It is GPL-2.0 and pinned by commit, so it is fetched rather than vendored:")
            print("    python -m spec2scanner dataset fetch")
            print("Re-run with --docs-only to check the register alone.")
            return 2
        if not SCAN.exists():
            print(f"\nThe full-catalogue scan is not here: {SCAN}")
            print("Every number reconstructs from it, so nothing can be checked without it.")
            return 2
        verify_numbers()
        verify_alignment()
        verify_scan_health()
        verify_provenance()
        verify_enumeration()
        verify_runtime()

    verify_documents()

    print()
    if failures:
        print(f"{len(failures)} of {checks} checks FAILED:")
        for failure in failures:
            print(f"  - {failure}")
        print("\nA number moved. Find out whether the code changed or the artifacts did.")
        print("Do not edit EXPECTED to make this pass.")
        return 1

    print(f"All {checks} checks passed. The register matches the artifacts.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
