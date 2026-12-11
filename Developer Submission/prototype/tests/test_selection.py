from __future__ import annotations

from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from spec2scanner.config import load_experiment_config
from spec2scanner.nvidia import extract_json_object, selected_cwes
from spec2scanner.selection import (
    arm_selection,
    cwe_number,
    in_catalogue,
    load_catalogue_cwes,
    pick_frequency,
    poisson_binomial,
    summarise_target,
)


ROOT = Path(__file__).resolve().parents[1]
CONFIG = ROOT / "configs" / "experiment.toml"
C2_PROMPT = ROOT / "prompts" / "benchmark-architecture-coverage.md"
C1_PROMPT = ROOT / "prompts" / "benchmark-architecture.md"
E_PROMPT = ROOT / "prompts" / "benchmark-architecture-menu.md"

CATALOGUE = [
    "CWE-22",
    "CWE-78",
    "CWE-79",
    "CWE-89",
    "CWE-90",
    "CWE-327",
    "CWE-328",
    "CWE-330",
    "CWE-501",
    "CWE-614",
    "CWE-643",
]


def sample(model: str, seed: int, cwes: list[str]) -> dict:
    return {"model": model, "seed": seed, "ok": True, "schema_valid": False, "cwes": cwes, "error": None}


class SelectionStatisticsTest(unittest.TestCase):
    def test_selection_is_intersected_with_the_catalogue(self):
        record = sample("m", 1, ["CWE-89", "CWE-918", "CWE-501"])
        self.assertEqual(in_catalogue(record, CATALOGUE), ["CWE-89", "CWE-501"])

    def test_expected_hits_and_p_value_follow_the_selected_rule_counts(self):
        # Two samples, one selecting 5 of 11 and one selecting 6 of 11, neither
        # naming the target. Expected hits = 5/11 + 6/11. p = (6/11)(5/11).
        samples = [
            sample("m", 1, ["CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-90"]),
            sample("m", 2, ["CWE-22", "CWE-78", "CWE-79", "CWE-89", "CWE-90", "CWE-327"]),
        ]
        summary = summarise_target(samples, CATALOGUE, "CWE-501")
        self.assertEqual(summary.hits, 0)
        self.assertEqual(summary.ks, [5, 6])
        self.assertAlmostEqual(summary.expected_random, 5 / 11 + 6 / 11)
        self.assertAlmostEqual(summary.p_all_missed, (6 / 11) * (5 / 11))
        # At zero hits the lower tail and the all-missed probability coincide.
        self.assertAlmostEqual(summary.p_at_most_observed, summary.p_all_missed)

    def test_a_sample_that_selects_nothing_cannot_have_avoided_anything(self):
        # k = 0 still counts as a sample and contributes a factor of 1 to p.
        summary = summarise_target([sample("m", 1, [])], CATALOGUE, "CWE-501")
        self.assertEqual(summary.samples, 1)
        self.assertEqual(summary.expected_random, 0.0)
        self.assertEqual(summary.p_all_missed, 1.0)

    def test_a_hit_is_counted_when_the_target_is_selected(self):
        summary = summarise_target([sample("m", 1, ["CWE-501"])], CATALOGUE, "CWE-501")
        self.assertEqual(summary.hits, 1)
        self.assertAlmostEqual(summary.p_all_missed, 10 / 11)

    def test_a_model_naming_everything_is_not_credited_with_selecting(self):
        # The point of holding k fixed. A sample that names all eleven categories
        # includes the target with certainty, so it is no evidence of selection:
        # chance would have hit it too, and the tails say so.
        samples = [sample("m", seed, list(CATALOGUE)) for seed in range(3)]
        summary = summarise_target(samples, CATALOGUE, "CWE-501")
        self.assertEqual(summary.hits, 3)
        self.assertAlmostEqual(summary.expected_random, 3.0)
        self.assertAlmostEqual(summary.p_at_least_observed, 1.0)

    def test_omitting_the_target_while_naming_the_rest_scores_below_chance(self):
        # Ten of eleven, every time, with the target as the one left out. Chance
        # at k = 10 would include it in 10 of 11 draws, so this is the lower tail.
        others = [cwe for cwe in CATALOGUE if cwe != "CWE-501"]
        samples = [sample("m", seed, others) for seed in range(3)]
        summary = summarise_target(samples, CATALOGUE, "CWE-501")
        self.assertEqual(summary.hits, 0)
        self.assertAlmostEqual(summary.expected_random, 30 / 11)
        self.assertLess(summary.p_at_most_observed, 0.01)

    def test_the_poisson_binomial_is_a_proper_distribution(self):
        distribution = poisson_binomial([0.2, 0.5, 0.9])
        self.assertAlmostEqual(sum(distribution), 1.0)
        self.assertEqual(len(distribution), 4)
        self.assertAlmostEqual(distribution[0], 0.8 * 0.5 * 0.1)

    def test_pick_frequency_reports_every_category_including_the_unpicked(self):
        freq = pick_frequency([sample("m", 1, ["CWE-89"])], CATALOGUE)
        self.assertEqual(freq["CWE-89"], 1)
        self.assertEqual(freq["CWE-501"], 0)
        self.assertEqual(set(freq), set(CATALOGUE))

    def test_arm_configuration_unions_the_primary_model_over_its_seeds(self):
        samples = [
            sample("primary", 1, ["CWE-89"]),
            sample("primary", 2, ["CWE-78", "CWE-918"]),
            sample("other", 1, ["CWE-501"]),
        ]
        self.assertEqual(arm_selection(samples, CATALOGUE, "primary"), ["CWE-78", "CWE-89"])

    def test_catalogue_loads_all_eleven_categories_in_numeric_order(self):
        catalogue = load_catalogue_cwes(ROOT / "rules" / "catalog.json")
        self.assertEqual(catalogue, CATALOGUE)
        self.assertEqual(catalogue, sorted(catalogue, key=cwe_number))


class BareArrayResponseTest(unittest.TestCase):
    """mistral-large-3 returns the threat list bare, as an array.

    Taking the first brace to the last brace spanned several array elements and
    failed to parse, which recorded a real selection as an empty one. The repair
    is shape only: it must return exactly the CWEs the model named, no more and
    no fewer, whichever they happen to be.
    """

    RESPONSE = """```json
[
    {"threat": "path traversal", "stride": ["Tampering"], "cwe": ["CWE-22"]},
    {"threat": "trust boundary", "stride": ["Tampering"], "cwe": ["CWE-501"]}
]
```"""

    def test_a_bare_array_of_threats_parses(self):
        import json

        data = json.loads(extract_json_object(self.RESPONSE))
        self.assertIsInstance(data, list)
        self.assertEqual(selected_cwes(data), ["CWE-22", "CWE-501"])

    def test_an_object_response_is_unaffected(self):
        import json

        wrapped = '{"threats": [{"cwe": ["CWE-89"]}]}'
        self.assertEqual(selected_cwes(json.loads(extract_json_object(wrapped))), ["CWE-89"])

    def test_the_repair_adds_no_category_the_model_did_not_name(self):
        import json

        response = '[{"cwe": ["CWE-79"]}]'
        self.assertEqual(selected_cwes(json.loads(extract_json_object(response))), ["CWE-79"])


class ArmConfigTest(unittest.TestCase):
    def test_every_arm_resolves_and_c1_remains_the_default(self):
        config = load_experiment_config(CONFIG)
        self.assertEqual(config.spec_for_arm("c1"), C1_PROMPT)
        self.assertEqual(config.spec_for_arm("c2"), C2_PROMPT)
        self.assertEqual(config.spec_for_arm("e"), E_PROMPT)
        self.assertEqual(config.spec_for_arm(None), C1_PROMPT)

    def test_the_three_arms_use_three_different_prompts(self):
        # E is a control, not a replacement. If two arms ever point at the same
        # file the ladder has collapsed and the comparison means nothing.
        config = load_experiment_config(CONFIG)
        specs = [config.spec_for_arm(arm) for arm in ("c1", "e", "c2")]
        self.assertEqual(len(set(specs)), 3)

    def test_an_unknown_arm_is_refused(self):
        config = load_experiment_config(CONFIG)
        with self.assertRaises(ValueError):
            config.spec_for_arm("c3")

    def test_roster_matches_the_c1_sampling_protocol(self):
        config = load_experiment_config(CONFIG)
        by_model = {entry.model: entry for entry in config.roster}
        self.assertEqual(config.primary_model, "meta/llama-3.1-70b-instruct")

        for name in ("meta/llama-3.1-70b-instruct", "meta/llama-3.1-8b-instruct"):
            self.assertEqual(by_model[name].temperature, 0.7)
            self.assertEqual(by_model[name].seeds, [4000, 4001, 4002, 4003, 4004, 4005])

        # The credential is pinned per model: different keys reach different models.
        self.assertEqual(by_model["meta/llama-3.1-70b-instruct"].api_key_name, "api_key_70b")

        frontier = [entry for entry in config.roster if entry.temperature == 0.0]
        self.assertEqual(len(frontier), 5)
        self.assertTrue(all(entry.seeds == [4000] for entry in frontier))

        # 6 + 6 + 5 samples, matching C1 exactly.
        self.assertEqual(sum(len(entry.seeds) for entry in config.roster), 17)


class C2PromptIntegrityTest(unittest.TestCase):
    """The C2 prompt is one short step from feeding the model the answer.

    These are the constraints from docs/research-question.md, made mechanical so
    an edit that breaks one fails the suite instead of quietly invalidating the
    arm.
    """

    def setUp(self):
        self.text = C2_PROMPT.read_text(encoding="utf-8")

    def test_the_c1_spec_is_a_byte_exact_prefix(self):
        # The only change is that the prompt additionally carries the coverage
        # table. Anything else would confound the comparison.
        self.assertTrue(self.text.startswith(C1_PROMPT.read_text(encoding="utf-8").rstrip()))

    def test_every_catalogue_category_appears_in_numeric_order(self):
        rows = re.findall(r"^\| (CWE-\d+) \|", self.text, re.MULTILINE)
        self.assertEqual(rows, CATALOGUE)

    def test_the_table_is_not_ranked_by_coverage(self):
        coverages = [float(value) for value in re.findall(r"\| ([\d.]+)%", self.text)]
        self.assertEqual(len(coverages), 11)
        self.assertNotEqual(coverages, sorted(coverages))
        self.assertNotEqual(coverages, sorted(coverages, reverse=True))

    def test_no_category_is_singled_out(self):
        # Each category is named exactly once, in its own row. A category named
        # anywhere else is being highlighted.
        for cwe in CATALOGUE:
            self.assertEqual(
                len(re.findall(rf"{cwe}\b", self.text)),
                1,
                f"{cwe} appears more than once, which singles it out",
            )

    def test_the_prompt_does_not_name_a_selection_strategy(self):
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
        ]
        lowered = self.text.lower()
        for phrase in banned:
            self.assertNotIn(phrase, lowered, f"the prompt names the strategy: {phrase!r}")


class EPromptIntegrityTest(unittest.TestCase):
    """Arm E is the menu control, and it is defined by what it does NOT carry.

    E exists to separate the two things C2 changed at once: the coverage numbers
    and the list of categories. It keeps the list and drops the numbers. So the
    constraint that matters most here is the digit rule below. One stray quantity
    and E stops being a control, because the only thing distinguishing it from C2
    is gone.

    The same constraints as C2 otherwise: all eleven, numeric order, nothing
    highlighted, no strategy named, C1 a byte-exact prefix.
    """

    def setUp(self):
        self.text = E_PROMPT.read_text(encoding="utf-8")

    def test_the_c1_spec_is_a_byte_exact_prefix(self):
        # The diff from C1 is a pure append. Anything else confounds the ladder.
        self.assertTrue(self.text.startswith(C1_PROMPT.read_text(encoding="utf-8").rstrip()))

    def test_every_catalogue_category_appears_in_numeric_order(self):
        rows = re.findall(r"^\| (CWE-\d+) \|", self.text, re.MULTILINE)
        self.assertEqual(rows, CATALOGUE)

    def test_the_prompt_carries_no_digit_outside_the_cwe_identifiers(self):
        # The whole treatment difference from C2. A count, a percentage, a rule
        # total, a "pick three": any of them and the arm is worthless.
        stripped = re.sub(r"CWE-\d+", "", self.text)
        self.assertEqual(re.findall(r"\d", stripped), [])

    def test_the_prompt_carries_no_coverage_column(self):
        # C2's table has five columns and E's has two. If a numeric column ever
        # reappears, this is E rendered from the wrong tool.
        self.assertNotIn("Coverage", self.text)
        self.assertNotIn("%", self.text)

    def test_no_category_is_singled_out(self):
        for cwe in CATALOGUE:
            self.assertEqual(
                len(re.findall(rf"{cwe}\b", self.text)),
                1,
                f"{cwe} appears more than once, which singles it out",
            )

    def test_the_prompt_does_not_name_a_selection_strategy_or_a_target_count(self):
        # A superset of C2's banned list. Telling the model to select a subset
        # would manufacture the very behaviour the arm is measuring.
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
        lowered = self.text.lower()
        for phrase in banned:
            self.assertNotIn(phrase, lowered, f"the prompt names a strategy or a target: {phrase!r}")


if __name__ == "__main__":
    unittest.main()
