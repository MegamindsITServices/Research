"""Tests for the command-line wiring.

cli.py was the largest file in the project and had zero test coverage, which meant
the layer a user actually touches was the least checked thing here. These tests cover
the wiring rather than the science: that every subcommand parses, that required
arguments are enforced, that a bad arm name fails instead of silently sampling the
default, and that relative paths resolve against the project root rather than the
working directory.

Nothing here needs the OWASP checkout or a network call, so it runs in CI.
"""

from __future__ import annotations

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from spec2scanner.cli import build_parser, resolve_project_path
from spec2scanner.config import load_experiment_config

CONFIG = ROOT / "configs" / "experiment.toml"


class ParserTest(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = build_parser()

    def test_every_subcommand_is_reachable(self) -> None:
        # If a command is added and not wired into main()'s dispatch, it parses here
        # and then does nothing at runtime. This at least pins the set.
        expected = {
            "compile",
            "dataset",
            "baseline",
            "scan",
            "compare",
            "score",
            "subsets",
            "generate",
            "sample",
            "select",
        }
        actions = [a for a in self.parser._actions if hasattr(a, "choices") and a.choices]
        found = set(actions[0].choices)
        self.assertEqual(found, expected)

    def test_sample_will_not_guess_which_arm_you_meant(self) -> None:
        # --arm has no default, and it should not get one. Three arms differing only in
        # the user message is exactly the setup where a silent default writes samples
        # from the wrong prompt into a file named after the right one.
        with self.assertRaises(SystemExit):
            self.parser.parse_args(["sample", "--out", "x.json"])

    def test_sample_accepts_all_three_arms(self) -> None:
        for arm in ("c1", "e", "c2"):
            args = self.parser.parse_args(["sample", "--arm", arm, "--out", "x.json"])
            self.assertEqual(args.arm, arm)

    def test_select_requires_the_scan_it_reconstructs_from(self) -> None:
        # `select` scores by reconstruction. Without --findings there is nothing to
        # reconstruct from, and a default would silently score against the wrong scan.
        with self.assertRaises(SystemExit):
            self.parser.parse_args(
                ["select", "--samples", "s.json", "--ground-truth", "gt.csv", "--out", "o.json"]
            )

    def test_score_requires_ground_truth_and_findings(self) -> None:
        with self.assertRaises(SystemExit):
            self.parser.parse_args(["score", "--out", "o.json"])

    def test_compile_requires_an_output_directory(self) -> None:
        with self.assertRaises(SystemExit):
            self.parser.parse_args(["compile", "model.json"])

    def test_retry_failed_is_off_unless_asked_for(self) -> None:
        # Re-rolling a sample after seeing its outcome is fitting. It has to be
        # deliberate, never a default.
        args = self.parser.parse_args(["sample", "--arm", "e", "--out", "x.json"])
        self.assertFalse(args.retry_failed)
        args = self.parser.parse_args(["sample", "--arm", "e", "--out", "x.json", "--retry-failed"])
        self.assertTrue(args.retry_failed)

    def test_subsets_size_is_optional(self) -> None:
        args = self.parser.parse_args(
            ["subsets", "--ground-truth", "gt.csv", "--findings", "f.json", "--out", "o.json"]
        )
        self.assertIsNone(args.size)


class ProjectPathTest(unittest.TestCase):
    def test_relative_paths_resolve_against_the_project_root(self) -> None:
        # Not against the working directory. Every documented command is run from
        # prototype/, and a scan written relative to cwd would land outside results/.
        root = Path("/project")
        self.assertEqual(resolve_project_path(root, Path("results/a.json")), root / "results/a.json")

    def test_absolute_paths_are_left_alone(self) -> None:
        root = Path("/project")
        absolute = Path("/tmp/elsewhere.json").resolve()
        self.assertEqual(resolve_project_path(root, absolute), absolute)


class ArmResolutionTest(unittest.TestCase):
    """The arm name decides the whole treatment, so an unknown one must fail loudly."""

    def setUp(self) -> None:
        self.config = load_experiment_config(CONFIG)

    def test_an_unknown_arm_raises_rather_than_falling_back(self) -> None:
        with self.assertRaises(ValueError):
            self.config.spec_for_arm("c3")

    def test_the_three_arms_resolve_to_three_different_prompts(self) -> None:
        specs = {arm: self.config.spec_for_arm(arm) for arm in ("c1", "e", "c2")}
        self.assertEqual(len(set(specs.values())), 3)
        for arm, path in specs.items():
            self.assertTrue(path.exists(), f"arm {arm} points at a prompt that is not there")

    def test_no_arm_resolves_to_nothing(self) -> None:
        # spec_for_arm(None) returns the default, which is C1, so callers predating
        # the arm flag keep working.
        self.assertEqual(self.config.spec_for_arm(None), self.config.spec_for_arm("c1"))


if __name__ == "__main__":
    unittest.main()
