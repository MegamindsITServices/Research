from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import tomllib


@dataclass(frozen=True)
class DatasetConfig:
    name: str
    repository: str
    commit: str
    checkout_dir: Path
    expected_results: str


@dataclass(frozen=True)
class ModelConfig:
    base_url: str
    name: str
    temperature: float
    top_p: float
    max_tokens: int
    timeout_seconds: int
    # Which credential to use, by name. Different keys reach different models on
    # the same endpoint, so the key is part of the pinned experiment contract and
    # is not guessed at run time.
    api_key_name: str = "NVIDIA_API_KEY"


@dataclass(frozen=True)
class ScannerConfig:
    image: str
    repeats: int


@dataclass(frozen=True)
class BaselineConfig:
    repository: str
    commit: str
    checkout_dir: Path
    paths: list[str]


@dataclass(frozen=True)
class RosterEntry:
    """One model in the sampling roster, with its pinned credential and seeds."""

    model: str
    api_key_name: str
    temperature: float
    seeds: list[int]
    # The primary model defines the arm's compiled configuration. Its selection,
    # unioned over its seeds, is what gets compiled and scored as the arm row.
    primary: bool = False


@dataclass(frozen=True)
class ExperimentConfig:
    root: Path
    dataset: DatasetConfig
    model: ModelConfig
    scanner: ScannerConfig
    baseline: BaselineConfig
    schema_path: Path
    system_prompt_path: Path
    application_spec_path: Path
    results_dir: Path
    arms: dict[str, Path]
    roster: list[RosterEntry]

    def spec_for_arm(self, arm: str | None) -> Path:
        """The user message for an arm. No arm means the default spec, which is C1."""
        if arm is None:
            return self.application_spec_path
        key = arm.lower()
        if key not in self.arms:
            known = ", ".join(sorted(self.arms)) or "none configured"
            raise ValueError(f"unknown arm {arm!r}; configured arms: {known}")
        return self.arms[key]

    @property
    def primary_model(self) -> str:
        for entry in self.roster:
            if entry.primary:
                return entry.model
        return self.model.name


def load_experiment_config(path: Path) -> ExperimentConfig:
    config_path = path.resolve()
    with config_path.open("rb") as handle:
        raw = tomllib.load(handle)

    root = find_project_root(config_path)
    dataset = raw["dataset"]
    model = raw["model"]
    scanner = raw["scanner"]
    baseline = raw["baseline"]
    paths = raw["paths"]

    return ExperimentConfig(
        root=root,
        dataset=DatasetConfig(
            name=required_string(dataset, "name"),
            repository=required_string(dataset, "repository"),
            commit=required_string(dataset, "commit"),
            checkout_dir=resolve_relative(root, required_string(dataset, "checkout_dir")),
            expected_results=required_string(dataset, "expected_results"),
        ),
        model=ModelConfig(
            base_url=required_string(model, "base_url").rstrip("/"),
            name=required_string(model, "name"),
            temperature=required_number(model, "temperature"),
            top_p=required_number(model, "top_p"),
            max_tokens=required_integer(model, "max_tokens"),
            timeout_seconds=required_integer(model, "timeout_seconds"),
            api_key_name=required_string(model, "api_key_name"),
        ),
        scanner=ScannerConfig(
            image=required_string(scanner, "image"),
            repeats=required_integer(scanner, "repeats"),
        ),
        baseline=BaselineConfig(
            repository=required_string(baseline, "repository"),
            commit=required_string(baseline, "commit"),
            checkout_dir=resolve_relative(root, required_string(baseline, "checkout_dir")),
            paths=required_string_list(baseline, "paths"),
        ),
        schema_path=resolve_relative(root, required_string(paths, "schema")),
        system_prompt_path=resolve_relative(root, required_string(paths, "system_prompt")),
        application_spec_path=resolve_relative(root, required_string(paths, "application_spec")),
        results_dir=resolve_relative(root, required_string(paths, "results_dir")),
        arms=load_arms(root, raw.get("arms", {})),
        roster=load_roster(raw.get("roster", [])),
    )


def load_arms(root: Path, raw: object) -> dict[str, Path]:
    if not isinstance(raw, dict):
        raise ValueError("arms must be a table")
    arms: dict[str, Path] = {}
    for name, entry in raw.items():
        if not isinstance(entry, dict):
            raise ValueError(f"arm {name} must be a table")
        arms[name.lower()] = resolve_relative(root, required_string(entry, "application_spec"))
    return arms


def load_roster(raw: object) -> list[RosterEntry]:
    if not isinstance(raw, list):
        raise ValueError("roster must be an array of tables")
    entries: list[RosterEntry] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("roster entries must be tables")
        seeds = item.get("seeds")
        if not isinstance(seeds, list) or not seeds:
            raise ValueError("roster seeds must be a non-empty list")
        if not all(isinstance(seed, int) and not isinstance(seed, bool) for seed in seeds):
            raise ValueError("roster seeds must be integers")
        primary = item.get("primary", False)
        if not isinstance(primary, bool):
            raise ValueError("roster primary must be a boolean")
        entries.append(
            RosterEntry(
                model=required_string(item, "model"),
                api_key_name=required_string(item, "api_key_name"),
                temperature=required_number(item, "temperature"),
                seeds=list(seeds),
                primary=primary,
            )
        )
    if sum(entry.primary for entry in entries) > 1:
        raise ValueError("at most one roster entry may be primary")
    return entries


def resolve_relative(root: Path, value: str) -> Path:
    target = (root / value).resolve()
    if root not in target.parents and target != root:
        raise ValueError(f"path escapes prototype root: {value}")
    return target


def find_project_root(config_path: Path) -> Path:
    for directory in config_path.parents:
        if (directory / "pyproject.toml").is_file():
            return directory
    raise ValueError(f"could not find pyproject.toml above config: {config_path}")


def required_string(data: dict[str, object], key: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{key} must be a non-empty string")
    return value.strip()


def required_number(data: dict[str, object], key: str) -> float:
    value = data.get(key)
    if not isinstance(value, (int, float)) or isinstance(value, bool):
        raise ValueError(f"{key} must be a number")
    return float(value)


def required_integer(data: dict[str, object], key: str) -> int:
    value = data.get(key)
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(f"{key} must be an integer")
    return value


def required_string_list(data: dict[str, object], key: str) -> list[str]:
    value = data.get(key)
    if not isinstance(value, list) or not value:
        raise ValueError(f"{key} must be a non-empty list")
    if not all(isinstance(item, str) and item.strip() for item in value):
        raise ValueError(f"{key} must contain non-empty strings")
    return [item.strip() for item in value]
