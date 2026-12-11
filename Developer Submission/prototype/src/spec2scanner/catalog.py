from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

from .models import ThreatModel


@dataclass(frozen=True)
class CatalogSelection:
    rules: list[dict[str, Any]]
    unsupported_cwes: list[str]
    catalog_version: str


def select_catalog_rules(model: ThreatModel, catalog_path: Path) -> CatalogSelection:
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    version = require_string(catalog, "version", "catalog")
    entries = catalog.get("rules")
    if not isinstance(entries, list):
        raise ValueError("catalog.rules must be a list")
    source_profiles = catalog.get("source_profiles", {})
    if not isinstance(source_profiles, dict):
        raise ValueError("catalog.source_profiles must be an object")

    threats_by_cwe: dict[str, list[Any]] = {}
    for threat in model.threats:
        for cwe in threat.cwe:
            threats_by_cwe.setdefault(cwe, []).append(threat)

    selected: list[dict[str, Any]] = []
    available_cwes: set[str] = set()
    for entry in entries:
        cwe = require_string(entry, "cwe", "catalog rule")
        available_cwes.add(cwe)
        threats = threats_by_cwe.get(cwe)
        if not threats:
            continue
        selected.append(build_semgrep_rule(entry, threats, source_profiles))

    return CatalogSelection(
        rules=selected,
        unsupported_cwes=sorted(set(threats_by_cwe) - available_cwes),
        catalog_version=version,
    )


def render_catalog_semgrep(selection: CatalogSelection) -> str:
    content = {"rules": selection.rules}
    if not selection.rules:
        content["rules"] = [
            {
                "id": "spec2scanner.catalog.no-rules",
                "languages": ["generic"],
                "pattern-regex": "a^",
                "message": "No audited Semgrep rules matched the threat model.",
                "severity": "INFO",
                "metadata": {"source": "spec2scanner-catalog"},
            }
        ]
    return json.dumps(content, indent=2) + "\n"


def build_semgrep_rule(
    entry: dict[str, Any],
    threats: list[Any],
    source_profiles: dict[str, Any],
) -> dict[str, Any]:
    identifier = require_string(entry, "id", "catalog rule")
    cwe = require_string(entry, "cwe", "catalog rule")
    languages = entry.get("languages")
    if not isinstance(languages, list) or not all(isinstance(item, str) for item in languages):
        raise ValueError(f"catalog rule {identifier} must define languages")

    rule: dict[str, Any] = {
        "id": f"spec2scanner.catalog.{identifier}",
        "languages": languages,
        "message": require_string(entry, "message", "catalog rule"),
        "severity": "WARNING",
        "metadata": {
            "source": "spec2scanner-catalog",
            "cwe": cwe,
            "threat_ids": sorted(threat.id for threat in threats),
            "stride": sorted({category for threat in threats for category in threat.stride}),
        },
    }
    mode = entry.get("mode")
    if mode == "taint":
        source_profile = require_string(entry, "source_profile", "catalog rule")
        sources = source_profiles.get(source_profile)
        sinks = entry.get("pattern-sinks")
        if not isinstance(sources, list) or not sources:
            raise ValueError(f"catalog source profile {source_profile} must be a non-empty list")
        if not isinstance(sinks, list) or not sinks:
            raise ValueError(f"catalog rule {identifier} must define pattern-sinks")
        rule["mode"] = "taint"
        rule["pattern-sources"] = sources
        rule["pattern-sinks"] = sinks
        sanitizers = entry.get("pattern-sanitizers")
        if sanitizers is not None:
            if not isinstance(sanitizers, list):
                raise ValueError(f"catalog rule {identifier} pattern-sanitizers must be a list")
            rule["pattern-sanitizers"] = sanitizers
    elif isinstance(entry.get("pattern"), str):
        rule["pattern"] = entry["pattern"]
    elif isinstance(entry.get("pattern-regex"), str):
        rule["pattern-regex"] = entry["pattern-regex"]
    else:
        raise ValueError(f"catalog rule {identifier} must define pattern or pattern-regex")
    return rule


def require_string(data: dict[str, Any], key: str, context: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context}.{key} must be a non-empty string")
    return value.strip()
