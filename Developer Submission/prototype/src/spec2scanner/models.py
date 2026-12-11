from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jsonschema import ValidationError, validate


VALID_STRIDE = {
    "Spoofing",
    "Tampering",
    "Repudiation",
    "Information Disclosure",
    "Denial of Service",
    "Elevation of Privilege",
}
CWE_PATTERN = re.compile(r"CWE-[1-9][0-9]*$")
THREAT_ID_PATTERN = re.compile(r"T[0-9]{3}$")
COMPILER_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "schemas" / "compiler-input.schema.json"


@dataclass(frozen=True)
class Application:
    name: str
    domain: str
    base_url: str


@dataclass(frozen=True)
class ScannerHints:
    semgrep: list[str] = field(default_factory=list)
    zap: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class Threat:
    id: str
    title: str
    stride: list[str]
    asset: str
    entry_point: str
    description: str
    cwe: list[str] = field(default_factory=list)
    scanner_hints: ScannerHints = field(default_factory=ScannerHints)


@dataclass(frozen=True)
class ThreatModel:
    application: Application
    threats: list[Threat]


def load_threat_model(path: Path) -> ThreatModel:
    data = json.loads(path.read_text(encoding="utf-8"))
    schema = json.loads(COMPILER_SCHEMA_PATH.read_text(encoding="utf-8"))
    try:
        validate(instance=data, schema=schema)
    except ValidationError as error:
        location = ".".join(str(part) for part in error.absolute_path) or "document"
        raise ValueError(f"threat model schema validation failed at {location}: {error.message}") from error
    return parse_threat_model(data)


def parse_threat_model(data: dict[str, Any]) -> ThreatModel:
    app_data = data.get("application", {})
    application = Application(
        name=require_string(app_data, "name", "application"),
        domain=require_string(app_data, "domain", "application"),
        base_url=require_string(app_data, "base_url", "application"),
    )

    threat_data = data.get("threats")
    if not isinstance(threat_data, list) or not threat_data:
        raise ValueError("threats must be a non-empty list")

    threats = [parse_threat(item) for item in threat_data]
    return ThreatModel(application=application, threats=threats)


def parse_threat(data: dict[str, Any]) -> Threat:
    if not isinstance(data, dict):
        raise ValueError("each threat must be an object")

    hints = data.get("scanner_hints", {})
    if hints is None:
        hints = {}
    if not isinstance(hints, dict):
        raise ValueError(f"{data.get('id', '<unknown>')}: scanner_hints must be an object")

    threat_id = require_string(data, "id", "threat")
    if not THREAT_ID_PATTERN.fullmatch(threat_id):
        raise ValueError("threat.id must use the TNNN format")

    stride = require_string_list(data, "stride", "threat")
    invalid_stride = sorted(set(stride) - VALID_STRIDE)
    if invalid_stride:
        raise ValueError(f"threat.stride contains unsupported categories: {', '.join(invalid_stride)}")

    cwe = require_string_list(data, "cwe", "threat", required=False)
    invalid_cwe = [item for item in cwe if not CWE_PATTERN.fullmatch(item)]
    if invalid_cwe:
        raise ValueError("threat.cwe must use canonical CWE-N identifiers")

    return Threat(
        id=threat_id,
        title=require_string(data, "title", "threat"),
        stride=stride,
        asset=require_string(data, "asset", "threat"),
        entry_point=require_string(data, "entry_point", "threat"),
        description=require_string(data, "description", "threat"),
        cwe=cwe,
        scanner_hints=ScannerHints(
            semgrep=require_string_list(hints, "semgrep", "scanner_hints", required=False),
            zap=require_string_list(hints, "zap", "scanner_hints", required=False),
        ),
    )


def require_string(data: dict[str, Any], key: str, context: str) -> str:
    value = data.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{context}.{key} must be a non-empty string")
    return value.strip()


def require_string_list(
    data: dict[str, Any],
    key: str,
    context: str,
    *,
    required: bool = True,
) -> list[str]:
    value = data.get(key)
    if value is None and not required:
        return []
    if not isinstance(value, list):
        raise ValueError(f"{context}.{key} must be a list of strings")
    result = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ValueError(f"{context}.{key} must contain only non-empty strings")
        result.append(item.strip())
    if required and not result:
        raise ValueError(f"{context}.{key} must not be empty")
    return result
