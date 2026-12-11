from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from jsonschema import ValidationError, validate

from .config import ExperimentConfig
from .models import ThreatModel, parse_threat_model


class GenerationError(RuntimeError):
    pass


GUIDED_JSON_UNSUPPORTED = ("uniqueItems", "$schema", "title")


def guided_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Strip keywords the guided-decoding grammar cannot compile.

    The hosted grammar rejects uniqueItems with
    'Grammar error: Unimplemented keys'. Uniqueness is still enforced on the
    response by validating against the unmodified schema, so nothing is lost.
    """
    if isinstance(schema, dict):
        return {
            key: guided_schema(value)
            for key, value in schema.items()
            if key not in GUIDED_JSON_UNSUPPORTED
        }
    if isinstance(schema, list):
        return [guided_schema(item) for item in schema]
    return schema


def extract_json_object(content: str) -> str:
    """Pull the JSON document out of a response that may not be bare JSON.

    guided_json is advisory: some hosted models honour it, others return a
    prose preamble or a fenced block and no error. Anything accepted here is
    still validated against the full schema, so tolerance in parsing does not
    weaken the contract.

    A top-level array is accepted as well as an object.
    `mistralai/mistral-large-3` returns the threat list bare, as `[{...}, {...}]`
    rather than `{"threats": [...]}`. Taking the first brace to the last brace
    spans several array elements at once and fails to parse, which recorded a
    real selection as an empty one. Whichever bracket opens first wins.
    """
    text = content.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL)
    if fence:
        text = fence.group(1).strip()

    candidates = []
    for opening, closing in (("{", "}"), ("[", "]")):
        start = text.find(opening)
        end = text.rfind(closing)
        if start != -1 and end > start:
            candidates.append((start, text[start : end + 1]))
    if not candidates:
        raise GenerationError("response contained no JSON object")
    return min(candidates)[1]


CWE_TOKEN = re.compile(r"CWE-[1-9][0-9]*")


def coerce_threat_model(data: Any) -> dict[str, Any]:
    """Repair the shapes models return when they ignore the grammar.

    guided_json is advisory on this endpoint, not enforced. Observed failures:
    meta/llama-3.1-70b-instruct returns fenced markdown, capitalises keys as
    "CWE" and "STRIDE", makes cwe a bare string instead of a list, and omits
    required fields. nemotron adds fields the schema forbids.

    Only shape is repaired here, never content. Field names are lowercased and
    scalars are lifted into lists. No CWE is added, removed, or rewritten, so
    the model's actual selection is untouched.
    """
    # A bare list is the threat list itself, unwrapped. mistral-large-3 returns
    # it that way. Wrapping it is a shape repair and touches no content.
    if isinstance(data, list):
        data = {"threats": data}
    if not isinstance(data, dict):
        raise GenerationError("response was not a JSON object")

    lowered = {str(key).lower(): value for key, value in data.items()}
    threats_in = lowered.get("threats")
    if not isinstance(threats_in, list):
        raise GenerationError("response contained no threats list")

    threats_out = []
    for item in threats_in:
        if not isinstance(item, dict):
            continue
        threat = {str(key).lower(): value for key, value in item.items()}
        for field in ("cwe", "stride"):
            value = threat.get(field)
            if isinstance(value, str):
                threat[field] = [value]
            elif value is None:
                threat[field] = []
        threats_out.append(threat)

    application = lowered.get("application")
    if not isinstance(application, dict):
        application = {}
    return {
        "application": {str(k).lower(): v for k, v in application.items()},
        "threats": threats_out,
    }


def selected_cwes(data: Any) -> list[str]:
    """Every CWE the model named, however it chose to spell the document.

    Schema compliance and rule selection are different questions. A model can
    select sensibly and still emit a document the schema rejects, so the
    selection is read here without requiring the document to validate.
    """
    found: set[str] = set()
    for threat in coerce_threat_model(data).get("threats", []):
        for value in threat.get("cwe", []):
            if isinstance(value, str):
                found.update(CWE_TOKEN.findall(value))
    return sorted(found)


def validates_against_schema(data: Any, schema: dict[str, Any]) -> bool:
    try:
        validate(instance=data, schema=schema)
    except ValidationError:
        return False
    return True


def build_request_body(
    config: ExperimentConfig,
    schema: dict[str, Any],
    spec_path: Path | None = None,
    model: str | None = None,
    temperature: float | None = None,
    seed: int | None = None,
) -> dict[str, Any]:
    """The request for one sample.

    The arm is carried entirely by spec_path, the user message. The system
    prompt, the schema and every decoding parameter are identical across arms.
    """
    system_prompt = config.system_prompt_path.read_text(encoding="utf-8")
    application_spec = (spec_path or config.application_spec_path).read_text(encoding="utf-8")
    body = {
        "model": model or config.model.name,
        "temperature": config.model.temperature if temperature is None else temperature,
        "top_p": config.model.top_p,
        "max_tokens": config.model.max_tokens,
        "stream": False,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": application_spec},
        ],
        "guided_json": guided_schema(schema),
    }
    if seed is not None:
        body["seed"] = seed
    return body


def resolve_api_key(config: ExperimentConfig, api_key_name: str | None = None) -> str:
    name = api_key_name or config.model.api_key_name
    api_key = os.environ.get(name, "").strip()
    if not api_key:
        api_key = dotenv_value(config.root / ".env", name)
    if not api_key:
        raise GenerationError(f"{name} is required for live generation")
    return api_key


def generate_threat_model(
    config: ExperimentConfig,
    arm: str | None = None,
) -> tuple[ThreatModel, dict[str, Any]]:
    api_key = resolve_api_key(config)

    spec_path = config.spec_for_arm(arm)
    schema = json.loads(config.schema_path.read_text(encoding="utf-8"))
    body = build_request_body(config, schema, spec_path)
    response = post_json(
        f"{config.model.base_url}/chat/completions",
        body,
        api_key,
        config.model.timeout_seconds,
    )

    try:
        content = response["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as error:
        raise GenerationError("NVIDIA response did not include message content") from error
    if not isinstance(content, str):
        raise GenerationError("NVIDIA response content was not text")

    try:
        raw_model = json.loads(extract_json_object(content))
    except json.JSONDecodeError as error:
        raise GenerationError("NVIDIA response was not valid JSON") from error

    try:
        validate(instance=raw_model, schema=schema)
    except ValidationError as error:
        location = ".".join(str(part) for part in error.absolute_path) or "document"
        raise GenerationError(f"NVIDIA response failed schema validation at {location}: {error.message}") from error

    model = parse_threat_model(raw_model)
    provenance = {
        "model": config.model.name,
        "arm": arm,
        "base_url": config.model.base_url,
        "temperature": config.model.temperature,
        "top_p": config.model.top_p,
        "max_tokens": config.model.max_tokens,
        "schema_sha256": file_sha256(config.schema_path),
        "system_prompt_sha256": file_sha256(config.system_prompt_path),
        "application_spec": str(spec_path.name),
        "application_spec_sha256": file_sha256(spec_path),
        "response_id": response.get("id"),
        "selected_cwes": sorted({cwe for threat in model.threats for cwe in threat.cwe}),
    }
    return model, provenance


def sample_selection(
    config: ExperimentConfig,
    schema: dict[str, Any],
    spec_path: Path,
    model: str,
    api_key_name: str,
    temperature: float,
    seed: int,
) -> dict[str, Any]:
    """One sample, recorded rather than enforced.

    Schema validity and rule selection are different questions. guided_json is
    advisory on this endpoint, so a model can select sensibly and still return a
    document the schema rejects. Selection is therefore read through
    selected_cwes(), which repairs shape and never content, and validity is
    recorded as its own field instead of being a precondition for measuring the
    selection. A model that returns nothing usable yields an empty selection,
    which is a real observation and is counted as a sample.
    """
    body = build_request_body(config, schema, spec_path, model, temperature, seed)
    record: dict[str, Any] = {
        "model": model,
        "seed": seed,
        "temperature": temperature,
        "ok": False,
        "schema_valid": False,
        "cwes": [],
        "error": None,
    }

    try:
        api_key = resolve_api_key(config, api_key_name)
        response = post_json(
            f"{config.model.base_url}/chat/completions",
            body,
            api_key,
            config.model.timeout_seconds,
        )
        content = response["choices"][0]["message"]["content"]
        if not isinstance(content, str):
            raise GenerationError("response content was not text")
        raw = json.loads(extract_json_object(content))
    except (GenerationError, KeyError, IndexError, TypeError, json.JSONDecodeError) as error:
        record["error"] = f"{type(error).__name__}: {error}"
        return record

    record["ok"] = True
    record["schema_valid"] = validates_against_schema(raw, schema)
    try:
        record["cwes"] = selected_cwes(raw)
    except GenerationError as error:
        record["error"] = f"{type(error).__name__}: {error}"
    return record


def write_generation(model: ThreatModel, provenance: dict[str, Any], output_path: Path) -> None:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    data = threat_model_as_dict(model)
    output_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    sidecar = output_path.with_suffix(".provenance.json")
    sidecar.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8", newline="\n")


def threat_model_as_dict(model: ThreatModel) -> dict[str, Any]:
    threats = []
    for threat in model.threats:
        threat_data: dict[str, Any] = {
            "id": threat.id,
            "title": threat.title,
            "stride": threat.stride,
            "asset": threat.asset,
            "entry_point": threat.entry_point,
            "description": threat.description,
            "cwe": threat.cwe,
        }
        if threat.scanner_hints.semgrep or threat.scanner_hints.zap:
            threat_data["scanner_hints"] = {
                "semgrep": threat.scanner_hints.semgrep,
                "zap": threat.scanner_hints.zap,
            }
        threats.append(threat_data)

    return {
        "application": {
            "name": model.application.name,
            "domain": model.application.domain,
            "base_url": model.application.base_url,
        },
        "threats": threats,
    }


def post_json(url: str, body: dict[str, Any], api_key: str, timeout_seconds: int) -> dict[str, Any]:
    request = Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=timeout_seconds) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        detail = error.read().decode("utf-8", errors="replace")
        raise GenerationError(f"NVIDIA request failed with HTTP {error.code}: {detail}") from error
    except TimeoutError as error:
        raise GenerationError(f"NVIDIA request timed out: {error}") from error
    except URLError as error:
        raise GenerationError(f"NVIDIA request could not be completed: {error.reason}") from error


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def dotenv_value(path: Path, key: str) -> str:
    if not path.exists():
        return ""
    for line in path.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line.removeprefix("export ").lstrip()
        name, separator, value = line.partition("=")
        # Names are stripped: "KEY =value" silently failed to match before.
        if separator and name.strip() == key:
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
                value = value[1:-1]
            else:
                value = value.split(" #", 1)[0].rstrip()
            return value
    return ""
