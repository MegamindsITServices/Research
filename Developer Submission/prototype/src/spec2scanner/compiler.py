from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .catalog import CatalogSelection, render_catalog_semgrep, select_catalog_rules
from .models import ThreatModel, load_threat_model
from .renderers import ZAP_CWE_HINTS, render_abuse_cases, render_semgrep, render_zap_context


def compile_threat_model(
    input_path: Path,
    output_dir: Path,
    *,
    catalog_path: Path | None = None,
) -> dict[str, Any]:
    model = load_threat_model(input_path)
    output_dir.mkdir(parents=True, exist_ok=True)

    selection: CatalogSelection | None = None
    semgrep = render_semgrep(model)
    if catalog_path is not None:
        selection = select_catalog_rules(model, catalog_path)
        semgrep = render_catalog_semgrep(selection)

    artifacts = {
        "semgrep.yml": semgrep,
        "zap_context.json": render_zap_context(model),
        "abuse_cases.md": render_abuse_cases(model),
    }

    written_files: list[str] = []
    for filename, content in artifacts.items():
        target = output_dir / filename
        target.write_text(content, encoding="utf-8", newline="\n")
        written_files.append(filename)

    manifest = build_manifest(model, input_path, [*written_files, "manifest.json"], selection=selection)
    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def build_manifest(
    model: ThreatModel,
    input_path: Path,
    files: list[str],
    *,
    selection: CatalogSelection | None = None,
) -> dict[str, Any]:
    warnings: list[str] = []
    unsupported: list[dict[str, str]] = []
    model_cwes = {cwe for threat in model.threats for cwe in threat.cwe}
    zap_mapped_cwes = sorted(model_cwes & set(ZAP_CWE_HINTS))
    zap_unsupported_cwes = sorted(model_cwes - set(ZAP_CWE_HINTS))

    for threat in model.threats:
        if not threat.scanner_hints.semgrep and not threat.cwe:
            warnings.append(f"{threat.id}: no Semgrep hints or CWE mappings were supplied")
        if not threat.scanner_hints.zap and not set(threat.cwe) & set(ZAP_CWE_HINTS):
            warnings.append(f"{threat.id}: no supported ZAP mapping is available")
        if not threat.stride:
            unsupported.append({"id": threat.id, "reason": "missing STRIDE category"})

    catalog: dict[str, Any] | None = None
    if selection is not None:
        for cwe in selection.unsupported_cwes:
            warnings.append(f"No audited Semgrep mapping is available for {cwe}")
        catalog = {
            "version": selection.catalog_version,
            "rule_count": len(selection.rules),
            "unsupported_cwes": selection.unsupported_cwes,
        }

    manifest = {
        "compiler": "spec2scanner",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "input": str(input_path),
        "application": {
            "name": model.application.name,
            "domain": model.application.domain,
            "base_url": model.application.base_url,
        },
        "threat_count": len(model.threats),
        "files": list(files),
        "warnings": warnings,
        "unsupported": unsupported,
        "zap_coverage": {
            "mapped_cwes": zap_mapped_cwes,
            "unsupported_cwes": zap_unsupported_cwes,
        },
    }
    if catalog is not None:
        manifest["catalog"] = catalog
    return manifest
