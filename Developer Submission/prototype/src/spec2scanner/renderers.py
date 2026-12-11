from __future__ import annotations

import json
import re

from .models import Threat, ThreatModel


SEMGREP_HINTS: dict[str, dict[str, str]] = {
    "python.sqlalchemy.text": {
        "language": "python",
        "pattern": "text($QUERY)",
        "message": "Threat-informed check: raw SQL text construction may expose SQL injection.",
    },
    "java.jdbc.statement": {
        "language": "java",
        "pattern": "$STMT.executeQuery($QUERY)",
        "message": "Threat-informed check: dynamic JDBC query execution may expose SQL injection.",
    },
    "javascript.react.dangerouslysetinnerhtml": {
        "language": "javascript",
        "pattern": "dangerouslySetInnerHTML: $VALUE",
        "message": "Threat-informed check: raw HTML rendering may expose XSS.",
    },
    "generic.hardcoded.secret": {
        "language": "generic",
        "pattern-regex": "(?i)(api|secret|token|key)[_ -]?(key|token|secret)?\\s*[:=]\\s*['\"][A-Za-z0-9_\\-]{16,}['\"]",
        "message": "Threat-informed check: possible hard-coded secret.",
    },
}

ZAP_HINTS: dict[str, dict[str, str]] = {
    "path_traversal": {
        "policy": "Path Traversal",
        "strength": "HIGH",
        "threshold": "LOW",
    },
    "remote_os_command_injection": {
        "policy": "Remote OS Command Injection",
        "strength": "HIGH",
        "threshold": "LOW",
    },
    "sql_injection": {
        "policy": "SQL Injection",
        "strength": "HIGH",
        "threshold": "LOW",
    },
    "xss_reflected": {
        "policy": "Cross Site Scripting Reflected",
        "strength": "HIGH",
        "threshold": "LOW",
    },
}

ZAP_CWE_HINTS: dict[str, list[str]] = {
    "CWE-22": ["path_traversal"],
    "CWE-78": ["remote_os_command_injection"],
    "CWE-79": ["xss_reflected"],
    "CWE-89": ["sql_injection"],
}


def render_semgrep(model: ThreatModel) -> str:
    rules: list[dict[str, object]] = []
    for threat in model.threats:
        hints = threat.scanner_hints.semgrep or semgrep_hints_from_cwe(threat)
        for hint in hints:
            mapping = SEMGREP_HINTS.get(hint)
            if mapping is None:
                continue
            rule_id = normalize_rule_id(f"spec2scanner.{threat.id}.{hint}")
            rules.append(build_semgrep_rule(rule_id, threat, mapping))

    if not rules:
        rules.append(
            {
                "id": "spec2scanner.no_rules",
                "languages": ["generic"],
                "pattern-regex": "a^",
                "message": "No supported threat-to-Semgrep mappings were generated.",
                "severity": "INFO",
            }
        )
    return json.dumps({"rules": rules}, indent=2) + "\n"


def build_semgrep_rule(rule_id: str, threat: Threat, mapping: dict[str, str]) -> dict[str, object]:
    rule: dict[str, object] = {
        "id": rule_id,
        "languages": [mapping["language"]],
        "message": mapping["message"] + " Source threat: " + threat.title,
        "severity": "WARNING",
        "metadata": {
            "threat_id": threat.id,
            "stride": threat.stride,
            "cwe": threat.cwe,
            "asset": threat.asset,
        },
    }
    if "pattern" in mapping:
        rule["pattern"] = mapping["pattern"]
    if "pattern-regex" in mapping:
        rule["pattern-regex"] = mapping["pattern-regex"]
    return rule


def render_zap_context(model: ThreatModel) -> str:
    policies = []
    for threat in model.threats:
        hints = threat.scanner_hints.zap or zap_hints_from_cwe(threat)
        for hint in hints:
            mapping = ZAP_HINTS.get(hint)
            if mapping is None:
                continue
            policies.append(
                {
                    "threat_id": threat.id,
                    "entry_point": threat.entry_point,
                    "policy": mapping["policy"],
                    "strength": mapping["strength"],
                    "threshold": mapping["threshold"],
                }
            )

    context = {
        "application": {
            "name": model.application.name,
            "domain": model.application.domain,
            "base_url": model.application.base_url,
        },
        "include": [re.escape(model.application.base_url) + ".*"],
        "active_scan_policy_hints": policies,
    }
    return json.dumps(context, indent=2) + "\n"


def render_abuse_cases(model: ThreatModel) -> str:
    lines = [
        f"# Abuse Cases: {model.application.name}",
        "",
        f"Domain: {model.application.domain}",
        "",
    ]
    for threat in model.threats:
        lines.extend(
            [
                f"## {threat.id}: {threat.title}",
                "",
                f"- STRIDE: {', '.join(threat.stride)}",
                f"- Asset: {threat.asset}",
                f"- Entry point: {threat.entry_point}",
                f"- CWE: {', '.join(threat.cwe) if threat.cwe else 'Not mapped'}",
                "",
                threat.description,
                "",
                "Expected test intent:",
                f"Attempt to exercise `{threat.entry_point}` in a way that demonstrates or rejects `{threat.title}`.",
                "",
            ]
        )
    return "\n".join(lines)


def semgrep_hints_from_cwe(threat: Threat) -> list[str]:
    hints: list[str] = []
    if "CWE-89" in threat.cwe:
        hints.extend(["python.sqlalchemy.text", "java.jdbc.statement"])
    if "CWE-79" in threat.cwe:
        hints.append("javascript.react.dangerouslysetinnerhtml")
    if "CWE-798" in threat.cwe:
        hints.append("generic.hardcoded.secret")
    return hints


def zap_hints_from_cwe(threat: Threat) -> list[str]:
    return [hint for cwe in threat.cwe for hint in ZAP_CWE_HINTS.get(cwe, [])]


def normalize_rule_id(value: str) -> str:
    return value.lower().replace("_", "-").replace(" ", "-")
