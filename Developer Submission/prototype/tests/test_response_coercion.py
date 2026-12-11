from __future__ import annotations

import pytest

from spec2scanner.nvidia import GenerationError, coerce_threat_model, extract_json_object, selected_cwes


# What meta/llama-3.1-70b-instruct actually returns, despite guided_json:
# fenced markdown, capitalised keys, cwe as a bare string, required fields gone.
LLAMA_70B_SHAPE = {
    "threats": [
        {"id": "T1", "description": "SQL Injection", "STRIDE": ["Tampering"], "CWE": "CWE-89"},
        {"id": "T2", "description": "LDAP Injection", "STRIDE": ["Tampering"], "CWE": "CWE-643"},
    ]
}


def test_reads_selection_from_a_document_that_ignores_the_grammar() -> None:
    """Schema compliance and rule selection are separate questions. A model can
    select sensibly while emitting a document the schema rejects."""
    assert selected_cwes(LLAMA_70B_SHAPE) == ["CWE-643", "CWE-89"]


def test_coercion_lowercases_keys_and_lifts_scalars_into_lists() -> None:
    coerced = coerce_threat_model(LLAMA_70B_SHAPE)

    threat = coerced["threats"][0]
    assert threat["cwe"] == ["CWE-89"]
    assert threat["stride"] == ["Tampering"]
    assert "CWE" not in threat


def test_coercion_never_invents_or_drops_a_cwe() -> None:
    """Shape may be repaired. Content may not, or the measured selection is fiction."""
    original = {"threats": [{"cwe": ["CWE-89", "CWE-90"]}, {"cwe": "CWE-501"}]}
    assert selected_cwes(original) == ["CWE-501", "CWE-89", "CWE-90"]

    empty = {"threats": [{"id": "T1", "description": "no cwe named"}]}
    assert selected_cwes(empty) == []


def test_cwe_is_read_out_of_a_descriptive_string() -> None:
    """Models often write "CWE-327: Broken Crypto" rather than a bare token."""
    data = {"threats": [{"cwe": "CWE-327: Use of a Broken or Risky Cryptographic Algorithm"}]}
    assert selected_cwes(data) == ["CWE-327"]


def test_fenced_markdown_is_unwrapped() -> None:
    assert extract_json_object('```json\n{"a": 1}\n```') == '{"a": 1}'
    assert extract_json_object('Here is the model:\n{"a": 1}\nHope that helps.') == '{"a": 1}'


def test_a_response_with_no_threats_is_an_error_not_an_empty_selection() -> None:
    with pytest.raises(GenerationError):
        coerce_threat_model({"application": {}})
    with pytest.raises(GenerationError):
        coerce_threat_model("not an object")
