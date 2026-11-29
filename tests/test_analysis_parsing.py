"""Validation tests for untrusted model JSON and normalization rules."""

import pytest

from ai_analyzer import AIAnalysisError, _parse_json_object, _parse_llm_result


def test_parse_json_object_accepts_markdown_fence() -> None:
    parsed = _parse_json_object('```json\n{"category": "Malware"}\n```')
    assert parsed == {"category": "Malware"}


def test_parse_llm_result_normalizes_values() -> None:
    result = _parse_llm_result(
        {
            "category": "data breach",
            "severity": "HIGH",
            "confidence": "82%",
            "summary": "Sensitive records were exposed.",
            "tags": ["customer-data", "CVE-2026-12345"],
            "rationale": "Headline explicitly mentions a data breach.",
        },
        "test-provider",
    )

    assert result.category == "Data Breach"
    assert result.severity == "High"
    assert result.confidence == 0.82
    assert "customer-data" in result.tags
    assert "cve-2026-12345" in result.tags


def test_parse_llm_result_rejects_unknown_category() -> None:
    with pytest.raises(AIAnalysisError):
        _parse_llm_result(
            {
                "category": "Cosmic Ray",
                "severity": "High",
                "confidence": 0.9,
                "summary": "Invalid category.",
            },
            "test-provider",
        )
