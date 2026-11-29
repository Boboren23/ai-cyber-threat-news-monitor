"""Tests for the deterministic local threat-classification engine."""

import pytest

from ai_analyzer import RuleBasedAnalyzer


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("LockBit Ransomware Claims Attack on Hospital", "Ransomware"),
        ("Critical Zero-Day Exploited in VPN Appliances", "Vulnerability"),
        ("Data Breach Exposes Customer Records", "Data Breach"),
        ("New Infostealer Malware Targets Developers", "Malware"),
        ("Phishing Campaign Steals Microsoft 365 Credentials", "Phishing"),
        ("Supply Chain Attack Hits npm Packages", "Supply Chain"),
        ("DDoS Attack Knocks Retail Site Offline", "DDoS"),
        ("Annual Security Transparency Report Published", "Other"),
    ],
)
def test_rule_based_threat_classification(
    make_article, title: str, expected: str
) -> None:
    result = RuleBasedAnalyzer().analyze(make_article(title=title, summary=""))

    assert result.category == expected
    assert 0.0 <= result.confidence <= 1.0
    assert result.provider == "local-rules-v1"


def test_zero_day_is_escalated_to_critical(make_article) -> None:
    article = make_article(
        title="Critical Zero-Day Actively Exploited in the Wild",
        summary="An emergency patch is available for an unauthenticated remote code execution flaw.",
    )
    result = RuleBasedAnalyzer().analyze(article)

    assert result.category == "Vulnerability"
    assert result.severity == "Critical"
    assert "zero-day" in result.tags
