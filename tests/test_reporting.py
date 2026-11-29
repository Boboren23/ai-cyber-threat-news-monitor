"""Markdown/CSV/JSON 报告导出的测试。"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from reporting import export_reports


def _record() -> dict:
    return {
        "id": 1,
        "source": "Example Security Wire",
        "title": "Critical Ransomware Attack | Healthcare Network",
        "url": "https://news.example.org/ransomware",
        "published_at": "2026-11-27T14:05:00Z",
        "fetched_at": "2026-11-27T15:00:00Z",
        "threat_category": "Ransomware",
        "severity": "Critical",
        "confidence": 0.91,
        "ai_summary": "A ransomware group claims to have encrypted a healthcare network.",
        "ai_rationale": "Headline explicitly references ransomware and extortion.",
        "tags": ["ransomware", "healthcare"],
        "ai_provider": "test-provider",
        "analyzed_at": "2026-11-27T15:01:00Z",
    }


def test_exports_three_well_formed_formats(tmp_path: Path) -> None:
    generated_at = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)

    artifacts = export_reports([_record()], tmp_path / "reports", generated_at=generated_at)

    assert artifacts.article_count == 1
    assert artifacts.markdown_path.exists()
    assert artifacts.csv_path.exists()
    assert artifacts.json_path.exists()

    markdown = artifacts.markdown_path.read_text(encoding="utf-8")
    assert "# AI Cyber Threat Intelligence Brief" in markdown
    assert "Critical" in markdown
    # 标题中的 | 必须被转义，否则表格结构会被破坏。
    assert "Critical Ransomware Attack \\| Healthcare Network" in markdown
    assert "https://news.example.org/ransomware" in markdown

    json_payload = json.loads(artifacts.json_path.read_text(encoding="utf-8"))
    assert json_payload["article_count"] == 1
    assert json_payload["articles"][0]["tags"] == ["ransomware", "healthcare"]

    csv_text = artifacts.csv_path.read_text(encoding="utf-8-sig")
    assert "threat_category" in csv_text.splitlines()[0]
    assert "ransomware; healthcare" in csv_text


def test_empty_dataset_still_produces_reports(tmp_path: Path) -> None:
    generated_at = datetime(2026, 11, 28, 12, 0, tzinfo=timezone.utc)

    artifacts = export_reports([], tmp_path / "empty-reports", generated_at=generated_at)

    assert artifacts.article_count == 0
    markdown = artifacts.markdown_path.read_text(encoding="utf-8")
    assert "No articles collected" in markdown
    payload = json.loads(artifacts.json_path.read_text(encoding="utf-8"))
    assert payload["articles"] == []
