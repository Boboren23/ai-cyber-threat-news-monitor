"""SQLite Repository 的 CRUD、去重、统计与审计测试。"""

from __future__ import annotations

import pytest

from database import Database
from models import AnalysisResult


def test_initialize_and_upsert_are_idempotent(settings, make_article) -> None:
    db = Database(settings.database_path)
    db.initialize()

    first = db.upsert_articles([make_article()])
    second = db.upsert_articles([make_article(title="Updated headline")])

    assert first.new_articles == 1
    assert second.new_articles == 0
    assert second.updated_articles == 1
    stats = db.get_statistics()
    assert stats["total_articles"] == 1
    rows = db.get_recent_articles()
    assert rows[0]["title"] == "Updated headline"
    assert rows[0]["tags"] == []
    assert rows[0]["threat_category"] == "Unclassified"


def test_batch_duplicate_urls_are_merged(settings, make_article) -> None:
    db = Database(settings.database_path)
    db.initialize()

    result = db.upsert_articles(
        [
            make_article(title="First title"),
            make_article(title="Second title"),
        ]
    )

    assert result.new_articles == 1
    assert result.duplicates_in_batch == 1


def test_analysis_is_persisted_and_not_discarded_by_reupsert(
    settings, make_article
) -> None:
    db = Database(settings.database_path)
    db.initialize()
    article = make_article(url="https://news.example.org/ransomware")
    db.upsert_articles([article])

    pending = db.get_unanalyzed_articles(limit=10)
    assert len(pending) == 1

    analysis = AnalysisResult(
        category="Ransomware",
        severity="High",
        confidence=0.88,
        summary="Potential extortion activity; verify scope.",
        tags=("ransomware", "extortion"),
        rationale="Keyword match.",
        provider="local-rules-v1",
    )
    db.save_analysis(pending[0].id, analysis)

    assert db.get_unanalyzed_articles(limit=10) == []

    # 再次抓取同一 URL 只刷新元数据，不应清空分析结果。
    db.upsert_articles([make_article(url=article.url, title="Refreshed title")])
    recent = db.get_recent_articles()
    assert len(recent) == 1
    assert recent[0]["threat_category"] == "Ransomware"
    assert recent[0]["severity"] == "High"
    assert recent[0]["tags"] == ["ransomware", "extortion"]
    assert recent[0]["ai_provider"] == "local-rules-v1"

    stats = db.get_statistics()
    assert stats["analyzed_articles"] == 1
    assert stats["unanalyzed_articles"] == 0
    assert stats["by_category"]["Ransomware"] == 1


def test_unanalyzed_limit_and_pipeline_runs(settings, make_article) -> None:
    db = Database(settings.database_path)
    db.initialize()
    run_id = db.begin_run()

    db.upsert_articles(
        [
            make_article(url="https://news.example.org/a"),
            make_article(url="https://news.example.org/b"),
            make_article(url="https://news.example.org/c"),
        ]
    )

    pending = db.get_unanalyzed_articles(limit=2)
    assert len(pending) == 2

    db.finish_run(
        run_id,
        status="success",
        sources_attempted=3,
        sources_succeeded=3,
        articles_fetched=3,
        articles_new=3,
        articles_analyzed=0,
    )
    runs = db.get_recent_runs()
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["started_at"]
    assert runs[0]["finished_at"]
    assert runs[0]["articles_new"] == 3

    with pytest.raises(ValueError):
        db.finish_run(run_id, status="not-a-status")


def test_empty_upsert_is_a_noop(settings) -> None:
    db = Database(settings.database_path)
    db.initialize()

    result = db.upsert_articles([])

    assert result.articles_seen == 0
    assert db.get_statistics()["total_articles"] == 0
