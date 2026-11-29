"""并发抓取、URL 规范化与 Feed 解析的单元测试。"""

from __future__ import annotations

from dataclasses import replace
from datetime import timezone
from pathlib import Path

import pytest
import requests

from scraper import (
    DEMO_SOURCES,
    FeedParser,
    NewsScraper,
    NewsSource,
    ScraperError,
    canonicalize_url,
)
from tests.conftest import FIXTURES_DIR


def test_canonicalize_url_removes_tracking_and_defaults() -> None:
    raw = (
        "HTTPS://Example.COM:443/News/Item/?utm_source=newsletter"
        "&b=2&a=1&fbclid=abc#section"
    )
    assert canonicalize_url(raw) == "https://example.com/News/Item?a=1&b=2"


def test_canonicalize_url_rejects_non_http_and_credentials() -> None:
    with pytest.raises(ValueError):
        canonicalize_url("javascript:alert(1)")
    with pytest.raises(ValueError):
        canonicalize_url("https://user:secret@example.com/article")


def test_parse_rss_fixture() -> None:
    source = NewsSource(
        name="Feature Fixture",
        homepage="https://news.example.org/",
        fixture=FIXTURES_DIR / "sample_rss.xml",
    )
    payload = (FIXTURES_DIR / "sample_rss.xml").read_bytes()

    articles = FeedParser().parse(payload, source, limit=10)

    # 第三条与第一条规范化后 URL 相同，应被源内去重。
    assert len(articles) == 2
    assert articles[0].url == "https://news.example.org/example-gateway?id=7"
    assert articles[0].published_at is not None
    assert articles[0].published_at.tzinfo == timezone.utc
    assert "Unauthenticated attackers" in articles[0].summary
    # HTML 实体应被解码、标签应被剥离。
    assert "&" in articles[0].summary
    assert "<p>" not in articles[0].summary
    # 非法日期不应丢弃整条新闻。
    assert articles[1].published_at is None
    assert articles[1].source == "Feature Fixture"


def test_parse_atom_fixture_and_alternate_link() -> None:
    source = NewsSource(
        name="Atom Fixture",
        homepage="https://atom.example.org/",
        fixture=FIXTURES_DIR / "sample_atom.xml",
    )
    payload = (FIXTURES_DIR / "sample_atom.xml").read_text(encoding="utf-8")

    articles = FeedParser().parse(payload, source)

    assert len(articles) == 2
    assert articles[0].url == "https://atom.example.org/phishing-mfa"
    assert articles[0].published_at is not None
    assert articles[0].published_at.year == 2026
    assert "Credential phishing" in articles[0].summary
    assert articles[1].url == "https://atom.example.org/vpn-exploit"


def test_invalid_feed_raises_scraper_error() -> None:
    source = NewsSource(
        name="Broken Feed",
        homepage="https://broken.example.org/",
        feed_url="https://broken.example.org/feed",
    )
    with pytest.raises(ScraperError):
        FeedParser().parse("<html><body>Not a feed</body></html>", source)


def test_demo_pipeline_is_fully_offline(settings, monkeypatch: pytest.MonkeyPatch) -> None:
    def _network_forbidden(*args: object, **kwargs: object) -> None:
        raise AssertionError("--demo must not make network requests")

    monkeypatch.setattr(requests.Session, "get", _network_forbidden)

    result = NewsScraper(settings).scrape(DEMO_SOURCES)

    assert result.successful_sources == 3
    assert result.failures == []
    assert len(result.articles) == 15
    # 输出必须按发布时间倒序，便于后续报告优先展示新内容。
    published = [article.published_at for article in result.articles if article.published_at]
    assert published == sorted(published, reverse=True)


def test_single_source_failure_does_not_break_batch(settings, tmp_path: Path) -> None:
    valid = NewsSource(
        name="Valid Demo",
        homepage="https://demo.example.com/",
        fixture=FIXTURES_DIR / "sample_rss.xml",
    )
    missing = NewsSource(
        name="Missing Demo",
        homepage="https://demo.example.com/missing",
        fixture=tmp_path / "does-not-exist.xml",
    )

    result = NewsScraper(replace(settings, max_workers=2)).scrape([valid, missing])

    assert result.successful_sources == 1
    assert result.attempted_sources == 2
    assert len(result.articles) == 2
    assert len(result.failures) == 1
    assert result.failures[0].source == "Missing Demo"
    assert "Unable to read fixture" in result.failures[0].message
