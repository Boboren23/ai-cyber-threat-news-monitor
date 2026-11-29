"""pytest 共享 fixture。"""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path

import pytest

from config import Settings
from models import Article

PROJECT_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture
def settings(tmp_path: Path) -> Settings:
    """隔离的配置：数据库与报告均写入 pytest 临时目录。"""

    return Settings(
        database_path=tmp_path / "data" / "test.db",
        reports_dir=tmp_path / "reports",
        logs_dir=tmp_path / "logs",
        max_workers=3,
        per_source_limit=10,
        analyze_limit=10,
        request_timeout_seconds=5.0,
    )


@pytest.fixture
def make_article() -> Callable[..., Article]:
    """生成合法 Article 的工厂，减少测试中的重复样板代码。"""

    def factory(**overrides: object) -> Article:
        values: dict[str, object] = {
            "title": "Critical Ransomware Attack Hits Example Corp",
            "url": "https://news.example.org/story-1",
            "source": "Example Security Wire",
            "published_at": datetime(2026, 11, 27, 14, 5, tzinfo=timezone.utc),
            "summary": "An extortion group claims it encrypted systems.",
        }
        values.update(overrides)
        return Article(**values)  # type: ignore[arg-type]

    return factory
