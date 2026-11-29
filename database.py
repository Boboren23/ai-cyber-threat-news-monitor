"""SQLite 持久化层。

工程取舍
--------
- 使用 Python 标准库 ``sqlite3``，无需安装数据库服务，降低面试官/客户运行门槛。
- 开启 WAL 模式与 busy timeout，兼顾单机并发读写稳定性。
- 每次操作创建独立连接；SQLite 连接不是线程安全的，短生命周期连接比共享连接
  更容易审计，也与本项目“抓取并发、入库串行”的架构匹配。
- 所有 SQL 均使用参数绑定，禁止字符串拼接，规避 SQL 注入。
- ``articles.url`` 唯一约束负责跨轮次去重；--demo 重复运行不会产生重复数据。

表结构
------
``articles``
    新闻原始字段 + 最新一次 AI 分析结果。保留分析列而不是拆表，是因为一条新闻
    在当前产品中只需要最新判断；如果未来需要完整审计历史，可新增
    ``analysis_history`` 表而无需破坏现有查询。
``pipeline_runs``
    每次运行的审计记录：来源成功率、抓取数、入库数、分析数、状态与错误摘要。
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Generator, Iterable, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TypedDict

from models import AnalysisResult, Article, StoredArticle, to_iso, utc_now

logger = logging.getLogger(__name__)

SCHEMA_VERSION = 1

# 一次 IN (...) 查询最多放 500 个参数，远低于 SQLite 常见 999 上限。
_SQL_BATCH_SIZE = 500

_RUN_STATUSES = frozenset({"success", "partial", "failed", "interrupted"})


# ---------------------------------------------------------------------------
# 返回值类型
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class UpsertResult:
    """一批新闻写入数据库后的统计。

    Attributes:
        new_articles: 数据库中原本不存在、本次新插入的数量。
        updated_articles: URL 已存在，本次刷新标题/摘要/抓取时间的数量。
        duplicates_in_batch: 输入批次内部重复、写入前被合并的数量。
    """

    new_articles: int
    updated_articles: int
    duplicates_in_batch: int = 0

    @property
    def articles_seen(self) -> int:
        """本批次接收到的原始文章数量。"""

        return self.new_articles + self.updated_articles + self.duplicates_in_batch


class DatabaseStats(TypedDict):
    """供控制台摘要和调试接口使用的聚合统计。"""

    total_articles: int
    analyzed_articles: int
    unanalyzed_articles: int
    by_category: dict[str, int]
    by_severity: dict[str, int]
    by_source: dict[str, int]


# ---------------------------------------------------------------------------
# SQL Schema
# ---------------------------------------------------------------------------
_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS articles (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    source          TEXT NOT NULL,
    title           TEXT NOT NULL,
    url             TEXT NOT NULL UNIQUE,
    published_at    TEXT,
    summary         TEXT NOT NULL DEFAULT '',
    fetched_at      TEXT NOT NULL,
    threat_category TEXT CHECK (
        threat_category IS NULL OR threat_category IN (
            'Vulnerability', 'Ransomware', 'Data Breach', 'Malware',
            'Phishing', 'Supply Chain', 'DDoS', 'Other'
        )
    ),
    severity        TEXT CHECK (
        severity IS NULL OR severity IN ('Low', 'Medium', 'High', 'Critical')
    ),
    confidence      REAL CHECK (
        confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)
    ),
    ai_summary      TEXT,
    ai_rationale    TEXT,
    tags            TEXT NOT NULL DEFAULT '[]',
    ai_provider     TEXT,
    analyzed_at     TEXT,
    created_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
);

CREATE INDEX IF NOT EXISTS idx_articles_published_at
    ON articles (published_at DESC);
CREATE INDEX IF NOT EXISTS idx_articles_analysis_state
    ON articles (analyzed_at);
CREATE INDEX IF NOT EXISTS idx_articles_category
    ON articles (threat_category);
CREATE INDEX IF NOT EXISTS idx_articles_source
    ON articles (source);

CREATE TABLE IF NOT EXISTS pipeline_runs (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at          TEXT NOT NULL,
    finished_at         TEXT,
    status              TEXT NOT NULL DEFAULT 'running',
    sources_attempted   INTEGER NOT NULL DEFAULT 0,
    sources_succeeded   INTEGER NOT NULL DEFAULT 0,
    articles_fetched    INTEGER NOT NULL DEFAULT 0,
    articles_new        INTEGER NOT NULL DEFAULT 0,
    articles_analyzed   INTEGER NOT NULL DEFAULT 0,
    error_message       TEXT
);

CREATE INDEX IF NOT EXISTS idx_pipeline_runs_started_at
    ON pipeline_runs (started_at DESC);
"""

_SELECT_ARTICLE_COLUMNS = """
    id, source, title, url, published_at, summary, fetched_at,
    threat_category, severity, confidence, ai_summary, ai_rationale,
    tags, ai_provider, analyzed_at
"""


# ---------------------------------------------------------------------------
# 工具函数
# ---------------------------------------------------------------------------
def _chunks(values: Sequence[str], size: int) -> Generator[Sequence[str], None, None]:
    """把 URL 列表切成安全的 SQL IN 参数批次。"""

    for start in range(0, len(values), size):
        yield values[start : start + size]


def _parse_db_datetime(value: str | None) -> datetime | None:
    """解析数据库中的 ISO-8601 时间，并强制返回 UTC。"""

    if not value:
        return None

    normalized = value.replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError:
        logger.warning("Ignoring malformed datetime from database: %r", value)
        return None

    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _decode_tags(raw: str | None) -> list[str]:
    """容错解析 tags JSON；损坏历史数据不应让整条报告失败。"""

    if not raw:
        return []
    try:
        decoded = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        return []
    if not isinstance(decoded, list):
        return []
    return [str(item) for item in decoded if isinstance(item, (str, int, float))]


def _row_to_article(row: sqlite3.Row) -> Article:
    """把文章表行转换为领域模型。"""

    return Article(
        title=row["title"],
        url=row["url"],
        source=row["source"],
        published_at=_parse_db_datetime(row["published_at"]),
        summary=row["summary"] or "",
        fetched_at=_parse_db_datetime(row["fetched_at"]) or utc_now(),
    )


# ---------------------------------------------------------------------------
# Repository
# ---------------------------------------------------------------------------
class Database:
    """围绕文章与流水线审计表的轻量级 Repository。"""

    def __init__(self, database_path: Path | str) -> None:
        self.path = Path(database_path)

    # -- 连接与建表 -------------------------------------------------------
    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        """提供自动提交/回滚/关闭的数据库连接。

        WAL 模式在 ``initialize`` 中设置，但 busy_timeout 每次连接都要设置；
        它能让两个进程短暂争抢写锁时等待而不是立刻抛 ``database is locked``。
        """

        connection = sqlite3.connect(
            str(self.path),
            timeout=30.0,
            isolation_level="DEFERRED",
        )
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 5000")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        """幂等创建目录、表与索引，并校验 Schema 版本。"""

        self.path.parent.mkdir(parents=True, exist_ok=True)

        with self._connect() as connection:
            # WAL 允许读写并发，适合“网络抓取完成后批量写、报告同时读”的场景。
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = NORMAL")

            current_version = int(
                connection.execute("PRAGMA user_version").fetchone()[0]
            )
            if current_version > SCHEMA_VERSION:
                raise RuntimeError(
                    f"Database schema version {current_version} is newer than "
                    f"this application supports ({SCHEMA_VERSION}). "
                    "Refusing to modify the database."
                )

            connection.executescript(_SCHEMA_SQL)
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

        logger.debug("SQLite schema ready at %s", self.path)

    # -- 写入文章 ---------------------------------------------------------
    def upsert_articles(self, articles: Iterable[Article]) -> UpsertResult:
        """批量插入新闻；若 URL 已存在则刷新元数据，但保留已有分析结果。

        不在每次抓取时覆盖分析列，原因有两个：
        1. 避免重复消耗 LLM token；
        2. 让历史研判可以稳定复现。

        如果客户要求“重新分析全部新闻”，可显式提供未来的 ``reanalyze``
        命令，而不是通过隐式覆盖实现。
        """

        incoming = list(articles)
        if not incoming:
            return UpsertResult(new_articles=0, updated_articles=0, duplicates_in_batch=0)

        # 输入内部去重，保留第一次出现的文章（来源配置顺序稳定）。
        unique_articles: dict[str, Article] = {}
        for article in incoming:
            unique_articles.setdefault(article.url, article)

        duplicates_in_batch = len(incoming) - len(unique_articles)
        urls = list(unique_articles)
        new_count = 0
        updated_count = 0

        with self._connect() as connection:
            existing_urls: set[str] = set()
            for chunk in _chunks(urls, _SQL_BATCH_SIZE):
                placeholders = ",".join("?" for _ in chunk)
                rows = connection.execute(
                    f"SELECT url FROM articles WHERE url IN ({placeholders})",
                    tuple(chunk),
                ).fetchall()
                existing_urls.update(row["url"] for row in rows)

            for article in unique_articles.values():
                if article.url in existing_urls:
                    connection.execute(
                        """
                        UPDATE articles
                           SET source = ?,
                               title = ?,
                               published_at = COALESCE(?, published_at),
                               summary = ?,
                               fetched_at = ?
                         WHERE url = ?
                        """,
                        (
                            article.source,
                            article.title,
                            article.published_iso,
                            article.summary,
                            article.fetched_iso,
                            article.url,
                        ),
                    )
                    updated_count += 1
                else:
                    connection.execute(
                        """
                        INSERT INTO articles
                            (source, title, url, published_at, summary, fetched_at)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (
                            article.source,
                            article.title,
                            article.url,
                            article.published_iso,
                            article.summary,
                            article.fetched_iso,
                        ),
                    )
                    new_count += 1

        logger.info(
            "Upsert complete: %d new, %d existing, %d duplicate(s) in batch",
            new_count,
            updated_count,
            duplicates_in_batch,
        )
        return UpsertResult(
            new_articles=new_count,
            updated_articles=updated_count,
            duplicates_in_batch=duplicates_in_batch,
        )

    def get_unanalyzed_articles(self, limit: int = 50) -> list[StoredArticle]:
        """按发布时间倒序取出尚未分析的新闻。"""

        if limit < 1:
            raise ValueError("limit must be at least 1")

        with self._connect() as connection:
            rows = connection.execute(
                f"""
                SELECT {_SELECT_ARTICLE_COLUMNS}
                  FROM articles
                 WHERE analyzed_at IS NULL
                 ORDER BY COALESCE(published_at, fetched_at) DESC, id DESC
                 LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [StoredArticle(id=int(row["id"]), article=_row_to_article(row)) for row in rows]

    def save_analysis(self, article_id: int, analysis: AnalysisResult) -> None:
        """把分析结果写回文章，并将该文章标记为已分析。"""

        tags_json = json.dumps(list(analysis.tags), ensure_ascii=False)
        analyzed_at = to_iso(utc_now())

        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE articles
                   SET threat_category = ?,
                       severity = ?,
                       confidence = ?,
                       ai_summary = ?,
                       ai_rationale = ?,
                       tags = ?,
                       ai_provider = ?,
                       analyzed_at = ?
                 WHERE id = ?
                """,
                (
                    analysis.category,
                    analysis.severity,
                    float(analysis.confidence),
                    analysis.summary,
                    analysis.rationale,
                    tags_json,
                    analysis.provider,
                    analyzed_at,
                    article_id,
                ),
            )
            if cursor.rowcount == 0:
                raise KeyError(f"Article id {article_id} does not exist")

    # -- 读取与聚合 -------------------------------------------------------
    def get_recent_articles(self, limit: int = 100) -> list[dict[str, Any]]:
        """读取最近新闻（包括未分析项），供 pandas 报告层消费。"""

        if limit < 1:
            raise ValueError("limit must be at least 1")

        with self._connect() as connection:
            rows = connection.execute(
                f"""
                SELECT {_SELECT_ARTICLE_COLUMNS}
                  FROM articles
                 ORDER BY COALESCE(published_at, fetched_at) DESC, id DESC
                 LIMIT ?
                """,
                (limit,),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "id": int(row["id"]),
                    "source": row["source"],
                    "title": row["title"],
                    "url": row["url"],
                    "published_at": row["published_at"],
                    "fetched_at": row["fetched_at"],
                    "summary": row["summary"] or "",
                    "threat_category": row["threat_category"] or "Unclassified",
                    "severity": row["severity"] or "Unrated",
                    "confidence": row["confidence"],
                    "ai_summary": row["ai_summary"] or "",
                    "ai_rationale": row["ai_rationale"] or "",
                    "tags": _decode_tags(row["tags"]),
                    "ai_provider": row["ai_provider"] or "not-analyzed",
                    "analyzed_at": row["analyzed_at"],
                }
            )
        return results

    def get_statistics(self) -> DatabaseStats:
        """返回总数及按分类/严重度/来源的计数，使用 SQL 聚合而非 Python 循环。"""

        with self._connect() as connection:
            total = int(
                connection.execute("SELECT COUNT(*) AS n FROM articles").fetchone()["n"]
            )
            analyzed = int(
                connection.execute(
                    "SELECT COUNT(*) AS n FROM articles WHERE analyzed_at IS NOT NULL"
                ).fetchone()["n"]
            )

            category_rows = connection.execute(
                """
                SELECT COALESCE(threat_category, 'Unclassified') AS label,
                       COUNT(*) AS n
                  FROM articles
                 GROUP BY COALESCE(threat_category, 'Unclassified')
                 ORDER BY n DESC, label ASC
                """
            ).fetchall()
            severity_rows = connection.execute(
                """
                SELECT COALESCE(severity, 'Unrated') AS label, COUNT(*) AS n
                  FROM articles
                 GROUP BY COALESCE(severity, 'Unrated')
                 ORDER BY n DESC, label ASC
                """
            ).fetchall()
            source_rows = connection.execute(
                """
                SELECT source AS label, COUNT(*) AS n
                  FROM articles
                 GROUP BY source
                 ORDER BY n DESC, label ASC
                """
            ).fetchall()

        return DatabaseStats(
            total_articles=total,
            analyzed_articles=analyzed,
            unanalyzed_articles=total - analyzed,
            by_category={row["label"]: int(row["n"]) for row in category_rows},
            by_severity={row["label"]: int(row["n"]) for row in severity_rows},
            by_source={row["label"]: int(row["n"]) for row in source_rows},
        )

    # -- 流水线审计 -------------------------------------------------------
    def begin_run(self) -> int:
        """创建一条 running 状态的流水线记录并返回主键。"""

        with self._connect() as connection:
            cursor = connection.execute(
                "INSERT INTO pipeline_runs (started_at, status) VALUES (?, 'running')",
                (to_iso(utc_now()),),
            )
            run_id = int(cursor.lastrowid or 0)

        logger.debug("Started pipeline run #%d", run_id)
        return run_id

    def finish_run(
        self,
        run_id: int,
        *,
        status: str,
        sources_attempted: int = 0,
        sources_succeeded: int = 0,
        articles_fetched: int = 0,
        articles_new: int = 0,
        articles_analyzed: int = 0,
        error_message: str | None = None,
    ) -> None:
        """结束流水线记录。

        这里显式限制合法状态，避免拼写错误污染审计数据。
        """

        if status not in _RUN_STATUSES:
            raise ValueError(f"Invalid run status: {status!r}")
        if error_message:
            error_message = error_message[:2000]

        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE pipeline_runs
                   SET finished_at = ?,
                       status = ?,
                       sources_attempted = ?,
                       sources_succeeded = ?,
                       articles_fetched = ?,
                       articles_new = ?,
                       articles_analyzed = ?,
                       error_message = ?
                 WHERE id = ?
                """,
                (
                    to_iso(utc_now()),
                    status,
                    sources_attempted,
                    sources_succeeded,
                    articles_fetched,
                    articles_new,
                    articles_analyzed,
                    error_message,
                    run_id,
                ),
            )
            if cursor.rowcount == 0:
                raise KeyError(f"Pipeline run id {run_id} does not exist")

    def get_recent_runs(self, limit: int = 10) -> list[dict[str, Any]]:
        """返回最近流水线运行记录，便于在 notebook 或未来 Web UI 中审计。"""

        if limit < 1:
            raise ValueError("limit must be at least 1")

        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, started_at, finished_at, status, sources_attempted,
                       sources_succeeded, articles_fetched, articles_new,
                       articles_analyzed, error_message
                  FROM pipeline_runs
                 ORDER BY id DESC
                 LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [dict(row) for row in rows]
