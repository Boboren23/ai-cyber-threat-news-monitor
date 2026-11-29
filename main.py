"""AI-Powered Cyber Threat News Monitor — 命令行入口与流水线编排。

运行方式
--------
在线模式（抓取公开 RSS）::

    python main.py

离线演示（使用合成数据，不发起网络请求）::

    python main.py --demo

一次运行的完整生命周期
----------------------
1. 解析配置与 CLI 参数；
2. 初始化日志（控制台 + 轮转文件）；
3. 初始化 SQLite，并创建 ``pipeline_runs`` 审计记录；
4. 并发抓取所有来源；
5. URL 去重后 upsert 入库；
6. 对未分析文章执行 AI/规则研判；
7. 生成 Markdown、CSV、JSON 报告；
8. 记录运行状态、输出摘要并返回标准化退出码。

退出码
------
0   成功或部分成功（至少一个来源抓取成功）
1   运行失败（网络全失败、数据库异常等）
2   配置错误（如 AI_MODE=remote 却缺少 API Key）
130 用户按下 Ctrl+C 主动中断
"""

from __future__ import annotations

import argparse
import logging
import sys
from collections.abc import Sequence
from dataclasses import replace
from logging.handlers import RotatingFileHandler
from pathlib import Path

from ai_analyzer import AIAnalysisError, ThreatAnalyzer, build_analyzer
from config import PROJECT_ROOT, Settings
from database import Database
from reporting import ReportArtifacts, export_reports
from scraper import DEFAULT_SOURCES, DEMO_SOURCES, NewsScraper

__version__ = "1.0.0"
_PROJECT_NAME = "AI-Powered Cyber Threat News Monitor"
_LOGGER_NAME = "threat_monitor"

logger = logging.getLogger(_LOGGER_NAME)


# ---------------------------------------------------------------------------
# CLI 定义
# ---------------------------------------------------------------------------
def _display_path(path: Path) -> str:
    """Prefer project-relative paths in terminal output for readability.

    The absolute path remains available in the generated JSON/CSV and is logged
    at DEBUG level when troubleshooting, but the summary stays concise and
    avoids terminal encoding problems on Windows consoles with legacy code pages.
    """

    try:
        return str(path.expanduser().resolve().relative_to(PROJECT_ROOT))
    except (ValueError, OSError):
        return str(path)


def _positive_int(raw: str) -> int:
    """argparse 专用正整数解析器，拒绝 0 和负数。"""

    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"expected an integer, got {raw!r}") from exc
    if value < 1:
        raise argparse.ArgumentTypeError(f"expected a positive integer, got {value}")
    return value


def build_parser() -> argparse.ArgumentParser:
    """构建 CLI 解析器，把常用调优参数暴露给审查项目的客户/面试官。"""

    parser = argparse.ArgumentParser(
        prog="ai-cyber-threat-news-monitor",
        description=(
            "Collect public security news, classify threats with an optional "
            "OpenAI-compatible model, persist to SQLite, and export reports."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python main.py --demo              # deterministic, offline demo\n"
            "  python main.py                     # live public RSS feeds\n"
            "  python main.py --no-ai             # scrape and store without analysis\n"
            "  python main.py --limit 100         # analyze more pending articles\n"
            "\n"
            "Configuration is read from .env or environment variables. "
            "See .env.example for all supported values."
        ),
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Use bundled synthetic feeds; guarantees zero network calls.",
    )
    parser.add_argument(
        "--no-ai",
        action="store_true",
        help="Skip threat classification while still scraping, storing and reporting.",
    )
    parser.add_argument(
        "--limit",
        type=_positive_int,
        default=None,
        metavar="N",
        help="Max unanalyzed articles to process this run (overrides ANALYZE_LIMIT).",
    )
    parser.add_argument(
        "--per-source",
        type=_positive_int,
        default=None,
        metavar="N",
        help="Max articles accepted from each feed (overrides PER_SOURCE_LIMIT).",
    )
    parser.add_argument(
        "--workers",
        type=_positive_int,
        default=None,
        metavar="N",
        help="Concurrent feed workers (overrides MAX_WORKERS).",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        metavar="PATH",
        help="SQLite database path (overrides DATABASE_PATH).",
    )
    parser.add_argument(
        "--reports-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="Report output directory (overrides REPORTS_DIR).",
    )
    parser.add_argument(
        "--logs-dir",
        type=Path,
        default=None,
        metavar="DIR",
        help="Log output directory (overrides LOGS_DIR).",
    )
    parser.add_argument(
        "--log-level",
        type=str.upper,
        choices=("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"),
        default=None,
        help="Console and file log verbosity (overrides LOG_LEVEL).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _apply_cli_overrides(settings: Settings, args: argparse.Namespace) -> Settings:
    """把命令行参数合并进不可变配置对象。"""

    changes: dict[str, object] = {}
    if args.limit is not None:
        changes["analyze_limit"] = args.limit
    if args.per_source is not None:
        changes["per_source_limit"] = args.per_source
    if args.workers is not None:
        changes["max_workers"] = args.workers
    if args.db is not None:
        changes["database_path"] = args.db.expanduser().resolve()
    if args.reports_dir is not None:
        changes["reports_dir"] = args.reports_dir.expanduser().resolve()
    if args.logs_dir is not None:
        changes["logs_dir"] = args.logs_dir.expanduser().resolve()
    if args.log_level is not None:
        changes["log_level"] = args.log_level
    return replace(settings, **changes)


# ---------------------------------------------------------------------------
# 日志
# ---------------------------------------------------------------------------
def configure_logging(settings: Settings) -> Path:
    """配置控制台与轮转文件日志，返回日志文件路径。

    文件日志方便作品集演示“可运维性”：即使终端关闭，仍可追溯每一次抓取的
    来源失败、AI 降级和报告路径。
    """

    settings.logs_dir.mkdir(parents=True, exist_ok=True)
    log_path = settings.logs_dir / "threat_monitor.log"
    level = getattr(logging, settings.log_level.upper(), logging.INFO)

    root = logging.getLogger()
    root.setLevel(level)

    # 避免重复 import / 多次调用时重复挂载 handler。
    for existing in list(root.handlers):
        root.removeHandler(existing)
        existing.close()

    detailed_formatter = logging.Formatter(
        fmt=(
            "%(asctime)s | %(levelname)-8s | %(threadName)-12s | "
            "%(name)s | %(message)s"
        ),
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    console_handler = logging.StreamHandler(stream=sys.stderr)
    console_handler.setLevel(level)
    console_handler.setFormatter(detailed_formatter)

    file_handler = RotatingFileHandler(
        log_path,
        maxBytes=5 * 1024 * 1024,
        backupCount=3,
        encoding="utf-8",
    )
    file_handler.setLevel(level)
    file_handler.setFormatter(detailed_formatter)

    root.addHandler(console_handler)
    root.addHandler(file_handler)

    # 第三方 HTTP 库的 INFO/DEBUG 日志过于嘈杂，只保留警告和错误。
    logging.getLogger("urllib3").setLevel(logging.WARNING)
    logging.getLogger("requests").setLevel(logging.WARNING)

    return log_path


# ---------------------------------------------------------------------------
# 终端摘要
# ---------------------------------------------------------------------------
def _print_summary(
    *,
    settings: Settings,
    artifacts: ReportArtifacts,
    stats: dict,
    log_path: Path,
    source_succeeded: int,
    source_attempted: int,
    fetched_count: int,
    new_count: int,
    analyzed_count: int,
    analysis_errors: int,
    status: str,
    is_demo: bool,
    ai_skipped: bool,
    analyzer_name: str,
) -> None:
    """打印不含 ANSI 颜色依赖的跨平台人类可读摘要。"""

    mode = "DEMO (offline synthetic data)" if is_demo else "LIVE (public RSS feeds)"
    analysis = "SKIPPED (--no-ai)" if ai_skipped else analyzer_name

    print()
    print("=" * 78)
    print(f" {_PROJECT_NAME} | RUN SUMMARY")
    print("=" * 78)
    print(f" Status             : {status.capitalize()}")
    print(f" Mode               : {mode}")
    print(f" Analysis           : {analysis}")
    print(f" Sources            : {source_succeeded}/{source_attempted} succeeded")
    print(f" Articles fetched   : {fetched_count}")
    print(f" New in SQLite      : {new_count}")
    print(f" Articles analyzed  : {analyzed_count}")
    if analysis_errors:
        print(f" Analysis errors    : {analysis_errors}")
    print(f" Database total     : {stats['total_articles']}")
    print(f" SQLite             : {_display_path(settings.database_path)}")
    print(f" Log file           : {_display_path(log_path)}")
    print("-" * 78)
    print(" Threat categories (database total)")
    if stats["by_category"]:
        for label, count in list(stats["by_category"].items())[:8]:
            print(f"   {label:<24} {count:>4}")
    else:
        print("   No articles stored yet.")
    print("-" * 78)
    print(" Reports")
    print(f"   Markdown : {_display_path(artifacts.markdown_path)}")
    print(f"   CSV      : {_display_path(artifacts.csv_path)}")
    print(f"   JSON     : {_display_path(artifacts.json_path)}")
    print("=" * 78)
    if status == "failed":
        print(" No source could be fetched. Check network/proxy settings, then try:")
        print("   python main.py --demo")
    print()


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def main(argv: Sequence[str] | None = None) -> int:
    """同步执行一次完整流水线，并返回进程退出码。"""

    parser = build_parser()
    args = parser.parse_args(argv)

    # --- 1. 解析环境配置（不访问网络） ---
    try:
        settings = Settings.from_env()
        settings = _apply_cli_overrides(settings, args)
    except ValueError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2

    # --- 2. 创建目录并配置日志 ---
    try:
        settings.ensure_directories()
        log_path = configure_logging(settings)
    except OSError as exc:
        print(f"Unable to prepare data/log/report directories: {exc}", file=sys.stderr)
        return 1

    sources = DEMO_SOURCES if args.demo else DEFAULT_SOURCES
    logger.info("=" * 78)
    logger.info(
        "%s v%s | mode=%s | workers=%d | analysis=%s",
        _PROJECT_NAME,
        __version__,
        "demo" if args.demo else "live",
        settings.max_workers,
        "disabled" if args.no_ai else settings.ai_mode,
    )
    logger.info(
        "DB=%s | reports=%s | sources=%d",
        _display_path(settings.database_path),
        _display_path(settings.reports_dir),
        len(sources),
    )

    # --- 3. 数据库初始化放在网络请求之前，尽早暴露文件权限/Schema 问题 ---
    db = Database(settings.database_path)
    try:
        db.initialize()
    except Exception as exc:  # sqlite3 异常种类较多，统一给出可操作错误
        logger.exception("Database initialization failed")
        print(f"Database initialization failed: {exc}", file=sys.stderr)
        return 1

    analyzer: ThreatAnalyzer | None = None
    run_id: int | None = None
    run_finished = False
    source_attempted = len(sources)
    source_succeeded = 0
    fetched_count = 0
    new_count = 0
    analyzed_count = 0
    analysis_errors = 0
    analyzer_name = "not initialized"

    def finish_run(status: str, error_message: str | None = None) -> None:
        """保证一次运行只被 finalize 一次，避免异常路径重复覆盖审计记录。"""

        nonlocal run_finished
        if run_finished:
            return

        if run_id is not None:
            try:
                db.finish_run(
                    run_id,
                    status=status,
                    sources_attempted=source_attempted,
                    sources_succeeded=source_succeeded,
                    articles_fetched=fetched_count,
                    articles_new=new_count,
                    articles_analyzed=analyzed_count,
                    error_message=error_message,
                )
            except Exception:
                logger.exception("Failed to persist pipeline run status")
        run_finished = True

    try:
        # --- 4. 选择分析引擎。--demo 强制本地，确保整个演示零网络依赖。 ---
        if args.no_ai:
            logger.info("AI analysis disabled by --no-ai")
        else:
            try:
                analyzer = build_analyzer(settings, force_local=args.demo)
                analyzer_name = analyzer.provider_name
            except AIAnalysisError as exc:
                logger.error("Analyzer configuration error: %s", exc)
                print(f"Configuration error: {exc}", file=sys.stderr)
                return 2

        # --- 5. 开始审计记录 ---
        try:
            run_id = db.begin_run()
        except Exception as exc:
            logger.exception("Unable to create pipeline run record")
            print(f"Unable to create pipeline run record: {exc}", file=sys.stderr)
            return 1

        # --- 6. 并发抓取 ---
        scraper = NewsScraper(settings)
        result = scraper.scrape(sources)
        fetched_count = len(result.articles)
        source_succeeded = result.successful_sources

        if result.failures:
            for failure in result.failures:
                logger.warning("Source unavailable: %s | %s", failure.source, failure.message)

        # --- 7. 幂等入库 ---
        upsert = db.upsert_articles(result.articles)
        new_count = upsert.new_articles

        # --- 8. 只分析未分析项，避免重复消耗 API 费用 ---
        if analyzer is not None:
            pending = db.get_unanalyzed_articles(limit=settings.analyze_limit)
            logger.info("Analyzing %d pending article(s)", len(pending))

            for index, stored in enumerate(pending, start=1):
                try:
                    analysis = analyzer.analyze(stored.article)
                    db.save_analysis(stored.id, analysis)
                    analyzed_count += 1
                except Exception:
                    # 单篇文章失败不应毁掉整批结果；保留为 Unclassified 供下次重试。
                    analysis_errors += 1
                    logger.exception(
                        "Analysis failed for article id=%d; left unanalyzed",
                        stored.id,
                    )

                if index == len(pending) or index % 10 == 0:
                    logger.info(
                        "Analysis progress: %d/%d (errors=%d)",
                        index,
                        len(pending),
                        analysis_errors,
                    )
        else:
            pending = []
            logger.info("Skipping analysis; unanalyzed articles remain Unclassified")

        # --- 9. 导出报告 ---
        records = db.get_recent_articles(limit=settings.report_article_limit)
        report_title = (
            "Demo AI Cyber Threat Intelligence Brief"
            if args.demo
            else "AI Cyber Threat Intelligence Brief"
        )
        artifacts = export_reports(
            records,
            settings.reports_dir,
            title=report_title,
        )
        stats = db.get_statistics()

        # --- 10. 汇总运行状态（success / partial / failed） ---
        if source_succeeded == 0:
            status = "failed"
        elif result.failures or analysis_errors:
            status = "partial"
        else:
            status = "success"

        error_parts = [f"{failure.source}: {failure.message}" for failure in result.failures]
        if analysis_errors:
            error_parts.append(f"{analysis_errors} article(s) failed analysis")
        finish_run(status, "\n".join(error_parts) or None)

        _print_summary(
            settings=settings,
            artifacts=artifacts,
            stats=stats,
            log_path=log_path,
            source_succeeded=source_succeeded,
            source_attempted=source_attempted,
            fetched_count=fetched_count,
            new_count=new_count,
            analyzed_count=analyzed_count,
            analysis_errors=analysis_errors,
            status=status,
            is_demo=args.demo,
            ai_skipped=args.no_ai,
            analyzer_name=analyzer_name,
        )
        logger.info("Pipeline finished with status=%s", status)

        # 只要至少有一个来源成功，数据已可用；全部来源失败则返回非零退出码。
        return 0 if source_succeeded > 0 else 1

    except KeyboardInterrupt:
        logger.warning("Pipeline interrupted by user")
        finish_run("interrupted", "Interrupted by user (Ctrl+C)")
        print("\nInterrupted. Partial data and logs were preserved.", file=sys.stderr)
        return 130

    except Exception as exc:
        # logger.exception 会携带完整堆栈到日志文件，方便真实部署排查。
        logger.exception("Unhandled pipeline error")
        finish_run("failed", f"{type(exc).__name__}: {exc}")
        print(f"Pipeline failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        print(f"See log for details: {log_path}", file=sys.stderr)
        return 1

    finally:
        # 关闭远端 HTTP Session；本地分析器的 close() 为无副作用空操作。
        if analyzer is not None:
            analyzer.close()


if __name__ == "__main__":
    raise SystemExit(main())
