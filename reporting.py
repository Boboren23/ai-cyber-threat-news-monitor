"""pandas 驱动的威胁情报报告生成器。

除了把数据写入数据库，项目还需要产出能直接放进作品集或交给客户查看的交付物。
本模块同时生成：

1. **Markdown 简报**：可直接在 GitHub、Notion 或邮件中阅读；
2. **CSV**：方便 Excel 进一步筛选（使用 utf-8-sig，避免中文 Windows 乱码）；
3. **JSON**：方便下游 BI/自动化系统消费。

报告生成完全基于内存 DataFrame，不依赖数据库连接，因此易测试、易替换数据源。
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from models import SEVERITY_RANK

logger = logging.getLogger(__name__)

# 导出的稳定列顺序。显式列清单可以防止数据库新增字段后意外泄露内部列。
_EXPORT_COLUMNS: tuple[str, ...] = (
    "id",
    "published_at",
    "source",
    "title",
    "url",
    "threat_category",
    "severity",
    "confidence",
    "ai_summary",
    "ai_rationale",
    "tags",
    "ai_provider",
    "analyzed_at",
)

_SEVERITY_DISPLAY_ORDER = ("Critical", "High", "Medium", "Low", "Unrated")
_CATEGORY_DISPLAY_ORDER = (
    "Vulnerability",
    "Ransomware",
    "Data Breach",
    "Malware",
    "Phishing",
    "Supply Chain",
    "DDoS",
    "Other",
    "Unclassified",
)


# ---------------------------------------------------------------------------
# 结果对象与格式化函数
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ReportArtifacts:
    """一次导出产生的三个文件路径及统计信息。"""

    markdown_path: Path
    csv_path: Path
    json_path: Path
    article_count: int


def _escape_markdown(value: object) -> str:
    """转义表格分隔符和换行，防止新闻标题破坏 Markdown 结构。"""

    text = str(value) if value is not None else ""
    return text.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").strip()


def _format_article_link(title: object, url: object) -> str:
    """生成可点击且耐特殊字符的 Markdown 链接。"""

    safe_title = _escape_markdown(title)
    safe_url = str(url or "").replace(" ", "%20").replace(">", "%3E")
    if not safe_url:
        return safe_title
    # 尖括号形式能正确处理链接中的括号，GitHub Markdown 支持。
    return f"[{safe_title}](<{safe_url}>)"


def _format_confidence(value: object) -> str:
    """把 0.0–1.0 的数值格式化为百分比；缺失时显示 N/A。"""

    try:
        numeric = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return "N/A"
    if pd.isna(numeric):
        return "N/A"
    return f"{numeric * 100:.0f}%"


def _format_published(value: object) -> str:
    """将 ISO 时间显示为紧凑的 UTC 时间。"""

    if value is None or (isinstance(value, float) and pd.isna(value)):
        return "Unknown"
    parsed = pd.to_datetime(value, utc=True, errors="coerce")
    if pd.isna(parsed):
        return "Unknown"
    return parsed.strftime("%Y-%m-%d %H:%M UTC")


def _normalize_frame(records: Iterable[Mapping[str, Any]]) -> pd.DataFrame:
    """把数据库记录转换为带完整列的 DataFrame，并处理缺失字段。"""

    rows = list(records)
    frame = pd.DataFrame(rows)

    if frame.empty:
        frame = pd.DataFrame(columns=_EXPORT_COLUMNS)

    for column in _EXPORT_COLUMNS:
        if column not in frame.columns:
            frame[column] = None

    # 只保留白名单列，按固定顺序输出，避免内部字段流入报告。
    frame = frame.loc[:, list(_EXPORT_COLUMNS)].copy()

    # 标签统一为 list，保证 JSON 输出是真正的数组而不是 Python repr 字符串。
    frame["tags"] = frame["tags"].apply(
        lambda value: list(value)
        if isinstance(value, (list, tuple))
        else ([] if value is None or (isinstance(value, float) and pd.isna(value)) else [str(value)])
    )

    frame["confidence"] = pd.to_numeric(frame["confidence"], errors="coerce")
    frame["threat_category"] = frame["threat_category"].fillna("Unclassified")
    frame["severity"] = frame["severity"].fillna("Unrated")
    frame["source"] = frame["source"].fillna("Unknown source")
    frame["title"] = frame["title"].fillna("Untitled")
    frame["ai_summary"] = frame["ai_summary"].fillna("")
    frame["ai_rationale"] = frame["ai_rationale"].fillna("")
    frame["ai_provider"] = frame["ai_provider"].fillna("not-analyzed")

    # 排序辅助列。发布时间无法解析时设为 NaT，pandas 排序会把它放在最后。
    frame["_published_dt"] = pd.to_datetime(
        frame["published_at"], utc=True, errors="coerce"
    )
    frame["_severity_rank"] = frame["severity"].map(SEVERITY_RANK).fillna(-1)

    return frame


def _ordered_counts(series: pd.Series, preferred_order: tuple[str, ...]) -> list[tuple[str, int]]:
    """按业务优先级排序计数；未知类别按数量降序追加。"""

    counts = series.value_counts().to_dict()
    ordered: list[tuple[str, int]] = []
    for label in preferred_order:
        if counts.get(label):
            ordered.append((label, int(counts[label])))
    for label in sorted(set(counts) - set(preferred_order)):
        if counts[label]:
            ordered.append((label, int(counts[label])))
    return ordered


def _percent(count: int, total: int) -> str:
    if total <= 0:
        return "0%"
    return f"{count / total * 100:.0f}%"


def _build_json_records(frame: pd.DataFrame) -> list[dict[str, Any]]:
    """把 DataFrame 安全转换为 JSON 可序列化的普通 Python 结构。"""

    records: list[dict[str, Any]] = []
    for row in frame.to_dict(orient="records"):
        cleaned: dict[str, Any] = {}
        for key, value in row.items():
            if isinstance(value, float) and pd.isna(value):
                cleaned[key] = None
            elif key == "tags":
                cleaned[key] = [str(tag) for tag in value]
            elif isinstance(value, pd.Timestamp):
                cleaned[key] = value.isoformat().replace("+00:00", "Z")
            elif hasattr(value, "item"):
                # numpy 标量 -> Python 标量，便于 json.dumps。
                cleaned[key] = value.item()
            else:
                cleaned[key] = value
        records.append(cleaned)
    return records


# ---------------------------------------------------------------------------
# Markdown 各区块
# ---------------------------------------------------------------------------
def _render_header(
    report_title: str,
    generated_at: datetime,
    frame: pd.DataFrame,
) -> list[str]:
    total = len(frame)
    analyzed = int((frame["ai_provider"] != "not-analyzed").sum())
    critical_high = int(frame["severity"].isin(["Critical", "High"]).sum())
    source_count = int(frame["source"].nunique())
    providers = sorted(
        {
            str(provider)
            for provider in frame["ai_provider"].unique()
            if provider and provider != "not-analyzed"
        }
    )
    provider_text = ", ".join(providers) if providers else "not available"

    lines = [
        f"# {report_title}",
        "",
        f"**Generated:** {generated_at.strftime('%Y-%m-%d %H:%M UTC')}  ",
        f"**Analysis engine:** {provider_text}  ",
        "**Classification:** Automated triage; not a confirmed incident assessment.",
        "",
        (
            "> Generated by the AI-Powered Cyber Threat News Monitor. "
            "Metrics describe collected headlines, not organizational exposure."
        ),
        "",
    ]

    if report_title.lower().startswith("demo"):
        lines.extend(
            [
                (
                    "> **Synthetic demonstration data.** The headlines, sources, and "
                    "links in this brief are fictional and exist only to exercise the "
                    "offline pipeline. They are not real threat intelligence."
                ),
                "",
            ]
        )

    lines.extend(
        [
            "## Executive summary",
            "",
            "| Metric | Value |",
            "| --- | ---: |",
            f"| Headlines in this brief | {total} |",
            f"| Unique sources | {source_count} |",
            f"| Analyzed | {analyzed} / {total} |",
            f"| Critical + High priority | {critical_high} |",
            f"| Analysis coverage | {_percent(analyzed, total)} |",
            "",
        ]
    )
    return lines


def _render_distribution(frame: pd.DataFrame, total: int) -> list[str]:
    lines = [
        "## Threat landscape",
        "",
        "### Category distribution",
        "",
        "| Category | Headlines | Share |",
        "| --- | ---: | ---: |",
    ]

    for label, count in _ordered_counts(frame["threat_category"], _CATEGORY_DISPLAY_ORDER):
        lines.append(f"| {_escape_markdown(label)} | {count} | {_percent(count, total)} |")
    if total == 0:
        lines.append("| No data | 0 | 0% |")

    lines.extend(
        [
            "",
            "### Severity distribution",
            "",
            "| Severity | Headlines |",
            "| --- | ---: |",
        ]
    )
    for label, count in _ordered_counts(frame["severity"], _SEVERITY_DISPLAY_ORDER):
        lines.append(f"| {_escape_markdown(label)} | {count} |")
    if total == 0:
        lines.append("| No data | 0 |")

    lines.extend(
        [
            "",
            "### Source coverage",
            "",
            "| Source | Headlines |",
            "| --- | ---: |",
        ]
    )
    for label, count in _ordered_counts(frame["source"], ()):
        lines.append(f"| {_escape_markdown(label)} | {count} |")
    if total == 0:
        lines.append("| No data | 0 |")

    lines.append("")
    return lines


def _render_priority_table(frame: pd.DataFrame) -> list[str]:
    lines = [
        "## Priority watchlist",
        "",
        "Sorted by severity, then recency. Treat every row as a lead requiring validation.",
        "",
        "| Severity | Category | Headline | Source | Published |",
        "| --- | --- | --- | --- | --- |",
    ]

    if frame.empty:
        lines.append("| N/A | N/A | No articles collected | N/A | N/A |")
        lines.append("")
        return lines

    priority = frame.sort_values(
        ["_severity_rank", "_published_dt"],
        ascending=[False, False],
        na_position="last",
    ).head(10)

    for _, row in priority.iterrows():
        lines.append(
            "| "
            + " | ".join(
                [
                    _escape_markdown(row["severity"]),
                    _escape_markdown(row["threat_category"]),
                    _format_article_link(row["title"], row["url"]),
                    _escape_markdown(row["source"]),
                    _format_published(row["published_at"]),
                ]
            )
            + " |"
        )
    lines.append("")
    return lines


def _render_triage_notes(frame: pd.DataFrame) -> list[str]:
    """对最多五条高优先级新闻展示由分析器生成的摘要与依据。"""

    lines = ["## Analyst triage notes", ""]
    if frame.empty:
        lines.extend(["_No analyzed headlines available yet._", ""])
        return lines

    priority = frame[frame["severity"].isin(["Critical", "High"])].sort_values(
        ["_severity_rank", "_published_dt"],
        ascending=[False, False],
        na_position="last",
    ).head(5)

    if priority.empty:
        lines.extend(["_No Critical or High priority signals in this batch._", ""])
        return lines

    for _, row in priority.iterrows():
        provider = _escape_markdown(row["ai_provider"])
        lines.append(
            f"### {_format_article_link(row['title'], row['url'])}"
        )
        lines.append("")
        lines.append(
            f"**{_escape_markdown(row['severity'])} / "
            f"{_escape_markdown(row['threat_category'])}** "
            f"— confidence {_format_confidence(row['confidence'])} "
            f"— source: {_escape_markdown(row['source'])} "
            f"— analyzer: `{provider}`"
        )
        lines.append("")
        if row["ai_summary"]:
            lines.append(f"- **Triage:** {_escape_markdown(row['ai_summary'])}")
        if row["ai_rationale"]:
            lines.append(f"- **Rationale:** {_escape_markdown(row['ai_rationale'])}")
        tags = row["tags"]
        if tags:
            tag_text = ", ".join(f"`{_escape_markdown(tag)}`" for tag in tags)
            lines.append(f"- **Signals:** {tag_text}")
        lines.append("")

    return lines


def _render_methodology() -> list[str]:
    return [
        "## Methodology & limitations",
        "",
        (
            "- News metadata is collected from public RSS/Atom feeds only; the scraper "
            "does not bypass paywalls, logins, or access controls."
        ),
        (
            "- Threat classification is automated triage. With a configured API key it "
            "uses an OpenAI-compatible model; otherwise it uses a deterministic local "
            "rule engine. Both can be wrong."
        ),
        (
            "- Severity reflects headline context and category baselines, not victim "
            "count, financial impact, active exploitation confirmation, or CVSS scores."
        ),
        (
            "- Reports are point-in-time snapshots. Re-run the pipeline to refresh data; "
            "the SQLite URL uniqueness constraint prevents duplicate rows."
        ),
        "",
        "---",
        "",
        "Built as a Python portfolio project for automated cyber threat intelligence.",
        "",
    ]


def _render_markdown(
    frame: pd.DataFrame,
    *,
    title: str,
    generated_at: datetime,
) -> str:
    """组装完整 Markdown 简报。"""

    lines: list[str] = []
    lines.extend(_render_header(title, generated_at, frame))
    lines.extend(_render_distribution(frame, len(frame)))
    lines.extend(_render_priority_table(frame))
    lines.extend(_render_triage_notes(frame))
    lines.extend(_render_methodology())
    return "\n".join(lines).rstrip() + "\n"


# ---------------------------------------------------------------------------
# 公共 API
# ---------------------------------------------------------------------------
def export_reports(
    records: Iterable[Mapping[str, Any]],
    output_dir: Path | str,
    *,
    title: str = "AI Cyber Threat Intelligence Brief",
    generated_at: datetime | None = None,
) -> ReportArtifacts:
    """生成 Markdown / CSV / JSON 三种格式的同一批次报告。

    Args:
        records: ``Database.get_recent_articles`` 返回的记录（或其他等效 mapping）。
        output_dir: 输出目录；不存在时自动创建。
        title: Markdown 标题。
        generated_at: 可注入的时间，便于测试确定性输出。

    Returns:
        包含三个绝对或相对路径和文章数量的不可变结果对象。
    """

    generated_at = generated_at or datetime.now(timezone.utc)
    if generated_at.tzinfo is None:
        generated_at = generated_at.replace(tzinfo=timezone.utc)
    generated_at = generated_at.astimezone(timezone.utc)

    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    stamp = generated_at.strftime("%Y%m%dT%H%M%SZ")
    markdown_path = output_path / f"threat_brief_{stamp}.md"
    csv_path = output_path / f"threat_brief_{stamp}.csv"
    json_path = output_path / f"threat_brief_{stamp}.json"

    frame = _normalize_frame(records)

    # 原始 CSV 使用便于 Excel 的标签拼接与 UTF-8 BOM。
    csv_frame = frame.loc[
        :,
        [column for column in _EXPORT_COLUMNS],
    ].copy()
    csv_frame["tags"] = csv_frame["tags"].apply(lambda values: "; ".join(values))
    csv_frame.to_csv(csv_path, index=False, encoding="utf-8-sig")

    # JSON 保留标签数组，并使用 ensure_ascii=False 支持多语言标题。
    json_records = _build_json_records(frame)
    json_path.write_text(
        json.dumps(
            {
                "title": title,
                "generated_at": generated_at.isoformat().replace("+00:00", "Z"),
                "article_count": len(frame),
                "articles": json_records,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    markdown = _render_markdown(frame, title=title, generated_at=generated_at)
    markdown_path.write_text(markdown, encoding="utf-8")

    logger.info(
        "Reports written to %s (%d article(s))",
        output_path,
        len(frame),
    )
    return ReportArtifacts(
        markdown_path=markdown_path,
        csv_path=csv_path,
        json_path=json_path,
        article_count=len(frame),
    )
