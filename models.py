"""跨模块共享的领域模型。

把 ``Article``、``AnalysisResult`` 与威胁分类词表集中在这里，可以避免
scraper → analyzer → database 之间出现循环依赖，也让数据库和控制台报告使用
同一套业务词汇。

所有模型都是 frozen + slots 的 dataclass：
- frozen：数据一旦产生就不再被下游模块修改，便于审计与并发。
- slots：减少实例字典开销，处理大批量新闻时更节省内存。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

# ---------------------------------------------------------------------------
# 受控词表（Closed vocabulary）
# ---------------------------------------------------------------------------
# 固定分类可以让机器学习结果可聚合、可比较，避免“数据泄漏 / Data Leak /
# Breach”等自由文本造成统计分裂。增加新类别时记得同步更新 README 与测试。
THREAT_CATEGORIES: tuple[str, ...] = (
    "Vulnerability",
    "Ransomware",
    "Data Breach",
    "Malware",
    "Phishing",
    "Supply Chain",
    "DDoS",
    "Other",
)

# 严重度顺序用于报告排序，数字越大越紧急。
SEVERITY_LEVELS: tuple[str, ...] = ("Low", "Medium", "High", "Critical")
SEVERITY_RANK: dict[str, int] = {
    level: index for index, level in enumerate(SEVERITY_LEVELS)
}

THREAT_CATEGORY_SET = frozenset(THREAT_CATEGORIES)
SEVERITY_LEVEL_SET = frozenset(SEVERITY_LEVELS)


def utc_now() -> datetime:
    """返回带 UTC 时区的当前时间。

    永远不要在本项目中保存 naive datetime：SQLite 不存储时区，字符串一旦丢失
    时区信息，跨时区部署时排序和去重就会出错。
    """

    return datetime.now(timezone.utc)


def to_iso(value: datetime | None) -> str | None:
    """把 datetime 规范化为带 ``Z`` 的 UTC ISO-8601 字符串。"""

    if value is None:
        return None

    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    value = value.astimezone(timezone.utc)

    # 统一使用秒级精度与 Z 后缀，便于 SQLite 字符串排序和人类阅读。
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")


def _normalize_datetime(value: datetime | None) -> datetime | None:
    """将 naive datetime 视为 UTC，并把 aware datetime 转到 UTC。"""

    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


# ---------------------------------------------------------------------------
# 新闻文章
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Article:
    """一篇从 RSS/Atom 源解析出来的安全新闻。

    Attributes:
        title: 纯文本标题，已去除 HTML 标签与多余空白。
        url: 规范化后的文章绝对链接，同时作为数据库去重键。
        source: 人类可读的媒体名称，例如 ``The Hacker News``。
        published_at: 发布时间（UTC）；来源未提供时为 ``None``。
        summary: 由摘要字段提取的纯文本片段，供 AI 分析参考。
        fetched_at: 抓取时间（UTC），用于判断数据新鲜度。
    """

    title: str
    url: str
    source: str
    published_at: datetime | None = None
    summary: str = ""
    fetched_at: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        """维护模型不变量，尽早暴露上游解析错误。"""

        if not self.title or not self.title.strip():
            raise ValueError("Article.title must not be empty")
        if not self.source or not self.source.strip():
            raise ValueError("Article.source must not be empty")

        parsed = urlsplit(self.url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise ValueError(f"Article.url must be an absolute HTTP(S) URL: {self.url!r}")

        # frozen=True 时仍可通过 object.__setattr__ 在构造阶段规范化字段。
        object.__setattr__(self, "published_at", _normalize_datetime(self.published_at))
        object.__setattr__(self, "fetched_at", _normalize_datetime(self.fetched_at))

    @property
    def published_iso(self) -> str | None:
        """数据库与 JSON 输出使用的 ISO 时间字符串。"""

        return to_iso(self.published_at)

    @property
    def fetched_iso(self) -> str:
        """抓取时间的 ISO 字符串。"""

        return to_iso(self.fetched_at) or ""


# ---------------------------------------------------------------------------
# AI 分析结果
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class AnalysisResult:
    """一条标题级威胁研判结果。

    该结构同时适用于远端大模型和本地规则引擎，使二者可以透明替换。

    Attributes:
        category: 受控威胁分类之一（见 ``THREAT_CATEGORIES``）。
        severity: Low / Medium / High / Critical。
        confidence: 0.0–1.0 的置信度，仅表示分类信号强度，不代表事件真实损失。
        summary: 适合进入简报的简短研判摘要。
        tags: 用于检索的关键词或 CVE 编号。
        rationale: 为什么如此分类，便于人工复核（尤其是演示/规则模式）。
        provider: 结果生产者，例如 ``openai-compatible:gpt-4o-mini`` 或
            ``local-rules-v1``，保证来源可追溯。
    """

    category: str
    severity: str
    confidence: float
    summary: str
    tags: tuple[str, ...] = ()
    rationale: str = ""
    provider: str = ""

    def __post_init__(self) -> None:
        if self.category not in THREAT_CATEGORY_SET:
            raise ValueError(f"Unknown threat category: {self.category!r}")
        if self.severity not in SEVERITY_LEVEL_SET:
            raise ValueError(f"Unknown severity: {self.severity!r}")
        if not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be between 0.0 and 1.0")
        if not self.summary or not self.summary.strip():
            raise ValueError("AnalysisResult.summary must not be empty")
        if not self.provider:
            raise ValueError("AnalysisResult.provider must not be empty")

        # 防止调用方传入 list：统一转成不可变 tuple，保持 frozen 语义。
        if not isinstance(self.tags, tuple):
            object.__setattr__(self, "tags", tuple(self.tags))


# ---------------------------------------------------------------------------
# 数据库投影
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class StoredArticle:
    """数据库中的文章及其自增主键。

    分析流程需要同时持有数据库 id 与领域对象；用一个明确的小类型优于到处传递
    ``(id, article)`` 元组，避免参数顺序错误。
    """

    id: int
    article: Article
