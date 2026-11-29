"""并发安全新闻抓取模块。

核心流程
--------
1. 每个来源对应一个公开 RSS/Atom Feed。
2. 使用 ``ThreadPoolExecutor`` 并行下载，单源失败不会拖垮整条流水线。
3. 使用 ``requests`` + ``urllib3.Retry`` 处理瞬时网络错误、429 与 5xx。
4. 使用 ``BeautifulSoup`` 统一解析 RSS 2.0 和 Atom 1.0。
5. 清洗标题/摘要、解析发布时间、规范化 URL，并在控制器层去重。

为什么优先使用 RSS？
--------------------
- 比抓取 HTML 页面更稳定，不会被网站前端改版轻易打断。
- 对目标站点更友好：一次请求即可获得结构化列表，不产生页面级爬取压力。
- 仍满足“抓取知名安全媒体”的目标，同时避免绕过登录、付费墙或反爬机制。

演示数据位于 ``demo_data/``，仅用于离线运行与自动化测试，内容全部为虚构。
"""

from __future__ import annotations

import html as html_lib
import logging
import re
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import requests
from bs4 import BeautifulSoup
from dateutil import parser as dateutil_parser
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

from config import PROJECT_ROOT, Settings
from models import Article, utc_now

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# 来源配置
# ---------------------------------------------------------------------------
DEMO_DATA_DIR = PROJECT_ROOT / "demo_data"

@dataclass(frozen=True, slots=True)
class NewsSource:
    """一个新闻来源的不可变描述。

    每个来源必须且只能提供 ``feed_url`` 或 ``fixture`` 之一：
    - ``feed_url`` 用于真实 HTTP 抓取；
    - ``fixture`` 用于离线演示和单元测试，不发起任何网络请求。
    """

    name: str
    homepage: str
    feed_url: str | None = None
    fixture: Path | None = None

    def __post_init__(self) -> None:
        if bool(self.feed_url) == bool(self.fixture):
            raise ValueError(
                f"Source {self.name!r} must define exactly one of feed_url or fixture"
            )
        if not self.name.strip():
            raise ValueError("NewsSource.name must not be empty")


# 生产模式下抓取的公开 Feed。媒体可能会调整 Feed 地址，生产部署时应把来源
# 配置迁移到数据库或独立配置文件，并增加监控告警。
# 使用公开 RSS，避免对网页结构做脆弱的 CSS 选择器耦合。
DEFAULT_SOURCES: tuple[NewsSource, ...] = (
    NewsSource(
        name="The Hacker News",
        homepage="https://thehackernews.com/",
        feed_url="https://feeds.feedburner.com/TheHackersNews",
    ),
    NewsSource(
        name="BleepingComputer",
        homepage="https://www.bleepingcomputer.com/",
        feed_url="https://www.bleepingcomputer.com/feed/",
    ),
    NewsSource(
        name="Krebs on Security",
        homepage="https://krebsonsecurity.com/",
        feed_url="https://krebsonsecurity.com/feed/",
    ),
    NewsSource(
        name="SecurityWeek",
        homepage="https://www.securityweek.com/",
        feed_url="https://www.securityweek.com/feed/",
    ),
    NewsSource(
        name="The Record",
        homepage="https://therecord.media/",
        feed_url="https://therecord.media/feed",
    ),
)

# 离线演示源：全部指向本地静态 XML，展示并发、解析、分析与报告全流程。
# 数据是合成的，链接使用 IANA 保留域名 example.com，绝不会误导为真实新闻。
DEMO_SOURCES: tuple[NewsSource, ...] = (
    NewsSource(
        name="Demo Hacker Wire",
        homepage="https://demo.example.com/the-hacker-wire",
        fixture=DEMO_DATA_DIR / "hacker_wire.xml",
    ),
    NewsSource(
        name="Demo Ransomware Watch",
        homepage="https://demo.example.com/ransomware-watch",
        fixture=DEMO_DATA_DIR / "ransomware_watch.xml",
    ),
    NewsSource(
        name="Demo Breach Digest",
        homepage="https://demo.example.com/breach-digest",
        fixture=DEMO_DATA_DIR / "breach_digest.xml",
    ),
)

# 安全上限：即使目标站点返回异常大的响应，也不会耗尽进程内存。
MAX_FEED_BYTES = 8 * 1024 * 1024

# URL 中常见的跟踪参数。去除它们可以让同一篇文章在不同渠道分享时仍能去重。
_TRACKING_QUERY_KEYS = frozenset(
    {
        "fbclid",
        "gclid",
        "dclid",
        "msclkid",
        "igshid",
        "mc_cid",
        "mc_eid",
        "ref",
        "_hsenc",
        "_hsmi",
        "mkt_tok",
    }
)

_ACCEPT_HEADER = (
    "application/rss+xml, application/atom+xml, application/xml;q=0.9, "
    "text/xml;q=0.8, */*;q=0.5"
)

_WHITESPACE_RE = re.compile(r"\s+")


# ---------------------------------------------------------------------------
# 异常与结果类型
# ---------------------------------------------------------------------------
class ScraperError(RuntimeError):
    """表示单个来源的抓取或解析失败，可被控制器安全捕获。"""


@dataclass(frozen=True, slots=True)
class SourceFailure:
    """单个来源的失败详情，用于日志、数据库审计与终端摘要。"""

    source: str
    message: str


@dataclass(frozen=True, slots=True)
class ScrapeResult:
    """一次并发抓取的聚合结果。"""

    articles: list[Article]
    failures: list[SourceFailure]
    source_counts: dict[str, int]
    started_at: datetime
    finished_at: datetime

    @property
    def attempted_sources(self) -> int:
        """本次配置的来源总数（成功 + 失败）。"""

        return len(self.source_counts) + len(self.failures)

    @property
    def successful_sources(self) -> int:
        """至少成功解析过一次的来源数量。"""

        return len(self.source_counts)

    @property
    def duration_seconds(self) -> float:
        """整轮并发抓取耗时，用于性能日志。"""

        return max(0.0, (self.finished_at - self.started_at).total_seconds())


# ---------------------------------------------------------------------------
# 纯函数：URL、时间和文本清洗
# ---------------------------------------------------------------------------
def canonicalize_url(raw_url: str) -> str:
    """规范化文章 URL，降低同文不同链接导致的重复入库概率。

    处理内容：
    - 去除 ``#fragment``；
    - scheme 与 host 小写；
    - 去除末尾多余斜杠；
    - 移除 ``utm_*`` 等营销跟踪参数；
    - 对其余查询参数排序，消除参数顺序差异。

    异常:
        ValueError: URL 不是带主机名的 http/https 地址。
    """

    raw_url = (raw_url or "").strip()
    parts = urlsplit(raw_url)

    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        raise ValueError(f"Not an absolute HTTP(S) URL: {raw_url!r}")

    scheme = parts.scheme.lower()

    # 拒绝 URL 中的用户名/密码，避免抓取元数据意外携带凭据。
    if parts.username is not None or parts.password is not None:
        raise ValueError("URLs containing credentials are not allowed")

    # 统一 host 大小写，并移除 http:80 / https:443 等默认端口。
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError(f"URL has no hostname: {raw_url!r}")

    try:
        port = parts.port
    except ValueError as exc:
        raise ValueError(f"URL has an invalid port: {raw_url!r}") from exc

    if port and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        # IPv6 字面量需要方括号，普通域名/别名则直接拼接端口。
        host_for_netloc = f"[{host}]" if ":" in host else host
        netloc = f"{host_for_netloc}:{port}"
    else:
        netloc = f"[{host}]" if ":" in host else host

    # 保留根路径 "/"，否则去掉尾斜杠，让 /article 和 /article/ 等价。
    path = parts.path or "/"
    if path != "/":
        path = path.rstrip("/")

    query_pairs = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if not key.lower().startswith("utm_") and key.lower() not in _TRACKING_QUERY_KEYS
    ]
    # 排序让 ?a=1&b=2 与 ?b=2&a=1 归一到同一个去重键。
    query = urlencode(sorted(query_pairs), doseq=True)

    return urlunsplit((scheme, netloc, path, query, ""))


def clean_text(value: str | None, *, max_length: int | None = None) -> str:
    """把可能含 HTML 的 Feed 文本转换为可安全存储的纯文本。

    BeautifulSoup 负责剥离标签并解码实体；随后压缩空白字符。``max_length``
    会在单词边界截断并追加省略号，避免把长摘要完整送入远程 LLM 浪费 token。
    """

    if not value:
        return ""

    soup = BeautifulSoup(value, "html.parser")
    text = html_lib.unescape(soup.get_text(" ", strip=True))
    text = _WHITESPACE_RE.sub(" ", text).strip()

    if max_length is not None and len(text) > max_length:
        clipped = text[: max_length + 1]
        # soft-prefer a word boundary, but always make forward progress.
        boundary = clipped.rfind(" ")
        if boundary > max_length * 0.6:
            clipped = clipped[:boundary]
        text = clipped.rstrip(" ,.;:") + "…"

    return text


def parse_published_date(value: str | None) -> datetime | None:
    """兼容 RFC 2822（RSS）与 ISO-8601（Atom）的健壮日期解析。

    返回的 datetime 始终带 UTC 时区。无法解析时返回 ``None``，因为发布时间
    缺失不应导致整篇新闻被丢弃。
    """

    if not value or not value.strip():
        return None

    text = _WHITESPACE_RE.sub(" ", value).strip()

    # 优先使用 RFC 2822，因为多数 RSS 使用 "Tue, 25 Nov 2026 18:30:00 GMT"。
    try:
        parsed = parsedate_to_datetime(text)
        if parsed is not None:
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        pass

    # 然后尝试 ISO-8601 与常见自然语言格式。
    for parser in (dateutil_parser.isoparse, dateutil_parser.parse):
        try:
            parsed = parser(text)
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except (TypeError, ValueError, OverflowError):
            continue

    logger.debug("Unable to parse published date: %r", value)
    return None


# ---------------------------------------------------------------------------
# Feed 解析器
# ---------------------------------------------------------------------------
def _child_local_name(tag: object) -> str:
    """返回忽略命名空间前缀的本地标签名，例如 ``content:encoded`` -> ``encoded``。"""

    name = getattr(tag, "name", "") or ""
    return name.split(":")[-1].lower()


class FeedParser:
    """把 RSS/Atom 文档解析为 ``Article`` 列表。

    解析器不持有网络会话，也不做并发控制，因此可独立进行单元测试。使用
    ``lxml`` 的 XML 模式而非 HTML 模式，能正确处理自闭合标签与命名空间。
    """

    def parse(
        self,
        payload: str | bytes,
        source: NewsSource,
        *,
        limit: int = 50,
    ) -> list[Article]:
        """解析 Feed 并返回按 URL 去重、按源内顺序排列的文章。

        Args:
            payload: XML 文本或原始字节。
            source: 来源元信息，用于写入 ``Article.source``。
            limit: 单源最多返回多少篇，防止单个超大 Feed 垄断流水线。

        Raises:
            ScraperError: XML 无法解析，或文档中不存在 item/entry 节点。
        """

        if limit < 1:
            raise ValueError("limit must be at least 1")
        if not payload or (isinstance(payload, str) and not payload.strip()):
            raise ScraperError(f"{source.name}: empty feed payload")

        try:
            # lxml 的 XML 模式保留大小写并理解 CDATA，适合 RSS/Atom。
            soup = BeautifulSoup(payload, "xml")
        except Exception as exc:  # BeautifulSoup 可能抛出多种解析器异常
            raise ScraperError(f"{source.name}: invalid XML ({exc})") from exc

        items = soup.find_all("item")
        if not items:
            items = soup.find_all("entry")
        if not items:
            raise ScraperError(
                f"{source.name}: no RSS <item> or Atom <entry> elements found"
            )

        articles: list[Article] = []
        seen_urls: set[str] = set()
        fetched_at = utc_now()

        for item in items:
            if len(articles) >= limit:
                break

            title = self._extract_title(item)
            raw_link = self._extract_link(item)
            if not title or not raw_link:
                logger.debug("%s: skipping item without title/link", source.name)
                continue

            try:
                url = canonicalize_url(raw_link)
            except ValueError as exc:
                logger.debug("%s: skipping malformed link %r (%s)", source.name, raw_link, exc)
                continue

            # 同一 Feed 内也可能出现重复 GUID/链接，先做源内去重。
            if url in seen_urls:
                continue
            seen_urls.add(url)

            published_at = self._extract_published(item)
            summary = clean_text(self._extract_summary(item), max_length=600)
            cleaned_title = clean_text(title, max_length=300)
            if not cleaned_title:
                continue

            try:
                article = Article(
                    title=cleaned_title,
                    url=url,
                    source=source.name,
                    published_at=published_at,
                    summary=summary,
                    fetched_at=fetched_at,
                )
            except ValueError as exc:
                logger.debug("%s: invalid article skipped (%s)", source.name, exc)
                continue

            articles.append(article)

        return articles

    # -- 单字段提取 ---------------------------------------------------------
    @staticmethod
    def _extract_title(item: object) -> str:
        """提取 RSS/Atom 标题；优先直接子节点，避免误取嵌套引用。"""

        for child in item.find_all(recursive=False):  # type: ignore[attr-defined]
            if _child_local_name(child) == "title":
                return child.get_text(" ", strip=True)
        return ""

    @staticmethod
    def _extract_link(item: object) -> str:
        """提取文章链接，兼容 RSS 文本节点与 Atom ``href`` 属性。

        Atom 的 ``rel`` 可能是 ``alternate``、``self`` 或空。只选择正文链接，
        避免把 feed 自身的 ``self`` 链接当成文章。
        """

        fallback_guid = ""

        for child in item.find_all(recursive=False):  # type: ignore[attr-defined]
            local_name = _child_local_name(child)

            if local_name == "link":
                rel = (child.get("rel") or "alternate").lower()
                href = (child.get("href") or "").strip()
                text = child.get_text(" ", strip=True)
                candidate = href or text
                if candidate and rel in {"alternate", ""}:
                    return candidate

            elif local_name == "guid" and not fallback_guid:
                fallback_guid = child.get_text(" ", strip=True)

        # 极少数 RSS 通过 <guid isPermaLink="true"> 提供唯一链接。
        return fallback_guid

    @staticmethod
    def _extract_published(item: object) -> datetime | None:
        """按优先级提取发布时间，兼容 RSS ``pubDate`` 与 Atom ``published``。"""

        priority = ("pubdate", "published", "issued", "updated", "modified", "date")
        candidates: dict[str, str] = {}

        for child in item.find_all(recursive=False):  # type: ignore[attr-defined]
            name = _child_local_name(child)
            if name in priority and name not in candidates:
                candidates[name] = child.get_text(" ", strip=True)

        for name in priority:
            if name in candidates:
                parsed = parse_published_date(candidates[name])
                if parsed is not None:
                    return parsed
        return None

    @staticmethod
    def _extract_summary(item: object) -> str:
        """提取摘要，兼容 RSS description 与 Atom summary/content。"""

        wanted = {"description", "summary", "content", "encoded"}
        for child in item.find_all(recursive=False):  # type: ignore[attr-defined]
            if _child_local_name(child) in wanted:
                return child.get_text(" ", strip=True)
        return ""


# ---------------------------------------------------------------------------
# 并发抓取控制器
# ---------------------------------------------------------------------------
class NewsScraper:
    """线程池驱动的多来源抓取器。

    每个来源使用独立的 ``requests.Session``，避免 requests Session 的线程安全
    隐患。连接池、重试策略与超时均显式配置，不依赖全局默认值。
    """

    def __init__(
        self,
        settings: Settings,
        *,
        max_workers: int | None = None,
        per_source_limit: int | None = None,
    ) -> None:
        self._settings = settings
        self._max_workers = max_workers if max_workers is not None else settings.max_workers
        self._per_source_limit = (
            per_source_limit if per_source_limit is not None else settings.per_source_limit
        )
        if self._max_workers < 1:
            raise ValueError("max_workers must be at least 1")
        if self._per_source_limit < 1:
            raise ValueError("per_source_limit must be at least 1")

        # 连接超时最多 10 秒，读取超时采用用户配置，防止慢响应长时间占住 worker。
        self._timeout = (
            min(10.0, settings.request_timeout_seconds),
            settings.request_timeout_seconds,
        )
        self._parser = FeedParser()

    # -- HTTP 基础设施 -----------------------------------------------------
    def _build_session(self) -> requests.Session:
        """创建一个带指数退避重试的短生命周期 HTTP 会话。"""

        retry_policy = Retry(
            total=3,
            connect=3,
            read=2,
            status=3,
            backoff_factor=0.6,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=frozenset({"GET"}),
            respect_retry_after_header=True,
            raise_on_status=False,
        )
        adapter = HTTPAdapter(
            max_retries=retry_policy,
            pool_connections=2,
            pool_maxsize=2,
        )
        session = requests.Session()
        session.mount("https://", adapter)
        session.mount("http://", adapter)
        session.headers.update(
            {
                "User-Agent": self._settings.user_agent,
                "Accept": _ACCEPT_HEADER,
                "Accept-Language": "en-US,en;q=0.8",
                # 明确只接受文本内容，避免意外下载巨大的二进制文件。
                "Accept-Encoding": "gzip, deflate",
            }
        )
        return session

    def _download(self, url: str) -> bytes:
        """流式下载 Feed，并限制最大响应体积。"""

        session = self._build_session()
        try:
            with session.get(
                url,
                timeout=self._timeout,
                allow_redirects=True,
                stream=True,
            ) as response:
                if response.status_code >= 400:
                    raise ScraperError(
                        f"HTTP {response.status_code} from {url}"
                    )

                # Content-Length 若存在，可提前拒绝明显超限的响应。
                content_length = response.headers.get("Content-Length")
                if content_length:
                    try:
                        if int(content_length) > MAX_FEED_BYTES:
                            raise ScraperError(
                                f"Feed exceeds {MAX_FEED_BYTES} bytes: {url}"
                            )
                    except ValueError:
                        # 无效应答头不构成致命错误，继续读取并由流式上限兜底。
                        pass

                body = bytearray()
                for chunk in response.iter_content(chunk_size=64 * 1024):
                    if not chunk:
                        continue
                    body.extend(chunk)
                    if len(body) > MAX_FEED_BYTES:
                        raise ScraperError(
                            f"Feed exceeded {MAX_FEED_BYTES} bytes while streaming: {url}"
                        )

            if not body:
                raise ScraperError(f"Empty response body from {url}")
            return bytes(body)

        except requests.RequestException as exc:
            # 不把可能含凭据的完整 URL 打到异常链中；Feed URL 本身是公开信息，
            # 但保持日志简洁仍然有益。
            raise ScraperError(f"Network error for {url}: {type(exc).__name__}: {exc}") from exc
        finally:
            session.close()

    # -- 单个来源 ---------------------------------------------------------
    def _fetch_source(self, source: NewsSource) -> list[Article]:
        """下载并解析单个来源，将底层异常统一转换为 ``ScraperError``。"""

        try:
            if source.fixture is not None:
                payload = source.fixture.read_bytes()
            else:
                # __post_init__ 已保证 feed_url 与 fixture 恰好存在一个。
                assert source.feed_url is not None
                payload = self._download(source.feed_url)
        except OSError as exc:
            raise ScraperError(
                f"Unable to read fixture for {source.name}: {exc}"
            ) from exc

        return self._parser.parse(
            payload,
            source,
            limit=self._per_source_limit,
        )

    # -- 批量抓取 ---------------------------------------------------------
    def scrape(self, sources: Iterable[NewsSource] | None = None) -> ScrapeResult:
        """并发抓取所有来源并返回稳定的聚合结果。

        失败隔离策略：任一来源的异常只会记录为 ``SourceFailure``，其他来源继续
        完成。输出按来源配置顺序合并，再按发布时间倒序排列，保证同一输入产生
        稳定、可测试的结果。
        """

        source_list = tuple(sources) if sources is not None else DEFAULT_SOURCES
        if not source_list:
            now = utc_now()
            return ScrapeResult([], [], {}, now, now)
        if len({source.name for source in source_list}) != len(source_list):
            raise ValueError("News sources must have unique names")

        started_at = utc_now()
        logger.info(
            "Scraping %d sources with %d workers",
            len(source_list),
            min(self._max_workers, len(source_list)),
        )

        articles_by_source: dict[str, list[Article]] = {}
        failures_by_source: dict[str, SourceFailure] = {}

        with ThreadPoolExecutor(
            max_workers=min(self._max_workers, len(source_list)),
            thread_name_prefix="news-feed",
        ) as executor:
            futures = {
                executor.submit(self._fetch_source, source): source
                for source in source_list
            }

            for future in as_completed(futures):
                source = futures[future]
                try:
                    articles = future.result()
                except ScraperError as exc:
                    logger.warning("Source failed: %s (%s)", source.name, exc)
                    failures_by_source[source.name] = SourceFailure(source.name, str(exc))
                except Exception as exc:  # 防御性：隔离任何未预期异常
                    logger.exception("Unexpected scraper failure for %s", source.name)
                    failures_by_source[source.name] = SourceFailure(
                        source.name, f"Unexpected {type(exc).__name__}: {exc}"
                    )
                else:
                    articles_by_source[source.name] = articles
                    logger.info(
                        "Fetched %d article(s) from %s", len(articles), source.name
                    )

        finished_at = utc_now()

        # 按配置顺序重建字典/列表，而不是保留 as_completed 的随机顺序。
        source_counts: dict[str, int] = {}
        failures: list[SourceFailure] = []
        merged: dict[str, Article] = {}

        for source in source_list:
            if source.name in failures_by_source:
                failures.append(failures_by_source[source.name])
                continue

            source_articles = articles_by_source.get(source.name, [])
            source_counts[source.name] = len(source_articles)

            for article in source_articles:
                # 跨来源去重：同一篇文章可能同时出现在多个聚合 Feed 中。
                # setdefault 保留配置顺序中的第一个来源，行为可预测。
                merged.setdefault(article.url, article)

        articles = list(merged.values())
        articles.sort(key=self._sort_key)

        duplicate_count = sum(source_counts.values()) - len(articles)
        if duplicate_count > 0:
            logger.info("Removed %d duplicate article(s) across sources", duplicate_count)

        result = ScrapeResult(
            articles=articles,
            failures=failures,
            source_counts=source_counts,
            started_at=started_at,
            finished_at=finished_at,
        )
        logger.info(
            "Scrape complete: %d article(s) from %d/%d source(s) in %.2fs",
            len(articles),
            result.successful_sources,
            result.attempted_sources,
            result.duration_seconds,
        )
        return result

    @staticmethod
    def _sort_key(article: Article) -> tuple[int, float]:
        """最新文章优先；无发布时间的文章置于末尾。

        使用时间戳的负值，避免依赖不同操作系统的 datetime 最小时间。
        """

        if article.published_at is None:
            return (1, 0.0)
        return (0, -article.published_at.timestamp())
