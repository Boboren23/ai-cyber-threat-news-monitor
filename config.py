"""集中式运行时配置。

设计目标
--------
1. **零配置可运行**：所有配置项都有合理默认值，克隆项目后即可执行。
2. **环境变量优先**：通过 ``.env`` 或系统环境变量覆盖默认值，不修改源码。
3. **不可变配置对象**：``Settings`` 使用 frozen dataclass，避免在并发流程中
   被意外修改，降低难以排查的状态问题。
4. **尽早失败**：非法端口、负数并发数等配置在启动时直接抛错，而不是在抓取
   过程中产生难以理解的异常。

环境变量优先级（从高到低）：
    进程环境变量 > 项目根目录 ``.env`` 文件 > 本模块内置默认值
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, cast

from dotenv import load_dotenv

# ---------------------------------------------------------------------------
# 路径与常量
# ---------------------------------------------------------------------------
# 使用 __file__ 定位项目根目录，保证无论从哪个工作目录启动程序，数据、日志和
# 报告都会落到项目自身目录，而不是随机出现在 shell 的当前目录。
PROJECT_ROOT = Path(__file__).resolve().parent

DEFAULT_DATABASE_PATH = PROJECT_ROOT / "data" / "threat_monitor.db"
DEFAULT_REPORTS_DIR = PROJECT_ROOT / "reports"
DEFAULT_LOGS_DIR = PROJECT_ROOT / "logs"

# 一个可被目标站点识别的 User-Agent，比伪装成完全普通的浏览器更符合抓取伦理。
# 使用方可以在环境变量中改成自己的项目地址或联系方式。
DEFAULT_USER_AGENT = (
    "CyberThreatNewsMonitor/1.0 "
    "(portfolio security-news aggregator; +https://github.com/your-username/ai-cyber-threat-news-monitor)"
)

AIMode = Literal["auto", "remote", "local"]
_VALID_AI_MODES = frozenset({"auto", "remote", "local"})
_VALID_LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})


# ---------------------------------------------------------------------------
# 小型、带类型的读取辅助函数
# ---------------------------------------------------------------------------
def _read_text(name: str, default: str) -> str:
    """读取字符串环境变量；空白值视为未设置，避免 ``KEY=`` 覆盖默认值。"""

    value = os.getenv(name)
    if value is None or not value.strip():
        return default
    return value.strip()


def _read_optional_text(name: str) -> str | None:
    """读取可选字符串；空字符串转为 ``None``，便于统一判断“是否配置”。"""

    value = os.getenv(name)
    if value is None or not value.strip():
        return None
    return value.strip()


def _read_int(name: str, default: int, *, minimum: int) -> int:
    """读取整数并做上下界校验，错误信息中直接包含环境变量名。"""

    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default

    try:
        value = int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc

    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _read_float(name: str, default: float, *, minimum: float) -> float:
    """读取浮点数并拒绝非正超时时间，防止 requests 永久挂起。"""

    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default

    try:
        value = float(raw.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must be a number, got {raw!r}") from exc

    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _read_path(name: str, default: Path) -> Path:
    """读取路径环境变量。

    相对路径会相对于 **项目根目录** 解析，而不是进程当前目录。这样在 Windows
    任务计划程序或 Docker 中从任意工作目录启动都能找到同一份 SQLite 数据库。
    """

    raw = _read_optional_text(name)
    if raw is None:
        return default

    candidate = Path(raw).expanduser()
    if not candidate.is_absolute():
        candidate = PROJECT_ROOT / candidate
    return candidate.resolve()


# ---------------------------------------------------------------------------
# 核心配置对象
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class Settings:
    """一次流水线运行所需的全部配置。

    该对象不持有数据库连接或 HTTP 会话，因此可以安全地在多个线程之间共享。
    """

    database_path: Path = DEFAULT_DATABASE_PATH
    reports_dir: Path = DEFAULT_REPORTS_DIR
    logs_dir: Path = DEFAULT_LOGS_DIR

    # --- 网络抓取 ---
    request_timeout_seconds: float = 20.0
    max_workers: int = 8
    per_source_limit: int = 30
    user_agent: str = DEFAULT_USER_AGENT

    # --- 分析与报告 ---
    analyze_limit: int = 50
    report_article_limit: int = 100
    log_level: str = "INFO"

    # --- AI 提供商 ---
    ai_mode: AIMode = "auto"
    openai_api_key: str | None = None
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"
    ai_timeout_seconds: float = 45.0
    ai_max_retries: int = 2

    def __post_init__(self) -> None:
        """在对象创建阶段执行轻量级校验。

        这里不访问网络、不创建目录，保证配置解析是纯函数式且易于单元测试。
        """

        if self.max_workers < 1:
            raise ValueError("max_workers must be at least 1")
        if self.per_source_limit < 1:
            raise ValueError("per_source_limit must be at least 1")
        if self.analyze_limit < 1:
            raise ValueError("analyze_limit must be at least 1")
        if self.report_article_limit < 1:
            raise ValueError("report_article_limit must be at least 1")
        if self.request_timeout_seconds <= 0:
            raise ValueError("request_timeout_seconds must be positive")
        if self.ai_timeout_seconds <= 0:
            raise ValueError("ai_timeout_seconds must be positive")
        if self.ai_max_retries < 0:
            raise ValueError("ai_max_retries must be >= 0")
        if self.ai_mode not in _VALID_AI_MODES:
            raise ValueError(
                f"ai_mode must be one of {sorted(_VALID_AI_MODES)}, got {self.ai_mode!r}"
            )
        if self.log_level.upper() not in _VALID_LOG_LEVELS:
            raise ValueError(
                f"log_level must be one of {sorted(_VALID_LOG_LEVELS)}, got {self.log_level!r}"
            )

    @classmethod
    def from_env(cls, env_file: Path | None = None) -> Settings:
        """从 ``.env`` 与系统环境变量构建配置。

        ``load_dotenv(..., override=False)`` 的行为符合 Twelve-Factor App 原则：
        已经存在于进程环境中的值不会被文件覆盖，便于在 CI/容器中注入密钥。
        """

        load_dotenv(dotenv_path=env_file or (PROJECT_ROOT / ".env"), override=False)

        mode_raw = _read_text("AI_MODE", "auto").lower()
        if mode_raw not in _VALID_AI_MODES:
            raise ValueError(
                f"AI_MODE must be one of {sorted(_VALID_AI_MODES)}, got {mode_raw!r}"
            )

        # 使用 cast 将运行时校验后的字符串收窄为 Literal，让类型检查器理解。
        ai_mode = cast(AIMode, mode_raw)

        return cls(
            database_path=_read_path("DATABASE_PATH", DEFAULT_DATABASE_PATH),
            reports_dir=_read_path("REPORTS_DIR", DEFAULT_REPORTS_DIR),
            logs_dir=_read_path("LOGS_DIR", DEFAULT_LOGS_DIR),
            request_timeout_seconds=_read_float(
                "REQUEST_TIMEOUT", 20.0, minimum=1.0
            ),
            max_workers=_read_int("MAX_WORKERS", 8, minimum=1),
            per_source_limit=_read_int("PER_SOURCE_LIMIT", 30, minimum=1),
            user_agent=_read_text("USER_AGENT", DEFAULT_USER_AGENT),
            analyze_limit=_read_int("ANALYZE_LIMIT", 50, minimum=1),
            report_article_limit=_read_int("REPORT_ARTICLE_LIMIT", 100, minimum=1),
            log_level=_read_text("LOG_LEVEL", "INFO").upper(),
            ai_mode=ai_mode,
            openai_api_key=_read_optional_text("OPENAI_API_KEY"),
            openai_base_url=_read_text(
                "OPENAI_BASE_URL", "https://api.openai.com/v1"
            ).rstrip("/"),
            openai_model=_read_text("OPENAI_MODEL", "gpt-4o-mini"),
            ai_timeout_seconds=_read_float("AI_TIMEOUT", 45.0, minimum=1.0),
            ai_max_retries=_read_int("AI_MAX_RETRIES", 2, minimum=0),
        )

    def ensure_directories(self) -> None:
        """创建数据库父目录、报告目录和日志目录。

        使用 ``parents=True, exist_ok=True`` 让方法幂等，多次运行不会报错。
        """

        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
