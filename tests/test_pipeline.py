"""离线端到端测试：从命令行到 SQLite 再到三份报告。"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from database import Database
from tests.conftest import PROJECT_ROOT


def test_demo_cli_end_to_end(tmp_path: Path) -> None:
    db_path = tmp_path / "pipeline" / "demo.db"
    reports_dir = tmp_path / "pipeline" / "reports"
    logs_dir = tmp_path / "pipeline" / "logs"

    env = os.environ.copy()
    env["PYTHONIOENCODING"] = "utf-8"
    # 确保测试不读取开发者本机的真实 API Key；--demo 本身已强制本地分析。
    env.pop("OPENAI_API_KEY", None)
    env["AI_MODE"] = "auto"

    completed = subprocess.run(
        [
            sys.executable,
            str(PROJECT_ROOT / "main.py"),
            "--demo",
            "--db",
            str(db_path),
            "--reports-dir",
            str(reports_dir),
            "--logs-dir",
            str(logs_dir),
            "--workers",
            "3",
            "--limit",
            "15",
        ],
        cwd=PROJECT_ROOT,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
        check=False,
    )

    assert completed.returncode == 0, completed.stderr + completed.stdout
    assert "Status             : Success" in completed.stdout
    assert "Articles fetched   : 15" in completed.stdout

    db = Database(db_path)
    stats = db.get_statistics()
    assert stats["total_articles"] == 15
    assert stats["analyzed_articles"] == 15

    runs = db.get_recent_runs()
    assert len(runs) == 1
    assert runs[0]["status"] == "success"
    assert runs[0]["sources_succeeded"] == 3

    report_files = sorted(reports_dir.glob("threat_brief_*"))
    assert {path.suffix for path in report_files} == {".md", ".csv", ".json"}
    assert (logs_dir / "threat_monitor.log").exists()
