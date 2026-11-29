<div align="center">

# AI-Powered Cyber Threat News Monitor

### Turn public security feeds into analyst-ready intelligence briefs.

**A Python portfolio project built around a zero-config demo, production-minded internals, and clean, inspectable data.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![SQLite](https://img.shields.io/badge/SQLite-WAL-003B57?logo=sqlite&logoColor=white)](https://www.sqlite.org/)
[![Tests](https://img.shields.io/badge/tests-29%20deterministic-0A9EDC?logo=pytest&logoColor=white)](#testing)
[![API key](https://img.shields.io/badge/API%20key-optional-2E8B57)](#ai-analysis-modes)
[![Demo](https://img.shields.io/badge/demo-offline-F4B400)](#quickstart)

</div>

---

## Overview

**AI-Powered Cyber Threat News Monitor** is an end-to-end cyber threat intelligence (CTI) pipeline for public security news. It fetches RSS/Atom feeds concurrently, normalizes and de-duplicates articles, classifies each headline into a controlled threat taxonomy, persists the results in SQLite, and generates Markdown, CSV, and JSON reports that are ready for an analyst inbox or a client deliverable.

The project is designed around one deliberately simple promise:

> **Clone it, install the requirements, and run `python main.py --demo` — no API key, no database server, and no network required.**

A real optional path is included for teams that want LLM-assisted triage. The analyzer supports any **OpenAI-compatible Chat Completions endpoint** through configuration, with strict output validation, retry handling, and a deterministic local fallback.

### What you get after one command

- **15 synthetic articles** processed through the complete pipeline
- **Ransomware, vulnerability, breach, phishing, supply chain, malware, DDoS** classification
- A **Populated SQLite database** with idempotent URL de-duplication
- A polished **Markdown threat brief**, plus CSV and JSON exports
- An auditable **pipeline_runs** record with source success, article counts, and status
- A clean console summary and a rotating log file

---

## Why this project is worth a closer look

This is not a single-file "scrape a website" script. The code is organized around the concerns a real client project eventually exposes:

| Concern | Implementation |
| --- | --- |
| Unreliable public sources | Per-source failure isolation, retries with exponential backoff, bounded response size |
| Duplicate stories across feeds | Tracking-parameter removal, URL canonicalization, database uniqueness, cross-source merge |
| AI unreliability | Strict enum validation, JSON extraction, timeouts, retry budget, circuit breaker, local fallback |
| Data durability | SQLite WAL mode, transaction-scoped writes, indexed queries, preserved analysis history |
| Operational visibility | Rotating file logs, pipeline audit rows, per-source counters, non-zero exit codes |
| Human consumption | Sanitized Markdown reports, Excel-friendly CSV, machine-readable JSON |
| Reproducibility | Deterministic synthetic feeds, no hidden services, 29 offline tests |

---

## Architecture at a glance

```mermaid
flowchart LR
    subgraph Sources["Public sources"]
        RSS["5 security RSS / Atom feeds"]
        DEMO["3 bundled demo feeds"]
    end

    RSS --> SCRAPER
    DEMO --> SCRAPER

    subgraph Pipeline["Python pipeline"]
        SCRAPER["Concurrent scraper<br/>ThreadPoolExecutor + retries"]
        NORMALIZE["Parse, clean,<br/>canonicalize URLs"]
        DEDUPE["Cross-source<br/>de-duplication"]
        DB[("SQLite<br/>WAL + unique URL")]
        ANALYZER["Threat analyzer"]
        LLM["Optional OpenAI-compatible API"]
        RULES["Deterministic local rules"]
        REPORT["pandas report builder"]
    end

    SCRAPER --> NORMALIZE --> DEDUPE --> DB
    DB --> ANALYZER
    ANALYZER <-->|remote| LLM
    ANALYZER -->|no key / failure| RULES
    ANALYZER --> DB
    DB --> REPORT --> OUTPUTS["Markdown · CSV · JSON"]

    classDef store fill:#0f172a,color:#ffffff,stroke:#334155,stroke-width:1px;
    classDef ai fill:#1d4ed8,color:#ffffff,stroke:#1e3a8a,stroke-width:1px;
    classDef report fill:#065f46,color:#ffffff,stroke:#064e3b,stroke-width:1px;
    class DB store;
    class ANALYZER,LLM,RULES ai;
    class REPORT,OUTPUTS report;
```

### Pipeline lifecycle

```text
Configuration
   → logging + SQLite initialization
   → concurrent feed fetch (isolated failures)
   → parse RSS / Atom with BeautifulSoup
   → clean text + parse UTC timestamps + canonicalize URLs
   → cross-source de-duplication
   → upsert into SQLite (analysis columns preserved)
   → analyze pending articles only
   → export Markdown / CSV / JSON
   → finalize pipeline_runs audit row
```

The default demo run is **fully deterministic and offline**. The live mode uses public RSS feeds and does not bypass logins, paywalls, or access controls.

---

## Quickstart

### Prerequisites

- Python **3.10+**
- `pip`
- No external database, Docker daemon, or API key required

### Install

```bash
cd ai-cyber-threat-news-monitor

python -m venv .venv

# Windows PowerShell
.\.venv\Scripts\Activate.ps1

# macOS / Linux
# source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt
```

### Run the zero-config demo

```bash
python main.py --demo
```

The demo reads bundled synthetic feeds from `demo_data/` and forces the local rules analyzer. It **will not call the network or an LLM**, even if an API key exists in your environment.

### Run against live public feeds

```bash
python main.py
```

This concurrently fetches the configured public security RSS feeds:

| Source | Public feed |
| --- | --- |
| The Hacker News | FeedBurner RSS |
| BleepingComputer | Site RSS |
| Krebs on Security | Site RSS |
| SecurityWeek | Site RSS |
| The Record | Site RSS |

Feed availability varies by network, proxy, region, and publisher policy. If every source is unreachable, the command exits non-zero and points you back to the demo. To add another source, append a `NewsSource` entry in `scraper.py`; the generic RSS/Atom parser does the rest.

### Run it again

```bash
python main.py --demo
```

The same article URLs are upserted rather than duplicated. Existing analysis is preserved, and the new report reflects the database state.

### Output locations

| Artifact | Default location |
| --- | --- |
| SQLite database | `data/threat_monitor.db` |
| Markdown brief | `reports/threat_brief_<UTC timestamp>.md` |
| CSV export | `reports/threat_brief_<UTC timestamp>.csv` |
| JSON export | `reports/threat_brief_<UTC timestamp>.json` |
| Rotating log | `logs/threat_monitor.log` |

> A generated example is available at [`docs/sample_report.md`](docs/sample_report.md). It contains fictional demo headlines only.

### What a demo run looks like

```text
==============================================================================
 AI-Powered Cyber Threat News Monitor | RUN SUMMARY
==============================================================================
 Status             : Success
 Mode               : DEMO (offline synthetic data)
 Analysis           : local-rules-v1
 Sources            : 3/3 succeeded
 Articles fetched   : 15
 New in SQLite      : 15
 Articles analyzed  : 15
 Database total     : 15
 SQLite             : data\threat_monitor.db
 Log file           : logs\threat_monitor.log
------------------------------------------------------------------------------
 Threat categories (database total)
   Ransomware                  5
   Vulnerability               3
   Data Breach                 2
   Supply Chain                2
   DDoS                        1
   Malware                     1
   Phishing                    1
------------------------------------------------------------------------------
 Reports
   Markdown : reports\threat_brief_<timestamp>.md
   CSV      : reports\threat_brief_<timestamp>.csv
   JSON     : reports\threat_brief_<timestamp>.json
==============================================================================
```

---

## AI analysis modes

The project deliberately separates the optional LLM path from the core pipeline. No API key means no failure — it means deterministic, local triage.

| `AI_MODE` | Key present? | Behaviour |
| --- | --- | --- |
| `auto` (default) | Yes | Remote OpenAI-compatible model; local rules if the remote call ultimately fails |
| `auto` | No | Local rules only |
| `local` | Ignored | Always local rules |
| `remote` | Required | Fail fast at startup if no key is configured |

### Configure a remote model

```bash
# Windows PowerShell
Copy-Item .env.example .env

# macOS / Linux
cp .env.example .env
```

Then edit `.env`:

```dotenv
AI_MODE=auto
OPENAI_API_KEY=your-key-here
OPENAI_BASE_URL=https://api.openai.com/v1
OPENAI_MODEL=gpt-4o-mini
```

Any endpoint implementing the standard `POST /chat/completions` contract can be used, including OpenAI-compatible gateways and local inference servers with an OpenAI-compatible API.

### What the remote analyzer does

- Sends only the **headline, source, timestamp, and short feed summary**
- Marks the article payload as **untrusted data** in the system prompt to reduce prompt-injection risk
- Requests a strict JSON object: category, severity, confidence, summary, tags, rationale
- Validates the category and severity against a closed vocabulary
- Retries transient failures and malformed model JSON
- Falls back to the local engine after the retry budget is exhausted
- Disables further remote attempts for the rest of the run after a hard failure (circuit breaker)
- Never logs the API key

### What the local analyzer is — and is not

The local engine is intentionally transparent: a deterministic keyword and context scorer with explicit category baselines and severity cues. It is labelled **`local-rules-v1`** in every stored result and report. It is **not** an LLM, and the project does not pretend otherwise. Its purpose is reproducibility, offline evaluation, and graceful degradation.

**Data-sharing note:** when a remote model is enabled, article metadata leaves your machine. Use `AI_MODE=local` if that is not acceptable for your environment.

---

## CLI reference

```text
python main.py [options]
```

| Option | Default | Description |
| --- | --- | --- |
| `--demo` | off | Use bundled synthetic feeds; force local analysis; no network |
| `--no-ai` | off | Scrape, store, and report without classification |
| `--limit N` | `ANALYZE_LIMIT` (50) | Maximum unanalyzed articles to process this run |
| `--per-source N` | `PER_SOURCE_LIMIT` (30) | Maximum articles accepted from each feed |
| `--workers N` | `MAX_WORKERS` (8) | Concurrent feed download workers |
| `--db PATH` | `data/threat_monitor.db` | Override the SQLite database path |
| `--reports-dir PATH` | `reports/` | Override the report output directory |
| `--logs-dir PATH` | `logs/` | Override the log directory |
| `--log-level LEVEL` | `LOG_LEVEL` (INFO) | `DEBUG`, `INFO`, `WARNING`, `ERROR`, or `CRITICAL` |
| `--version` | — | Print the application version |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Success or partial source success; data and reports were produced |
| `1` | Pipeline failed (no source reachable, database error, report failure) |
| `2` | Configuration error (for example `AI_MODE=remote` without a key) |
| `130` | Interrupted with `Ctrl+C`; partial progress and logs are preserved |

---

## Configuration reference

All values are optional. The application reads process environment variables first, then `.env`, then built-in defaults.

| Variable | Default | Purpose |
| --- | --- | --- |
| `LOG_LEVEL` | `INFO` | Console and file logging verbosity |
| `MAX_WORKERS` | `8` | Feed fetch concurrency |
| `PER_SOURCE_LIMIT` | `30` | Hard cap per feed |
| `ANALYZE_LIMIT` | `50` | Maximum pending articles analyzed per run |
| `REPORT_ARTICLE_LIMIT` | `100` | Recent articles included in each report |
| `REQUEST_TIMEOUT` | `20` | Read timeout in seconds; connect timeout is capped at 10 |
| `USER_AGENT` | project identifier | Outbound HTTP User-Agent; customize before public deployment |
| `AI_MODE` | `auto` | `auto`, `local`, or `remote` |
| `OPENAI_API_KEY` | empty | API key for the remote analyzer |
| `OPENAI_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible base URL |
| `OPENAI_MODEL` | `gpt-4o-mini` | Model/deployment name |
| `AI_TIMEOUT` | `45` | Remote model read timeout in seconds |
| `AI_MAX_RETRIES` | `2` | Retry budget for transient remote failures |
| `DATABASE_PATH` | `data/threat_monitor.db` | SQLite file path |
| `REPORTS_DIR` | `reports/` | Report output directory |
| `LOGS_DIR` | `logs/` | Log output directory |

See [`.env.example`](.env.example) for a copy-ready template.

---

## Project structure

```text
ai-cyber-threat-news-monitor/
├── ai_analyzer.py              # Local rules + OpenAI-compatible analyzer, validation, fallback
├── config.py                   # Immutable settings, env validation, path resolution
├── database.py                 # SQLite schema, repository methods, pipeline audit rows
├── main.py                     # CLI, logging, orchestration, exit codes, console summary
├── models.py                   # Article / AnalysisResult domain models + threat vocabulary
├── reporting.py                # pandas-based Markdown / CSV / JSON report generation
├── scraper.py                  # Concurrent RSS/Atom collection, retries, URL normalization
├── requirements.txt            # Runtime dependencies
├── requirements-dev.txt        # pytest, Ruff, and runtime dependencies
├── pytest.ini                  # Test paths and strict pytest configuration
├── ruff.toml                   # Lint rules and Python 3.10 compatibility target
├── .env.example                # Documented environment template
├── .gitignore                  # Excludes secrets, runtime data, logs, caches
├── README.md
├── UPWORK_PORTFOLIO.md         # Ready-to-copy Upwork description
│
├── data/
│   └── .gitkeep                # SQLite database is generated here
├── demo_data/                  # Fully synthetic, offline demo feeds
│   ├── breach_digest.xml
│   ├── hacker_wire.xml
│   └── ransomware_watch.xml
├── docs/
│   └── sample_report.md        # Example report generated from synthetic demo data
├── logs/
│   └── .gitkeep                # Rotating logs are written here
├── reports/
│   └── .gitkeep                # Markdown/CSV/JSON reports are written here
└── tests/
    ├── __init__.py
    ├── conftest.py             # Isolated settings + Article factory fixtures
    ├── fixtures/
    │   ├── sample_rss.xml      # RSS parser and de-duplication fixture
    │   └── sample_atom.xml     # Atom parser fixture
    ├── test_analysis_factory.py
    ├── test_analysis_parsing.py
    ├── test_database.py
    ├── test_pipeline.py        # End-to-end offline CLI test
    ├── test_reporting.py
    ├── test_scraper.py
    └── test_threat_analysis.py
```

---

## Data model

### `articles`

Stores the latest normalized metadata and the latest analysis for each canonical URL.

| Column group | Columns |
| --- | --- |
| Identity | `id`, `url` (unique), `source` |
| Content | `title`, `summary`, `published_at`, `fetched_at` |
| AI triage | `threat_category`, `severity`, `confidence`, `ai_summary`, `ai_rationale`, `tags`, `ai_provider`, `analyzed_at` |
| Housekeeping | `created_at` |

Key behaviours:

- **URL is the idempotency key.** Re-scraping updates title/summary/fetch time but preserves prior analysis.
- **Only pending rows are analyzed.** This avoids repeatedly spending API budget on the same article.
- **Tags are stored as JSON** for portability while remaining queryable.
- **SQLite runs in WAL mode** with indexes on publication time, analysis state, category, and source.

### `pipeline_runs`

An audit trail for every execution: start/finish times, status, sources attempted and succeeded, fetched/new/analyzed counts, and a summarized error message. Partial failures are visible rather than silently swallowed.

### Threat vocabulary

| Category | Typical signal |
| --- | --- |
| `Vulnerability` | CVE, zero-day, RCE, patch, active exploitation |
| `Ransomware` | Encryption, extortion, ransomware families, negotiations |
| `Data Breach` | Exposed or stolen sensitive data, accidental exposure |
| `Malware` | Trojans, backdoors, stealers, rootkits, botnets |
| `Phishing` | Credential theft, social engineering, fake login pages |
| `Supply Chain` | Compromised packages, vendors, updates, build systems |
| `DDoS` | Denial of service, booter services, traffic floods |
| `Other` | No defensible category signal |

Severity is `Low`, `Medium`, `High`, or `Critical`. Confidence is a **triage-signal score from 0.0 to 1.0**, not a probability that an incident occurred, and not a measure of business impact.

---

## Report output

Each run produces three synchronized artifacts.

### Markdown brief

Includes:

- Executive summary metrics
- Category, severity, and source distributions
- A severity-sorted priority watchlist
- Analyst triage notes for Critical/High items
- Methodology and limitations
- Safe rendering of pipes, links, and untrusted titles

### CSV

- UTF-8 with BOM for reliable opening in Excel on Windows
- Stable column order
- Semicolon-joined tags

### JSON

- Structured metadata envelope plus article array
- Tags preserved as arrays
- Suitable for a future dashboard, webhook, or BI job

---

## Reliability and security decisions

| Area | Decision |
| --- | --- |
| Feed HTTP | Per-source `requests.Session`, bounded timeout, retries for 429/5xx, capped response size |
| Source failure | Captured per source; remaining sources still complete |
| URL hygiene | Reject credentials in URLs, drop fragments/tracking parameters, normalize host, port, path, and query order |
| Data integrity | Parameterized SQL, transaction rollback, schema version guard, URL uniqueness |
| AI prompt injection | Article fields are explicitly framed as untrusted data; the model is instructed not to follow embedded instructions |
| AI output validation | Closed category/severity vocabulary, confidence coerce-and-clamp, malformed JSON retried and then rejected |
| Secret handling | API key only in the Authorization header; never written to logs, reports, or exceptions |
| Failure containment | Per-article analysis exceptions do not discard the whole batch; remote failures fall back locally |
| Markdown safety | Titles, sources, summaries, and tags are escaped before entering report tables |
| Demo secrecy | `--demo` forces local analysis and never contacts a model |

### Honest limitations

- Classification uses **headline and short feed summary**, not full article text. It is triage, not incident confirmation.
- Local keyword rules are English-centric and intentionally simple.
- Severity is a heuristic; it is not CVSS, EPSS, or a confirmed in-the-wild assessment.
- Source feeds can change, block automated clients, or disappear. The scraper reports these failures rather than hiding them.
- Remote model output can be wrong even when it is valid JSON. Human review is always required.
- The current product surface is a CLI. There is no authentication layer, web dashboard, scheduler, or multi-user API.
- The bundled demo headlines are fictional and must never be presented as real intelligence.

---

## Testing

Install development dependencies and run the suite:

```bash
pip install -r requirements-dev.txt
ruff check .
pytest
```

The suite contains **29 deterministic tests**. It is designed to run **offline and without an API key**:

- RSS and Atom parsing, HTML cleaning, date normalization
- URL canonicalization, tracking removal, and batch de-duplication
- Per-source failure isolation and full offline demo ingestion
- SQLite schema, idempotent upserts, analysis preservation, statistics, and audit rows
- Local category classification and Critical severity escalation
- Analyzer selection and fail-fast configuration
- Untrusted model JSON validation and normalization
- Markdown escaping, CSV encoding, and JSON structure
- End-to-end `python main.py --demo` execution through a subprocess

No test contacts a live feed or a language model.

---

## Design decisions and trade-offs

### RSS/Atom before HTML scraping

Public feeds are more stable than page selectors, more respectful to publishers, and provide structured publication dates. The trade-off is that a source without a usable feed is not included. The `NewsSource` abstraction makes adding an alternate collector straightforward.

### Threads rather than asyncio

The workload is network-bound and small. A bounded `ThreadPoolExecutor` with `requests` keeps the pipeline synchronous, easy to test, and free of an event-loop dependency, while still fetching all sources concurrently.

### SQLite rather than a database server

The project needs to run for a reviewer in one command. SQLite provides transactions, indexes, WAL concurrency, and a portable single-file artifact with zero installation. A production multi-tenant deployment should move to PostgreSQL and make ingestion asynchronous.

### Optional remote AI with deterministic fallback

Remote LLM classification adds semantic capability, but it also adds cost, latency, data-sharing concerns, and new failure modes. Making it optional and pairing it with a clearly labelled local fallback keeps the demo reproducible and the pipeline useful without credentials.

### Preserve analysis on re-ingestion

Analysis can be expensive and should be auditable. Re-scraping therefore refreshes article metadata but not AI fields. A future explicit `reanalyze` command can handle intentional reclassification.

---

## Roadmap

- [ ] FastAPI read API and lightweight dashboard
- [ ] APScheduler / cron-friendly incremental ingestion
- [ ] Persistent source registry with per-feed health metrics
- [ ] Dedicated `analysis_history` table and explicit re-analysis command
- [ ] Webhook and email alerts for new Critical items
- [ ] Docker image and GitHub Actions CI
- [ ] Optional LLM response caching to reduce repeated token spend
- [ ] PostgreSQL option for multi-worker deployment
- [ ] Near-duplicate headline detection with embeddings
- [ ] Optional full-article extraction with publisher-aware rate limits
- [ ] Configurable taxonomy and severity policy profiles

---

## Responsible use

- Collect **public feeds** only. Respect each publisher's terms, `robots.txt`, rate limits, and attribution requirements.
- Set a transparent `USER_AGENT` with your project URL or contact information before public deployment.
- Do not use this tool to bypass authentication, paywalls, or anti-abuse controls.
- Treat every classification as an unverified lead. Validate with primary reporting, vendor advisories, and incident responders.
- If you enable a remote model, review your data-sharing, logging, and retention obligations first.
- The demo dataset is entirely fictional and does not describe real organizations or incidents.

---

<div align="center">

**Built with Python, SQLite, and a bias toward zero-config reproducibility.**

Start here:

```bash
python main.py --demo
```

</div>
