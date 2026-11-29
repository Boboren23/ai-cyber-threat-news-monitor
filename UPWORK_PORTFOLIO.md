# Upwork Portfolio Kit

## Project title

**AI-Powered Cyber Threat News Monitor — Automated Python CTI Pipeline**

## Copy-ready portfolio description

> I built an end-to-end cyber threat intelligence pipeline that turns public security RSS feeds into analyst-ready briefs. It fetches sources concurrently, cleans and de-duplicates articles, classifies threats with an optional OpenAI-compatible API and a deterministic offline fallback, stores everything in SQLite, and exports polished Markdown, CSV, and JSON reports. The project includes source-isolated retries, strict model-output validation, prompt-injection defenses, SQLite WAL persistence, pipeline auditing, and a 29-test pytest suite. It runs with one command and requires no API key, database server, or complex setup.

## Ultra-short version

> A one-command Python CTI pipeline that scrapes security news, classifies threats with optional AI, stores results in SQLite, and generates analyst-ready Markdown/CSV/JSON briefs. Includes a fully offline demo, resilient scraping, strict AI validation, and automated tests.

## Suggested skills and tags

- Python
- Web Scraping
- Data Extraction / ETL
- API Integration
- AI Integration
- Cybersecurity
- SQLite
- Pandas
- Automation
- Data Pipeline
- BeautifulSoup
- Requests

**Suggested Upwork category:** Data Extraction & API Integration / Scripting & Automation
**Best-fit client needs:** security news monitoring, RSS-to-database pipelines, AI-assisted content classification, automated report generation, Python automation MVPs.

## Portfolio proof to attach

1. A screenshot of the `python main.py --demo` terminal summary.
2. The generated `docs/sample_report.md` threat brief.
3. A screenshot of the project structure or database schema.
4. The README architecture section.

## Demo notes

- The demo command is `python main.py --demo`.
- It uses **fictional bundled data**, makes no network requests, and requires no API key.
- Live mode uses public security RSS feeds; feed availability depends on the client's network and the publishers.
- The local analysis engine is clearly labelled as rule-based; it does not claim to be an LLM.
