# mcp-audit

**Open-source, zero-cost AI Agent & MCP (Model Context Protocol) Security Scanner**

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-06B6D4?style=flat-square)
![License: MIT](https://img.shields.io/badge/license-MIT-10B981?style=flat-square)
![Zero API Keys](https://img.shields.io/badge/LLM%20API%20Keys-None%20Required-0B1020?style=flat-square)
![SAST Engine](https://img.shields.io/badge/engine-AST%20%2B%20Regex%20%2B%20Unicode-10B981?style=flat-square)

`mcp-audit` is a fast, deterministic static security analyzer purpose-built for **Model Context Protocol (MCP) servers** and AI agent toolchains. It detects tool poisoning, hidden prompt injection, shell/code execution sinks, unsanitized filesystem traversal, and hardcoded credentials—without requiring any paid LLM API keys or external SaaS calls.

---

## Live Demo

Deploy in 1 click using the bundled [render.yaml](render.yaml) blueprint (`uvicorn web.app:app --host 0.0.0.0 --port $PORT`).

> **Note:** The free Render demo may take ~30–50 seconds to wake up on the first request.

---

## Key Capabilities

| Scanner | Rules | What It Detects |
| :--- | :--- | :--- |
| **Prompt Injection & Tool Poisoning** | `MCP-PI-001..004` | Zero-width & bidi Trojan Source Unicode (`U+200B`, `U+202E`, Unicode Tags), instruction-override directives in docstrings/JSON schemas, covert exfiltration prompts/URLs, and readable Base64 payloads |
| **Command & Code Execution** | `MCP-CMD-001..004` | Python AST-resolved `os.system`, `os.popen`, `subprocess.*(shell=True)`, `eval()`, `exec()`, plus JavaScript/TypeScript `child_process.exec()` and `new Function()` |
| **Path Traversal** | `MCP-PATH-001..004` | Unsanitized dynamic paths passed to `open()`, `os.path.join()`, `pathlib.Path()`, and Node `fs.readFile*` without canonicalization + root containment (`is_relative_to`, `commonpath`, `startsWith`) |
| **Secrets & Credential Exposure** | `MCP-SEC-001..006` | OpenAI, Anthropic, AWS, GitHub, GCP, Stripe, Slack, HuggingFace keys, PEM private keys, Bearer tokens, hardcoded credentials, and `.env` / `os.environ` leaks |

### Weighted Scoring (`A+` to `F`)

Every scan begins at **100** and deducts weighted penalties per finding (`CRITICAL: -25`, `HIGH: -15`, `MEDIUM: -7`, `LOW: -3`), mapping cleanly to grades:
- `98–100` → **A+**
- `90–97` → **A**
- `80–89` → **B**
- `70–79` → **C**
- `55–69` → **D**
- `0–54` → **F**

---

## Quickstart

### 1. Install Dependencies

```bash
python -m venv .venv
# Windows PowerShell: .\.venv\Scripts\Activate.ps1
# macOS / Linux:      source .venv/bin/activate

pip install -r requirements.txt
pip install -e .
```

### 2. Run the CLI Scanner

```bash
# Scan a local MCP server file or directory (Rich colorized scorecard)
mcp-audit scan samples/vulnerable_mcp.py
mcp-audit scan samples/safe_mcp.py

# Export reports as JSON, Markdown, or Executive PDF
mcp-audit scan samples/vulnerable_mcp.py --format json --output report.json
mcp-audit scan samples/vulnerable_mcp.py --format markdown --output report.md
mcp-audit scan samples/vulnerable_mcp.py --format pdf --output mcp-audit-report.pdf

# Scan any public GitHub MCP repository directly (HTTPS zipball, 20 MB cap, auto-cleaned)
mcp-audit scan https://github.com/<owner>/<repo>
```

### 3. Launch the Dark-Mode Web Dashboard

```bash
uvicorn web.app:app --reload --port 8000
```

Open `http://127.0.0.1:8000` in your browser to:
- Scan any public GitHub repository URL or paste Python/JS/TS/JSON MCP snippets directly
- Run **1-Click Demos** on `samples/vulnerable_mcp.py` and `samples/safe_mcp.py`
- Inspect severity breakdown cards, expandable findings with side-by-side **Before vs. After** remediation diffs, and export an **Executive PDF Report**

---

## Repository Architecture

```text
mcp-audit/
├── mcp_audit/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py              # CLI entry point (`mcp-audit scan ...`)
│   ├── engine.py           # Deterministic file walker & scan orchestrator
│   ├── github_fetcher.py   # Hardened HTTPS GitHub zipball downloader & zip-slip guard
│   ├── models.py           # Finding & AuditReport dataclasses
│   ├── pdf_report.py       # Executive PDF generator via fpdf2
│   ├── reporter.py         # Rich CLI scorecard, JSON, and Markdown exporters
│   ├── scoring.py          # Weighted 0–100 score & A+..F grading engine
│   └── scanners/
│       ├── base.py         # Shared snippet, Unicode, and JS comment helpers
│       ├── prompt_injection.py
│       ├── command_exec.py
│       ├── path_traversal.py
│       └── secrets.py
├── web/
│   ├── app.py              # FastAPI REST API + static dashboard host
│   └── static/index.html   # Deep navy (#0B1020) cybersecurity dashboard UI
├── samples/
│   ├── vulnerable_mcp.py   # Intentional multi-category vulnerable MCP demo
│   └── safe_mcp.py         # Hardened reference MCP server
├── tests/
│   └── test_scanners.py    # Comprehensive pytest suite
├── pyproject.toml
├── requirements.txt
└── README.md
```

---

## Running Tests

```bash
pytest -v
```

---

## Authorized-Use Disclaimer

`mcp-audit` is intended strictly for defensive static application security testing (SAST), code review, and security education on repositories you own or have explicit authorization to audit. Do not use extracted findings to exploit third-party services.
