# Mini ReviewSentinel

Deterministic-first, AI-assisted Python code security review engine with a FastAPI web UI, CLI, and SARIF/PDF/HTML/Markdown/JSON reporting.

**Live App:** [https://mini-review-sentinel-6avw.vercel.app/](https://mini-review-sentinel-6avw.vercel.app/)  
**Repository:** [https://github.com/NithinGJ2005/Mini_Review_Sentinel](https://github.com/NithinGJ2005/Mini_Review_Sentinel)

Mini ReviewSentinel pairs reproducible static analysis (Python AST, branch-sensitive taint tracking, and tiered secret detection) with optional contextual review via Google Gemini (`gemini-3.5-flash-lite`). Both signals pass through a deterministic decision policy so an LLM can escalate concerns or add context, but can never silently suppress confirmed high-confidence static findings or crash a review during an outage.

---

## Live Hosted App vs. Local Mode

| Capability | Hosted Demo (Vercel) | Local / Self-Hosted |
|---|---|---|
| Target input | Public Git repository URLs (`https://github.com/...`) | Local files, directories, `--diff`, and Git URLs |
| Static analysis | Python AST, taint tracking, Tier-1/Tier-2 secrets | Same |
| Contextual AI | Google Gemini (`gemini-3.5-flash-lite`) when enabled | Same (requires `GOOGLE_API_KEY`) |
| Progress updates | Synchronous JSON response | Real-time SSE streaming |
| Review history | Ephemeral serverless SQLite (`/tmp`) | Persistent local SQLite WAL (`review_history.db`) |
| Exports | PDF, Print HTML, SARIF 2.1.0, Markdown, JSON | Same |

---

## Screenshots

| Scan & Dashboard | Report Breakdown & Exports |
|---|---|
| ![Scan and Dashboard](ui_1_scan_dashboard.png) | ![Report Breakdown and Exports](ui_4_dashboard_details.png) |

| Findings Explorer | History & Diff |
|---|---|
| ![Findings Explorer](ui_2_findings_explorer.png) | ![History and Diff](ui_3_history_diff.png) |

---

## Architecture

```mermaid
flowchart TD
    In["Target Input\n(Git URL / Local Path / Diff)"] --> MW["Security Middleware\nHost, Origin, CSRF, Token, Rate Limit"]
    MW --> ACQ["Repository Acquisition\nShallow git clone or GitHub archive fallback"]
    ACQ --> FD["Python File Discovery\nExclusions, symlink guard, size/count caps"]
    FD --> HASH["SHA-256 Hashing & SQLite WAL Cache"]
    HASH --> SA["Static Analysis (Deterministic)\nAST, taint tracking, Tier-1/Tier-2 secrets"]
    HASH --> LLM["Gemini Review (Optional)\ngemini-3.5-flash-lite, nonce-delimited prompt"]
    LLM --> VAL["LLM Output Validation\nSchema check, file & line-bound filtering"]
    SA --> DL["Decision Policy (Deterministic)\nAPPROVED / APPROVED_WITH_WARNINGS /\nREVIEW_REQUIRED / DEGRADED_REVIEW_REQUIRED / REJECTED"]
    VAL --> DL
    DL --> OUT["Report & Exports\nDashboard, History & Diff, SARIF, PDF, HTML, MD, JSON"]
```

### Key Modules

- `app/server.py` — FastAPI API routes, security middleware, hosted-mode restrictions, rate limiting, bounded job manager, and static SPA serving.
- `app/git_repo.py` — URL/ref validation, SSRF host/IP filtering, redirect validation, hardened `git clone --depth 1`, and GitHub archive fallback for serverless environments.
- `app/static_analysis.py` — Deterministic Python AST inspection, branch-sensitive SQL/command injection taint tracking, unsafe deserialization, `eval`/`exec`, `tempfile.mktemp`, Trojan-Source/bidi checks, Tier-1/Tier-2 secret detection, `.secrets.baseline`, and justified inline suppressions.
- `app/llm.py` — `GeminiLLM` adapter (`google-genai` primary, `google-generativeai` fallback), `DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"`, `models/` prefix normalization, transient retry with exponential backoff and jitter, 404 fast-fail diagnostics, API-key redaction, and strict JSON parsing.
- `app/reviewer.py` — `ReviewEngine`, single-pass SHA-256 caching, prompt sanitization, bounded context-retrieval loop (`MAX_ITERATIONS = 2`), LLM finding validation, and deduplication.
- `app/decision.py` — Deterministic verdict resolution and audit notes.
- `app/storage.py` — Thread-safe SQLite WAL persistence (`reviews`, `review_history`, `file_static_cache`) and review comparison.
- `app/reporting.py` / `app/reporting_pdf.py` — Escaped CSP-hardened HTML, ReportLab PDF, SARIF 2.1.0, Markdown, and JSON formatters.
- `app/config.py` — Reads `.reviewsentinel.toml` or `[tool.reviewsentinel]` from `pyproject.toml`.
- `app/cli.py` — CLI entry point (`reviewsentinel`).
- `app/web/static/` — Vanilla HTML/CSS/JS frontend with zero `innerHTML`/`outerHTML`/`document.write` usage.

---

## Decision Policy

| Decision | Trigger |
|---|---|
| `REJECTED` | One or more high-confidence Tier-1 or production Tier-2 deterministic `HIGH` findings. Cannot be overridden by the LLM. |
| `DEGRADED_REVIEW_REQUIRED` | LLM call timed out or errored and no blocking static `HIGH` findings exist. |
| `REVIEW_REQUIRED` | Completed LLM `HIGH` finding without deterministic confirmation, any `MEDIUM` finding, or incomplete analysis (syntax/encoding/skipped files). |
| `APPROVED_WITH_WARNINGS` | Only non-blocking `LOW` advisory findings remain. |
| `APPROVED` | No findings and complete analysis. |

---

## Security Controls

- **Local mode:** Per-session token (`X-Sentinel-Token` / `HttpOnly; SameSite=Strict` cookie), strict loopback `Host` and `Origin` allowlists, workspace path jail, and symlink/junction exclusion.
- **Hosted mode:** Disables `local` path scans (`403`) and stateless `async_mode` SSE jobs (`400`), blocks `file://` URLs and private/loopback/link-local/metadata IPs (SSRF protection) plus unsafe HTTP redirects, enforces per-IP sliding-window rate limiting (`429` with `Retry-After`), supports optional `SENTINEL_API_TOKEN`, `SENTINEL_ALLOWED_HOSTS`, and `SENTINEL_ALLOWED_ORIGINS`, and sets `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and conditional `Strict-Transport-Security`.
- **No code execution:** Repository files are treated strictly as passive data. Git cloning disables hooks, `fsmonitor`, LFS filters, interactive prompts, and submodules.
- **LLM safety:** Untrusted source is wrapped in randomized nonce delimiters with control/bidi characters stripped. Returned findings are filtered against submitted file paths and line counts. API keys are redacted from logs and error payloads.

---

## Installation

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

---

## Running Tests

```bash
python -m compileall -q app tests
python -m pytest -v
```

CI runs the same syntax check and test suite on every push and pull request via `.github/workflows/ci.yml`.

---

## Usage

### Web UI (Local)

```bash
python -m app.cli serve
```

On Windows, you can also run `launch_ui.bat`. The server starts at `http://127.0.0.1:8765` with a session token.

### CLI

```bash
# Review a file, directory, or current repo
python -m app.cli examples/payments.py
python -m app.cli examples/
python -m app.cli .

# Review only changed Python files vs HEAD (or a branch/ref)
python -m app.cli . --diff
python -m app.cli . --diff main

# Review a remote Git repository (optionally pinning a branch/ref)
python -m app.cli https://github.com/org/repo.git
python -m app.cli https://github.com/org/repo.git --ref main

# Export reports and enforce CI exit codes
python -m app.cli . --format sarif
python -m app.cli . --format markdown
python -m app.cli . --format json
python -m app.cli . -o report.html -o report.pdf
python -m app.cli . --fail-on rejected
python -m app.cli . --config .reviewsentinel.toml
```

---

## API Endpoints

| Method | Route | Purpose |
|---|---|---|
| `GET` | `/api/health` | Status, version, `llm_configured`, `pdf_available`, `hosted`, `auth_required`, `local_scan_enabled` |
| `POST` | `/api/review` | Run a review (`async_mode=false` returns result JSON directly; `async_mode=true` returns `202` with SSE `stream_url` in local mode) |
| `GET` | `/api/jobs/{job_id}/events` | Server-Sent Events stream for local async scans |
| `GET` | `/api/reviews` | List stored reviews (filterable by `decision`, `target`, `limit`, `offset`) |
| `GET` | `/api/reviews/{review_id}` | Fetch a single review (optional `include_snippets=true` for local workspace files) |
| `GET` | `/api/reviews/compare` | Compare two reviews (`base_id`, `head_id`) |
| `GET` | `/api/reviews/{review_id}/export` | Export review as `pdf`, `html`, `sarif`, `markdown`, or `json` |

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `GOOGLE_API_KEY` | Optional | Enables Gemini contextual review. Never exposed to the frontend or logs. |
| `GEMINI_MODEL` | Optional | Overrides the default Gemini model (`gemini-3.5-flash-lite`). Any leading `models/` prefix is normalized automatically. |
| `SENTINEL_API_TOKEN` | Optional | When set in hosted mode, requires `X-Sentinel-Token`, `Authorization: Bearer <token>`, or a matching session cookie on `/api/review*` and `/api/jobs/*`. |
| `SENTINEL_ALLOWED_HOSTS` | Optional | Comma-separated explicit `Host` allowlist in hosted mode. |
| `SENTINEL_ALLOWED_ORIGINS` | Optional | Comma-separated explicit `Origin` allowlist in hosted mode. |
| `SENTINEL_RATE_LIMIT_PER_MIN` | Optional | Per-IP sliding-window limit for hosted `POST /api/review` (default: `20`). |
| `SENTINEL_ALLOW_HOSTED_LOCAL` | Optional | Set to `1` only to opt back into local-path scanning in hosted mode. |

---

## Configuration & Inline Suppressions

Optional `.reviewsentinel.toml` (or `[tool.reviewsentinel]` in `pyproject.toml`):

```toml
exclude_dirs = ["vendor", "migrations"]
max_file_bytes = 1048576
max_total_bytes = 10485760
max_files = 1000
fail_on = "rejected"
```

Static findings can be suppressed inline with an explicit justification:

```python
path = tempfile.mktemp()  # sentinel: ignore legacy path-only test fixture
```

---

## Known Limitations

- **Python-only static analysis:** Non-Python files (JS/TS, Go, Java, Dockerfiles, YAML, lockfiles) are not currently scanned by the deterministic analyzer.
- **Ephemeral serverless state:** On Vercel, SQLite review history resides in `/tmp/review_history.db` and rate-limit buckets are per instance; both reset on cold starts.
- **No direct PR webhook integration:** Scans are triggered through the web UI, CLI, or API rather than posting automated GitHub PR comments.
- **DNS-rebinding TOCTOU:** Pre-connection DNS checks block direct private/loopback/metadata IPs and mixed DNS responses, but cannot eliminate socket-level rebinding without network-level egress controls.
- **Privacy note:** Enabling Gemini contextual review sends selected source code to Google's API. Note that Gemini Free Tier prompts may be used to improve Google's products, while Paid Tier prompts are not.
