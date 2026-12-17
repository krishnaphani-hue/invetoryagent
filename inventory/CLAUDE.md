# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A PoC server that stores Windows machine inventory (installed software, listening ports, processes, services) and
shows it in a React dashboard. Data arrives from the C++ Inventory Agent in `agent/` (it writes to its
own PostgreSQL database that the server polls, or can POST JSON to `/api/v1/inventory`) or from Excel uploads (`POST /api/v1/uploads`). No login yet.
Optionally (`ATI_URL`), installed software is matched against CVEs from the separate Advanced-Threat-Intelligence (ATI)
app and shown on a Vulnerabilities page (`services/threat_intel.py`, `routers/threat.py`).
**No Docker on the dev laptop:** PostgreSQL runs natively on Windows on **port 5433**.

## Documentation (keep these three in sync with the code)

| File | Audience | Update when |
|---|---|---|
| `README.md` | Anyone running the server | Setup, scripts, `.env` keys, tools or deployment steps change |
| `docs/DESIGN.md` | Manager and developers | Architecture, tables, current-state rules, API list, Excel format or security change |
| `docs/COLLECTOR_API.md` | Agent developers (Krishna) | Anything in `POST /api/v1/inventory`: fields, validation, responses, auth header |

Don't add other docs files; extend these. `.env.example` documents every setting inline.

## Commands (PowerShell, repo root)

```powershell
run.bat                                                         # start server + agent (first run: .env, DBs, venv, UI build, agent build); stop.bat stops them
powershell -ExecutionPolicy Bypass -File scripts\setup_db.ps1   # one-time: .env, role, DBs, venv, migrations
powershell -ExecutionPolicy Bypass -File scripts\run.ps1        # build UI, migrate, `python -m app`: UI+API on HOST:APP_PORT (8080)
powershell -ExecutionPolicy Bypass -File scripts\dev.ps1        # two windows: uvicorn --reload :8000 + Vite :5173
cd backend; .\.venv\Scripts\python.exe -m pytest -q             # all tests (asset_inventory_test DB)
cd backend; .\.venv\Scripts\python.exe -m pytest tests\test_excel.py::test_missing_hostname -q   # one test
cd backend; .\.venv\Scripts\python.exe -m alembic revision -m "..."   # new migration (hand-written)
cd frontend; npm run build                                      # tsc type-check + vite build
backend\.venv\Scripts\python.exe tools\fake_collector.py --machines 5 --runs 3   # default URL :8080
cd agent; cmd /c .uild.bat                                   # build the agent into agent\out (auto-detects PostgreSQL)
cd agent\tests; cmd /c build_tests.bat                         # portable-core C++ tests (fake platform, no libpq)
cd backend; .\.venv\Scripts\python.exe -m pytest tests\test_threat_intel.py -q   # threat-intel tests (fake ATI + NVD, no network)
cd backend; .\.venv\Scripts\python.exe -m pytest tests\test_product_resolver.py tests\test_triage.py -q   # AI features (fake model)
cd backend; .\.venv\Scripts\python.exe -m pytest tests\test_enroll.py -q   # enrollment (fake model, temp agent folder)
<ATI folder>\.venv\Scripts\python.exe scripts\load_ati_cves.py --ati-dir <ATI folder>   # fill ATI's empty CVE database (KEV + 90 days NVD + EPSS)
```

`run.ps1` and `dev.ps1` reload PATH from the machine/user environment (VS Code terminals can have a stale PATH
without `npm`). Do the same in an ad-hoc shell if `node`/`npm` aren't found. The user may have their own server
running on 8080; check before starting another one, and don't stop processes you didn't start.

## Architecture

- **Append-only snapshots.** Each delivery creates one `snapshots` row per machine (server-generated UUID), and
  rows in `installed_software` / `listening_ports` / `processes` / `services` point to it. Nothing is updated in
  place except `machines` (upsert, `last_seen`). Don't add code that deletes or overwrites section rows. History
  is removed only by `services/retention.py` (`RETENTION_DAYS`).
- **Current state** = per machine and per section, the latest snapshot **by `collected_at`** whose count column
  (`software_count`, `port_count`, ...) is not NULL. NULL means "section not included in this delivery". Keep it
  that way: the agent replays buffered data late with original timestamps, and partial deliveries must not
  blank other sections. Implemented in `services/queries.py::current_snapshot_ids` and mirrored by the
  `current_*` SQL views in the initial migration.
- **One ingest path.** `services/ingest.py::store_delivery` is used by both the collector route and the Excel
  route. Excel is converted to the same `schemas.InventoryIn` payloads by `services/excel_parser.py` (grouped by
  hostname, all-or-nothing, errors carry sheet + row).
- **Flexible schema.** Payload models allow unknown fields (`extra="allow"`); they are stored in each row's
  `extra` JSONB. Required: machine `id` or `hostname`, `name` (software/process/service), `port`. When adding a
  real column: `models.py`, `schemas.py`, a new Alembic migration (and the `current_*` view if needed), the Excel
  parser's text columns, `frontend/src/api.ts`, and the field tables in DESIGN.md and COLLECTOR_API.md.
- **Machine id** = the agent's Windows `MachineGuid`; without one, a UUIDv5 of the lowercased hostname.
- **Ownership hooks for future auth.** Every route takes `deps.get_current_owner()` (returns None) and filters
  through `deps.scope_machines()`. New read queries must go through `scope_machines` too.
- **Ingest key.** If `INGEST_API_KEY` is set, `POST /api/v1/inventory` requires header `X-API-Key`
  (`deps.require_ingest_key`, router-level dependency). Uploads and reads stay open until login exists (a key in
  the browser bundle would be public).
- **Same setup everywhere.** `python -m app` (`app/__main__.py`) starts uvicorn from `.env` (`HOST`, default
  `127.0.0.1` = local only; `APP_PORT`). The dashboard uses relative `/api/v1` URLs, so there is no
  per-environment frontend config and no CORS. In dev, Vite proxies `/api` to :8000; in run mode `app/main.py`
  serves `frontend/dist` with an SPA fallback. On a hosted server nginx (`deploy/nginx.conf`) only adds HTTPS.
  `docs/COLLECTOR_API.md` specifies `ServerUrl` / `ApiKey` in the agent's `config.ini`; **the agent
  (`agent/core` + `agent/platform/win`) implements HTTP upload (WinHTTP) when `ServerUrl` is set**, else it falls back to PostgreSQL mode, which reads `ConnectionString`, `IntervalMinutes`,
  `CollectInstalledSoftware`, `BufferDirectory` and writes to PostgreSQL, which the server polls.
- **Threat intelligence is optional and separate.** ATI is another repo/app (own DB, own port, use 8001): talk to it
  only over HTTP via `AtiClient`; never copy its code in (it has no license file). ATI supplies candidate CVEs and risk
  data (`GET /api/cves?search=`). **Affected version ranges must come from NVD (`NvdClient`), never from ATI's
  `vuln-version` endpoint**: it returns only the first bound, which flagged PostgreSQL 16.2 as safe. `threat_matches` is
  keyed by application (name + version) and joined to each machine's current software at read time, so it holds no
  machine ids and is fully rebuilt by every scan (`run_scan` replaces all rows except those of applications whose ATI
  search failed). Unknown or undecidable is `review`, never `ruled_out`. A scan must never overwrite findings when ATI is
  down. Tests use `httpx.MockTransport` for both ATI and NVD; `conftest._clean` also truncates the threat tables.
- **AI name translator is optional and only picks** (`services/product_resolver.py`, `AI_RESOLVER_*`). It chooses an
  application's vendor:product from a numbered list of REAL pairs built from ATI's data
  (`threat_intel._alias_candidates`); never ask a model to recall names (a 7B model invents plausible wrong ones).
  Picks are cached in `threat_product_aliases`. Never let its output decide a status by itself: a pick applies only to
  CVEs of that vendor:product, the NVD version check still decides, and findings found only through it
  (`match_source='ai'`) stay `review`. Send only name, publisher and the candidate names. A model failure must not fail
  a scan. Tests use `httpx.MockTransport` for the model too, and `conftest` switches the real model off whatever `.env` says.
- **Triage only reorders** (`services/triage.py`, `GET /vulnerabilities/triage`). Grouping and every number are SQL/code;
  the model (same `AI_RESOLVER_*` settings, run in a background thread, cached by the facts) may only return an order and
  reason CODES. `apply_ranking` is the guard: unknown ids dropped, omitted groups keep formula position, groups with
  confirmed vulnerable findings always on top, a code is shown only if it holds for the numbers and the sentence is
  written by code (`render_note`). Never show model-written free text next to counts (a 7B model got them wrong). Never
  let the model change a status or a count. Fallback is the formula.
- **Enrollment: code decides, the model cross-checks, a person approves** (`services/enroll.py`, `routers/enroll.py`,
  `enroll_assets/*.ps1`, `/enroll` page). A bootstrap script on the new machine reports OS/CPU facts; `rule_plan` looks
  the normalised result up in the fixed `VARIANTS` table (the only place that decides support). The model (same
  `AI_RESOLVER_*` settings) may only fill a field the code could not read, and the rules still check it; on a real
  Windows 11 x64 PC it read x64 as x86, so never let it choose or override. Never send the host name to the model.
  Approve builds the ZIP and stores its SHA-256; a download rebuilds it and is refused if it differs (so the build must
  stay deterministic: sorted files, fixed timestamps). The agent files go in `agent\` inside the ZIP because
  `InventoryAgent.exe --install` copies every file beside it. Linux/macOS (`bootstrap.sh`, `enroll_assets/install.sh` + `inventory_agent.py`, a Python stdlib collector that POSTs to `/api/v1/inventory`): the model may also fill a missing `pkg_manager`/`init_system` from fixed lists, never anything else; `install.sh` placeholders get fixed values only (variant, `systemd|launchd|cron`, interval), never report text; the package is a deterministic tar.gz whose hash includes the stored `server_url` and scheduler. Keep `.sh`/`.py` assets ASCII. The server never installs on a machine. The package
  carries the agent DB password (`ENROLL_AGENT_CONNECTION_STRING`) in the default `ENROLL_AGENT_MODE=postgres` (HTTP mode writes `ServerUrl`/`ApiKey` instead): treat it as a
  secret. `.ps1` assets must stay ASCII (Windows PowerShell 5.1 reads BOM-less files as ANSI). Never run `install.ps1` or
  `bootstrap.ps1 -Install` on the dev laptop: the user's own agent service is installed there.
- **AI agents (branch `ai-power`)** (`backend/app/ai`, `routers/ai.py`, DESIGN 5.9): LangGraph router + 4 specialists with READ-ONLY LangChain tools, RAG over docs + inventory. They explain, they never write or set a status; numbers come from tools; an answer with no tool call is flagged `grounded: false`. `ati_lookup` (`ai/ati.py`) reaches ATI only via `AtiClient`, caches records as RAG passages and degrades to them when ATI is down. Tests use a scripted fake chat model (`tests/test_ai_agents.py`).
- **Threat-intel crew** (`backend/app/ti`, DESIGN 5.10): own CVE store (`ti_cves`) filled by a LangGraph pipeline (KEV, NVD, EPSS, exploit hunt, model-labelled links, score) and fed to the same `run_scan` through `LocalTiClient`; ATI_URL is optional. Written from ATI's documented design, not its code. A CVE only CISA's KEV catalog describes (`kev_only`: no NVD application data) has a broad vendor/product label ('microsoft windows'), so it applies to an application only if the application's whole name is that vendor/product, by name and through an AI-picked alias alike (`threat_intel._candidates`); otherwise 'Windows Desktop Targeting Pack' got 139 unrelated findings. The model only labels links from a fixed list and a label counts only for known exploit hosts. Live runs send installed products' lead words to NVD: ask the user first. The AIPower clone uses schema `aipower` (`DATABASE_URL ...?options=-csearch_path%3Daipower`) so migration 0007 never touches the main branch's database.
- **Remediation: a person tracks, code verifies** (`services/remediation.py`, DESIGN 5.4). Items are per machine + application name + CVE and never deleted; `verify_all` runs at the end of every `run_scan` and is the only thing that may set `verified` (finding gone from the machine's current software) or reopen an item (finding still present in data NEWER than the claim: never reopen on stale data). Keep the SLA table and the allowed state moves in code, not in the UI.
- **Asset-first mapping is a prototype** (`services/asset_first.py`, `tools/asset_first_probe.py`, DESIGN 5.7; not wired into scans,
  writes nothing). Application -> NVD CPE candidates (real pairs) -> model PICKS one -> NVD `cpeName` + `isVulnerable` at the installed
  version -> code re-checks every range -> ATI enriches by CVE id -> code sets the status. `vulnerable` needs a bounded range AND an
  identity the name/publisher corroborate (`corroborated`: every meaningful name word explained); an AI pick alone is `review`. Keep pairs
  in NVD's escaped spelling (`notepad\+\+`) for queries and `plain()` them for comparing/showing the model. Don't run the probe's
  `--from-db` without the user's say-so: it sends their installed-software names to NVD. Tests: `tests\test_asset_first.py`.
- **"All versions" never makes a finding `vulnerable`.** An NVD range with no bound and no listed version is `review`
  (legacy Edge `microsoft:edge` vs Chromium Edge); a bounded range wins over an unbounded one (`judge`, `is_bounded`).
- **Sync stack.** SQLAlchemy 2 sync + psycopg 3, sync FastAPI routes (thread pool).
- **Tests** derive their DB from `DATABASE_URL` + `_test` (`tests/conftest.py`), point `app.db` at it via
  `db.configure()`, and truncate `machines CASCADE` before each test. Never point tests at the real DB.
- **Frontend.** `frontend/src/api.ts` holds all types + TanStack Query hooks (types mirror `routers/read.py`).
  Library versions are new (MUI 9, MUI X 9, React Router 8 imported from `react-router`, TS 7). Layouts use Box
  CSS grid rather than MUI Grid.
- "Exposed" port = `local_address` not loopback (`127.*`, `::1`).
- `deploy/` (Dockerfile, compose, nginx.conf) is for a future server; the Docker files are untested.
