# Asset Inventory Server

Collects inventory from Windows machines (installed software, listening ports, processes, services) and shows it
in a web dashboard.

- **Agents** (the Inventory Agent, or any other collector) send JSON to `POST /api/v1/inventory`.
- **Excel upload:** for machines without an agent, upload an `.xlsx` file on the dashboard's Upload page.
- Every delivery is kept as a **snapshot**, so history is preserved (30 days by default). The dashboard shows each
  machine's current state and any past snapshot.

| Document | For |
|---|---|
| **README.md** (this file) | Setting up, running, testing and deploying the server |
| [docs/DESIGN.md](docs/DESIGN.md) | How the system works: architecture, data model, decisions, future work |
| [docs/COLLECTOR_API.md](docs/COLLECTOR_API.md) | Agent developers: what to send, which API to call, how to handle responses |

> **No login yet.** Anyone who can reach the server can view the dashboard and upload files. Keep it on a trusted
> network and use test data until authentication is added.

**Stack:** Python 3.12 · FastAPI · SQLAlchemy 2 · Alembic · PostgreSQL · React 19 · MUI 9 · Vite · TypeScript.
No Docker needed.

## Quick start

Install once, yourself: **PostgreSQL 16+** (service running), **Python 3.10+** and **Node.js 20+**. To also run the
agent you need Visual Studio or the Build Tools with the "Desktop development with C++" workload (the agent is
compiled from `agent/`); without it the server and dashboard still run.

```bat
git clone <repo>
cd asset-inventory-server
run.bat
```

`run.bat` needs no administrator rights and installs nothing system-wide. It creates `.env` (random passwords),
the databases, the Python environment and the dashboard build, builds the agent, then starts the **server** and
the **Inventory Agent** in the background and opens http://localhost:8080. The only question it can ask is the
PostgreSQL `postgres` password, once, to create the databases. Later runs just start things; `stop.bat` stops the
server and the agent (PostgreSQL is never touched). Logs and the agent's buffer are in `.data\`.

Options: `run.bat -NoBrowser`, `run.bat -SkipAgent`. The agent collects every 5 minutes and the server imports it
every 5 minutes (`AGENT_POLL_MINUTES` in `.env`). The steps below are the manual route.

## Contents

1. [Prerequisites](#1-prerequisites)
2. [First-time setup](#2-first-time-setup)
3. [Running the app](#3-running-the-app)
4. [Loading test data](#4-loading-test-data)
5. [Running the tests](#5-running-the-tests)
6. [Configuration](#6-configuration-env)
7. [Letting other machines connect](#7-letting-other-machines-connect)
8. [Deploying to a server](#8-deploying-to-a-server)
9. [Troubleshooting](#9-troubleshooting)
10. [Project layout](#10-project-layout)
11. [Vulnerability matching with Advanced-Threat-Intelligence (optional)](#11-vulnerability-matching-with-advanced-threat-intelligence-optional)
12. [Adding machines: enrollment (optional)](#12-adding-machines-enrollment-optional)

## 1. Prerequisites

Windows 10/11 with:

| Tool | Version | Notes |
|---|---|---|
| Python | 3.12 | `python` must be on PATH |
| Node.js | 22 or newer (tested with 26) | Includes `npm` |
| PostgreSQL | 16 or newer (tested with 19) | Installer from postgresql.org. This repo assumes **port 5433**; change `DATABASE_URL` if yours differs. Remember the `postgres` password you set during install. |
| Git | any | |

pgAdmin (installed with PostgreSQL) is useful for looking at the data but not required.

## 2. First-time setup (manual; `run.bat` does this for you)

From the repo root in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\setup_db.ps1
```

The script:

1. Creates `.env` from `.env.example`, with a random password for the app's own database user (skipped if
   `.env` already exists).
2. Connects as `postgres` (**asks for that password once**) and creates the user `inventory_app` and two
   databases: `asset_inventory` (the app) and `asset_inventory_test` (used only by the tests).
3. Creates the Python virtual environment `backend\.venv`, installs the requirements, and creates the tables
   (`alembic upgrade head`).

You can run it again safely; it only creates what's missing. The frontend packages (`npm install`) are installed
automatically the first time you run the app.

## 3. Running the app

There are two modes. Both use the same code; they differ only in who serves the dashboard.

### Run mode: one process, one port (demos, servers)

```powershell
powershell -ExecutionPolicy Bypass -File scripts\run.ps1
```

| | URL |
|---|---|
| Dashboard | http://localhost:8080 |
| API | http://localhost:8080/api/v1/... |
| API docs (Swagger) | http://localhost:8080/api/docs |

What it does: builds the dashboard into static files (`npm run build` → `frontend/dist`), updates the database
tables, then starts the server with `python -m app`. FastAPI serves both the dashboard files and the API on one
port. Stop it with `Ctrl+C`.

### Dev mode: live reload while you change code

```powershell
powershell -ExecutionPolicy Bypass -File scripts\dev.ps1
```

Opens two windows:

| Window | URL | Reloads on save |
|---|---|---|
| Dashboard (Vite dev server) | http://localhost:5173 | React/TypeScript changes |
| API (uvicorn `--reload`) | http://localhost:8000/api/docs | Python changes |

Vite forwards every `/api` request from 5173 to 8000, so the browser only talks to one address.

### How the dashboard finds the API

The dashboard calls the API with relative URLs (`/api/v1/...`), so it always uses the address it was loaded from.
There is no API URL to configure and no CORS setup, in any mode or environment.

## 4. Loading test data

The dashboard starts empty. With the app running (run mode, port 8080):

**Fake agent.** It sends realistic data in the same format as a real agent:

```powershell
backend\.venv\Scripts\python.exe tools\fake_collector.py --machines 5 --runs 3
```

| Option | Default | Meaning |
|---|---|---|
| `--url` | `http://localhost:8080` | Server address (use `http://localhost:8000` in dev mode) |
| `--machines` | 3 | Number of machines. The first 3 are detailed samples, the rest are generated. |
| `--runs` | 1 | Deliveries per machine. Versions change slightly between runs. `0` = forever. |
| `--interval` | 2 | Seconds between runs |
| `--api-key` | `INGEST_API_KEY` from `.env` | Sent as `X-API-Key` |

**Excel upload.** Open the dashboard's **Upload Excel** page and drop in
[samples/sample_inventory.xlsx](samples/sample_inventory.xlsx) (3 machines). To regenerate the file:
`backend\.venv\Scripts\python.exe tools\make_sample_excel.py`. The workbook format is described in
[docs/DESIGN.md](docs/DESIGN.md#52-excel-upload).

**Real data from the Inventory Agent's own database.** The agent currently writes to its own PostgreSQL database
instead of calling this API. Until it switches, the server can read that database itself: set `AGENT_DB_URL` in
`.env` (and `ONLINE_MINUTES` above `AGENT_POLL_MINUTES`) and restart. Every `AGENT_POLL_MINUTES` (default 30) it
imports the cycles collected since the last import, without duplicates. `GET /api/health` shows the last poll and
any error. The dashboard refreshes its data every 5 minutes.

To copy data once by hand instead (for example older history):

```powershell
backend\.venv\Scripts\python.exe tools\import_from_agent_db.py --agent-db "postgresql://agent:<password>@localhost:5432/inventory" --latest-only
```

`--latest-only` imports only the newest collection per machine; `--since 2026-11-20` imports everything from that
date. Running it twice imports the same data twice.

## 5. Running the tests

```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -q                                          # all tests
.\.venv\Scripts\python.exe -m pytest tests\test_excel.py::test_missing_hostname -q  # one test
```

The tests use the `asset_inventory_test` database (the `DATABASE_URL` database name plus `_test`) and empty it
before every test. They never touch the real `asset_inventory` data.

Frontend type check and build:

```powershell
cd frontend
npm run build
```

## 6. Configuration (`.env`)

All settings live in `.env` in the repo root (created by the setup script; never commit it). Defaults are in
`.env.example`.

| Key | Default | Meaning |
|---|---|---|
| `DATABASE_URL` | `postgresql+psycopg://inventory_app:<pw>@localhost:5433/asset_inventory` | App database. The tests use the same server with `_test` appended to the database name. |
| `HOST` | `127.0.0.1` | Where the server listens. `127.0.0.1` = this computer only. `0.0.0.0` = other machines can connect. |
| `APP_PORT` | `8080` | Port for run mode (`run.ps1` / `python -m app`) |
| `INGEST_API_KEY` | empty | If set, agents must send it in the `X-API-Key` header. Empty = no key needed. |
| `RETENTION_DAYS` | `30` | How many days of snapshots to keep. `0` = keep forever. |
| `ONLINE_MINUTES` | `15` | A machine is shown as online if it sent data within this many minutes |
| `MAX_UPLOAD_MB` | `20` | Largest Excel file accepted |
| `AGENT_DB_URL` | empty | libpq URL of the agent's own database, e.g. `postgresql://agent:<pw>@localhost:5432/inventory`. Set = poll it and import new cycles. Empty = no polling. |
| `AGENT_POLL_MINUTES` | `30` | How often the agent database is polled. Keep `ONLINE_MINUTES` above it (e.g. 35). |
| `ATI_URL` | empty | Address of a running Advanced-Threat-Intelligence server, e.g. `http://127.0.0.1:8001`. Set = vulnerability matching on ([section 11](#11-vulnerability-matching-with-advanced-threat-intelligence-optional)). |
| `ATI_POLL_MINUTES` | `60` | Minutes between automatic scans. `0` = only when you press **Scan now**. |
| `NVD_API_KEY` | empty | Optional free NVD key: raises NVD's limit from 5 to 50 requests per 30 s. |
| `NVD_MAX_LOOKUPS` | `15` | CVEs whose affected versions are fetched from NVD per scan (riskiest first). Raise it with a key. |
| `NVD_RANGE_TTL_DAYS` | `7` | How long a CVE's fetched version ranges are reused. |
| `AI_RESOLVER_URL` / `AI_RESOLVER_MODEL` | empty | Optional AI name translator ([section 11](#11-vulnerability-matching-with-advanced-threat-intelligence-optional)): base URL of an OpenAI-compatible chat API (e.g. local Ollama `http://127.0.0.1:11434/v1`) and the model name. Both set = on. |
| `AI_RESOLVER_API_KEY` | empty | Bearer key for a hosted model (not needed for Ollama). |
| `AI_RESOLVER_MAX_PER_SCAN` | `40` | New application names translated per scan; answers are cached, so later scans only ask about new software. |
| `AI_RESOLVER_MAX_CANDIDATES` | `12` | Real vendor:product pairs from ATI offered to the model per application. |
| `AI_RESOLVER_TTL_DAYS` | `14` | A cached pick is asked again after this many days (ATI's CVE data grows). |
| `AI_RESOLVER_TIMEOUT_SECONDS` | `60` | Per-question timeout. A big local model needs more (e.g. 180) for its first question while it loads. |
| `ENROLL_AGENT_CONNECTION_STRING` | empty | Enrollment ([section 12](#12-adding-machines-enrollment-optional)): libpq connection string written into each agent package's `config.ini`. It contains the agent database password. Empty = packages cannot be built. |
| `ENROLL_AGENT_MODE` | `postgres` | `http` = Windows packages upload over HTTP (`ServerUrl`/`ApiKey`, no database password); the connection string is then not needed. |
| `ENROLL_AGENT_DIR` | `<repo>\out` | Folder with the built agent (`InventoryAgent.exe` and its DLLs). |
| `ENROLL_SERVER_URL` | empty | Server address written into Linux/macOS packages (empty = the address the machine used). Those packages also carry `INGEST_API_KEY`. |
| `ENROLL_INTERVAL_MINUTES` / `ENROLL_MAX_PENDING` / `ENROLL_AI_TIMEOUT_SECONDS` | `5` / `200` / `45` | Collection interval written into packages; requests allowed to wait for a decision; how long a new machine waits for the AI's second opinion. |
| `PG_BIN` | newest folder under `C:\Program Files\PostgreSQL` | Optional. Folder with `psql.exe`, used only by `setup_db.ps1`. |

Restart the server after changing `.env`.

Generate a key for `INGEST_API_KEY`:

```powershell
backend\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(24))"
```

## 7. Letting other machines connect

By default (`HOST=127.0.0.1`) only your own computer can reach the server. An agent installed on the same machine
sends to `http://localhost:8080`, and nothing is exposed to the network.

| | Local (default) | Network demo | Hosted server |
|---|---|---|---|
| `HOST` | `127.0.0.1` | `0.0.0.0` | `127.0.0.1` (nginx in front) |
| `INGEST_API_KEY` | empty | set one | set one |
| Agents send to | `http://localhost:8080` | `http://<this-pc-ip>:8080` | `https://<your-domain>` |
| Also needed | nothing | a firewall rule (below) | see [section 8](#8-deploying-to-a-server) |

For a network demo, allow port 8080 through Windows Firewall (admin PowerShell, needs permission on a managed laptop):

```powershell
New-NetFirewallRule -DisplayName "Asset Inventory 8080" -Direction Inbound -Protocol TCP -LocalPort 8080 -Action Allow -Profile Domain,Private
```

Find your IP with `ipconfig`. Windows blocks incoming connections on networks marked **Public**. Set the network to
Private, or use a Domain network.

`INGEST_API_KEY` protects only agent deliveries. The dashboard and Excel upload stay open until login is added: a
key built into the web page would be visible to anyone who opens it.

## 8. Deploying to a server

On a server the app runs exactly as in run mode. nginx in front adds HTTPS and forwards every request unchanged, so
URLs keep the same paths:

```
Agents + browsers ──https──> nginx (443) ──http──> app on 127.0.0.1:8080 ──> PostgreSQL
```

- **nginx** only handles HTTPS. It runs as an operating-system service and reads
  [deploy/nginx.conf](deploy/nginx.conf) after you copy it to `/etc/nginx/conf.d/`.
- **The app** must be kept running by a service manager: a systemd unit on Linux, or a Windows service (for example
  with NSSM) on Windows. The service runs `python -m app` from the `backend` folder.
- **PostgreSQL** runs as its own service (Linux default port 5432; set `DATABASE_URL` accordingly).

### Option A: without Docker (recommended)

Same steps as on the laptop, using Linux equivalents:

1. Install PostgreSQL, Python 3.12, Node.js 22+ and nginx (e.g. `sudo apt install postgresql nginx python3-venv nodejs npm`).
2. As `postgres`, run [backend/scripts/setup_db.sql](backend/scripts/setup_db.sql) with a password for the app user:
   `sudo -u postgres psql -v app_password='<pw>' -f backend/scripts/setup_db.sql`
3. Create `.env` from `.env.example`: set `DATABASE_URL` (port 5432 and the password), `HOST=127.0.0.1` and an
   `INGEST_API_KEY`.
4. Build and migrate:
   ```bash
   cd frontend && npm ci && npm run build && cd ..
   cd backend && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/python -m alembic upgrade head
   ```
5. Create a systemd service that runs `/path/to/backend/.venv/bin/python -m app` with `WorkingDirectory=/path/to/backend`
   and `Restart=always`, then `sudo systemctl enable --now asset-inventory`.
6. Copy `deploy/nginx.conf` to `/etc/nginx/conf.d/asset-inventory.conf`, set `server_name` and the certificate paths,
   then `sudo nginx -t && sudo systemctl reload nginx`.

To update: `git pull`, repeat step 4, then `sudo systemctl restart asset-inventory`.

### Option B: Docker (untested)

[deploy/Dockerfile](deploy/Dockerfile) and [deploy/docker-compose.yml](deploy/docker-compose.yml) are for a Linux
server where Docker is allowed. They have **not been tested**; Docker isn't used on the development laptop.

```bash
export POSTGRES_PASSWORD='<strong password>' INGEST_API_KEY='<key>'
docker compose -f deploy/docker-compose.yml up -d --build
```

This starts PostgreSQL and the app (it runs migrations on start). The app is published on `127.0.0.1:8080` only, so
nginx on the host (step 6 above) is still needed. Data lives in the `pgdata` Docker volume. Back it up with
`docker compose -f deploy/docker-compose.yml exec db pg_dump -U inventory_app asset_inventory > backup.sql`.

## 9. Troubleshooting

| Problem | Fix |
|---|---|
| `npm is not recognized` | The scripts reload PATH themselves. In a manual shell, open a new terminal, or restart VS Code after installing Node.js. |
| `setup_db.ps1`: `password authentication failed for user "postgres"` | Use the password you chose in the PostgreSQL installer. |
| `setup_db.ps1`: `psql.exe not found` | Add `PG_BIN=<folder containing psql.exe>` to `.env`. |
| Server won't start: port already in use | Another copy is running. Stop it, or change `APP_PORT`. Check with `Get-NetTCPConnection -LocalPort 8080`. |
| Dashboard loads but shows no machines | No data yet; see [section 4](#4-loading-test-data). |
| Other machines can't connect | `HOST=0.0.0.0` in `.env`, firewall rule added, network not set to Public; see [section 7](#7-letting-other-machines-connect). |
| Agent gets `401` | Its key doesn't match `INGEST_API_KEY`. |
| Vulnerabilities: almost everything is "Needs review" | Those CVEs wait for NVD to confirm their version ranges (the page says how many). Set `NVD_API_KEY` (free) and raise `NVD_MAX_LOOKUPS`, then scan again. |
| Vulnerabilities: "A scan is already running" (409) | A scan runs at server start and every `ATI_POLL_MINUTES`; wait for it, progress is on the page. |
| Scan fails: "Is ATI running?" | Start ATI on the port in `ATI_URL`; earlier findings are kept. |
| No AI-matched findings / "Fix these first" says "Ordered by risk" | The AI settings are empty, Ollama is not running (`http://127.0.0.1:11434/api/tags`), or the first answer timed out while the model loaded (raise `AI_RESOLVER_TIMEOUT_SECONDS`). The product works without AI. |
| Add machine: "Packages cannot be built yet" | Set `ENROLL_AGENT_CONNECTION_STRING` in `.env` and build the agent (`agent\build.bat`, or `run.bat`) so `out\InventoryAgent.exe` exists; the page lists what is missing. |
| Add machine: the new machine cannot reach the server | The server listens on this computer only. Set `HOST=0.0.0.0`, open the firewall ([section 7](#7-letting-other-machines-connect)) and run the script with `-ServerUrl http://<this PC>:8080`. |
| Add machine: "Approve again" on download | The agent or its settings changed after approval. Press **Re-approve**. |
| Dashboard shows an old version | In run mode the UI is rebuilt on every start of `run.ps1`; reload the page with `Ctrl+F5`. |

## 10. Project layout

```
backend/
  app/
    main.py              FastAPI app; serves the API and the built dashboard
    __main__.py          `python -m app`: starts uvicorn with HOST/APP_PORT from .env
    config.py            settings from .env
    db.py, models.py     database connection and tables
    schemas.py           incoming JSON format (validation)
    deps.py              API key check; ownership hooks for future login
    routers/             ingest.py (agents), upload.py (Excel), read.py (dashboard), threat.py (vulnerabilities),
                         enroll.py (add machine)
    services/            ingest.py (store a delivery), excel_parser.py, queries.py, retention.py,
                         agent_poller.py, threat_intel.py (match software against ATI + NVD),
                         product_resolver.py (optional AI name translator), triage.py (fix these first),
                         enroll.py (diagnose a machine, build its agent package),
                         enroll_assets/ (bootstrap.ps1 for the new machine, install.ps1 inside the package)
  alembic/               database migrations
  scripts/setup_db.sql   creates the database user and databases
  tests/                 pytest tests
  requirements.txt
frontend/
  src/                   React dashboard: api.ts (API calls), pages/, components/
  vite.config.ts         dev server on 5173, forwards /api to 8000
agent/                   Inventory Agent (C++): core/, platform/win/, tests/, build.bat, schema.sql, config.ini (see agent/README.md)
run.bat, stop.bat        start / stop the server and the agent (scripts/launch.ps1)
scripts/                 launch.ps1, setup_db.ps1, run.ps1, dev.ps1, load_ati_cves.py (fill ATI's CVE database)
tools/                   fake_collector.py, import_from_agent_db.py, make_sample_excel.py
samples/                 sample_inventory.xlsx
deploy/                  nginx.conf, Dockerfile, docker-compose.yml (for a future server)
docs/                    DESIGN.md, COLLECTOR_API.md
```

## 11. Vulnerability matching with Advanced-Threat-Intelligence (optional)

The **Vulnerabilities** page shows which installed software is affected by known CVEs, per machine, ordered by risk
(CVSS, CISA "known exploited", public exploit code, EPSS), with the listening ports of the affected application.
It uses **Advanced-Threat-Intelligence (ATI)**, a separate app that collects CVEs. This server asks ATI which CVEs
mention each installed product, then reads the exact affected versions from NVD and compares them with the installed
version. Off by default; the rest of the dashboard works without it. How it decides is in
[docs/DESIGN.md](docs/DESIGN.md#54-threat-intelligence-advanced-threat-intelligence).

**1. Run ATI** (its own folder and virtual environment; its repo is separate from this one):

```powershell
git clone https://github.com/chiranjib2001/Advanced-Threat-Intelligence.git
cd Advanced-Threat-Intelligence
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python main.py --gui --port 8001       # port 8000 is used by this repo's dev mode
```

ATI starts with an empty database, so load CVEs before matching. The quickest way is the loader in this repo, which
runs ATI's own collectors (the CISA known-exploited catalog, the last 90 days of NVD, EPSS scores) with no AI and no
scraping; run it with ATI's Python:

```powershell
cd <this repo>
<ATI folder>\.venv\Scripts\python.exe scripts\load_ati_cves.py --ati-dir <ATI folder>            # can take 10 minutes or more (we got ~36,000 CVEs)
<ATI folder>\.venv\Scripts\python.exe scripts\load_ati_cves.py --ati-dir <ATI folder> --no-nvd   # catalog only, much faster
```

You can also use the scan controls in ATI's web page at http://127.0.0.1:8001 or its CLI, for example
`python main.py --cve CVE-2024-10979` (see ATI's own README). AI keys in ATI are optional; without them ATI skips its AI
summaries and still stores CVEs, scores and exploit flags. Many recent CVEs have vendor "Unknown" in ATI (NVD has not
analysed them yet); those cannot be matched.

**2. Point this server at it** (add to `.env`, then restart with `stop.bat` and `run.bat`):

```
ATI_URL=http://127.0.0.1:8001
```

Optional: `NVD_API_KEY` (free, from nvd.nist.gov) so scans can check many more CVEs.

**3. Scan.** Open **Vulnerabilities** and press **Scan now** (it also runs every `ATI_POLL_MINUTES`). The first scans
check at most `NVD_MAX_LOOKUPS` CVEs each, riskiest first; the page says how many are still waiting, and those
findings show as **Needs review** until a later scan settles them. API:

```powershell
curl.exe -X POST http://localhost:8080/api/v1/vulnerabilities/scan
curl.exe http://localhost:8080/api/v1/vulnerabilities/status
curl.exe "http://localhost:8080/api/v1/vulnerabilities?status=vulnerable&kev_only=true"
```

Reading the results: **Vulnerable** = the installed version is inside an affected range NVD lists for that product.
**Needs review** = the product matches but the version can't be decided yet. **Ruled out** = the version is outside
every range (hidden by default). Products are matched by name, so click a row to check the matched product.

**Fix these first.** The Vulnerabilities page groups the findings by program version (one Chrome upgrade is one row,
not hundreds) and orders the groups by urgency. With the AI settings below on, the local model does the ordering and
picks which reasons to show (the wording is built from the real numbers, so it cannot say anything untrue); without it,
a risk formula does. The model only reorders: statuses and numbers come from the scan, and programs with confirmed
vulnerable findings always stay on top. Try it: `curl.exe http://localhost:8080/api/v1/vulnerabilities/triage`.

A product that NVD lists as affected in **all versions** (no version limit) is `review`, not `vulnerable`: it is
often an older product with the same name (legacy Edge vs Chromium Edge), so it cannot confirm your version is affected.

**Optional: the local AI model (Ollama).** Both AI features (below) use one model. Ollama is free and runs on this PC,
so nothing leaves it; the model used here is Qwen2.5 7B (about 4.7 GB, Apache-2.0; check a model's licence before work
use). A GPU helps but is not required, because each question is short and answers are cached.

```powershell
winget install --id Ollama.Ollama -e
ollama pull qwen2.5:7b
```

Then add to `.env` and restart the server (the first answer takes about 80 seconds while the model loads, hence the long timeout):

```
AI_RESOLVER_URL=http://127.0.0.1:11434/v1
AI_RESOLVER_MODEL=qwen2.5:7b
AI_RESOLVER_TIMEOUT_SECONDS=180
```

How much AI there is, and what it never does, is in [docs/DESIGN.md section 5.5](docs/DESIGN.md#55-ai-in-this-product):
it never decides whether software is vulnerable. Leave the settings empty and the product works without AI.

**Optional: AI name translator.** Some applications are installed under a name that differs from the database's (e.g.
`Java(TM) SE Development Kit 17` is Oracle / JDK), so name matching misses their CVEs. Set `AI_RESOLVER_URL` and
`AI_RESOLVER_MODEL` (a local Ollama keeps everything on this PC). For each application name the server builds a short
list of **real** vendor / product pairs from ATI's data and the model only **picks one or none**; it never invents a
name. Picks are cached in `threat_product_aliases` (re-asked after `AI_RESOLVER_TTL_DAYS`). A pick is used only for
CVEs of that vendor / product, the version-range check still decides, and a finding found only through a pick is never
`vulnerable` but `review` (marked **AI-matched**). Only the application name, publisher and the candidate names are
sent. If the model is down, scans continue with name matching. Tests: `tests\test_product_resolver.py`.

Tests for this feature use a fake ATI and a fake NVD (no network): `cd backend; .\.venv\Scripts\python.exe -m pytest tests\test_threat_intel.py -q`.

## 12. Adding machines: enrollment (optional)

The **Add machine** page gets the agent onto a new Windows PC without guessing which build it needs. The new PC reports
its operating system and CPU, the server picks the matching agent package, **you approve it**, and the PC downloads a
ZIP and checks its SHA-256. The server never installs anything on a machine. How it decides, and what the AI does and
does not do, is in [docs/DESIGN.md section 5.6](docs/DESIGN.md#56-adding-machines-enrollment).

**One-time setup** (the server side):

1. Build the agent, so `out\InventoryAgent.exe` exists: `run.bat` does it, or `cd agent; cmd /c .\build.bat` (it must be an x64 build; the server checks).
2. In `.env` set the connection string that will be written into each package's `config.ini`, the PostgreSQL the agents write to (the same one `AGENT_DB_URL` polls), as a libpq string:
   `ENROLL_AGENT_CONNECTION_STRING=host=<this PC's address> port=5432 dbname=inventory user=agent password=<pw> client_encoding=UTF8`.
   **It contains a password and is copied into every approved package**, and the new PC must be able to reach that host and port. Use the limited `agent` database user, not an admin.
3. Restart the server and open **Add machine**. If something is missing the page says what.
4. For machines other than this one, the server must be reachable ([section 7](#7-letting-other-machines-connect)): `HOST=0.0.0.0`, a firewall rule. There is no login, so keep this to a trusted network.

**Per machine:**

1. On the new PC (PowerShell), run the two lines shown on the page. They download `bootstrap.ps1` from the server and run it. It prints the diagnosis (OS, architecture, chosen package, warnings) and waits.
2. On the **Add machine** page, check the diagnosis and press **Approve**. The page shows the package's SHA-256.
3. The script downloads the ZIP, compares its SHA-256 with the approved one, and unpacks it. It then prints the install command; or add `-Install` to run it straight away.
4. `install.ps1` (administrator PowerShell) checks every file against `SHA256SUMS.txt`, then installs the `InventoryAgent` service. If an agent is already installed, its `config.ini` is kept and the script says so.
5. After the agent's first collection (5 minutes) and the server's next import (`AGENT_POLL_MINUTES`), the machine appears under **Machines**.

Script options: `-ServerUrl http://<server>:8080`, `-ApiKey <INGEST_API_KEY>` (only if the server has one), `-WaitMinutes 30`, `-OutDir <folder>`, `-Install`.

Supported today: Windows 10/11 and Server on x64, and Windows 11 on ARM64 (runs the x64 agent through emulation; untested on real ARM). Anything else (Linux, macOS, 32-bit Windows, Windows 10 on ARM) is recorded as **No package fits** with the reason. Tests: `cd backend; .\.venv\Scripts\python.exe -m pytest tests\test_enroll.py -q` (fake model, no network).

**Asset-first mapping probe (prototype).** Maps installed software to CVEs starting from each application (NVD CPE dictionary, then CVEs for that product and version) instead of from ATI's CVE list. Read-only; see DESIGN.md 5.7.

```powershell
backend\.venv\Scripts\python.exe tools\asset_first_probe.py --app "7-Zip 22.01 (x64)|22.01|Igor Pavlov"
backend\.venv\Scripts\python.exe tools\asset_first_probe.py --from-db 10 --json probe.json   # 10 most common installed applications
```

The application names go to NVD (and, with a model configured, name + publisher + NVD's candidate names go to `AI_RESOLVER_URL`); host names never do. Without `NVD_API_KEY` expect 10-30 s per application. Tests: `pytest tests\test_asset_first.py -q`.
