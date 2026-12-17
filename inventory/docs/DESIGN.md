# Asset Inventory Server: Design

Status: proof of concept · Last updated: 2026-12-02

Related: [README.md](../README.md) (setup and running) · [COLLECTOR_API.md](COLLECTOR_API.md) (agent API)

## Contents

1. [Purpose and scope](#1-purpose-and-scope)
2. [Architecture](#2-architecture)
3. [Snapshots and current state](#3-snapshots-and-current-state)
4. [Data model](#4-data-model)
5. [Data inputs](#5-data-inputs)
6. [API](#6-api)
7. [Dashboard](#7-dashboard)
8. [Environments and deployment](#8-environments-and-deployment)
9. [Security](#9-security)
10. [Data volume and retention](#10-data-volume-and-retention)
11. [Design decisions](#11-design-decisions)
12. [Limitations and future work](#12-limitations-and-future-work)

## 1. Purpose and scope

The goal is to know, for every Windows machine in scope, **which software is installed (with versions) and which
network ports are open**, plus the running processes and services, and to see how that changes over time.

Data comes from two sources:

- **Agents.** The Inventory Agent (a C++ Windows service) collects data every 5 minutes and sends it to this server.
- **Excel uploads.** For machines where no agent can be installed, someone fills in a workbook and uploads it.

**In scope:** receiving and validating data, storing full history, a dashboard for current state and history,
Excel import, and (optional) matching the installed software against known vulnerabilities from the separate
Advanced-Threat-Intelligence (ATI) app (section 5.4).

**Not in scope yet:** user login and per-user visibility, comparing two snapshots, alerts (for example a new exposed
port), editing data in the dashboard.

## 2. Architecture

```mermaid
flowchart LR
    A["Inventory Agent<br/>(Windows service)"] -- "POST /api/v1/inventory<br/>JSON" --> S
    U["User with Excel file"] -- "POST /api/v1/uploads<br/>.xlsx" --> S
    B["Browser"] -- "GET / (dashboard)<br/>GET /api/v1/... (data)" --> S
    subgraph S["Asset Inventory Server (one process, one port)"]
        direction TB
        R["FastAPI routers<br/>ingest · upload · read"] --> I["Ingest service<br/>(one path for both inputs)"]
        R --> Q["Read queries"]
        ST["Static files<br/>(built React app)"]
        RT["Retention task<br/>(daily cleanup)"]
        AP["Agent DB poller<br/>(every 30 min, optional)"] --> I
        TI["Threat-intel matcher<br/>(hourly, optional)"]
        TR["Triage: fix these first<br/>(optional AI ranking)"]
    end
    ADB[("Agent's own DB<br/>inventory")] -. "read" .-> AP
    ATI["Advanced-Threat-Intelligence<br/>(separate app)"] -. "GET /api/cves" .-> TI
    NVD["NIST NVD API"] -. "affected version ranges" .-> TI
    LLM["AI model, optional<br/>(local Ollama)"] -. "picks a product" .-> TI
    LLM -. "orders groups" .-> TR
    TR --> DB
    I --> DB[("PostgreSQL")]
    Q --> DB
    RT --> DB
    TI --> DB
```

| Component | Technology | Role |
|---|---|---|
| API server | Python 3.12, FastAPI, uvicorn | Receives deliveries and uploads, answers dashboard queries, serves the dashboard files |
| Validation | Pydantic 2 | Checks incoming JSON; keeps unknown fields |
| Database access | SQLAlchemy 2 (sync) + psycopg 3 | Queries and inserts |
| Migrations | Alembic (hand-written) | Creates and changes tables |
| Database | PostgreSQL 16+ | Storage. JSONB holds flexible fields. |
| Excel parsing | openpyxl | Reads `.xlsx` uploads |
| Threat intelligence | httpx; ATI (separate Python app) and the NVD API | Optional. CVE candidates and risk data from ATI, exact affected versions from NVD (section 5.4) |
| AI (optional) | Any OpenAI-compatible chat API; tested with a local Ollama running Qwen2.5 7B | Picks a product from a list of real candidates and orders the "fix these first" groups. Never decides a status (section 5.5) |
| Dashboard | React 19, TypeScript, MUI 9, MUI X DataGrid, TanStack Query, React Router, Vite | Web UI |

**One process, one port.** In production the React app is built into static files, and FastAPI serves them next
to the API. The dashboard calls the API with relative URLs (`/api/v1/...`), so the browser always talks to a single
address. There's no separate web server, no CORS, and no API address to configure per environment. In development,
Vite serves the dashboard on port 5173 and forwards `/api` to FastAPI on port 8000, which gives the browser the
same single-address view.

### Request flow for a delivery

1. The agent POSTs one JSON object (or a list) to `/api/v1/inventory`.
2. If `INGEST_API_KEY` is set, the `X-API-Key` header is checked (401 if wrong).
3. Pydantic validates the body (422 with the field path if invalid). Unknown fields are kept.
4. For each machine in the request, in one database transaction:
   1. Upsert the `machines` row (create it, or update hostname/OS and `last_seen`).
   2. Insert a `snapshots` row with a server-generated UUID, the source, `collected_at` and one count per section.
   3. Bulk-insert the section rows (software, ports, processes, services), each pointing to the snapshot.
5. Commit and return 201 with the new snapshot ids and row counts.

Excel uploads follow the same path from step 3: the workbook is converted into the same delivery objects and
stored by the same function (`services/ingest.py::store_delivery`).

## 3. Snapshots and current state

This is the central design idea.

**Every delivery is a snapshot.** Each agent run or Excel upload creates one new `snapshots` row per machine.
Nothing is updated or deleted when new data arrives, so the database holds the full history of every machine.

**Current state = the latest snapshot, per machine and per section.** For each machine and each section
(software, ports, processes, services), the current rows are those of the newest snapshot that **included that
section**. "Newest" is decided by `collected_at`, the time the agent collected the data, not the time it arrived.

Two rules follow from this, both needed by the agent's behaviour:

| Situation | What happens | Why |
|---|---|---|
| The agent was offline, buffered data, and sends it hours later with the original timestamps | The late snapshot is stored in history at its real time and does **not** replace newer data | Ordering is by `collected_at`, not by arrival |
| A delivery contains only some sections (for example ports every 5 minutes, software once an hour) | Missing sections keep showing their previous data | Each snapshot records a count per section. `NULL` means "not included", which is different from `0` ("included, none found"). |

Snapshot ids are always generated by the server; agents never send them.

**Machine identity.** A machine's id is the Windows `MachineGuid` sent by the agent, which stays the same if the
machine is renamed. If no id is sent (for example from Excel), the id is derived from the lowercased hostname
(UUIDv5), so the same hostname always maps to the same machine. Because of this, an Excel row for a machine that
also has an agent creates a **separate** machine record unless the workbook includes the agent's `machine_id`.

## 4. Data model

PostgreSQL database `asset_inventory`, six tables, managed by Alembic (`backend/alembic/versions`).

```mermaid
erDiagram
    machines  ||--o{ snapshots          : "has"
    snapshots ||--o{ installed_software : "contains"
    snapshots ||--o{ listening_ports    : "contains"
    snapshots ||--o{ processes          : "contains"
    snapshots ||--o{ services           : "contains"

    machines {
        uuid id PK "MachineGuid, or UUIDv5 of hostname"
        text hostname
        text os
        uuid owner_id "NULL for now; future login"
        timestamptz first_seen
        timestamptz last_seen "time of the last delivery"
        jsonb extra "unknown machine fields"
    }
    snapshots {
        uuid id PK "generated by the server"
        uuid machine_id FK
        text source "agent or upload_excel"
        text filename "uploads only"
        timestamptz collected_at "from payload, else receive time"
        timestamptz received_at
        int software_count "NULL = section not included"
        int port_count
        int process_count
        int service_count
        jsonb extra
    }
    installed_software {
        bigint id PK
        uuid snapshot_id FK
        uuid machine_id FK
        text name "required"
        text version
        text publisher
        jsonb extra
    }
    listening_ports {
        bigint id PK
        uuid snapshot_id FK
        uuid machine_id FK
        text protocol "TCP, TCP6, UDP, UDP6"
        text local_address
        int port "required, 0-65535"
        int pid
        text process_name
        text path
        text version
        jsonb extra
    }
    processes {
        bigint id PK
        uuid snapshot_id FK
        uuid machine_id FK
        text name "required"
        int pid
        text path
        text version
        jsonb extra
    }
    services {
        bigint id PK
        uuid snapshot_id FK
        uuid machine_id FK
        text name "required"
        text display_name
        text status
        text start_type
        jsonb extra
    }
```

Notes:

- **Minimal required fields.** Only machine `id` or `hostname`, the software/process/service `name` and the port
  number are required. Everything else is optional, because the collector's format is still evolving.
- **`extra` JSONB on every table** stores fields the server doesn't know yet. An agent can start sending a new field
  before the server has a column for it, and nothing is lost. When a field becomes important, it gets a real column
  through a migration.
- **`machine_id` is repeated** on the section tables, so per-machine queries don't need to join through `snapshots`.
- **Cascading deletes:** deleting a snapshot deletes its rows; deleting a machine deletes everything for it.
- **Indexes:** `snapshots(machine_id, collected_at DESC)` for "latest snapshot per machine";
  `snapshots(received_at DESC)` for the history page; `snapshot_id` and `machine_id` on every section table;
  `machines(owner_id)` for future per-owner filtering.
- **Views for ad-hoc SQL** (pgAdmin, reports): `current_installed_software`, `current_listening_ports`,
  `current_processes`, `current_services` return only current rows, using the rules in section 3. Example:

  ```sql
  SELECT m.hostname, p.protocol, p.port, p.process_name
  FROM current_listening_ports p JOIN machines m ON m.id = p.machine_id
  WHERE p.local_address NOT LIKE '127.%' AND p.local_address <> '::1'
  ORDER BY m.hostname, p.port;
  ```

**Exposed port:** a listening port whose `local_address` is not a loopback address (`127.*`, `::1`). It can be
reached from the network, for example `0.0.0.0` or `::`.

**Threat-intelligence tables** (migrations `0002` and `0003`; they hold derived data and can be rebuilt by a scan):

| Table | Holds |
|---|---|
| `threat_matches` | One row per **application** (name + version) and CVE: status (`vulnerable` / `review` / `ruled_out`), the reason, the matched ATI vendor/product, the matching version range and fixed version, severity, CVSS, EPSS, CISA KEV and exploit flags, a short AI summary. Unique on (name, version, CVE). Not tied to a machine: the API joins it to each machine's *current* software, so every machine with that version gets the finding and a finding disappears the moment the version is no longer installed. `match_source` is `name` (the application name matched) or `ai` (found only through an AI pick). Also `confidence`, `fix_check` and `ati_score` (see 5.4). `remediations` (one tracked work item per machine + application + CVE: state, priority, SLA due date, assignee, note, fixed/verified times) and `remediation_events` (append-only history) hold the remediation workflow. |
| `threat_cve_ranges` | Cache of the affected products and version ranges NVD lists for a CVE (JSONB list of `{vendor, product, version, start_incl, start_excl, end_incl, end_excl}`), with the fetch time. An empty list means NVD has not attached product data yet. |
| `threat_product_aliases` | Cache of the AI name translator, one row per application **name**: the vendor / product the model picked from ATI's candidates (both NULL = "none fits", also cached), the confidence, the model name and when it was asked (re-asked after `AI_RESOLVER_TTL_DAYS`). Safe to empty: the next scan asks again. |

**Enrollment table** (migration `0004`, section 5.6): `enrollments` has one row per request from a new machine: what it
reported (`facts`, JSONB), the decision (`plan`, JSONB, with notes, warnings and the AI's opinion), the package
`variant` (NULL when none fits), `status` (`pending`, `approved`, `rejected`, `unsupported`), when it was decided, the
approved package's `package_sha256` and size, and a download count. It is not linked to `machines`: a machine only
appears there after its agent has delivered data. It has no `owner_id` yet (needed when login arrives).

## 5. Data inputs

### 5.1 Agent JSON

The full contract for agent developers is in [COLLECTOR_API.md](COLLECTOR_API.md). In short: one JSON object per
collection cycle, with `collected_at`, a `machine` object, and optional lists `installed_software`,
`listening_ports`, `processes` and `services`. Keys match the table and column names above.

### 5.2 Excel upload

`.xlsx` only, up to `MAX_UPLOAD_MB` (20 MB). One sheet per table, first row = column headers. Sheet and column
names are case-insensitive, and spaces count as underscores.

| Sheet | Columns (bold = required) |
|---|---|
| `machines` (optional) | **hostname**, os, machine_id |
| `installed_software` | **hostname**, **name**, version, publisher |
| `listening_ports` | **hostname**, protocol, local_address, **port**, pid, process_name, path, version |
| `processes` | **hostname**, **name**, pid, path, version |
| `services` | **hostname**, **name**, display_name, status, start_type |

Rules:

- Rows are grouped by `hostname` into **one snapshot per machine** per upload.
- A missing sheet means that section isn't included, so the machine keeps its previous data for it.
- Unknown sheets are ignored. Unknown columns go into `extra`.
- Text columns stay text, even when Excel stored them as numbers (version `8` stays `"8"`).
- **All or nothing:** if any row is invalid, nothing is saved, and the response lists every problem with its sheet
  name and row number.
- Sample file: [samples/sample_inventory.xlsx](../samples/sample_inventory.xlsx).

### 5.3 Polling the agent's database (bridge)

Today the agent writes each cycle into its own PostgreSQL database (`inventory`) instead of calling the API. When
`AGENT_DB_URL` is set, a background task (`services/agent_poller.py`) reads that database every
`AGENT_POLL_MINUTES` (default 30):

- Rows sharing `(machine_id, collected_at)` form one cycle and become one snapshot (source `agent`, original
  `collected_at`), stored through the same `store_delivery` as the API, oldest first, one commit per cycle.
- Only cycles collected **after the newest agent snapshot already stored for that machine** are read, so polls never
  create duplicates. Cycles the agent buffered while offline are still imported: it writes them oldest first,
  before the current cycle. A machine seen for the first time is imported back to `RETENTION_DAYS`.
- A table with no rows for a cycle (for example software when `CollectInstalledSoftware=false`) means that section
  isn't included, so its previous data stays current (section 3).
- Data now arrives once per poll, so `ONLINE_MINUTES` must be larger than `AGENT_POLL_MINUTES` (for example 35);
  the server logs a warning otherwise. `GET /api/health` reports the last poll, how many cycles it imported, and
  the last error.

This goes away once the agent POSTs to `/api/v1/inventory`; then `AGENT_DB_URL` is left empty.

### 5.4 Threat intelligence (Advanced-Threat-Intelligence)

ATI is a separate app that collects CVEs from NVD, the CISA KEV catalog, EPSS and exploit repositories into its own
database and serves them over HTTP. It does not know what is installed on our machines (its asset-matching tables
exist but nothing fills them). This server does that correlation. It is **optional**: it runs only when `ATI_URL`
is set, ATI keeps its own code, database and port (use 8001 locally), and nothing is copied between the two repos.

A scan (`services/threat_intel.py`) runs every `ATI_POLL_MINUTES` (default 60), or when someone presses **Scan now**:

1. **Applications.** Take every distinct installed application (name, version, publisher) from the machines'
   current software.
2. **Candidates (ATI).** From the application name, take the word that identifies the product (the first word that is
   not just the publisher's name; noise such as "Inc", "Runtime", "x64", "KB123456" is skipped). Ask ATI for CVEs
   containing it (`GET /api/cves?search=`). Keep a CVE only if ATI's product contains that word **and** ATI's vendor
   agrees with the publisher or the application name. This is where severity, CVSS, EPSS, CISA KEV, exploit flags and
   the AI summary come from.
3. **Affected versions (NVD).** Fetch each candidate CVE's affected products and version ranges from NVD
   (`threat_cve_ranges` cache, `NVD_RANGE_TTL_DAYS`). At most `NVD_MAX_LOOKUPS` CVEs are fetched per scan, riskiest
   first (CISA KEV, public exploit, CVSS), and requests are spaced to respect NVD's limit (5 per 30 s, 50 with
   `NVD_API_KEY`). Scans converge over time; findings not yet checked show as `review`.
4. **Decision.** Compare the installed version with every range NVD lists *for that product*, honouring both lower
   and upper bounds and exact versions.

| Status | Meaning |
|---|---|
| `vulnerable` | Installed version is inside an affected range that has a version limit, and the product name matches well (every word of the name appears in ATI's vendor/product) |
| `review` | Product matches but it cannot be decided: ranges not fetched yet, version unreadable, NVD has no product data for the CVE, the CVE's NVD product list lacks this application, only part of the name matched, NVD lists the product as affected in all versions (no version limit), or the match came only from the AI name translator |
| `ruled_out` | Installed version is outside every affected range. Kept so analysts can see why a CVE was dropped; hidden from the default views. |

The scan as a flow (the model steps run only when the AI settings are on):

```mermaid
flowchart TD
    S(["Scan starts: every ATI_POLL_MINUTES or Scan now"]) --> A["List every distinct installed program<br/>name, version, publisher"]
    A --> T{"AI name translator on?"}
    T -->|"yes"| C["Build real vendor/product candidates from ATI<br/>that resemble the program name"]
    C --> M["Model picks one number, or none<br/>cached per name for AI_RESOLVER_TTL_DAYS"]
    T -->|"no"| Q
    M --> Q["Ask ATI for CVEs by the name's lead word<br/>and by the picked product"]
    Q --> F["Keep a CVE only if the vendor agrees<br/>with the publisher or the name"]
    F --> N["Fetch exact affected version ranges from NVD<br/>riskiest first, NVD_MAX_LOOKUPS per scan, cached"]
    N --> D["Compare the installed version with each range"]
    D --> W["Replace the stored findings: one per program, version and CVE"]
    W --> U(["Vulnerabilities page, Fix these first, ATI tab"])
```

How one finding gets its status:

```mermaid
flowchart TD
    S(["CVE matched to a program"]) --> R{"NVD ranges fetched yet?"}
    R -->|"no"| REV1["review: checked on a later scan"]
    R -->|"yes"| P{"NVD lists this product for the CVE?"}
    P -->|"no"| REV2["review: product not in NVD's list"]
    P -->|"yes"| V{"Installed version readable?"}
    V -->|"no"| REV3["review: version unknown"]
    V -->|"yes"| I{"Inside an affected range?"}
    I -->|"no"| OUT["ruled_out"]
    I -->|"yes"| B{"Range has a version limit?"}
    B -->|"no, all versions"| REV4["review: cannot confirm"]
    B -->|"yes"| AI{"Found only through an AI pick?"}
    AI -->|"yes"| REV5["review: marked AI-matched"]
    AI -->|"no"| NM{"Whole name matches?"}
    NM -->|"no"| REV6["review: partial name match"]
    NM -->|"yes"| VULN["vulnerable"]
```

**AI name translator (optional, `services/product_resolver.py`).** Name matching misses products whose installed name
differs from the database's (`Java(TM) SE Development Kit 17` = Oracle / JDK). Asking a model to *recall* the right
name does not work (a 7B model answered `python_software_foundations:python` and `martin_prikryl:winscp`), so the model
only **picks from a list of real pairs**. With `AI_RESOLVER_URL` + `AI_RESOLVER_MODEL` set, a scan does this for each
application name not asked about recently (at most `AI_RESOLVER_MAX_PER_SCAN`):
1. Code builds up to `AI_RESOLVER_MAX_CANDIDATES` real vendor / product pairs from ATI's own data (ATI searched for the
   name's words; a pair qualifies when its product shares a word with the name or its vendor is the publisher; ranked
   by word overlap, then CVE count). No candidates = no model call.
2. An OpenAI-compatible chat model (a local Ollama keeps the data on the network) answers with the candidate **number**
   or `null`. A number outside the list, a name instead of a number or non-JSON counts as "none".
3. The pick is cached per application name in `threat_product_aliases` (including "none" and picks below
   `AI_RESOLVER_MIN_CONFIDENCE`) and asked again after `AI_RESOLVER_TTL_DAYS`, since ATI's CVEs keep growing.

Design rule: **the model proposes, code verifies.** (1) Only the application name, publisher and the public candidate
names are sent, never host names, versions or paths. (2) A pick counts only for CVEs whose vendor:product is that pair
(spelling-insensitive; NVD's finer product names inside ATI's combined name count too, e.g. `edge` in `Edge and Internet
Explorer`). (3) The installed version is still compared with NVD's ranges. (4) A finding found only through a pick
(`match_source = 'ai'`) is capped at `review`, with the reason saying so, and is marked "AI-matched" in the UI; name
matches stay as before. (5) A model failure is never cached and never stops a scan.

**Smart triage: what to fix first (`services/triage.py`, `GET /vulnerabilities/triage`).** One Chrome upgrade shows up
as hundreds of finding rows, so the Vulnerabilities page also shows a "Fix these first" panel. Code groups the findings
that need action by installed program version and counts machines, CVEs, confirmed vulnerable, unchecked, KEV and
exploit CVEs and the highest risk. Without the model the groups are ordered by a formula (confirmed vulnerable first,
then highest risk, machines, CVEs). With the AI settings on, the model gets those facts and returns an order plus up
to two **reason codes** (`confirmed_vulnerable`, `known_exploited`, `public_exploit`, `many_machines`, `high_risk`,
`many_cves`, `unverified`) for the top groups; it runs in the background (the first request returns the formula order
with `ai = working`, later ones the AI order) and is cached by the facts. **The model only reorders and picks codes.**
Code keeps only known group ids, puts any group the model left out back in formula position, always ranks groups with
confirmed vulnerable findings above those without, shows a reason code only if it really holds for the group's numbers
and writes the sentence itself. Free-text reasons were tried first and dropped: the 7B model wrote "has the most KEV"
about groups with one known-exploited CVE and about one with none. A failed or unreadable answer falls back to the
formula order and is retried after 10 minutes. At most 25 groups are sent to the model.

**"All versions" is not proof.** If NVD lists a product with no version limit at all (for example `microsoft:edge` for
CVE-2017-0037, which is the old EdgeHTML Edge, not Chromium Edge 158), the installed version cannot be confirmed as
affected, so the finding is `review`, never `vulnerable`. A range with a real bound or a listed version wins over an
unbounded one.

**Guards against false matches** (`effective_version`, `product_coverage`, `_decide` in `threat_intel.py`):

- *Installer versions.* Windows often records the installer's version, not the product's (`.NET Runtime - 8.0.34 (x64)` is
  stored as `64.136.61665`). If the application's name carries its own dotted version and the recorded version does not
  agree with it in the first two numbers, the name's version is compared against NVD's ranges. The stored version is not
  changed, and the finding's reason says the version was taken from the name.
- *Look-alike products.* A CVE's product must have at least half of its meaningful words in the application's name or
  publisher, and every number in it (`Microsoft_365`) must appear too. `Asp.net_core`, `Visual Basic for Applications`
  and `Graphics Device Interface` no longer match a `.NET` or `Visual Studio` package just because they share one word.
- *Partial name and NVD names other products.* If only part of the name matched and NVD lists products for the CVE that
  do not include this application, the finding is `ruled_out` (evidence of a look-alike). When NVD has no product data
  yet, or the match is a full-name or AI match, it stays `review`.

**Why NVD for versions instead of ATI.** ATI reports one vulnerable range per CVE, taken from the first NVD entry
that has an upper bound. Products with several release branches get wrong answers. Tested against real data:
CVE-2024-10979 lists `>= 12.0, < 12.21`, `>= 13.0, < 13.17`, ... `>= 16.0, < 16.5`; ATI reports only `< 12.21`, which
made PostgreSQL 16.2 look safe. Reading NVD directly flags it correctly (fixed in 16.5) and rules out 16.16.
A false "safe" is the worst failure for this feature, so ranges are never taken from ATI.

**Risk score (0 to 100)**, used to order findings: `CVSS × 5 + 30 (CISA KEV) + 15 (public exploit) + EPSS × 15`,
capped at 100.

**Ports.** Each finding lists the machine's current listening ports whose program path or name contains the
application's product word (for example port 8080 served by a file under `...\Acrobat DC\...`), and whether any is
exposed.

**Confidence, fixed-version check and priority.** Every finding carries code-set labels (never model-set):
`confidence` (`high` = bounded NVD range and fully explained name, or clearly outside every range; `medium` = version fits
but the product identity is only partly confirmed: partial name, AI-suggested product, distro package; `low` = the version
could not be checked: NVD data not fetched yet, no version limit, unreadable version) and `fix_check` (`below_fixed`,
`at_or_above_fixed`, `no_fixed_version`, `unknown`: installed version against the fixed version NVD names). A `vulnerable`
result whose installed version is not below its fixed version is downgraded to `review`. Debian/Ubuntu-style versions
(epoch, `-0ubuntu`, `+deb12u`, `~24.04`) can never be `vulnerable` (distros backport fixes): they stay `review`.
`risk` (shown as "priority", 0-100) = ATI's CVE score (`ati_score`, below) scaled by the machine's `criticality`
(critical x1.2, high x1.1, medium/not set x1.0, low x0.8, capped at 100); with an older ATI that sends no score the earlier
formula is the base. A machine's `criticality`, `environment` and `asset_owner` are set by a person
(`PATCH /machines/{id}/profile`, or the machine page) and shown on every finding.

**ATI score.** ATI publishes `ati_score` (0-100) on `/api/cves` from fixed rules in its `backend/risk_score.py`: CVSS v3 up to
20 points, EPSS up to 50 (log scale, 0.0001 = 0, 1.0 = 50), exploit availability up to 20 (public PoC 8, Nuclei 6,
Metasploit 10), in-the-wild/OSINT up to 10; a CISA KEV listing raises the result to at least 85. Validation
(`Experimental Evaluation .../validate_ati_score.py`) ranks CVEs by the score WITHOUT the KEV flag and measures how well that
ranking finds KEV CVEs. Rows missing CVSS or EPSS must be excluded (`--complete-only`): KEV rows are often ingested from the
CISA catalog without NVD data, which otherwise inverts the result. Results on 2026-12-04: live database (34,388 CVEs with both
scores, 76 KEV) AUC 0.93 for the ATI score vs 0.95 for EPSS alone and 0.79 for CVSS alone; evaluation dataset (142 complete
CVEs, 8 KEV) AUC 0.98. Read these as small-sample figures: the ATI score does not beat EPSS alone on the live data, and the
live database has no exploit-flag data (the loader does not run the exploit finder).

**Remediation workflow** (`services/remediation.py`, `routers/remediation.py`, Remediation page). A person starts tracking a
finding ("Track fix" in its dialog, or `POST /remediations`); that creates one item per machine + application + CVE
(not per version, so an upgrade verifies the same item). The SLA comes from the finding's priority: CISA KEV 7 days,
priority >= 85 7, >= 70 14, >= 50 30, >= 30 60, otherwise 90; `overdue` is computed on read for items still being fixed.
States: `open`, `in_progress`, `fixed` (a person's claim), `verified`, `accepted_risk`, `false_positive`. A person may not
set `verified`: after every scan, code checks the machine's CURRENT software. An item whose finding is gone becomes
`verified`; a `fixed` item whose finding is still present in data collected AFTER the claim goes back to `open`; a
`verified` item whose finding reappears in newer data reopens (a rescan on the same old data changes nothing). Items are never
deleted, and every change is written to `remediation_events` (actor `user` or `rescan`). `GET /remediations/export.csv`
produces ticket rows (Summary, Description with reason and fixed version, Priority, Assignee, Due date, Labels, Status,
Machine, Software, CVE) for Jira / ServiceNow / Excel import; cells that start with `=`, `+`, `-` or `@` are prefixed with a
quote. There is no login yet, so the actor is not recorded per person. Not built: direct ticket creation in Jira or
ServiceNow, notifications, escalation of overdue items.

**Nuclei verification (design only, nothing runs).** A later step may confirm exposure by running a CVE's Nuclei template
against an asset you own. It would be opt-in per machine, limited to addresses on an allow-list the owner sets, run by a
person from the findings dialog (never by a scan), store only the result (`confirmed` / `not_confirmed` / `error`, time,
template id) on the finding, and raise `confidence` to `high` only when confirmed. It is not implemented because it sends
probe traffic to machines and needs an explicit decision on which targets are in scope.

**Failure behaviour.** If ATI is unreachable the scan fails, the error is shown on the page and in `/api/health`, and
the previous findings are kept. If ATI's search fails for one word, the findings of the applications that use that word
are kept. If NVD refuses a request (403/429) the scan stops fetching and finishes with what it has. A failed NVD fetch is
not cached. Concurrent scans are refused (409).

### 5.5 AI in this product

AI is **optional** and **never decides** whether software is vulnerable. It is used in two places, both by one local
model (tested: Qwen2.5 7B through Ollama, an Apache-2.0 open model; any OpenAI-compatible chat API works), configured by
the `AI_RESOLVER_*` settings. With the settings empty the product behaves exactly as without AI.

| Stage of the pipeline | Done by | AI role |
|---|---|---|
| 1. Collect inventory | Agent (code) | none |
| 2. Identify the product | Code + model | The model **picks one of ATI's real vendor/product pairs** (section 5.4) |
| 3. Find candidate CVEs | ATI search (code) | none |
| 4. Decide the status | Code + NVD | **none, on purpose**: version-range comparison only |
| 5. Prioritise | Code + model | The model **reorders the groups** and picks reason codes (section 5.4, smart triage) |
| 6 to 9. Explain, chat, report, alerts | not built | future work (section 12) |

Outside this pipeline, the same model also gives a second opinion on a new machine's OS and CPU when it asks for the
agent (section 5.6). The code decides there too.

Rules that apply to every AI use: the model only **proposes**; code checks the answer and the verified parts are
shown (picks must be real candidates, reason codes must hold for the numbers, the sentence is written by code);
anything found only through the model is capped at `review`; a model failure never fails a scan or hides data; only
public product names, the program's name and publisher leave the server (never host names, versions, paths or users),
and with a local model nothing leaves the PC.

**How much AI there is (measured on 2026-11-26, one machine with 175 applications).** 2 of 9 pipeline stages use AI
(about 22%). Its effect on results is small: the translator was asked about 40 of 175 programs per scan, picked a
product for 18 of the first 40, and produced 1 AI-matched finding out of about 1,100 (a weak one, shown as `review`).
The verdict logic is 0% AI. Free-text AI output was tried and removed in both places because the 7B model wrote
confident wrong text (invented vendor names; "has the most KEV" for groups without it). ATI has its own AI features
(CVE summaries through a provider cascade); they are separate from this server, and an optional ATI setting
(`LLM_LOCAL_FIRST=1`, in our local ATI clone) makes them use the same local model first.

| Setting | Default | Meaning |
|---|---|---|
| `AI_RESOLVER_URL`, `AI_RESOLVER_MODEL` | empty | Both set = AI on (e.g. `http://127.0.0.1:11434/v1`, `qwen2.5:7b`) |
| `AI_RESOLVER_API_KEY` | empty | Only for a hosted model |
| `AI_RESOLVER_TIMEOUT_SECONDS` | 60 | A cold local model needs about 80 s for its first answer: use 180 |
| `AI_RESOLVER_MAX_PER_SCAN` | 40 | New application names asked per scan |
| `AI_RESOLVER_MAX_CANDIDATES` | 12 | Real pairs offered per application |
| `AI_RESOLVER_MIN_CONFIDENCE` | 0.6 | Picks below this are stored as "none" |
| `AI_RESOLVER_TTL_DAYS` | 14 | A cached pick is asked again after this long |

### 5.6 Adding machines (enrollment)

How a new machine gets the agent, decided by code and reviewed by a person. The dashboard page is **Add machine**; the
code is `services/enroll.py` and `routers/enroll.py`.

```mermaid
sequenceDiagram
    participant M as New machine (bootstrap.ps1)
    participant S as Inventory server
    participant AI as Local model (optional)
    participant P as Person (dashboard)
    M->>S: facts: OS, build, CPU, admin?, agent installed?
    S->>S: normalise, look up the fixed variant table (rules decide)
    S->>AI: raw OS/CPU strings only (no host name)
    AI-->>S: its own os_family / arch reading
    S->>S: rules win; AI only fills a field the rules could not read
    S-->>M: diagnosis (variant, notes, warnings)
    P->>S: Approve (builds the ZIP, fixes its SHA-256)
    M->>S: poll until approved
    M->>S: download package, check SHA-256
    M->>M: install.ps1 (administrator): checks SHA256SUMS.txt, installs the service
    M-->>S: agent writes to its database, the server imports it, the machine appears
```

- **Diagnosis is code.** The report is normalised (CPU code `9`, `AMD64` or `x86_64` all mean x64; a 32-bit Windows on a
  64-bit CPU is x86) and looked up in a fixed table (`VARIANTS`). Windows has `windows-x64` and `windows-arm64-x64`
  (Windows 11 on ARM64, which runs the same x64 agent through emulation: not tested on real ARM hardware). Linux has
  `linux-x64`, `linux-arm64`, `linux-arm` (32-bit, e.g. Cortex-A7) and `linux-x86`; macOS has `macos-x64` and
  `macos-arm64` (see "Linux and macOS" below). Everything else is recorded as `unsupported` with the reason (32-bit
  Windows, Windows older than 10, Windows 10 on ARM which cannot emulate x64, macOS older than 10.15, Python older
  than 3.6, an unknown OS such as FreeBSD).
- **The model gives a second opinion and cannot override.** It reads the raw strings and answers with an OS family and
  architecture from fixed lists. It is used only to fill in a field the code could not read (the request then carries
  a warning, and the rules still check the result: an AI-read x64 on Windows 8.1 is still unsupported). Where it
  disagrees with a field the code could read, the code wins and the dashboard shows "AI differs". It never chooses or
  invents a package. A slow or failed answer (`ENROLL_AI_TIMEOUT_SECONDS`) means rules only. Measured on 2026-12-02
  with Qwen2.5 7B on a real Windows 11 x64 PC: the model read the architecture as x86 although the CPU code said x64;
  the code kept x64. So the model adds a cross-check and a way to read odd strings, not accuracy.
- **Linux and macOS: scan, then build the installer at run time.** `bootstrap.sh` (POSIX sh, served at
  `/api/v1/enroll/bootstrap.sh`) reports facts: kernel, `/etc/os-release` (`ID`, `ID_LIKE`, version), CPU and word size,
  package manager (`dpkg`, `rpm`, `apk`, `pacman`, `brew`), init system (`systemd`, `launchd`, `openrc`, `sysv`), Python
  version, root or not. Code picks the variant and the scheduler (macOS = launchd; Linux with systemd = a systemd timer;
  anything else = cron). The model's extra job here: when the script could not read the package manager or init system, it
  may name one from a fixed list; the field is then marked "filled in by the AI" and the code still validates it. A value
  outside the list is ignored. After approval, `build_package` generates `install.sh` for THAT machine (variant, scheduler
  and interval are substituted from fixed values, never from report text), a per-machine `agent.conf` (server address as
  the machine used it, plus `INGEST_API_KEY`) and `SHA256SUMS.txt`, and packs a deterministic `tar.gz`. `install.sh` (root)
  checks every file against the checksums, finds Python 3.6+, copies `inventory_agent.py` to `/opt/inventory-agent`
  (`/usr/local/inventory-agent` on macOS), keeps an existing `agent.conf`, writes `agent.conf` mode 600, and registers the
  schedule; `--uninstall` removes it. `bootstrap.sh --install` runs it right after the SHA-256 check. The collector
  `inventory_agent.py` is Python 3 standard library only and **posts over HTTP** to `/api/v1/inventory` (so there is no
  shared database password for these machines; the key is the ingest key, one per server), buffers deliveries while the
  server is down and replays them with their original `collected_at`. Not tested on real Linux or macOS hardware: the
  parsers are unit-tested against sample `ss`, `dpkg`, `rpm` and `apk` output, and the scripts are syntax-checked with `sh -n`.
  The Python collector is a stopgap for a C++ one (single codebase, ~3 MB instead of ~15-25 MB); the package builder and
  the server do not depend on the collector's language.
- **A person approves.** Nothing is built or served for a request until someone presses Approve, which builds the
  package and stores its SHA-256. A download rebuilds the ZIP and is refused if the hash differs (the agent or the
  settings changed): approve again. Reject also revokes an approval. The ZIP is deterministic (fixed timestamps,
  sorted files), so the same inputs give the same hash.
- **The package** is `agent\` (InventoryAgent.exe, the libpq DLLs, a generated `config.ini`), `install.ps1`,
  `SHA256SUMS.txt` and `README.txt`. The agent files sit in a subfolder because `InventoryAgent.exe --install` copies
  every file beside it into Program Files. `install.ps1` refuses to run without administrator rights, checks every file
  against `SHA256SUMS.txt`, then starts the agent's own `--install`. An existing `config.ini` is never overwritten (the
  agent's rule), and the script says so. The server also checks that `InventoryAgent.exe` really is an x64 binary (PE
  header) before it will ship it as an x64 variant.
- **Two upload modes.** The agent can write to PostgreSQL (legacy, the default `ENROLL_AGENT_MODE=postgres`) or POST JSON
  over HTTP (`ENROLL_AGENT_MODE=http`; COLLECTOR_API.md section 8). In PostgreSQL mode the package's `config.ini` carries
  `ENROLL_AGENT_CONNECTION_STRING`, which includes the agent database password, and the machine must be able to reach that database. This is why approval is a person's
  decision and why the server warns when it is network-reachable without a login.
- **Nothing is installed remotely.** The server never connects to a machine. The person at the machine runs the script
  (`-Install` to install straight after the check). Remote install (WinRM/SSH) would need written authorisation and its
  own design.

| Setting | Default | Meaning |
|---|---|---|
| `ENROLL_AGENT_MODE` | `postgres` | `http` makes Windows packages upload over HTTP (`ServerUrl` + `ApiKey` in `config.ini`); needs an agent built with HTTP mode. |
| `ENROLL_AGENT_CONNECTION_STRING` | empty | libpq string written into each package's `config.ini`. Empty = packages cannot be built (diagnosis still works). |
| `ENROLL_AGENT_DIR` | `<repo>\out` | Folder with the built agent (`agent\build.bat` or `run.bat`) |
| `ENROLL_INTERVAL_MINUTES` | 5 | `IntervalMinutes` in the package's `config.ini`; the interval of the Linux/macOS schedule (at most 59 with cron) |
| `ENROLL_SERVER_URL` | empty | Server address written into Linux/macOS packages. Empty = the address the machine used when it reported. |
| `ENROLL_MAX_PENDING` | 200 | Requests waiting for a decision before new ones get 429 |
| `ENROLL_AI_TIMEOUT_SECONDS` | 45 | The new machine's script waits this long for the model; then rules only |

### 5.7 Asset-first mapping (prototype, not wired into scans)

`services/asset_first.py` + `tools/asset_first_probe.py` try the direction "asset to CVE" instead of 5.4's "CVE pile to asset".
Nothing is stored and `threat_matches` is untouched; it exists to learn how NVD and the model behave.

1. **Candidates (code).** NVD CPE dictionary keyword search on the application's name (versions, bitness and brackets removed;
   falls back to the name without symbols, then the lead word, merging results until one candidate is corroborated by the name).
   NVD answers one row per version, so rows are collapsed into distinct real `vendor:product` pairs (applications only, not deprecated).
2. **Pick (AI).** The same local model chooses ONE pair from the numbered list, or none. Without a model, code picks only a single
   candidate that is corroborated and exactly the name.
3. **CVEs (NVD).** `cpeName` + `isVulnerable` at the installed version: NVD evaluates the ranges itself. Without `isVulnerable` it
   also returns CVEs that merely list the product as a platform (Firefox: 25 of 1,215; Python: 3 of 22).
4. **Verify (code).** Code re-reads every returned CVE's ranges and checks the installed version itself; a CVE it cannot confirm is
   reported as an NVD-vs-code disagreement and stays `review`. Live runs after the `isVulnerable` fix: 0 disagreements.
5. **Enrich (ATI).** `GET /api/cves/{id}` adds KEV, EPSS, exploit flags; NVD's CVSS is used when ATI is down or does not know the CVE.
6. **Status (code).** `vulnerable` needs a bounded range containing the version AND a product identity the name/publisher corroborate
   (every meaningful word of the name is explained by vendor, product or publisher, so `java:java` is not accepted for the JDK).
   An AI pick alone, or an "all versions" range, is at most `review`.

Live results (26 Nov and 3 Dec 2026, public products, local qwen2.5:7b, no NVD key): 7-Zip 22.01 -> 15 vulnerable; Firefox 100.0 -> 1,171
vulnerable + 19 review; Python 3.8.10 -> 19 vulnerable; Notepad++ 8.4.0 -> 13 CVEs, all `review` (vendor `notepad-plus-plus` is not
corroborated by the name); about 10-30 s and 2-4 NVD requests per application.
**Open problems:** (a) Java(TM) SE Development Kit is not mapped: `oracle:jdk` is not among the keyword hits (merge ATI's vendor:product
data as a second candidate source); (b) Windows installer versions that are not NVD's (Python `3.8.10150.0`) can hide CVEs fixed in `3.8.12`;
(c) CVEs NVD has not analysed yet have no CPE data and cannot be found; (d) without an NVD key a whole inventory takes hours (calculated).

### 5.8 Supported platforms and multi-platform design

**Today: eight variants, three OS families.** Windows uses the C++ service in `agent/`. Enrollment (`services/enroll.py`,
`VARIANTS`) supports `windows-x64`, `windows-arm64-x64` (emulated, untested on real ARM), `linux-x64/arm64/arm/x86` and
`macos-x64/arm64`; the Linux and macOS ones ship the Python collector `inventory_agent.py` (5.6, "Linux and macOS"). Every
other machine is recorded as `unsupported` with the reason and can be added through an Excel upload (5.2).

**The server is platform-neutral.** Every collector sends the same JSON (5.1, `COLLECTOR_API.md`): `machine`,
`installed_software`, `listening_ports`, `processes`, `services`. Payload models allow extra fields, which are stored in each
row's `extra` JSONB column. Adding a platform therefore means writing a collector; the server, tables and dashboard do not
change.

| Platform | Collector | Effort | Source of the data |
|---|---|---|---|
| Windows x64 | Done (C++ service) | none | registry Uninstall keys, TCP/UDP tables, services |
| Windows ARM64 | Native build, or keep emulation | small | same code, native compile |
| Windows x86 (32-bit) | Same C++ code, 32-bit build | small | WOW6432 keys are already read |
| Linux (Debian/Ubuntu, RHEL/SUSE, Alpine, Arch) | Python prototype (`inventory_agent.py`) shipped today; C++ collector written (`agent/platform/linux`), not yet run on a real Linux machine | small | `dpkg-query` / `rpm -qa`, `ss -tulpn`, `systemctl` |
| macOS | Done as a Python prototype (same script); untested on real Macs | small to port | `system_profiler`, `pkgutil`, `lsof -i` |
| Network, OT, IoT | Agentless: SNMP or SSH poll, or Excel/CSV import | medium | sysDescr and entity MIBs, vendor APIs |
| Containers and cloud | Image scan (SBOM) or cloud inventory APIs | larger | Syft/Trivy output, AWS SSM, Azure Resource Graph |

That is 6 to 8 targets from 3 collector codebases: Windows (done), one for Linux and macOS, and one agentless.

**Recommended design**

1. **The payload is the only interface.** Add `os_family` and `arch` to the machine object so matching can apply the right
   ranges (a `COLLECTOR_API.md` change).
2. **HTTP upload mode in the agent.** The current agent writes to PostgreSQL and the server polls it, so the enrollment
   package carries one shared database password that cannot be revoked per machine. Every non-Windows collector needs HTTP
   anyway (`ServerUrl` and `ApiKey`, specified in `COLLECTOR_API.md` and implemented in the agent: done).
3. **Identity per OS.** Machine id is the Windows `MachineGuid`; use `/etc/machine-id` on Linux and the hardware UUID on
   macOS. Without one, the existing fallback (UUIDv5 of the lowercased hostname) applies.
4. **Normalised product names.** Package names differ per OS (`openssl` vs `OpenSSL 3.0.2 (x64)`). Add a normalised name
   or CPE field on ingest, because matching by display name is what produced the look-alike false positives (see 5.4).
5. **Enrollment stays code-decided.** Add a `VARIANTS` row for Linux or macOS only when a tested package exists. The model
   cross-checks and never widens support (5.5).
6. **Agentless first for quick wins.** SNMP or SSH polling for network gear can reuse `store_delivery` (the single ingest
   path), the same way Excel does.

**Suggested order:** HTTP mode in the Windows agent, then a Linux collector (Python prototype posting to the existing
endpoint), then agentless SNMP/SSH, then macOS.

## 5.9 AI agents (branch `ai-power`)

`backend/app/ai` adds a LangGraph team on top of the existing services: a **router** picks one of four specialists
(inventory, vulnerability, remediation, knowledge); each is a tool-calling agent with only read-only LangChain tools
(`ai/tools.py`, thin wrappers over the same SQL and `routers/threat.py` functions the dashboard uses). **RAG**
(`ai/rag.py`) indexes `README.md`, `docs/*.md`, one passage per machine and one per vulnerable/review finding in an
in-memory vector store, rebuilt after `AI_RAG_TTL_SECONDS`; embeddings are a local hashing embedding unless
`AI_EMBEDDING_MODEL` names a model on the `AI_RESOLVER_URL` server. `POST /api/v1/ai/chat` returns the answer, the route,
the tools used and a `grounded` flag (false = no tool ran, shown as unverified). Without a model it returns the RAG
passages only. A fifth specialist, **threat_intel**, owns the `ati_lookup` tool (`ai/ati.py`): live ATI data for a CVE
(EPSS, KEV, exploit flags, plus how our stored findings relate) or the top CVEs of a product word, through `AtiClient`. Every
record ATI returns is also kept as a RAG passage (`kind=ati`), so if ATI is down the tool says "unavailable" and returns
earlier records matching the question instead of failing. ATI gives risk data only, never whether a version is affected.
The deterministic matcher, scan, ingest and remediation verification are NOT replaced: agents read and
explain, they never write or decide a status (see the rules for the AI features above).

### 5.10 Threat-intelligence crew (replaces the separate ATI app)

`backend/app/ti` is a LangGraph pipeline designed from ATI's documented flow (feeds, exploit hunting, link classification,
risk score, asset correlation) and written from scratch; no ATI code is copied. It is inventory-driven: it fetches CVEs only
for the products installed here. Steps: `plan` (stale installed products, most machines first) -> `kev` (CISA) -> `collect`
(NVD keyword search; vendor:product from NVD's CPE data) -> `epss` (FIRST) -> `hunt` (Nuclei templates, Trickest PoC lists) -> `osint` (Hacker News, ransomware.live)
-> `classify` (optional model labels reference links POC / VENDOR_FIX / INFO; counted only for known exploit-hosting sites)
-> `score` (transparent 0-100, `ti/scoring.py`) -> `correlate` (the existing `run_scan` over `LocalTiClient`, so NVD version
ranges still decide vulnerable / review / ruled out). Tables `ti_cves`, `ti_products`, `ti_runs` (migration 0007). A failed
step is logged and the rest still runs. `POST /ai/crew/run`, `GET /ai/crew/status`; `TI_*` settings in `.env.example`.
`ATI_URL` is now optional: `ati_lookup` and the matcher use the crew's own data when it is empty. Not ported from ATI: Reddit and other OSINT streams, IoC feeds (ThreatFox, MalwareBazaar, URLhaus), Metasploit module search, deep link crawling, webhooks and PDF dossiers (the HTML briefing prints to PDF).

## 6. API

Base path `/api/v1`. Interactive documentation is at `/api/docs` (Swagger), and the schema at `/api/openapi.json`.

| Method | Path | Purpose |
|---|---|---|
| GET | `/ai/crew/osint`, `/ai/crew/iot`, `/ai/reports/briefing`, `/ai/reports/cves.csv`, `/ai/gateway` | OSINT Radar, IoT/OT Watch, reports, gateway status (`POST /ai/gateway/test` pings the model). |
| POST | `/ai/crew/run` | Start the threat-intelligence crew (202); `GET /ai/crew/status` shows steps and totals. |
| POST | `/ai/chat` | Ask the agent team a question (`{question}`); `GET /ai/status`, `GET /ai/search?q=`, `POST /ai/index/rebuild`. |
| POST | `/inventory` | Agent delivery: one object or a list. Requires `X-API-Key` if `INGEST_API_KEY` is set. |
| POST | `/uploads` | Excel upload (multipart field `file`) |
| GET | `/stats?machine_id=&os=&status=&hours=` | Dashboard numbers: machines, online, snapshots in the period, unique apps, exposed ports, top software, top ports, recent snapshots. Optional filters: `machine_id` (repeatable), exact `os`, `status` (`online`/`offline`), `hours` (period for the snapshot count and list, default 24, max 2160). |
| GET | `/machines?q=&limit=&offset=` | Machine list with online flag, snapshot count and current section counts |
| GET | `/machines/{id}` | One machine |
| POST | `/remediations` | Start tracking a finding `{machine_id, software_name, cve_id, assignee?, note?}`; sets priority and SLA; returns the existing item if there is one (404 if there is no open finding) |
| GET | `/remediations?state=&machine_id=&overdue_only=` | Tracked items by due date, with counts per state and the overdue count |
| GET · PATCH | `/remediations/{id}` | One item with its history · change `state` (allowed moves only; `verified` is set only by a rescan), `assignee`, `note` |
| GET | `/remediations/export.csv?state=` | Ticket rows as CSV (default: items still being fixed) |
| PATCH | `/machines/{id}/profile` | Set `criticality` (critical/high/medium/low), `environment` (production/staging/development/test) and `asset_owner` (text); send null to clear. Findings are re-ranked at once. |
| GET | `/machines/{id}/snapshots` | One machine's snapshot history (newest first by `collected_at`) |
| GET | `/machines/{id}/{section}?snapshot_id=` | Rows of `software`, `ports`, `processes` or `services`. Current state by default, or a specific snapshot. |
| GET | `/snapshots?source=` | All deliveries across machines (newest first by arrival), filterable by `agent` / `upload_excel` |
| GET | `/snapshots/{id}` | One snapshot |
| GET | `/software?q=` | Current software across all machines, grouped by name, publisher and version, with the list of machines |
| GET | `/ports?q=&exposed_only=` | Current listening ports across all machines, grouped by protocol, port and process, with an exposed flag |
| GET | `/vulnerabilities?status=&machine_id=&q=&kev_only=&exploit_only=&severity=&limit=&offset=` | Findings, riskiest first: one row per machine, application and CVE, with risk (priority), `confidence`, `fix_check`, `ati_score`, the machine's criticality/environment/owner, severity, CVSS, EPSS, KEV/exploit flags, version range, fixed version, matched ATI product, reason and tied listening ports. `status`: `actionable` (default: vulnerable + review), `vulnerable`, `review`, `ruled_out`, `all`. |
| GET | `/vulnerabilities/summary?machine_id=` | Counts for findings that need action: findings, machines, applications, CVEs, vulnerable, review, KEV, exploit, by severity, top 10 CVEs |
| GET | `/vulnerabilities/triage?limit=` | "Fix these first": findings that need action grouped by installed program version (machines, CVEs, vulnerable, review, unchecked, KEV, exploit, highest risk, a `facts` sentence) in priority order, with `ai` = `off`/`working`/`ready`/`failed` and, when ready, a short AI `note` per group |
| GET | `/vulnerabilities/status` | Whether ATI is enabled, last scan time/result/error, cached ranges, stored findings |
| POST | `/vulnerabilities/scan` | Start a scan now (202; 503 if `ATI_URL` is unset; 409 if one is running). Poll `/vulnerabilities/status`. |
| GET | `/enroll/status` | Whether packages can be built and what is in the way, the variants, whether the AI is on, and a warning about who can reach the server |
| GET | `/enroll/bootstrap.ps1` | The script to run on a new machine (this server's address filled in) |
| POST | `/enroll/diagnose` | Called by the script with the machine's facts. Stores the request with the decision (201; 429 if too many are waiting). Requires `X-API-Key` if `INGEST_API_KEY` is set. |
| GET | `/enroll` · `/enroll/{id}` | Requests, newest first · one request (the script polls this for `approved` / `rejected`) |
| POST | `/enroll/{id}/approve` · `/reject` | Approve (builds the package and fixes its SHA-256; 409 if nothing fits or it cannot be built) · reject or revoke |
| GET | `/enroll/{id}/package` | The approved ZIP, with header `X-Package-SHA256` (409 unless approved and unchanged since approval) |
| GET | `/api/health` | Health check (also checks the database connection); with `AGENT_DB_URL` set, also the last agent-DB poll; with `ATI_URL` set, also the threat-intel status |

## 7. Dashboard

On branch `ai-power` the dashboard follows ATI's Command Center look: dark cyber theme (light mode still available), a sidebar grouped into Threat Intelligence (Hunter Dashboard with CVE KPI cards, CVE Explorer, Hunt Launcher, Vulnerable Software, Remediation), Asset Inventory and AI, a top bar with quick CVE search and "Launch Threat Hunt". OSINT Radar (Hacker News stories naming the riskiest CVEs, recent ransomware victims from ransomware.live; table `ti_osint`, migration 0008; only public CVE ids are sent out), IoT / OT Watch (vendor list + keywords in code, `ti/reports.py`), Reports & Export (HTML briefing with an optional, separately labelled model-written summary; CSV) and LLM Gateway (model, embeddings, RAG index, tools, connection test) complete the ATI view set. CVE Explorer lists the crew's `ti_cves` (`GET /ai/crew/cves`); Hunt Launcher runs the crew and shows each step.

| Page | Shows |
|---|---|
| Dashboard | Summary cards, most installed software, most common ports, latest deliveries. A filter bar (machines, OS, online/offline, snapshot period of 24 h / 7 days / 30 days) applies to everything on the page and is kept in the URL. |
| Machines | Searchable table: hostname, OS, last seen, online, snapshot count, current counts |
| Machine detail | Snapshot picker (defaults to latest) and tabs for Software, Ports (exposed ports highlighted), Processes, Services |
| Software | Fleet-wide software list. Each row expands to the machines that have it. |
| Ports | Fleet-wide port list with an "exposed only" switch |
| Vulnerabilities | Findings from the ATI matching (section 5.4): summary cards, a "Fix these first" panel (grouped, AI-ranked when the model is on; click a group to filter the table), filters (status, search, CISA KEV, public exploit), a table ordered by risk, and a detail dialog with the reason, matched ATI product, version range and the application's listening ports. **Scan now** starts a scan. Shows setup instructions when `ATI_URL` is unset. The Dashboard shows a "Vulnerable software" card when ATI is enabled. |
| Snapshots | Every delivery: machine, source, file name, collected and received times, counts |
| Upload Excel | Drag and drop an `.xlsx`, then see the result or the list of errors |

Light and dark themes are supported. "Online" means the machine sent data within `ONLINE_MINUTES` (default 15).
Every page re-fetches its data every 5 minutes, so open dashboards show new deliveries without a reload.

## 8. Environments and deployment

The same code and the same start command (`python -m app`) run everywhere. Only `.env` and the address agents send
to change.

| | Local (developer laptop) | Hosted server |
|---|---|---|
| App listens on | `127.0.0.1:8080`, this computer only | `127.0.0.1:8080`, behind nginx |
| HTTPS | no | nginx (`deploy/nginx.conf`) |
| Keeps running | started by hand (`scripts/run.ps1`) | systemd service (Linux) or Windows service |
| Agents send to | `http://localhost:8080` | `https://<domain>` |
| `INGEST_API_KEY` | empty | set |

nginx is only a pass-through for HTTPS; it doesn't change paths. That's why nothing in the code or the dashboard
differs between local and hosted. Docker files exist in `deploy/` for a Linux server where Docker is allowed. They
are untested, because Docker isn't approved on the development laptop. Steps are in the README.

## 9. Security

**Current state (PoC):**

- There's no login. Anyone who can reach the server can read the dashboard and upload Excel files.
- **Ingest key:** if `INGEST_API_KEY` is set, agent deliveries must send it in `X-API-Key` (compared in constant
  time). It isn't applied to the dashboard or Excel upload: a key in the browser page would be readable by anyone.
- By default the server listens on `127.0.0.1` only, so nothing is exposed until someone sets `HOST=0.0.0.0` or puts
  nginx in front.
- The app's database user (`inventory_app`) owns only its own databases; the `postgres` superuser is used only during
  setup.
- `.env` holds the database password and the key, and is excluded from git.
- **Threat intelligence (optional):** the server makes outbound requests only to `ATI_URL` and the NVD API; nothing
  from the inventory is sent to either (ATI gets a product word as a search term, NVD gets a CVE id). The findings
  endpoints are as open as the rest of the dashboard until login exists. `NVD_API_KEY` is optional and goes in `.env`.
- **Enrollment (optional):** approving a request is open to anyone who can open the dashboard, and an approved package
  contains the agent database password (`ENROLL_AGENT_CONNECTION_STRING`). The status endpoint says so, and warns
  separately when the server is bound to loopback only (other machines cannot reach it) or to the network. Keep the
  server local until login exists, or use a dedicated low-privilege agent database user (the agent needs INSERT,
  UPDATE and SELECT only). Downloads need the request's unguessable id and an approval; plain `http` exposes the
  package on the wire, so use https beyond a test network.

**Planned (ownership-ready).** The code is already shaped for per-user visibility:

- `machines.owner_id` exists (currently always NULL).
- Every read query goes through one filter, `deps.scope_machines()`, which today returns everything.
- Every route asks one function for the caller, `deps.get_current_owner()`, which today returns `None`.

To add login: create `users` and `api_keys` tables, make `get_current_owner()` resolve the agent's API key or the
user's session to an owner, store it on the machine at ingest, and filter in `scope_machines()`. Routes and pages
stay the same.

## 10. Data volume and retention

- One agent sends a snapshot every 5 minutes, about 288 snapshots and around 250,000 rows per machine per day
  (around 900 rows per cycle).
- `RETENTION_DAYS` (default 30) limits history. A background task deletes older snapshots once a day, and their rows
  are removed by cascade. `0` keeps everything.
- Recommended for the agent: send installed software less often (for example hourly), since it rarely changes.
  Partial deliveries are supported (section 3).
- Duplicate deliveries (for example after a network retry) are stored as separate snapshots. This is harmless for
  current state and acceptable for the PoC.

## 11. Design decisions

| Decision | Why | Alternatives considered |
|---|---|---|
| Append-only snapshots | Full history; comparisons later are a query, not a redesign; late replays can't damage current data | Overwrite current rows (simpler, but loses history) |
| Order by `collected_at` | The agent buffers offline and replays later with original timestamps | Order by arrival (a late replay would overwrite newer data) |
| Per-section counts with NULL = not included | Lets agents send sections at different rates | Require every section in every delivery |
| Few required fields + `extra` JSONB | The collector's format is still changing; nothing is lost | Strict schema (rejects deliveries when the agent adds a field) |
| One ingest path for agents and Excel | Same validation and storage rules; one place to test | Separate Excel import logic |
| Server-generated snapshot ids | The server owns history; agents stay simple | Agent-supplied ids |
| FastAPI serves the built dashboard | One process, one port, no CORS, no per-environment config | Separate web server or nginx locally |
| PostgreSQL native on Windows, no Docker | Docker isn't approved on the development laptop | Docker Compose |
| Sync SQLAlchemy and routes | Simpler code; load is low (one request per agent every 5 minutes) | Async stack |
| ATI stays a separate app, used over HTTP | It has its own owner, code, database and release cycle (and no license file to copy under); the integration is one client module | Copy ATI into this repo; modify ATI to do the matching |
| Affected versions from NVD, not from ATI | ATI keeps one range per CVE, which gives false "safe" results for multi-branch products (section 5.4) | Trust ATI's `vuln-version` endpoint |
| Findings keyed by application, joined at read time | Same finding on every machine with that version; stale findings vanish when the version changes | One row per machine and CVE (more rows, goes stale) |
| Show `ruled_out` and `review`, not only `vulnerable` | Name matching is heuristic; analysts need to see what was dropped and what is undecided | Show confirmed findings only |
| AI picks from real candidates; it never recalls or invents names | A 7B model asked to recall NVD names invented plausible wrong ones; choosing from ATI's own list cannot produce a name that does not exist | Free-form name from the model; no AI |
| AI never decides the status; its findings stay `review` | A wrong security verdict is the costly mistake, and the model's picks were often weak | Let the model confirm matches |
| Reason codes written by code, not free text from the model | Free text from the 7B model contradicted the numbers next to it | Show the model's sentence |
| "All versions" ranges are `review` | NVD lists old products under the same name (legacy Edge vs Chromium Edge 158 was flagged `vulnerable`) | Treat all-versions as affected |
| Local model by default | Application lists are sensitive; the task is small enough for a 7B model | Hosted model (more accurate, data leaves the network) |
| Enrollment: the code decides the package, the model cross-checks, a person approves | A wrong package or an unapproved credential-bearing download is the costly mistake; on a real PC the 7B model misread an x64 CPU as x86 | Let the model choose the package; install without approval |
| Packages are hashed at approval and rebuilt on download | A changed agent or setting cannot reach a machine under an old approval | Store the ZIP; trust whatever is on disk |
| The server never installs on a machine | No remote-execution credentials to hold or leak; the operator sees what runs | WinRM/SSH push (needs written authorisation and its own design) |
| Excel only, no CSV/JSON upload | One format that non-technical users can fill in; multiple sheets in one file | CSV per section |

## 12. Limitations and future work

| Area | Today | Next step |
|---|---|---|
| Authentication | No login; optional shared agent key | Users, per-owner API keys, `scope_machines` filtering (section 9) |
| Agent | Writes to its own database; the server polls it every 30 minutes (section 5.3) | Agent POSTs to this API ([COLLECTOR_API.md](COLLECTOR_API.md)) |
| Comparisons | View any snapshot | Diff two snapshots: software added/removed/upgraded, ports opened/closed |
| Alerts | none | New exposed port, unapproved software, a new CISA KEV finding |
| Duplicates | Retries create duplicate snapshots | Idempotency key per delivery |
| Python dependencies | Not version-pinned | Pin versions (or a lock file) before deploying |
| Linux deployment | Documented steps; Docker files untested | Setup script and systemd unit once a server is chosen |
| Multiple workers | One uvicorn process | With several workers, move the retention task and the threat-intel scan to a scheduled job so they run once |
| Product matching | By name (a product word plus vendor agreement), so look-alike names can match: for example "Visual C++ Redistributable" can match Visual Studio CVEs. The detail dialog shows the matched product. | Match on CPE identifiers (agent reads them, or a CPE dictionary lookup) |
| CVEs without product data | ATI stores vendor/product "Unknown" for CVEs NVD has not analysed yet; they cannot be matched | Re-fetch in ATI later, or match on the CVE description |
| Scan speed | At most `NVD_MAX_LOOKUPS` (15) NVD fetches per scan without a key, so the first full pass takes many scans. On the test PC, after the first scans about 350 CVEs were still unchecked and most findings were `review` | Set `NVD_API_KEY` and raise `NVD_MAX_LOOKUPS` |
| CVE data in ATI | About 72% of the 36,425 CVEs collected on 2026-11-26 (90 days of NVD plus the CISA KEV catalog) have vendor "Unknown" because NVD had not analysed them yet; ATI also keeps only network-attack CVEs from NVD | Query NVD directly by product and version (CPE) instead of matching a collected pile |
| Matching noise | Component packages whose names share a word with a product (for example ".NET workload manifests" against ".NET") produce `review` findings, some with a KEV CVE, that rank high in "Fix these first" | Match on CPE identifiers; skip component packages |
| AI yield | The name translator produced one weak match on the test PC; the triage order is close to the formula order | A stronger model, or candidates from NVD's CPE dictionary instead of ATI |
| Triage | Groups are per program version; listening ports and per-machine importance are not weighed | Add exposure to the formula and the group facts |
| Not built | Explain-each-finding, inventory chat, weekly report, change alerts | Section 5.5, stages 6 to 9 |
| Enrollment platforms (see 5.8) | Linux and macOS use a Python collector (needs Python 3.6+ on the machine) that is unit-tested but not run on real Linux/macOS hardware; Windows ARM64 runs the x64 agent through emulation (untested); 32-bit Windows is unsupported | Test on real machines; port the collector to C++ (one codebase, no Python) |
| Enrollment credential | In the default PostgreSQL mode the package carries the agent database password; in HTTP mode it carries the ingest key. Either way one secret is shared by all machines, so it cannot be revoked per machine | Implement the HTTP mode in the agent ([COLLECTOR_API.md](COLLECTOR_API.md)) and issue a key per machine or batch |
| Enrollment approval | Anyone who can open the dashboard can approve; the bootstrap script is unsigned | Login, then approver roles; sign the scripts and the agent |
| Enrollment AI | A real test showed the model misreading the CPU; it only cross-checks | Keep it a cross-check, or drop it for this feature; do not let it decide |
| Enrollment is not tied to machines | An approved request is not linked to the machine that later appears | Match on the hostname or machine id once the first delivery arrives |
