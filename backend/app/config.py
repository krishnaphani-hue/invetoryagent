from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """All settings come from environment variables or the repo-root .env file."""

    model_config = SettingsConfigDict(env_file=REPO_ROOT / ".env", env_file_encoding="utf-8", extra="ignore")

    database_url: str = "postgresql+psycopg://inventory_app:change_me@localhost:5433/asset_inventory"

    # Where `python -m app` listens. 127.0.0.1 = this computer only (local mode);
    # 0.0.0.0 = accept connections from other machines (hosted mode, or behind nginx on the same host).
    host: str = "127.0.0.1"
    app_port: int = 8080
    # Shared key agents must send as X-API-Key to POST /api/v1/inventory. Empty = no key required.
    ingest_api_key: str = ""
    retention_days: int = 30          # 0 = keep history forever
    run_background_tasks: bool = True  # retention cleanup loop; disabled in tests
    online_minutes: int = 15          # a machine counts as online if seen within this window
    max_upload_mb: int = 20
    # The agent's own PostgreSQL database (direct-DB mode). Set = poll it every agent_poll_minutes and import
    # new cycles (services/agent_poller.py). Empty = no polling (agents POST to /api/v1/inventory instead).
    agent_db_url: str = ""
    agent_poll_minutes: int = 30

    # Advanced-Threat-Intelligence (ATI) integration (services/threat_intel.py). ATI runs as its own app; this server
    # reads CVE intelligence from its HTTP API and matches it against the installed software. Empty URL = disabled.
    ati_url: str = ""                 # e.g. http://127.0.0.1:8001
    ati_poll_minutes: int = 60        # how often the match run repeats (0 = only when started from the dashboard)
    ati_timeout_seconds: int = 60
    # Exact affected version ranges come straight from NVD (ATI only exposes the first bound of each CVE).
    nvd_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    nvd_api_key: str = ""             # optional; raises NVD's limit from 5 to 50 requests per 30 s
    nvd_max_lookups: int = 15         # NVD requests per scan (riskiest CVEs first); the rest wait for the next scan
    nvd_range_ttl_days: int = 7       # how long a CVE's looked-up ranges are reused

    # Optional AI "name translator" (services/product_resolver.py): asks a language model which NVD vendor:product an
    # installed application is, by PICKING one of a short list of real vendor:product pairs taken from ATI (e.g. 'Java(TM)
    # SE Development Kit 17' -> Oracle:JDK); it never invents names. Any OpenAI-compatible chat API works, including a
    # local Ollama (http://127.0.0.1:11434/v1), so nothing has to leave the network. Only the application name,
    # publisher and the candidate names are sent, never host names. Empty URL = off; matching then uses names only.
    ai_resolver_url: str = ""
    ai_resolver_model: str = ""
    ai_resolver_api_key: str = ""
    ai_resolver_timeout_seconds: int = 60
    ai_resolver_max_per_scan: int = 40   # new applications translated per scan; the rest wait for the next scan
    ai_resolver_min_confidence: float = 0.6
    ai_resolver_max_candidates: int = 12  # real vendor:product pairs offered to the model per application
    ai_resolver_ttl_days: int = 14        # a cached answer is asked again after this long (ATI's CVEs keep growing)

    # Machine enrollment (services/enroll.py): a bootstrap script on a new machine reports its OS and CPU, the server
    # decides which agent package fits (the AI_RESOLVER_* model gives a second opinion), a person approves it, and the
    # machine downloads a ZIP with the agent and a config.ini. The agent only writes to PostgreSQL today (no HTTP
    # mode yet), so the package's config.ini carries this libpq connection string. It contains the agent database
    # password, so the host must be reachable from the new machines and treat approved packages as secrets.
    # Empty = enrollment is off (the diagnosis still works, but no package can be approved or built).
    enroll_agent_mode: str = "postgres"   # "http" = Windows packages upload over HTTP (needs an agent build with HTTP mode; no database password)
    enroll_agent_connection_string: str = ""
    enroll_agent_dir: str = ""            # folder with the built agent (InventoryAgent.exe + DLLs); empty = <repo>/out
    enroll_server_url: str = ""           # address written into Linux/macOS packages; empty = the address the machine used
    enroll_interval_minutes: int = 5      # IntervalMinutes written into the package's config.ini
    enroll_max_pending: int = 200         # diagnoses waiting for a decision before new ones are refused
    enroll_ai_timeout_seconds: int = 45   # the new machine's script waits for this; a slow model is skipped, rules decide

    # AI agents (app/ai): a LangGraph team (router + inventory / vulnerability / remediation / knowledge specialists) that
    # answers questions through READ-ONLY tools over this server's own data, plus RAG over the docs and the inventory.
    # The chat model reuses AI_RESOLVER_URL / AI_RESOLVER_MODEL / AI_RESOLVER_API_KEY. Without a model the chat endpoint
    # still returns the RAG passages it found. AI_EMBEDDING_MODEL (same server) enables real embeddings; empty = a local
    # hashing embedding that needs no model and no network.
    ai_embedding_model: str = ""
    ai_rag_ttl_seconds: int = 300         # the inventory index is rebuilt when older than this
    ai_agent_max_steps: int = 12          # tool-call rounds one specialist may use per question
    ai_agent_max_rows: int = 25           # rows a tool returns to the model

    # Threat-intelligence crew (app/ti): collects CVE facts itself (NVD, CISA KEV, EPSS, exploit hunting) for the products
    # installed here and feeds the same matcher as ATI. ATI_URL is then optional (used by ati_lookup only if set).
    ti_max_products: int = 15         # NVD keyword searches per run (NVD is rate limited); the rest wait for the next run
    ti_product_ttl_days: int = 7      # a product's CVEs are fetched again after this long
    ti_max_hunt: int = 25             # CVEs checked for public exploits per run (riskiest first)
    ti_max_classify: int = 20         # reference links the model may label per run
    ti_max_osint: int = 15            # CVEs looked up on Hacker News per run (riskiest first)
    ti_poll_minutes: int = 0          # >0 = run the crew automatically this often; 0 = only on demand

    frontend_dist: Path = REPO_ROOT / "frontend" / "dist"


settings = Settings()
