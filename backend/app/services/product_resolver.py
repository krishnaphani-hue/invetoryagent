"""AI name translator: which vulnerability-database product is an installed application?

The matcher in threat_intel.py works from the application's display name, which misses products whose installed name
differs from the database's: 'Java(TM) SE Development Kit 17' is oracle:jdk. A language model can bridge that, but a
model asked to recall names from memory invents plausible wrong ones (python_software_foundations:python,
martin_prikryl:winscp). So the model is never asked to recall anything:

    1. Code builds a short list of REAL vendor:product pairs from ATI's own data that resemble the application
       (threat_intel._alias_candidates).
    2. The model only PICKS one entry of that numbered list, or answers "none" (`choice: null`).
    3. The pick is cached per application name.

The model still only PROPOSES. The pick is used only when it equals a CVE's vendor:product, the installed version is
still compared with NVD's ranges, and a finding found only through a pick is capped at `review`
(see threat_intel._decide). The model never decides vulnerable / not vulnerable.

Privacy: only the application name, publisher and the public candidate names are sent (no host names, versions,
paths or users). Any OpenAI-compatible chat API works, including a local Ollama, so the data can stay on the network.
A failure (model down, bad answer) is never cached and never stops a scan: the application is matched by name only.
"""
import json
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Callable

import httpx
from sqlalchemy import select

from app import db
from app.config import settings
from app.models import ProductAlias

log = logging.getLogger("uvicorn.error.product_resolver")

SYSTEM_PROMPT = (
    "You match the display name of software installed on a Windows PC to ONE entry of a numbered candidate list "
    "taken from a vulnerability database. Pick a candidate only if it is the same product from the same vendor. "
    "Do not pick a different product that merely shares a word, an older or different product line with the same "
    "name (for example legacy Edge versus Chromium-based Edge), or a component of a larger product. "
    "If no candidate is clearly the same product, answer null. Never invent a candidate. "
    'Reply with ONE JSON object and nothing else: {"choice": <candidate number or null>, "confidence": <0 to 1>}.'
)

Candidate = tuple[str, str]  # (vendor, product) exactly as the vulnerability database spells them


@dataclass(frozen=True)
class Alias:
    vendor: str
    product: str
    confidence: float


def norm(text: str | None) -> str:
    """Spelling-independent form used to compare vendor/product names: 'Notepad_Plus-Plus' == 'notepad plus plus'."""
    return re.sub(r"[^a-z0-9+]", "", (text or "").lower())


def parse_choice(text: str, n_candidates: int) -> tuple[int | None, float]:
    """(zero-based index of the chosen candidate or None, confidence) from a model reply.

    Raises ValueError when the reply is not JSON. A choice outside the list is treated as "none", never as a guess.
    """
    m = re.search(r"\{.*?\}", text or "", re.DOTALL)
    if not m:
        raise ValueError("no JSON object in the model's reply")
    data = json.loads(m.group(0))
    choice = data.get("choice")
    try:
        conf = max(0.0, min(1.0, float(data.get("confidence"))))
    except (TypeError, ValueError):
        conf = 0.0
    if isinstance(choice, bool) or not isinstance(choice, (int, float, str)):
        return None, 0.0
    try:
        idx = int(choice) - 1
    except (TypeError, ValueError):
        return None, 0.0
    return (idx, conf) if 0 <= idx < n_candidates else (None, 0.0)


def build_question(name: str, publisher: str | None, candidates: list[Candidate]) -> str:
    lines = [f"{i}. vendor={v} product={p}" for i, (v, p) in enumerate(candidates, 1)]
    return f"Application name: {name}\nPublisher: {publisher or 'unknown'}\nCandidates:\n" + "\n".join(lines)


class ModelClient:
    """One question per application to an OpenAI-compatible /chat/completions endpoint."""

    def __init__(self, url: str | None = None, model: str | None = None, api_key: str | None = None,
                 timeout: float | None = None, transport: httpx.BaseTransport | None = None):
        base = (url if url is not None else settings.ai_resolver_url).rstrip("/")
        self._endpoint = base if base.endswith("/chat/completions") else base + "/chat/completions"
        self.model = model if model is not None else settings.ai_resolver_model
        key = api_key if api_key is not None else settings.ai_resolver_api_key
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        self._http = httpx.Client(timeout=timeout or settings.ai_resolver_timeout_seconds, headers=headers,
                                  transport=transport)

    def close(self) -> None:
        self._http.close()

    def chat(self, system: str, user: str, max_tokens: int = 60) -> str:
        """One system + user message, the model's reply text. Shared with services/triage.py."""
        r = self._http.post(self._endpoint, json={
            "model": self.model, "temperature": 0, "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        })
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]

    def ask(self, name: str, publisher: str | None, candidates: list[Candidate]) -> tuple[str | None, str | None, float]:
        """(vendor, product, confidence) of the chosen candidate; (None, None, 0) when the model chose none."""
        idx, conf = parse_choice(self.chat(SYSTEM_PROMPT, build_question(name, publisher, candidates)), len(candidates))
        if idx is None:
            return None, None, 0.0
        return candidates[idx][0], candidates[idx][1], conf


def enabled() -> bool:
    return bool(settings.ai_resolver_url and settings.ai_resolver_model)


def resolve(apps: list[tuple[str, str | None]], client: ModelClient | None = None, max_new: int | None = None,
            candidates: Callable[[str, str | None], list[Candidate]] | None = None) -> dict[str, Alias]:
    """Aliases for the given (name, publisher) applications: cached ones plus up to `max_new` newly asked.

    `candidates(name, publisher)` returns the real vendor:product pairs to choose from; an application with none is
    not sent to the model (and not cached, so it is looked at again later). Without `candidates` only cached answers
    are returned. Answers older than AI_RESOLVER_TTL_DAYS are asked again, since the candidate list changes as ATI
    collects more CVEs. Never raises: a model that is down or answers badly leaves the application unresolved
    (and uncached).
    """
    if client is None and not enabled():
        return {}
    with db.SessionLocal() as session:
        cached = {a.software_name: a for a in session.execute(select(ProductAlias)).scalars()}
    stale_before = datetime.now(timezone.utc) - timedelta(days=settings.ai_resolver_ttl_days)
    todo = [(n, p) for n, p in dict(apps).items()
            if candidates is not None and (n not in cached or cached[n].resolved_at < stale_before)]
    budget = settings.ai_resolver_max_per_scan if max_new is None else max_new
    new: list[ProductAlias] = []
    owned = client is None
    try:
        for name, publisher in todo:
            if len(new) >= budget:
                break
            try:
                options = candidates(name, publisher)[: settings.ai_resolver_max_candidates]
            except Exception as e:  # e.g. ATI unreachable: this application is simply not translated now
                log.warning("name translator: no candidates for %r: %s", name, e)
                continue
            if not options:
                continue
            client = client or ModelClient()
            try:
                vendor, product, conf = client.ask(name, publisher, options)
            except (httpx.HTTPError, ValueError, KeyError, IndexError, TypeError) as e:
                log.warning("name translator: could not resolve %r: %s", name, e)
                if isinstance(e, httpx.ConnectError):
                    break  # the model is not reachable: do not wait for every remaining application
                continue
            if vendor and conf < settings.ai_resolver_min_confidence:
                vendor = product = None  # not sure enough: remember "none" instead of a shaky pick
            new.append(ProductAlias(software_name=name, vendor=vendor, product=product,
                                    confidence=conf if vendor else None, model=client.model,
                                    resolved_at=datetime.now(timezone.utc)))
    finally:
        if owned and client is not None:
            client.close()
    if new:
        with db.SessionLocal() as session:
            for a in new:
                session.merge(a)
            session.commit()
        cached.update({a.software_name: a for a in new})
    wanted = {n for n, _ in apps}
    return {n: Alias(a.vendor, a.product, a.confidence or 0.0)
            for n, a in cached.items() if n in wanted and a.vendor and a.product}
