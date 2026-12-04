"""Smart triage: what to fix first.

The findings list has one row per machine, program and CVE, so one Chrome upgrade shows up as hundreds of rows.
This module groups them (code, deterministic): one group per installed program version, with counts of machines,
CVEs, confirmed-vulnerable and unchecked findings, known-exploited (KEV) and public-exploit CVEs and the highest risk.
It then orders the groups.

Order without AI (always available, and the fallback): groups with confirmed vulnerable findings first, then by
highest risk, machines and CVEs.

Order with AI (optional, same AI_RESOLVER_* settings): the language model gets the group facts and returns an order
plus up to two reason CODES per group (from a fixed list). The model only REORDERS and picks codes. Code checks it:
  * only ids from the list count; anything the model leaves out keeps its formula position;
  * a group with confirmed vulnerable findings is never ranked below one without (code rule, whatever the model says);
  * a reason code is shown only if it really holds for the group's numbers, and the sentence is written by code;
  * the model never changes a status, a count or a CVE; the facts shown next to each group are built by code.
The model call runs in the background (a local model needs seconds), results are cached by the group facts, and a
failure falls back to the formula order and is retried after a pause.
"""
import hashlib
import json
import logging
import re
import threading
import time

from app.config import settings
from app.services import product_resolver

log =logging.getLogger("uvicorn.error.triage")

MAX_GROUPS = 25        # groups sent to the model (the rest follow in formula order)
NOTE_GROUPS = 10       # groups that get a written reason
RETRY_AFTER_SECONDS = 600

# The model may only choose reason CODES. Code checks each against the group's real numbers and writes the sentence,
# so a note can never state something the facts do not support (a free-text reason from a 7B model said "has the most
# KEV" about groups with one known-exploited CVE, and about one with none).
REASON_CODES: dict[str, tuple] = {
    "confirmed_vulnerable": (lambda g: g["vulnerable"] > 0, lambda g: f"{g['vulnerable']} confirmed vulnerable"),
    "known_exploited": (lambda g: g["kev"] > 0, lambda g: f"{g['kev']} known-exploited CVE{'s' if g['kev'] != 1 else ''}"),
    "public_exploit": (lambda g: g["exploit"] > 0, lambda g: f"{g['exploit']} with public exploit code"),
    "many_machines": (lambda g: g["machines"] >= 2, lambda g: f"{g['machines']} machines affected"),
    "high_risk": (lambda g: g["max_risk"] >= 60, lambda g: f"risk up to {g['max_risk']}"),
    "many_cves": (lambda g: g["cves"] >= 10, lambda g: f"{g['cves']} CVEs on this one install"),
    "unverified": (lambda g: g["unchecked"] > 0, lambda g: f"{g['unchecked']} not verified yet, so less certain"),
}

SYSTEM_PROMPT = (
    "You help a security analyst decide what to fix first. You get numbered groups of findings; each group is one "
    "installed program version with counts. Order ALL group ids from most to least urgent. Weigh, in this order: "
    "confirmed vulnerable findings; then known-exploited (kev) and public-exploit counts; then how many machines are "
    "affected; then max_risk. 'unchecked' counts CVEs whose affected versions have not been verified yet, so they are "
    "less certain than 'vulnerable'. Use only the numbers given; never invent versions, CVEs or fixes. "
    f"For each of the first {NOTE_GROUPS} groups give up to 2 reason codes that explain its position, chosen only "
    "from: " + ", ".join(REASON_CODES) + ". "
    'Reply with ONE JSON object and nothing else: {"order": ["g3", "g1", ...], "reasons": {"g3": ["known_exploited"]}}.'
)

_lock = threading.Lock()
_cache: dict[str, dict] = {}       # facts key -> {"order": [...], "reasons": {...}, "model": str}
_running: set[str] = set()
_failed: dict[str, float] = {}     # facts key -> time of the last failure


def facts_line(g: dict) -> str:
    """The numbers of a group as a sentence, built by code (never by the model)."""
    parts = [f"{g['machines']} machine{'s' if g['machines'] != 1 else ''}", f"{g['cves']} CVE{'s' if g['cves'] != 1 else ''}"]
    if g["vulnerable"]:
        parts.append(f"{g['vulnerable']} confirmed vulnerable")
    if g["review"]:
        unchecked = f" ({g['unchecked']} not checked yet)" if g["unchecked"] else ""
        parts.append(f"{g['review']} to review{unchecked}")
    if g["kev"]:
        parts.append(f"{g['kev']} known exploited")
    if g["exploit"]:
        parts.append(f"{g['exploit']} with a public exploit")
    parts.append(f"highest risk {g['max_risk']}")
    return ", ".join(parts)


def formula_sort(groups: list[dict]) -> list[dict]:
    """Groups in formula order, each given an id (g1, g2, ...) by that order."""
    ordered = sorted(groups, key=lambda g: (g["vulnerable"] > 0, g["max_risk"], g["machines"], g["cves"],
                                            g["software_name"] or ""), reverse=True)
    return [{**g, "id": f"g{i}"} for i, g in enumerate(ordered, 1)]


def build_prompt(top: list[dict]) -> str:
    return "\n".join(
        f"{g['id']}: {g['software_name']} {g['software_version'] or ''} | machines={g['machines']} | cves={g['cves']} "
        f"| vulnerable={g['vulnerable']} | review={g['review']} | unchecked={g['unchecked']} | kev={g['kev']} "
        f"| exploit={g['exploit']} | max_risk={g['max_risk']}" for g in top)


def parse_ranking(text: str, valid_ids: set[str]) -> tuple[list[str], dict[str, list[str]]]:
    """(order, reason codes per group) from the model's reply. Raises ValueError when it is not usable JSON."""
    m = re.search(r"\{.*\}", text or "", re.DOTALL)
    if not m:
        raise ValueError("no JSON object in the model's reply")
    data = json.loads(m.group(0))
    if not isinstance(data.get("order"), list):
        raise ValueError("the reply has no order list")
    order = [i for i in data["order"] if isinstance(i, str) and i in valid_ids]
    raw = data.get("reasons") if isinstance(data.get("reasons"), dict) else {}
    reasons = {}
    for gid, codes in raw.items():
        if gid in valid_ids and isinstance(codes, list):
            kept = list(dict.fromkeys(c for c in codes if isinstance(c, str) and c in REASON_CODES))[:2]
            if kept:
                reasons[gid] = kept
    return order, reasons


def render_note(g: dict, codes: list[str]) -> str | None:
    """The sentence for a group: only the chosen reason codes that really hold, worded from the group's numbers."""
    parts = [REASON_CODES[c][1](g) for c in codes if c in REASON_CODES and REASON_CODES[c][0](g)]
    text = "; ".join(parts) + "."
    return (text[0].upper() + text[1:]) if parts else None


def apply_ranking(top: list[dict], order: list[str], reasons: dict[str, list[str]]) -> list[dict]:
    """The model's order, made safe: no unknown ids, nothing missing, confirmed-vulnerable groups on top."""
    by_id = {g["id"]: g for g in top}
    ids = list(dict.fromkeys(i for i in order if i in by_id))
    ids += [g["id"] for g in top if g["id"] not in ids]          # left out by the model: formula position
    ranked = [by_id[i] for i in ids]
    ranked = [g for g in ranked if g["vulnerable"] > 0] + [g for g in ranked if g["vulnerable"] == 0]
    return [{**g, "note": render_note(g, reasons.get(g["id"], []))} for g in ranked]


def cache_key(top: list[dict]) -> str:
    facts = json.dumps([{k: v for k, v in g.items() if k != "id"} for g in top], sort_keys=True, default=str)
    return hashlib.sha1((facts + settings.ai_resolver_model).encode()).hexdigest()


def _compute(key: str, top: list[dict], client: "product_resolver.ModelClient | None") -> dict | None:
    owned = client is None
    try:
        client = client or product_resolver.ModelClient()
        text = client.chat(SYSTEM_PROMPT, build_prompt(top), max_tokens=900)
        order, reasons = parse_ranking(text, {g["id"] for g in top})
        result = {"order": order, "reasons": reasons, "model": client.model}
        with _lock:
            if len(_cache) >= 20:
                _cache.pop(next(iter(_cache)))
            _cache[key] = result
            _failed.pop(key, None)
        return result
    except Exception as e:  # model down, bad answer, ...: the formula order stays
        log.warning("triage: AI ranking failed: %s", e)
        with _lock:
            _failed[key] = time.time()
        return None
    finally:
        with _lock:
            _running.discard(key)
        if owned and client is not None:
            client.close()


def triage(groups: list[dict], limit: int = 8, client: "product_resolver.ModelClient | None" = None,
           wait: bool = False) -> dict:
    """{"ai": 'off'|'working'|'ready'|'failed', "model", "total_groups", "items": [...]}.

    With the model on, the first call returns the formula order with ai='working' and ranks in the background;
    later calls (same facts) return the AI order. wait=True ranks inline (tests).
    """
    ordered = formula_sort(groups)
    top, rest = ordered[:MAX_GROUPS], ordered[MAX_GROUPS:]
    items = [{**g, "note": None} for g in top]
    ai, model = "off", None
    if top and (client is not None or product_resolver.enabled()):
        key = cache_key(top)
        start = False
        with _lock:
            ranking = _cache.get(key)
            recently_failed = key in _failed and time.time() - _failed[key] < RETRY_AFTER_SECONDS
            if ranking is None and key not in _running and not recently_failed:
                _running.add(key)
                start = True
        if ranking is None and start:
            if wait:
                ranking = _compute(key, top, client)
            else:
                threading.Thread(target=_compute, args=(key, top, client), daemon=True).start()
        if ranking is not None:
            items = apply_ranking(top, ranking["order"], ranking["reasons"])
            ai, model = "ready", ranking["model"]
        else:
            with _lock:
                ai = "working" if key in _running else "failed"
    items += [{**g, "note": None} for g in rest]
    out = []
    for rank, g in enumerate(items[:limit], 1):
        out.append({"rank": rank, "software_name": g["software_name"], "software_version": g["software_version"],
                    "machines": g["machines"], "cves": g["cves"], "vulnerable": g["vulnerable"], "review": g["review"],
                    "unchecked": g["unchecked"], "kev": g["kev"], "exploit": g["exploit"], "max_risk": g["max_risk"],
                    "facts": facts_line(g), "note": g.get("note")})
    return {"ai": ai, "model": model, "total_groups": len(groups), "items": out}
