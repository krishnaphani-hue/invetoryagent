"""Remediation workflow: create from a finding, SLA, state moves, rescan verification, CSV export."""
from tests.test_threat_intel import ACROBAT, ACRO_PORT, CHROME, M1, OTHER_PORT, fake, findings, send  # noqa: F401

R = "/api/v1/remediations"


def make(client, fake):
    send(client, M1, "PC-ONE", [ACROBAT, CHROME], [ACRO_PORT, OTHER_PORT])
    fake.scan()
    f = next(x for x in findings(client) if x["cve_id"] == "CVE-2026-0001")
    r = client.post(R, json={"machine_id": M1, "software_name": f["software_name"], "cve_id": "cve-2026-0001",
                             "assignee": "Ops team"})
    assert r.status_code == 201, r.text
    return f, r.json()


def test_create_sets_sla_and_is_idempotent(client, fake):
    f, it = make(client, fake)
    assert it["state"] == "open" and it["priority"] == f["risk"] == 100
    assert it["sla_days"] == 7 and it["assignee"] == "Ops team" and it["overdue"] is False  # KEV: 7 days
    again = client.post(R, json={"machine_id": M1, "software_name": f["software_name"], "cve_id": "CVE-2026-0001"}).json()
    assert again["id"] == it["id"]
    assert client.get(R).json()["total"] == 1
    # the finding now shows its tracking item
    assert next(x for x in findings(client) if x["cve_id"] == "CVE-2026-0001")["remediation"]["state"] == "open"


def test_unknown_finding_is_404(client, fake):
    make(client, fake)
    r = client.post(R, json={"machine_id": M1, "software_name": "Nothing", "cve_id": "CVE-2026-0001"})
    assert r.status_code == 404


def test_state_moves_and_history(client, fake):
    _, it = make(client, fake)
    url = f"{R}/{it['id']}"
    assert client.patch(url, json={"state": "in_progress", "note": "ticket 42"}).json()["state"] == "in_progress"
    assert client.patch(url, json={"state": "verified"}).status_code == 409  # only a rescan verifies
    assert client.patch(url, json={"state": "accepted_risk"}).json()["state"] == "accepted_risk"
    assert client.patch(url, json={"state": "fixed"}).status_code == 409     # must reopen first
    events = [e["event"] for e in client.get(url).json()["events"]]
    assert len(events) >= 4 and events[0].startswith("Created")


def test_rescan_verifies_when_the_finding_is_gone(client, fake):
    f, it = make(client, fake)
    client.patch(f"{R}/{it['id']}", json={"state": "fixed"})
    # still installed: a rescan on the SAME data must not reopen it (no newer data than the claim)
    fake.scan()
    assert client.get(f"{R}/{it['id']}").json()["state"] == "fixed"
    # the machine upgrades Acrobat past the fixed version; new delivery, new scan
    send(client, M1, "PC-ONE", [{**ACROBAT, "version": "26.0"}, CHROME], [ACRO_PORT, OTHER_PORT], at="2999-01-01T00:00:00Z")
    fake.scan()
    got = client.get(f"{R}/{it['id']}").json()
    assert got["state"] == "verified" and got["verified_at"] is not None
    assert got["events"][-1]["actor"] == "rescan"


def test_rescan_reopens_fixed_item_that_is_still_vulnerable(client, fake):
    f, it = make(client, fake)
    client.patch(f"{R}/{it['id']}", json={"state": "fixed"})
    send(client, M1, "PC-ONE", [ACROBAT, CHROME], [ACRO_PORT, OTHER_PORT], at="2999-01-01T00:00:00Z")  # newer, unchanged
    fake.scan()
    got = client.get(f"{R}/{it['id']}").json()
    assert got["state"] == "open" and "still present" in got["events"][-1]["event"]


def test_overdue_and_filters(client, fake):
    from datetime import datetime, timedelta, timezone

    from app import db
    from app.models import Remediation
    _, it = make(client, fake)
    with db.SessionLocal() as s:
        row = s.get(Remediation, __import__("uuid").UUID(it["id"]))
        row.due_at = datetime.now(timezone.utc) - timedelta(days=1)
        s.commit()
    body = client.get(R, params={"overdue_only": True}).json()
    assert body["overdue"] == 1 and body["items"][0]["overdue"] is True
    assert client.get(R, params={"state": "verified"}).json()["total"] == 0


def test_csv_export_and_formula_guard(client, fake):
    _, it = make(client, fake)
    client.patch(f"{R}/{it['id']}", json={"assignee": "=cmd|' /C calc'!A0"})
    r = client.get(f"{R}/export.csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    lines = r.text.strip().splitlines()
    assert lines[0].startswith("Summary,Description,Priority,Assignee,Due date")
    assert "Fix CVE-2026-0001 in Adobe Acrobat (64-bit) on PC-ONE" in lines[1] and ",Highest," in lines[1]
    assert "'=cmd" in r.text and ",=cmd" not in r.text
    assert "25.1.0" in lines[1]  # fixed version in the description


def test_profile_machine_scope_and_validation(client, fake):
    f, it = make(client, fake)
    assert client.patch(f"{R}/{it['id']}", json={"state": "bogus"}).status_code == 422
    assert client.get(f"{R}/00000000-0000-0000-0000-000000000000").status_code == 404
