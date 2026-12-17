"""The Linux/macOS collector (enroll_assets/inventory_agent.py): output parsers, buffering and replay.

External tools are replaced by canned output, so these run on any OS.
"""
import importlib.util
import json
import urllib.error

import pytest

from app.services import enroll
from app.schemas import InventoryIn

spec = importlib.util.spec_from_file_location("inventory_agent", enroll.ASSETS / "inventory_agent.py")
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)


def canned(monkeypatch, outputs: dict[str, str]):
    """Make run() return the text registered for the command's first word."""
    monkeypatch.setattr(agent, "run", lambda cmd, timeout=0: outputs.get(cmd[0], ""))
    monkeypatch.setattr(agent, "have", lambda tool: tool in outputs)


@pytest.mark.parametrize("text,expected", [
    ("0.0.0.0:22", ("0.0.0.0", "22")),
    ("[::]:443", ("::", "443")),
    ("*:5353", ("0.0.0.0", "5353")),
    ("127.0.0.53%lo:53", ("127.0.0.53", "53")),
])
def test_split_addr(text, expected):
    assert agent.split_addr(text) == expected


def test_ports_from_ss(monkeypatch):
    ss = ("tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=811,fd=3))\n"
          "tcp LISTEN 0 128 [::]:22 [::]:* users:((\"sshd\",pid=811,fd=4))\n"
          "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\n"
          "tcp LISTEN 0 128 0.0.0.0:22 0.0.0.0:* users:((\"sshd\",pid=811,fd=3))\n")      # duplicate row
    canned(monkeypatch, {"ss": ss})
    monkeypatch.setattr(agent, "safe_readlink", lambda p: "/usr/sbin/sshd")
    rows = agent.ports_linux()
    assert [(r["protocol"], r["local_address"], r["port"]) for r in rows] == [
        ("TCP", "0.0.0.0", 22), ("TCP6", "::", 22), ("UDP", "127.0.0.53", 53)]
    assert rows[0]["process_name"] == "sshd" and rows[0]["pid"] == 811 and rows[0]["path"] == "/usr/sbin/sshd"


def test_software_dpkg_skips_removed_packages(monkeypatch):
    canned(monkeypatch, {"dpkg-query": "openssl\t3.0.2-0ubuntu1.15\tUbuntu Developers <x@y>\tii \n"
                                       "oldpkg\t1.0\tSomeone\trc \n"})
    assert agent.software_dpkg() == [{"name": "openssl", "version": "3.0.2-0ubuntu1.15", "publisher": "Ubuntu Developers <x@y>"}]


def test_software_rpm_and_apk(monkeypatch):
    canned(monkeypatch, {"rpm": "bash\t5.1.8-6.el9\tRed Hat, Inc.\ngpg-pubkey\t1\t(none)\nzlib\t1.2.11-40.el9\t(none)\n"})
    assert [(r["name"], r["version"], r["publisher"]) for r in agent.software_rpm()] == [
        ("bash", "5.1.8-6.el9", "Red Hat, Inc."), ("zlib", "1.2.11-40.el9", None)]
    canned(monkeypatch, {"apk": "musl-1.2.4-r2\nlibcrypto3-3.1.4-r0\nbusybox-1.36.1-r5\n"})
    assert [(r["name"], r["version"]) for r in agent.software_apk()] == [
        ("musl", "1.2.4-r2"), ("libcrypto3", "3.1.4-r0"), ("busybox", "1.36.1-r5")]


def test_services_from_systemd(monkeypatch):
    monkeypatch.setattr(agent, "have", lambda t: True)
    outs = {("systemctl", "list-unit-files"): "ssh.service enabled enabled\n",
            ("systemctl", "list-units"): "ssh.service loaded active running OpenBSD Secure Shell server\n"}
    monkeypatch.setattr(agent, "run", lambda cmd, timeout=0: outs[(cmd[0], cmd[1])])
    assert agent.services_systemd() == [{"name": "ssh", "display_name": "OpenBSD Secure Shell server",
                                         "status": "running", "start_type": "enabled"}]


def test_payload_is_accepted_by_the_server_schema(monkeypatch):
    monkeypatch.setattr(agent, "machine_info", lambda: {"id": "43690069-62f5-4a7c-b02a-c0dd35ba4901", "hostname": "h",
                                                         "os": "Linux", "arch": "x86_64", "os_family": "linux"})
    monkeypatch.setattr(agent, "installed_software", lambda: [{"name": "bash", "version": "5", "publisher": None}])
    monkeypatch.setattr(agent, "listening_ports", lambda: [{"protocol": "TCP", "local_address": "0.0.0.0", "port": 22}])
    monkeypatch.setattr(agent, "processes", lambda: [{"name": "sshd", "pid": 1}])
    monkeypatch.setattr(agent, "services", lambda: [{"name": "ssh", "status": "running"}])
    payload = agent.collect(_cfg())
    parsed = InventoryIn.model_validate(payload)
    assert parsed.machine.hostname == "h" and parsed.listening_ports[0].port == 22


def _cfg():
    import configparser
    p = configparser.ConfigParser()
    p.read_dict({"agent": {"ServerUrl": "http://x"}})
    return p["agent"]


def test_buffer_keeps_deliveries_while_the_server_is_down_then_replays_them(tmp_path, monkeypatch):
    sent = []
    down = {"on": True}

    def fake_post(url, body, key):
        if down["on"]:
            raise urllib.error.URLError("down")
        sent.append((json.loads(body)["collected_at"], key))
        return 201

    monkeypatch.setattr(agent, "post", fake_post)
    cfg = {"ServerUrl": "http://x", "ApiKey": "k"}
    first = {"collected_at": "2026-01-01T00:00:00Z", "machine": {"hostname": "h"}}
    second = {"collected_at": "2026-01-01T00:05:00Z", "machine": {"hostname": "h"}}
    assert agent.send_or_buffer(first, cfg, str(tmp_path)) == (0, 1)
    assert agent.send_or_buffer(second, cfg, str(tmp_path)) == (0, 2)
    down["on"] = False
    third = {"collected_at": "2026-01-01T00:10:00Z", "machine": {"hostname": "h"}}
    assert agent.send_or_buffer(third, cfg, str(tmp_path)) == (3, 0)
    assert [c for c, _ in sent] == ["2026-01-01T00:00:00Z", "2026-01-01T00:05:00Z", "2026-01-01T00:10:00Z"]  # original times, in order
    assert sent[0][1] == "k"
    assert list(tmp_path.iterdir()) == []


def test_a_rejected_delivery_is_dropped_and_does_not_block_the_rest(tmp_path, monkeypatch):
    calls = []

    def fake_post(url, body, key):
        calls.append(1)
        if len(calls) == 1:
            raise urllib.error.HTTPError(url, 422, "bad", {}, None)
        return 201

    monkeypatch.setattr(agent, "post", fake_post)
    (tmp_path / "a.json").write_text('{"collected_at": "2026-01-01T00:00:00Z"}')
    sent, waiting = agent.send_or_buffer({"collected_at": "2026-01-01T00:05:00Z"}, {"ServerUrl": "http://x"}, str(tmp_path))
    assert (sent, waiting) == (1, 0) and len(calls) == 2


def test_a_wrong_key_keeps_the_data_for_later(tmp_path, monkeypatch):
    def refuse(url, body, key):
        raise urllib.error.HTTPError(url, 401, "no", {}, None)
    monkeypatch.setattr(agent, "post", refuse)
    assert agent.send_or_buffer({"collected_at": "2026-01-01T00:00:00Z"}, {"ServerUrl": "http://x"}, str(tmp_path)) == (0, 1)
    assert len(list(tmp_path.iterdir())) == 1
