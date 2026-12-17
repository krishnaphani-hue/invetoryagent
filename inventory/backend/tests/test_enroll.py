"""Machine enrollment: diagnosis rules, the AI second opinion (fake model), the package, and the approval flow."""
import hashlib
import io
import json
import shutil
import struct
import subprocess
import tarfile
import zipfile

import httpx
import pytest

from app.config import settings
from app.services import enroll, product_resolver

WIN11_X64 = {"os_family": "windows", "os_caption": "Microsoft Windows 11 Enterprise", "os_version": "10.0.26300",
             "os_build": 26300, "product_type": 1, "cpu_arch": "9", "os_arch": "64-bit", "is_admin": True,
             "agent_installed": False, "hostname": "PC-SECRET-01"}
WIN11_ARM = {**WIN11_X64, "cpu_arch": "12", "os_arch": "ARM 64-bit Processor"}
UBUNTU = {"os_family": "linux", "os_caption": "Ubuntu 24.04 LTS", "cpu_arch": "x86_64", "os_arch": "x86_64",
          "hostname": "lnx"}


def fake_pe(machine: int = 0x8664) -> bytes:
    head = bytearray(0x80)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x80)
    return bytes(head) + b"PE\0\0" + struct.pack("<H", machine) + b"\0" * 64


@pytest.fixture
def agent_dir(tmp_path, monkeypatch):
    (tmp_path / "InventoryAgent.exe").write_bytes(fake_pe())
    (tmp_path / "libpq.dll").write_bytes(b"libpq")
    (tmp_path / "zlib1.dll").write_bytes(b"zlib")
    monkeypatch.setattr(settings, "enroll_agent_dir", str(tmp_path))
    monkeypatch.setattr(settings, "enroll_agent_connection_string",
                        "host=db.example port=5432 dbname=inventory user=agent password=s3cret client_encoding=UTF8")
    return tmp_path


def model(reply: str, seen: list | None = None) -> product_resolver.ModelClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request.content.decode())
        return httpx.Response(200, json={"choices": [{"message": {"content": reply}}]})
    return product_resolver.ModelClient(url="http://fake/v1", model="fake-model", transport=httpx.MockTransport(handler))


def facts(**over) -> enroll.Facts:
    return enroll.Facts(**{**WIN11_X64, **over})


# ------------------------------------------------------------------------------------------- rules


@pytest.mark.parametrize("over,variant", [
    ({}, "windows-x64"),
    ({"cpu_arch": "AMD64"}, "windows-x64"),
    ({"os_build": 19045}, "windows-x64"),                                  # Windows 10
    ({"cpu_arch": "12", "os_arch": "ARM 64-bit Processor"}, "windows-arm64-x64"),
    ({"cpu_arch": "12", "os_arch": "ARM 64-bit Processor", "os_build": 19045}, None),  # Win10 ARM: no x64 emulation
    ({"cpu_arch": "9", "os_arch": "32-bit"}, None),                        # 32-bit Windows on a 64-bit CPU
    ({"cpu_arch": "0", "os_arch": "32-bit"}, None),
    ({"os_build": 9600}, None),                                            # Windows 8.1
    ({"os_build": None}, None),
    ({"cpu_arch": "banana", "os_arch": None}, None),
    ({"os_family": "freebsd", "os_caption": "FreeBSD 14"}, None),
])
def test_variant_table(over, variant):
    plan = enroll.diagnose(facts(**over))
    assert plan["variant"] == variant
    assert plan["supported"] is (variant is not None)
    assert plan["notes"]


FREEBSD = {"os_family": "freebsd", "os_caption": "FreeBSD 14.0", "cpu_arch": "amd64", "hostname": "bsd"}
UBUNTU_FULL = {**UBUNTU, "os_version": "24.04", "os_id": "ubuntu", "os_id_like": "debian", "pkg_manager": "dpkg",
               "init_system": "systemd", "python_version": "3.12.3", "is_admin": True}
MACOS = {"os_family": "darwin", "os_caption": "macOS 14.5", "os_version": "14.5", "cpu_arch": "arm64", "os_arch": "64",
         "pkg_manager": "brew", "init_system": "launchd", "python_version": "3.9.6", "is_admin": True, "hostname": "mac"}


def test_unknown_os_is_recorded_and_unsupported():
    plan = enroll.diagnose(enroll.Facts(**FREEBSD))
    assert (plan["os_family"], plan["variant"]) == ("unknown", None)
    assert "Excel upload" in plan["notes"][0]


@pytest.mark.parametrize("over,variant,scheduler", [
    ({}, "linux-x64", "systemd"),
    ({"cpu_arch": "aarch64", "os_arch": "64"}, "linux-arm64", "systemd"),
    ({"cpu_arch": "armv7l", "os_arch": "32"}, "linux-arm", "systemd"),              # Cortex-A7 class
    ({"cpu_arch": "aarch64", "os_arch": "32"}, "linux-arm", "systemd"),             # 32-bit userland on a 64-bit kernel
    ({"cpu_arch": "i686", "os_arch": "32"}, "linux-x86", "systemd"),
    ({"init_system": "openrc"}, "linux-x64", "cron"),
    ({"init_system": None}, "linux-x64", "cron"),
    ({"python_version": "3.5.2"}, None, None),                                      # too old for the agent
    ({"python_version": None}, "linux-x64", "systemd"),                              # unknown: installer checks itself
])
def test_linux_variants(over, variant, scheduler):
    plan = enroll.diagnose(enroll.Facts(**{**UBUNTU_FULL, **over}))
    assert plan["variant"] == variant and plan["scheduler"] == scheduler


@pytest.mark.parametrize("over,variant", [
    ({}, "macos-arm64"),
    ({"cpu_arch": "x86_64"}, "macos-x64"),
    ({"os_version": "10.14.6"}, None),
    ({"os_version": None}, None),
])
def test_macos_variants(over, variant):
    plan = enroll.diagnose(enroll.Facts(**{**MACOS, **over}))
    assert plan["variant"] == variant
    if variant:
        assert plan["scheduler"] == "launchd" and plan["os_family"] == "macos"


def test_unix_warnings():
    plan = enroll.diagnose(enroll.Facts(**{**UBUNTU_FULL, "pkg_manager": None, "is_admin": False,
                                            "agent_installed": True, "cpu_arch": "armv7l", "os_arch": "32"}))
    text = " ".join(plan["warnings"])
    assert "software list" in text and "not running as root" in text and "already installed" in text and "32-bit" in text


def test_ai_fills_package_manager_and_init_only_when_missing():
    reply = '{"os_family": "linux", "arch": "x64", "pkg_manager": "rpm", "init_system": "systemd", "confidence": 0.8}'
    missing = {**UBUNTU_FULL, "pkg_manager": None, "init_system": None, "os_id": "rhel"}
    plan = enroll.diagnose(enroll.Facts(**missing), client=model(reply))
    assert plan["pkg_manager"] == "rpm" and plan["scheduler"] == "systemd" and plan["source"] == "rules+ai"
    assert any("filled in pkg_manager and init_system" in w for w in plan["warnings"])
    given = enroll.diagnose(enroll.Facts(**UBUNTU_FULL), client=model(reply))          # the report said dpkg: code wins
    assert given["pkg_manager"] == "dpkg" and given["source"] == "rules"


def test_ai_garbage_for_unix_fields_is_ignored():
    reply = '{"os_family": "linux", "arch": "x64", "pkg_manager": "rm -rf", "init_system": "<script>"}'
    plan = enroll.diagnose(enroll.Facts(**{**UBUNTU_FULL, "pkg_manager": None, "init_system": None}), client=model(reply))
    assert plan["pkg_manager"] is None and plan["scheduler"] == "cron"


def test_warnings():
    plan = enroll.diagnose(facts(is_admin=False, agent_installed=True, product_type=3))
    text = " ".join(plan["warnings"])
    assert "administrator" in text and "already installed" in text and "Server" in text
    assert "emulation" in " ".join(enroll.diagnose(facts(**WIN11_ARM))["warnings"])


def test_facts_are_length_capped():
    with pytest.raises(ValueError):
        enroll.Facts(os_caption="x" * 500)


# ------------------------------------------------------------------------------------------- AI opinion


def test_ai_agrees_and_never_sees_the_host_name():
    seen: list = []
    plan = enroll.diagnose(facts(), client=model('{"os_family": "windows", "arch": "x64", "confidence": 0.95}', seen))
    assert plan["variant"] == "windows-x64" and plan["source"] == "rules"
    assert plan["ai"]["ran"] and plan["ai"]["agrees"] is True and plan["ai"]["model"] == "fake-model"
    assert "PC-SECRET-01" not in seen[0]
    assert "Windows 11" in seen[0]


def test_ai_cannot_override_what_the_report_says():
    plan = enroll.diagnose(facts(), client=model('{"os_family": "linux", "arch": "arm64", "confidence": 1}'))
    assert (plan["os_family"], plan["arch"], plan["variant"]) == ("windows", "x64", "windows-x64")
    assert plan["ai"]["agrees"] is False
    assert any("The AI read" in w for w in plan["warnings"])


def test_ai_fills_in_a_field_the_code_could_not_read():
    odd = {"cpu_arch": "Intel64 Family 6 Model 140", "os_arch": None}
    plan = enroll.diagnose(facts(**odd), client=model('{"os_family": "windows", "arch": "x64", "confidence": 0.7}'))
    assert plan["arch"] == "x64" and plan["variant"] == "windows-x64" and plan["source"] == "rules+ai"
    assert any("filled in arch" in w for w in plan["warnings"])


def test_ai_filled_value_is_still_checked_by_the_rules():
    odd = {"cpu_arch": "Intel64 Family 6 Model 140", "os_arch": None, "os_build": 9600}
    plan = enroll.diagnose(facts(**odd), client=model('{"os_family": "windows", "arch": "x64", "confidence": 1}'))
    assert plan["variant"] is None            # AI said x64, but Windows 8.1 is below the minimum build


def test_ai_cannot_invent_a_variant_for_an_unsupported_os():
    odd = {"os_family": None, "os_caption": None, "cpu_arch": "9", "os_version": None}   # no macOS version: not supportable
    plan = enroll.diagnose(facts(**odd), client=model('{"os_family": "macos", "arch": "x64", "confidence": 1}'))
    assert plan["os_family"] == "macos" and plan["variant"] is None


@pytest.mark.parametrize("reply", ["no json here", '{"os_family": "plan9", "arch": "x64"}', '{"arch": "x64"}'])
def test_bad_model_answers_fall_back_to_rules(reply):
    plan = enroll.diagnose(facts(), client=model(reply))
    assert plan["variant"] == "windows-x64"
    assert plan["ai"]["error"] and any("did not answer" in w for w in plan["warnings"])


def test_model_down_does_not_block():
    def boom(request):
        raise httpx.ConnectError("down")
    client = product_resolver.ModelClient(url="http://fake/v1", model="m", transport=httpx.MockTransport(boom))
    plan = enroll.diagnose(facts(), client=client)
    assert plan["variant"] == "windows-x64" and plan["ai"]["error"] == "ConnectError"


def test_no_model_configured_means_rules_only():
    plan = enroll.diagnose(facts())
    assert plan["ai"] == {"ran": False} and plan["warnings"] == []


# ------------------------------------------------------------------------------------------- package


def test_package_contents_and_checksums(agent_dir):
    data = enroll.build_package("windows-x64")
    zf = zipfile.ZipFile(io.BytesIO(data))
    names = set(zf.namelist())
    assert {"install.ps1", "README.txt", "SHA256SUMS.txt", "agent/InventoryAgent.exe", "agent/libpq.dll",
            "agent/zlib1.dll", "agent/config.ini"} <= names
    cfg = zf.read("agent/config.ini").decode()
    assert "ConnectionString=host=db.example" in cfg and "IntervalMinutes=5" in cfg
    sums = {line.split(" *")[1]: line.split(" *")[0] for line in zf.read("SHA256SUMS.txt").decode().splitlines()}
    assert "SHA256SUMS.txt" not in sums and set(sums) == names - {"SHA256SUMS.txt"}
    for name, digest in sums.items():
        assert hashlib.sha256(zf.read(name)).hexdigest() == digest


def test_package_is_deterministic_and_follows_the_agent(agent_dir):
    assert enroll.build_package("windows-x64") == enroll.build_package("windows-x64")
    first = enroll.sha256_hex(enroll.build_package("windows-x64"))
    (agent_dir / "InventoryAgent.exe").write_bytes(fake_pe() + b"new build")
    assert enroll.sha256_hex(enroll.build_package("windows-x64")) != first


def test_package_problems(agent_dir, monkeypatch):
    assert enroll.package_problems("windows-x64") == []
    (agent_dir / "InventoryAgent.exe").write_bytes(fake_pe(0x14C))        # a 32-bit build must not ship as x64
    assert any("not an x64 build" in p for p in enroll.package_problems("windows-x64"))
    (agent_dir / "InventoryAgent.exe").unlink()
    assert any("InventoryAgent.exe is missing" in p for p in enroll.package_problems())
    monkeypatch.setattr(settings, "enroll_agent_connection_string", "")
    with pytest.raises(enroll.PackageError):
        enroll.build_package("windows-x64")
    monkeypatch.setattr(settings, "enroll_agent_connection_string", "a=b\nc=d")
    assert any("one line" in p for p in enroll.package_problems())


def test_scripts_are_ascii_and_filled_in():
    for name in ("install.ps1", "bootstrap.ps1"):
        (enroll.ASSETS / name).read_bytes().decode("ascii")        # Windows PowerShell 5.1 reads BOM-less files as ANSI
    script = enroll.bootstrap_script("http://10.0.0.5:8080/")
    assert "'http://10.0.0.5:8080'" in script and "__SERVER_URL__" not in script


# ------------------------------------------------------------------------------------------- endpoints


def diagnose(client, body=WIN11_X64, **kw):
    return client.post("/api/v1/enroll/diagnose", json=body, **kw)


def test_full_flow(client, agent_dir):
    r = diagnose(client)
    assert r.status_code == 201
    e = r.json()
    assert e["status"] == "pending" and e["variant"] == "windows-x64" and e["package_sha256"] is None
    assert client.get(f"/api/v1/enroll/{e['id']}/package").status_code == 409        # not approved yet

    a = client.post(f"/api/v1/enroll/{e['id']}/approve")
    assert a.status_code == 200 and a.json()["status"] == "approved" and len(a.json()["package_sha256"]) == 64

    p = client.get(f"/api/v1/enroll/{e['id']}/package")
    assert p.status_code == 200 and p.headers["content-type"] == "application/zip"
    digest = hashlib.sha256(p.content).hexdigest()
    assert digest == p.headers["x-package-sha256"] == a.json()["package_sha256"]
    assert "windows-x64" in p.headers["content-disposition"]
    assert client.get(f"/api/v1/enroll/{e['id']}").json()["downloads"] == 1
    assert [i["id"] for i in client.get("/api/v1/enroll").json()["items"]] == [e["id"]]


def test_download_is_refused_when_the_agent_changed_after_approval(client, agent_dir):
    e = diagnose(client).json()
    client.post(f"/api/v1/enroll/{e['id']}/approve")
    (agent_dir / "InventoryAgent.exe").write_bytes(fake_pe() + b"rebuilt")
    stale = client.get(f"/api/v1/enroll/{e['id']}/package")
    assert stale.status_code == 409 and "Approve again" in stale.json()["detail"]
    assert client.post(f"/api/v1/enroll/{e['id']}/approve").status_code == 200       # re-approve takes the new hash
    assert client.get(f"/api/v1/enroll/{e['id']}/package").status_code == 200


def test_reject_revokes_a_download(client, agent_dir):
    e = diagnose(client).json()
    client.post(f"/api/v1/enroll/{e['id']}/approve")
    assert client.post(f"/api/v1/enroll/{e['id']}/reject").json()["status"] == "rejected"
    assert client.get(f"/api/v1/enroll/{e['id']}/package").status_code == 409
    assert client.post(f"/api/v1/enroll/{e['id']}/approve").status_code == 409


def test_unsupported_machine_is_recorded_but_cannot_be_approved(client, agent_dir):
    e = diagnose(client, FREEBSD).json()
    assert e["status"] == "unsupported" and e["variant"] is None and e["supported"] is False
    assert client.post(f"/api/v1/enroll/{e['id']}/approve").status_code == 409
    assert client.get(f"/api/v1/enroll/{e['id']}/package").status_code == 409


def test_approve_says_why_it_cannot_build(client, monkeypatch):
    monkeypatch.setattr(settings, "enroll_agent_connection_string", "")
    e = diagnose(client).json()
    r = client.post(f"/api/v1/enroll/{e['id']}/approve")
    assert r.status_code == 409 and "ENROLL_AGENT_CONNECTION_STRING" in r.json()["detail"]
    assert client.get(f"/api/v1/enroll/{e['id']}").json()["status"] == "pending"


def test_diagnose_needs_the_ingest_key_when_one_is_set(client, monkeypatch):
    monkeypatch.setattr(settings, "ingest_api_key", "k3y")
    assert diagnose(client).status_code == 401
    assert diagnose(client, headers={"X-API-Key": "k3y"}).status_code == 201


def test_pending_requests_are_capped(client, monkeypatch):
    monkeypatch.setattr(settings, "enroll_max_pending", 2)
    assert [diagnose(client).status_code for _ in range(3)] == [201, 201, 429]


def test_status_and_script_endpoints(client, agent_dir):
    s = client.get("/api/v1/enroll/status").json()
    assert s["can_build"] and s["problems"] == [] and s["local_only"] is True
    assert {v["id"] for v in s["variants"]} == {"windows-x64", "windows-arm64-x64", "linux-x64", "linux-arm64", "linux-arm",
                                                "linux-x86", "macos-x64", "macos-arm64"}
    assert s["unix_can_build"] is True
    script = client.get("/api/v1/enroll/bootstrap.ps1")
    assert script.status_code == 200 and "/api/v1/enroll/diagnose" in script.text and "testserver" in script.text
    assert client.get("/api/v1/enroll/00000000-0000-0000-0000-000000000000").status_code == 404
    assert client.get("/api/v1/enroll/not-a-uuid").status_code == 422


def test_ai_opinion_is_stored_with_the_request(client, agent_dir, monkeypatch):
    monkeypatch.setattr(enroll, "ask_ai", lambda f, c=None: {"ran": True, "model": "m", "os_family": "windows",
                                                              "arch": "x64", "confidence": 0.9, "agrees": True})
    e = diagnose(client).json()
    assert e["ai"]["model"] == "m" and e["source"] == "rules"
    assert json.loads(json.dumps(client.get(f"/api/v1/enroll/{e['id']}").json()["ai"]))["agrees"] is True


# ------------------------------------------------------------------------------------------- Linux / macOS packages


def unpack(data: bytes) -> dict[str, tuple[bytes, int]]:
    tf = tarfile.open(fileobj=io.BytesIO(data), mode="r:gz")
    return {m.name: (tf.extractfile(m).read(), m.mode) for m in tf.getmembers()}


def test_unix_package_contents_and_baked_installer(monkeypatch):
    monkeypatch.setattr(settings, "ingest_api_key", "k3y")
    files = unpack(enroll.build_package("linux-arm", "http://10.0.0.5:8080", "cron"))
    assert set(files) == {"install.sh", "README.txt", "SHA256SUMS.txt", "agent/inventory_agent.py", "agent/agent.conf"}
    conf = files["agent/agent.conf"][0].decode()
    assert "ServerUrl=http://10.0.0.5:8080" in conf and "ApiKey=k3y" in conf
    assert files["agent/agent.conf"][1] == 0o600 and files["install.sh"][1] == 0o755
    sh = files["install.sh"][0].decode()
    assert 'VARIANT="linux-arm"' in sh and 'INIT="cron"' in sh and "__" not in sh.split("HERE=")[0]
    for line in files["SHA256SUMS.txt"][0].decode().splitlines():
        digest, name = line.split(" *")
        assert hashlib.sha256(files[name][0]).hexdigest() == digest and name != "SHA256SUMS.txt"


def test_unix_package_is_deterministic_and_follows_the_plan():
    a = enroll.build_package("linux-x64", "http://h:1", "systemd")
    assert a == enroll.build_package("linux-x64", "http://h:1", "systemd")
    assert a != enroll.build_package("linux-x64", "http://h:1", "cron")            # different scheduler, different hash
    assert a != enroll.build_package("linux-x64", "http://other:1", "systemd")


def test_installer_scheduler_is_fixed_by_the_os_not_the_report():
    assert 'INIT="launchd"' in enroll.render_install_sh("macos-arm64", "cron")      # macOS is always launchd
    assert 'INIT="cron"' in enroll.render_install_sh("linux-x64", "rm -rf /")      # unknown value falls back


def test_unix_package_needs_a_server_address():
    with pytest.raises(enroll.PackageError):
        enroll.build_package("linux-x64", None, "systemd")


def test_unix_scripts_are_ascii_and_valid_shell():
    for name in ("install.sh", "bootstrap.sh", "inventory_agent.py"):
        (enroll.ASSETS / name).read_bytes().decode("ascii")
    sh = shutil.which("sh")
    if sh:
        for name in ("install.sh", "bootstrap.sh"):
            r = subprocess.run([sh, "-n", str(enroll.ASSETS / name)], capture_output=True, text=True)
            assert r.returncode == 0, r.stderr
    script = enroll.bootstrap_script("http://10.0.0.5:8080/", "sh")
    assert '"http://10.0.0.5:8080"' in script and "__SERVER_URL__" not in script


def test_unix_flow_needs_no_windows_agent(client):
    e = diagnose(client, UBUNTU_FULL).json()
    assert e["status"] == "pending" and e["variant"] == "linux-x64" and e["scheduler"] == "systemd"
    a = client.post(f"/api/v1/enroll/{e['id']}/approve")
    assert a.status_code == 200
    p = client.get(f"/api/v1/enroll/{e['id']}/package")
    assert p.status_code == 200 and p.headers["content-type"] == "application/gzip"
    assert "linux-x64.tar.gz" in p.headers["content-disposition"]
    assert hashlib.sha256(p.content).hexdigest() == a.json()["package_sha256"] == p.headers["x-package-sha256"]
    assert "http://testserver" in unpack(p.content)["agent/agent.conf"][0].decode()


def test_bootstrap_sh_endpoint(client):
    r = client.get("/api/v1/enroll/bootstrap.sh")
    assert r.status_code == 200 and "/api/v1/enroll/diagnose" in r.text and "http://testserver" in r.text


# ------------------------------------------------------------------------------------------- Windows HTTP mode


def test_windows_http_mode_has_no_database_password(agent_dir, monkeypatch):
    monkeypatch.setattr(settings, "enroll_agent_mode", "http")
    monkeypatch.setattr(settings, "enroll_agent_connection_string", "")          # not needed in this mode
    monkeypatch.setattr(settings, "ingest_api_key", "k3y")
    assert enroll.package_problems("windows-x64") == []
    cfg = zipfile.ZipFile(io.BytesIO(enroll.build_package("windows-x64", "http://10.0.0.5:8080"))).read("agent/config.ini").decode()
    assert "ServerUrl=http://10.0.0.5:8080" in cfg and "ApiKey=k3y" in cfg and "ConnectionString" not in cfg and "password" not in cfg
    with pytest.raises(enroll.PackageError):
        enroll.build_package("windows-x64", None)                                  # no address known


def test_windows_http_flow(client, agent_dir, monkeypatch):
    monkeypatch.setattr(settings, "enroll_agent_mode", "http")
    monkeypatch.setattr(settings, "enroll_agent_connection_string", "")
    e = diagnose(client).json()
    assert client.post(f"/api/v1/enroll/{e['id']}/approve").status_code == 200
    p = client.get(f"/api/v1/enroll/{e['id']}/package")
    assert p.status_code == 200
    assert "ServerUrl=http://testserver" in zipfile.ZipFile(io.BytesIO(p.content)).read("agent/config.ini").decode()
