#!/usr/bin/env python3
"""Inventory Agent for Linux and macOS (Python 3.6+, standard library only).

Collects installed software, listening ports, processes and services and sends them as one JSON delivery to the
Asset Inventory Server (POST {ServerUrl}/api/v1/inventory, see docs/COLLECTOR_API.md). Run once per cycle by a
systemd timer, launchd or cron (the installer sets that up). If the server cannot be reached, the delivery is
kept in the buffer folder with its ORIGINAL collection time and replayed on the next run.

    inventory_agent.py --config /etc/inventory-agent/agent.conf          # collect and send once
    inventory_agent.py --config ... --dry-run                            # print the JSON, send nothing

agent.conf (INI, section [agent]): ServerUrl, ApiKey (optional), BufferDirectory, CollectInstalledSoftware.
Every collector degrades to an empty list when its tool is missing; a missing tool never stops the run.
"""
import argparse
import configparser
import glob
import json
import os
import platform
import re
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone

VERSION = "1.0"
MAX_ROWS = 20000          # per section, so one odd machine cannot build an enormous request
MAX_BUFFERED = 50         # deliveries kept while the server is down (oldest are dropped first)
TOOL_TIMEOUT = 120        # seconds for any one external command


def run(cmd, timeout=TOOL_TIMEOUT):
    """stdout of a command as text, or '' if it is missing, fails or times out."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
                           universal_newlines=True, errors="replace")
        return p.stdout if p.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError, ValueError):
        return ""


def have(tool):
    return any(os.access(os.path.join(d, tool), os.X_OK) for d in os.environ.get("PATH", "").split(os.pathsep))


def read_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return ""


def os_release():
    out = {}
    for line in read_file("/etc/os-release").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            out[k] = v.strip().strip('"')
    return out


# ------------------------------------------------------------------------------------------------ identity


def machine_info():
    system = platform.system()
    hostname = socket.gethostname()
    machine_id = None
    if system == "Linux":
        raw = (read_file("/etc/machine-id") or read_file("/var/lib/dbus/machine-id")).strip()
        if re.fullmatch(r"[0-9a-fA-F]{32}", raw):
            machine_id = str(uuid.UUID(raw))
        rel = os_release()
        os_text = rel.get("PRETTY_NAME") or "Linux"
        os_text = "%s (kernel %s)" % (os_text, platform.release())
    elif system == "Darwin":
        m = re.search(r'"IOPlatformUUID" = "([0-9A-Fa-f-]{36})"', run(["ioreg", "-rd1", "-c", "IOPlatformExpertDevice"]))
        if m:
            machine_id = str(uuid.UUID(m.group(1)))
        os_text = "macOS %s" % (platform.mac_ver()[0] or run(["sw_vers", "-productVersion"]).strip())
    else:
        os_text = "%s %s" % (system, platform.release())
    arch = {"x86_64": "x64", "amd64": "x64", "aarch64": "arm64", "arm64": "arm64"}.get(platform.machine().lower())
    if arch is None:
        m = platform.machine().lower()
        arch = "arm" if m.startswith("arm") else "x86" if m in ("i386", "i486", "i586", "i686") else m
    info = {"hostname": hostname, "os": os_text, "arch": arch, "os_family": system.lower()}
    if machine_id:
        info["id"] = machine_id        # without one the server derives the id from the hostname
    return info


# ------------------------------------------------------------------------------------------------ software


def software_dpkg():
    out = run(["dpkg-query", "-W", "-f", "${Package}\t${Version}\t${Maintainer}\t${db:Status-Abbrev}\n"])
    rows = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 4 and parts[3].strip().startswith("ii"):
            rows.append({"name": parts[0], "version": parts[1], "publisher": parts[2] or None})
    return rows


def software_rpm():
    out = run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"])
    rows = []
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) >= 2 and parts[0] and parts[0] != "gpg-pubkey":
            vendor = parts[2] if len(parts) > 2 and parts[2] != "(none)" else None
            rows.append({"name": parts[0], "version": parts[1], "publisher": vendor})
    return rows


def software_apk():
    rows = []
    for line in run(["apk", "info", "-v"]).splitlines():
        m = re.match(r"^(.+?)-(\d[^-]*-r\d+|\d.*)$", line.strip())
        if m:
            rows.append({"name": m.group(1), "version": m.group(2), "publisher": None})
    return rows


def software_pacman():
    rows = []
    for line in run(["pacman", "-Q"]).splitlines():
        parts = line.split()
        if len(parts) == 2:
            rows.append({"name": parts[0], "version": parts[1], "publisher": None})
    return rows


def software_macos():
    rows = []
    out = run(["system_profiler", "SPApplicationsDataType", "-json"], timeout=300)
    try:
        for app in json.loads(out).get("SPApplicationsDataType", []):
            if app.get("_name"):
                signer = app.get("signed_by")
                publisher = signer[0] if isinstance(signer, list) and signer else app.get("obtained_from")
                rows.append({"name": app["_name"], "version": app.get("version"), "publisher": publisher})
    except ValueError:
        pass
    if have("brew"):
        for line in run(["brew", "list", "--versions"]).splitlines():
            parts = line.split()
            if len(parts) >= 2:
                rows.append({"name": parts[0], "version": parts[-1], "publisher": "Homebrew"})
    return rows


def installed_software():
    if platform.system() == "Darwin":
        return software_macos()
    for tool, fn in (("dpkg-query", software_dpkg), ("rpm", software_rpm), ("apk", software_apk),
                     ("pacman", software_pacman)):
        if have(tool):
            return fn()
    return []


# ------------------------------------------------------------------------------------------------ ports


def split_addr(text):
    """('0.0.0.0', 22) from '0.0.0.0:22', '[::]:22', '*:22', '127.0.0.53%lo:53'."""
    host, _, port = text.rpartition(":")
    host = host.strip("[]").split("%")[0]
    if host in ("*", ""):
        host = "0.0.0.0"
    return host, port


def ports_linux():
    rows, seen = [], set()
    out = run(["ss", "-H", "-tulnp"]) if have("ss") else ""
    for line in out.splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        proto = f[0].upper()
        host, port = split_addr(f[4])
        if not port.isdigit():
            continue
        proc = re.search(r'\(\("([^"]*)",pid=(\d+)', line)
        proto = proto + ("6" if ":" in host else "")
        key = (proto, host, port)
        if key in seen:
            continue
        seen.add(key)
        row = {"protocol": proto, "local_address": host, "port": int(port)}
        if proc:
            row["process_name"] = proc.group(1)
            row["pid"] = int(proc.group(2))
            exe = safe_readlink("/proc/%s/exe" % proc.group(2))
            if exe:
                row["path"] = exe
        rows.append(row)
    return rows


def ports_lsof():
    rows, seen = [], set()
    for args, proto in ((["-nP", "-iTCP", "-sTCP:LISTEN"], "TCP"), (["-nP", "-iUDP"], "UDP")):
        for line in run(["lsof"] + args).splitlines()[1:]:
            f = line.split()
            if len(f) < 9:
                continue
            host, port = split_addr(f[8])
            if not port.isdigit():
                continue
            p = proto + ("6" if ":" in host else "")
            if (p, host, port) in seen:
                continue
            seen.add((p, host, port))
            rows.append({"protocol": p, "local_address": host, "port": int(port), "process_name": f[0],
                         "pid": int(f[1]) if f[1].isdigit() else None})
    return rows


def listening_ports():
    return ports_lsof() if platform.system() == "Darwin" else ports_linux()


def safe_readlink(path):
    try:
        return os.readlink(path)
    except OSError:
        return None


# ------------------------------------------------------------------------------------------------ processes, services


def processes():
    rows = []
    for line in run(["ps", "-axo", "pid=,comm="]).splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) == 2 and parts[0].isdigit():
            pid = int(parts[0])
            name = os.path.basename(parts[1].strip()) or parts[1].strip()
            row = {"name": name, "pid": pid}
            path = safe_readlink("/proc/%d/exe" % pid) if platform.system() == "Linux" else None
            if path:
                row["path"] = path
            elif parts[1].startswith("/"):
                row["path"] = parts[1].strip()
            rows.append(row)
    return rows


def services_systemd():
    states = {}
    for line in run(["systemctl", "list-unit-files", "--type=service", "--no-legend", "--no-pager", "--plain"]).splitlines():
        f = line.split()
        if len(f) >= 2:
            states[f[0]] = f[1]
    rows = []
    for line in run(["systemctl", "list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"]).splitlines():
        f = line.split(None, 4)
        if len(f) >= 4 and f[0].endswith(".service"):
            rows.append({"name": f[0][:-8], "display_name": f[4].strip() if len(f) > 4 else None,
                         "status": f[3], "start_type": states.get(f[0])})
    return rows


def services_launchd():
    rows = []
    for line in run(["launchctl", "list"]).splitlines()[1:]:
        f = line.split(None, 2)
        if len(f) == 3:
            rows.append({"name": f[2], "display_name": None, "status": "Running" if f[0] != "-" else "Stopped",
                         "start_type": None})
    return rows


def services():
    if platform.system() == "Darwin":
        return services_launchd()
    return services_systemd() if have("systemctl") else []


# ------------------------------------------------------------------------------------------------ delivery


def collect(cfg):
    payload = {"collected_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "agent": "unix-" + VERSION}
    info = machine_info()
    payload["machine"] = {k: info[k] for k in ("id", "hostname", "os", "arch", "os_family") if k in info}
    if cfg.getboolean("CollectInstalledSoftware", True):
        payload["installed_software"] = installed_software()[:MAX_ROWS]
    payload["listening_ports"] = listening_ports()[:MAX_ROWS]
    payload["processes"] = processes()[:MAX_ROWS]
    payload["services"] = services()[:MAX_ROWS]
    return payload


def post(url, body, key):
    headers = {"Content-Type": "application/json; charset=utf-8"}
    if key:
        headers["X-API-Key"] = key
    req = urllib.request.Request(url.rstrip("/") + "/api/v1/inventory", data=body, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.status


def send_or_buffer(payload, cfg, buffer_dir):
    """Replay older buffered deliveries first (oldest first), then this one. 400/413/422 are dropped: a bad
    body will never succeed, and one rejected file must not block the rest."""
    url, key = cfg["ServerUrl"], cfg.get("ApiKey", "")
    os.makedirs(buffer_dir, exist_ok=True)
    pending = sorted(glob.glob(os.path.join(buffer_dir, "*.json")))
    new_path = os.path.join(buffer_dir, "%s-%s.json" % (payload["collected_at"].replace(":", ""), uuid.uuid4().hex[:8]))
    with open(new_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh)
    pending.append(new_path)
    sent = 0
    for path in pending:
        try:
            with open(path, "rb") as fh:
                post(url, fh.read(), key)
        except urllib.error.HTTPError as exc:
            if exc.code not in (400, 413, 422):      # only a body the server will never accept is dropped
                log("server answered HTTP %s%s; kept for the next run" % (exc.code, " (check ApiKey)" if exc.code in (401, 403) else ""))
                break
            log("server rejected %s with HTTP %s; dropped" % (os.path.basename(path), exc.code))
            os.remove(path)
            continue
        except (urllib.error.URLError, OSError, socket.timeout):
            break
        os.remove(path)
        sent += 1
    left = sorted(glob.glob(os.path.join(buffer_dir, "*.json")))
    for old in left[:-MAX_BUFFERED]:
        os.remove(old)
    return sent, min(len(left), MAX_BUFFERED)


def log(msg):
    print("%s inventory-agent: %s" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg), flush=True)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--config", default="/etc/inventory-agent/agent.conf")
    ap.add_argument("--dry-run", action="store_true", help="print the JSON and send nothing")
    args = ap.parse_args(argv)

    parser = configparser.ConfigParser(interpolation=None)
    if not parser.read(args.config, encoding="utf-8") and not args.dry_run:
        log("cannot read %s" % args.config)
        return 2
    cfg = parser["agent"] if parser.has_section("agent") else parser["DEFAULT"]
    payload = collect(cfg)
    if args.dry_run:
        try:
            print(json.dumps(payload, indent=2))
            sys.stdout.flush()
        except BrokenPipeError:      # e.g. "| head": the reader closed early, which is fine
            try:
                sys.stdout = open(os.devnull, "w")
            except OSError:
                pass
        return 0
    if not cfg.get("ServerUrl"):
        log("ServerUrl is not set in %s" % args.config)
        return 2
    buffer_dir = cfg.get("BufferDirectory", "/var/lib/inventory-agent/buffer")
    sent, waiting = send_or_buffer(payload, cfg, buffer_dir)
    log("sent %d delivery(ies); %d waiting for the server" % (sent, waiting))
    return 0 if waiting == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
