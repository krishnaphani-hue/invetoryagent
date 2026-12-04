// Portable agent core. No operating-system calls here: everything goes through platform.h.
#include "agent.h"

#include <algorithm>
#include <cstdio>
#include <exception>
#include <cstdlib>
#include <set>

#include "platform.h"

#ifdef INVENTORY_POSTGRES
#include <libpq-fe.h>
#endif

void Log(const std::string& level, const std::string& msg) {
    plat::LogLine(plat::NowIso() + " [" + level + "] " + msg + "\r\n");
}

// ---------- config ----------
static std::string Trim(std::string s) {
    auto sp = [](unsigned char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
    while (!s.empty() && sp(s.back())) s.pop_back();
    size_t i = 0;
    while (i < s.size() && sp(s[i])) ++i;
    return s.substr(i);
}

Config ParseConfig(const std::string& input, const std::string& defaultBufferDir) {
    Config c;
    c.bufferDir = defaultBufferDir;
    std::string txt = input;
    if (txt.size() >= 3 && (unsigned char)txt[0] == 0xEF && (unsigned char)txt[1] == 0xBB && (unsigned char)txt[2] == 0xBF)
        txt.erase(0, 3);  // strip BOM
    size_t pos = 0;
    while (pos < txt.size()) {
        size_t e = txt.find('\n', pos);
        std::string line = Trim(txt.substr(pos, e == std::string::npos ? std::string::npos : e - pos));
        pos = e == std::string::npos ? txt.size() : e + 1;
        if (line.empty() || line[0] == '#' || line[0] == ';' || line[0] == '[') continue;
        size_t eq = line.find('=');
        if (eq == std::string::npos) continue;
        std::string k = Trim(line.substr(0, eq)), v = Trim(line.substr(eq + 1));
        if (k == "ConnectionString") c.connInfo = v;
        else if (k == "ServerUrl") c.serverUrl = v;
        else if (k == "ApiKey") c.apiKey = v;
        else if (k == "IntervalMinutes") c.intervalMinutes = std::max(1, atoi(v.c_str()));
        else if (k == "CollectInstalledSoftware") c.collectSoftware = (v == "1" || v == "true");
        else if (k == "BufferDirectory") c.bufferDir = v;
    }
    return c;
}

Config LoadConfig() {
    Config c = ParseConfig(plat::ReadFile(plat::ConfigPath()), plat::Join(plat::DataDir(), "buffer"));
    plat::MakeDir(c.bufferDir);
    return c;
}

// ---------- JSON (HTTP mode) ----------
static std::string JStr(const std::string& s) {  // JSON string literal; s is UTF-8
    std::string o = "\"";
    for (unsigned char c : s) {
        switch (c) {
            case '"': o += "\\\""; break;
            case '\\': o += "\\\\"; break;
            case '\n': o += "\\n"; break;
            case '\r': o += "\\r"; break;
            case '\t': o += "\\t"; break;
            default:
                if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
                else o += (char)c;
        }
    }
    return o + "\"";
}
static std::string JOrNull(const std::string& s) { return s.empty() ? "null" : JStr(s); }

// One delivery as the collector API wants it. A section that was not collected is left out, so the server keeps
// the previous one (installed_software is omitted when CollectInstalledSoftware=false).
std::string BuildJson(const Machine& m, const std::string& collectedAt, bool withSoftware, const std::vector<Svc>& svcs,
                      const std::vector<Proc>& procs, const std::vector<Soft>& soft, const std::vector<Port>& ports) {
    std::string j = "{\"collected_at\":\"" + collectedAt + "\",\"machine\":{";
    if (!m.id.empty()) j += "\"id\":" + JStr(m.id) + ",";
    j += "\"hostname\":" + JStr(m.hostname) + ",\"os\":" + JStr(m.os);
    if (!m.os_family.empty()) j += ",\"os_family\":" + JStr(m.os_family);
    if (!m.arch.empty()) j += ",\"arch\":" + JStr(m.arch);
    j += std::string(",\"agent\":\"") + plat::AgentName() + "\"}";
    auto arr = [&](const char* key, size_t n, auto rowFn) {
        j += std::string(",\"") + key + "\":[";
        for (size_t i = 0; i < n; ++i) j += (i ? "," : "") + rowFn(i);
        j += "]";
    };
    if (withSoftware)
        arr("installed_software", soft.size(), [&](size_t i) {
            return "{\"name\":" + JStr(soft[i].name) + ",\"version\":" + JOrNull(soft[i].version) + ",\"publisher\":" + JOrNull(soft[i].publisher) + "}"; });
    arr("listening_ports", ports.size(), [&](size_t i) {
        auto& r = ports[i];
        return "{\"protocol\":" + JStr(r.protocol) + ",\"local_address\":" + JStr(r.address) + ",\"port\":" + std::to_string(r.port) +
               ",\"pid\":" + (r.pid ? std::to_string(r.pid) : std::string("null")) + ",\"process_name\":" + JOrNull(r.name) + ",\"path\":" + JOrNull(r.path) +
               ",\"version\":" + JOrNull(r.version) + "}"; });
    arr("processes", procs.size(), [&](size_t i) {
        auto& p = procs[i];
        return "{\"name\":" + JStr(p.name) + ",\"pid\":" + std::to_string(p.pid) + ",\"path\":" + JOrNull(p.path) + ",\"version\":" + JOrNull(p.version) + "}"; });
    arr("services", svcs.size(), [&](size_t i) {
        auto& s = svcs[i];
        return "{\"name\":" + JStr(s.name) + ",\"display_name\":" + JOrNull(s.display) + ",\"status\":" + JOrNull(s.status) +
               ",\"start_type\":" + JOrNull(s.start) + "}"; });
    return j + "}";
}

// ---------- SQL (PostgreSQL mode) ----------
static std::string Lit(const std::string& s) {  // quoted SQL literal
    std::string o = "'";
    for (char c : s) {
        if (c == '\0') continue;
        if (c == '\'') o += '\'';
        o += c;
    }
    return o + "'";
}
static std::string LitOrNull(const std::string& s) { return s.empty() ? "NULL" : Lit(s); }

std::string BuildScript(const Machine& m, const std::string& collectedAt, const std::vector<Svc>& svcs,
                        const std::vector<Proc>& procs, const std::vector<Soft>& soft, const std::vector<Port>& ports) {
    std::string ts = "'" + collectedAt + "'", mid = Lit(m.id) + "::uuid";
    std::string sql = "BEGIN;SET LOCAL standard_conforming_strings=on;\n";
    sql += "INSERT INTO machines(id,hostname,os,last_seen) VALUES(" + mid + "," + Lit(m.hostname) + "," + Lit(m.os) +
           ",now()) ON CONFLICT (id) DO UPDATE SET last_seen=now(),hostname=EXCLUDED.hostname,os=EXCLUDED.os;\n";
    auto batch = [&](const char* head, size_t total, auto rowFn) {
        for (size_t i = 0; i < total; i += 500) {
            sql += head;
            for (size_t j = i; j < std::min(total, i + 500); ++j) sql += (j > i ? "," : "") + rowFn(j);
            sql += ";\n";
        }
    };
    batch("INSERT INTO services(machine_id,name,display_name,status,start_type,collected_at) VALUES ", svcs.size(),
          [&](size_t j) { auto& s = svcs[j]; return "(" + mid + "," + Lit(s.name) + "," + Lit(s.display) + "," + Lit(s.status) + "," + Lit(s.start) + "," + ts + ")"; });
    batch("INSERT INTO processes(machine_id,name,pid,path,version,collected_at) VALUES ", procs.size(),
          [&](size_t j) { auto& p = procs[j]; return "(" + mid + "," + Lit(p.name) + "," + std::to_string(p.pid) + "," + LitOrNull(p.path) + "," + LitOrNull(p.version) + "," + ts + ")"; });
    batch("INSERT INTO listening_ports(machine_id,protocol,local_address,port,pid,process_name,path,version,collected_at) VALUES ", ports.size(),
          [&](size_t j) { auto& r = ports[j]; return "(" + mid + "," + Lit(r.protocol) + "," + Lit(r.address) + "," + std::to_string(r.port) + "," + std::to_string(r.pid) + "," + LitOrNull(r.name) + "," + LitOrNull(r.path) + "," + LitOrNull(r.version) + "," + ts + ")"; });
    batch("INSERT INTO installed_software(machine_id,name,version,publisher,collected_at) VALUES ", soft.size(),
          [&](size_t j) { auto& s = soft[j]; return "(" + mid + "," + Lit(s.name) + "," + LitOrNull(s.version) + "," + LitOrNull(s.publisher) + "," + ts + ")"; });
    sql += "COMMIT;";
    return sql;
}

// ---------- buffer helpers ----------
static std::string BufferName() {
    std::string name = plat::NowIso();
    for (auto& ch : name) if (ch == ':' || ch == '.' || ch == '-') ch = '_';
    return name;
}

// ---------- PostgreSQL upload with retry + buffer ----------
#ifdef INVENTORY_POSTGRES
static bool RunSql(const Config& cfg, const std::string& sql) {
    PGconn* c = PQconnectdb(cfg.connInfo.c_str());
    bool ok = false;
    if (PQstatus(c) == CONNECTION_OK) {
        PQsetClientEncoding(c, "UTF8");
        PGresult* r = PQexec(c, sql.c_str());
        ok = PQresultStatus(r) == PGRES_COMMAND_OK || PQresultStatus(r) == PGRES_TUPLES_OK;
        if (!ok) Log("WARN", std::string("SQL failed: ") + PQerrorMessage(c));
        PQclear(r);
    } else {
        Log("WARN", std::string("DB connect failed: ") + PQerrorMessage(c));
    }
    PQfinish(c);
    return ok;
}
static bool RunWithRetry(const Config& cfg, const std::string& sql) {
    unsigned delayMs = 2000;
    for (int attempt = 1; attempt <= 4; ++attempt) {
        if (RunSql(cfg, sql)) return true;
        if (attempt == 4) break;
        if (plat::Wait(delayMs)) return false;
        delayMs *= 2;
    }
    return false;
}
static bool Upload(const Config& cfg, const std::string& sql) {
    for (auto& f : plat::ListFiles(cfg.bufferDir, ".sql")) {  // flush older buffered scripts first, oldest first
        std::string full = plat::Join(cfg.bufferDir, f), old = plat::ReadFile(full);
        if (!old.empty() && !RunWithRetry(cfg, old)) goto buffer;
        plat::Remove(full);
    }
    if (RunWithRetry(cfg, sql)) return true;
buffer:
    plat::WriteFile(plat::Join(cfg.bufferDir, BufferName() + ".sql"), sql);
    Log("WARN", "DB unreachable; snapshot buffered");
    return false;
}
#endif

// ---------- HTTP upload with retry + buffer ----------
// Only a body the server will never accept is dropped (400/413/422). A wrong key (401/403), 404, 429 and 5xx keep the
// data buffered: fixing the key or the server must not lose history.
static bool PostOne(const Config& cfg, const std::string& body, bool retry, const char* what) {
    unsigned delayMs = 2000;
    for (int attempt = 1; attempt <= (retry ? 3 : 1); ++attempt) {
        std::string err;
        int st = plat::HttpPost(cfg.serverUrl, cfg.apiKey, body, err);
        if (st >= 200 && st < 300) return true;
        if (st == 400 || st == 413 || st == 422) { Log("ERROR", std::string(what) + " rejected by the server (HTTP " + std::to_string(st) + "); dropped"); return true; }
        Log("WARN", std::string(what) + (st ? " failed: HTTP " + std::to_string(st) + (st == 401 || st == 403 ? " (check ApiKey)" : "") : " not sent: " + err));
        if (attempt == 3 || !retry) break;
        if (plat::Wait(delayMs)) return false;
        delayMs *= 2;
    }
    return false;
}
static bool UploadHttp(const Config& cfg, const std::string& json) {
    bool serverUp = true;
    for (auto& f : plat::ListFiles(cfg.bufferDir, ".json")) {  // names are timestamps, so sorted = oldest first
        std::string full = plat::Join(cfg.bufferDir, f), old = plat::ReadFile(full);
        if (!old.empty() && !PostOne(cfg, old, false, "Buffered snapshot")) { serverUp = false; break; }
        plat::Remove(full);
    }
    if (serverUp && PostOne(cfg, json, true, "Snapshot")) return true;
    plat::WriteFile(plat::Join(cfg.bufferDir, BufferName() + ".json"), json);
    Log("WARN", "Server unreachable or refusing data; snapshot buffered");
    auto left = plat::ListFiles(cfg.bufferDir, ".json");  // keep the newest 50 so a long outage cannot fill the disk
    for (size_t i = 0; left.size() - i > 50; ++i) plat::Remove(plat::Join(cfg.bufferDir, left[i]));
    return false;
}

// ---------- main loop ----------
bool RunAgent(bool once) {
    Config cfg = LoadConfig();
    Machine m = plat::MachineInfo();
    const bool http = !cfg.serverUrl.empty();
#ifndef INVENTORY_POSTGRES
    if (!http) { Log("ERROR", "ServerUrl is not set in the config file, and this build has no PostgreSQL mode"); return false; }
#endif
    Log("INFO", "InventoryAgent started on " + m.hostname + ", interval " + std::to_string(cfg.intervalMinutes) + " min, " +
                    (http ? "HTTP upload to " + cfg.serverUrl : std::string("PostgreSQL upload")));
    bool lastOk = false;
    do {
        try {
            auto svcs = plat::Services();
            auto procs = plat::Processes();
            auto soft = cfg.collectSoftware ? plat::Software() : std::vector<Soft>{};
            auto ports = plat::Ports(procs);
            std::string now = plat::NowIso();
            bool ok;
            if (http) ok = UploadHttp(cfg, BuildJson(m, now, cfg.collectSoftware, svcs, procs, soft, ports));
#ifdef INVENTORY_POSTGRES
            else ok = Upload(cfg, BuildScript(m, now, svcs, procs, soft, ports));
#else
            else ok = false;
#endif
            lastOk = ok;
            if (ok)
                Log("INFO", "Uploaded " + std::to_string(svcs.size()) + " services, " + std::to_string(procs.size()) +
                                " processes, " + std::to_string(soft.size()) + " software items, " +
                                std::to_string(ports.size()) + " ports");
        } catch (const std::exception& e) {
            Log("ERROR", std::string("Cycle failed: ") + e.what());
            lastOk = false;
        }
    } while (!once && !plat::Wait((unsigned)cfg.intervalMinutes * 60 * 1000));
    Log("INFO", "InventoryAgent stopped");
    return lastOk;
}
