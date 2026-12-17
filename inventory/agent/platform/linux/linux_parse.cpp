#include "linux_parse.h"

#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace linuxparse {

static std::vector<std::string> Lines(const std::string& text) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t e = text.find('\n', pos);
        if (e == std::string::npos) e = text.size();
        std::string l = text.substr(pos, e - pos);
        if (!l.empty() && l.back() == '\r') l.pop_back();
        out.push_back(std::move(l));
        pos = e + 1;
    }
    return out;
}
static std::string Trim(const std::string& s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t' || s[a] == '\r' || s[a] == '\n')) ++a;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n')) --b;
    return s.substr(a, b - a);
}
static std::vector<std::string> Fields(const std::string& s, size_t maxFields = 0) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && (s[i] == ' ' || s[i] == '\t')) ++i;
        if (i >= s.size()) break;
        if (maxFields && out.size() + 1 == maxFields) { out.push_back(Trim(s.substr(i))); break; }
        size_t j = i;
        while (j < s.size() && s[j] != ' ' && s[j] != '\t') ++j;
        out.push_back(s.substr(i, j - i));
        i = j;
    }
    return out;
}
static std::vector<std::string> SplitTab(const std::string& s) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (true) {
        size_t e = s.find('\t', pos);
        if (e == std::string::npos) { out.push_back(s.substr(pos)); break; }
        out.push_back(s.substr(pos, e - pos));
        pos = e + 1;
    }
    return out;
}

// ---------------------------------------------------------------------------------------------- identity
std::map<std::string, std::string> OsRelease(const std::string& text) {
    std::map<std::string, std::string> out;
    for (auto& l : Lines(text)) {
        if (l.empty() || l[0] == '#') continue;
        size_t eq = l.find('=');
        if (eq == std::string::npos) continue;
        std::string v = Trim(l.substr(eq + 1));
        if (v.size() >= 2 && (v.front() == '"' || v.front() == '\'') && v.back() == v.front()) v = v.substr(1, v.size() - 2);
        out[Trim(l.substr(0, eq))] = v;
    }
    return out;
}

std::string MachineIdToUuid(const std::string& raw) {
    std::string h = Trim(raw);
    if (h.size() != 32) return "";
    for (char c : h)
        if (!isxdigit((unsigned char)c)) return "";
    for (auto& c : h) c = (char)tolower((unsigned char)c);
    return h.substr(0, 8) + "-" + h.substr(8, 4) + "-" + h.substr(12, 4) + "-" + h.substr(16, 4) + "-" + h.substr(20);
}

// ---------------------------------------------------------------------------------------------- software
std::vector<Soft> Dpkg(const std::string& status) {
    std::vector<Soft> out;
    std::string name, version, maint, st;
    auto flush = [&]() {
        // "install ok installed" (or "hold ok installed"): the third word is the package state
        auto w = Fields(st);
        if (!name.empty() && w.size() == 3 && w[2] == "installed" && (w[0] == "install" || w[0] == "hold"))
            out.push_back({name, version, maint});
        name.clear(); version.clear(); maint.clear(); st.clear();
    };
    for (auto& l : Lines(status)) {
        if (l.empty()) { flush(); continue; }
        if (l[0] == ' ' || l[0] == '\t') continue;  // continuation of a multi-line field
        size_t c = l.find(':');
        if (c == std::string::npos) continue;
        std::string k = l.substr(0, c), v = Trim(l.substr(c + 1));
        if (k == "Package") name = v;
        else if (k == "Version") version = v;
        else if (k == "Maintainer") maint = v;
        else if (k == "Status") st = v;
    }
    flush();
    return out;
}

std::vector<Soft> Apk(const std::string& db) {
    std::vector<Soft> out;
    Soft cur;
    auto flush = [&]() { if (!cur.name.empty()) out.push_back(cur); cur = Soft{}; };
    for (auto& l : Lines(db)) {
        if (l.empty()) { flush(); continue; }
        if (l.size() < 2 || l[1] != ':') continue;
        std::string v = l.substr(2);
        if (l[0] == 'P') cur.name = v;
        else if (l[0] == 'V') cur.version = v;
        else if (l[0] == 'm') cur.publisher = v;
    }
    flush();
    return out;
}

std::vector<Soft> Rpm(const std::string& qf) {
    std::vector<Soft> out;
    for (auto& l : Lines(qf)) {
        auto f = SplitTab(l);
        if (f.size() < 2 || f[0].empty() || f[0] == "gpg-pubkey") continue;
        std::string vendor = f.size() > 2 && f[2] != "(none)" ? f[2] : "";
        out.push_back({f[0], f[1], vendor});
    }
    return out;
}

bool PacmanDesc(const std::string& desc, Soft& out) {
    out = Soft{};
    auto ls = Lines(desc);
    for (size_t i = 0; i + 1 < ls.size(); ++i) {
        if (ls[i] == "%NAME%") out.name = Trim(ls[i + 1]);
        else if (ls[i] == "%VERSION%") out.version = Trim(ls[i + 1]);
        else if (ls[i] == "%PACKAGER%") out.publisher = Trim(ls[i + 1]);
    }
    return !out.name.empty();
}

// ---------------------------------------------------------------------------------------------- sockets
std::string FormatIPv6(const unsigned char b[16]) {
    unsigned short g[8];
    for (int i = 0; i < 8; ++i) g[i] = (unsigned short)((b[2 * i] << 8) | b[2 * i + 1]);
    bool mapped = g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0xffff;
    if (mapped) {
        char t[64];
        snprintf(t, sizeof t, "::ffff:%d.%d.%d.%d", b[12], b[13], b[14], b[15]);
        return t;
    }
    int bestStart = -1, bestLen = 0;  // longest run of zero groups, at least 2 long
    for (int i = 0; i < 8;) {
        if (g[i] != 0) { ++i; continue; }
        int j = i;
        while (j < 8 && g[j] == 0) ++j;
        if (j - i > bestLen) { bestStart = i; bestLen = j - i; }
        i = j;
    }
    if (bestLen < 2) bestStart = -1;
    std::string out;
    for (int i = 0; i < 8; ++i) {
        if (i == bestStart) { out += "::"; i += bestLen - 1; continue; }
        char t[8];
        snprintf(t, sizeof t, "%x", g[i]);
        if (!out.empty() && out.back() != ':') out += ':';
        out += t;
    }
    return out.empty() ? "::" : out;
}

static int HexVal(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static bool HexBytes(const std::string& h, unsigned char* out, size_t n) {  // 2n hex chars -> n bytes
    if (h.size() != 2 * n) return false;
    for (size_t i = 0; i < n; ++i) {
        int a = HexVal(h[2 * i]), b = HexVal(h[2 * i + 1]);
        if (a < 0 || b < 0) return false;
        out[i] = (unsigned char)(a * 16 + b);
    }
    return true;
}

std::vector<NetRow> ProcNet(const std::string& text, bool udp) {
    std::vector<NetRow> out;
    auto ls = Lines(text);
    for (size_t i = 1; i < ls.size(); ++i) {  // first line is the header
        auto f = Fields(ls[i]);
        if (f.size() < 10) continue;
        const std::string& st = f[3];
        if (udp ? st != "07" : st != "0A") continue;
        size_t colon = f[1].find(':');
        if (colon == std::string::npos) continue;
        std::string a = f[1].substr(0, colon), p = f[1].substr(colon + 1);
        NetRow r;
        r.port = (unsigned)strtoul(p.c_str(), nullptr, 16);
        r.inode = strtoul(f[9].c_str(), nullptr, 10);
        unsigned char raw[16];
        if (a.size() == 8 && HexBytes(a, raw, 4)) {                 // IPv4: one 32-bit word, little-endian
            char t[32];
            snprintf(t, sizeof t, "%d.%d.%d.%d", raw[3], raw[2], raw[1], raw[0]);
            r.address = t;
        } else if (a.size() == 32 && HexBytes(a, raw, 16)) {        // IPv6: four 32-bit words, each little-endian
            unsigned char b[16];
            for (int w = 0; w < 4; ++w)
                for (int k = 0; k < 4; ++k) b[w * 4 + k] = raw[w * 4 + (3 - k)];
            r.address = FormatIPv6(b);
        } else {
            continue;
        }
        out.push_back(r);
    }
    return out;
}

long SocketInode(const std::string& link) {
    static const char kPrefix[] = "socket:[";
    if (link.compare(0, sizeof kPrefix - 1, kPrefix) != 0 || link.empty() || link.back() != ']') return -1;
    std::string n = link.substr(sizeof kPrefix - 1, link.size() - sizeof kPrefix);
    if (n.empty()) return -1;
    for (char c : n)
        if (c < '0' || c > '9') return -1;
    return atol(n.c_str());
}

// ---------------------------------------------------------------------------------------------- systemd
std::vector<Svc> Systemd(const std::string& units, const std::string& unitFiles) {
    std::map<std::string, std::string> state;
    for (auto& l : Lines(unitFiles)) {
        auto f = Fields(l);
        if (f.size() >= 2) state[f[0]] = f[1];
    }
    std::vector<Svc> out;
    for (auto& l : Lines(units)) {
        auto f = Fields(l, 5);  // UNIT LOAD ACTIVE SUB DESCRIPTION
        if (f.size() < 4) continue;
        const std::string& u = f[0];
        if (u.size() <= 8 || u.compare(u.size() - 8, 8, ".service") != 0) continue;
        auto it = state.find(u);
        out.push_back({u.substr(0, u.size() - 8), f.size() > 4 ? f[4] : "", f[3], it == state.end() ? "" : it->second});
    }
    return out;
}

}  // namespace linuxparse
