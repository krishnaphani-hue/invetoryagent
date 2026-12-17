// Linux implementation of core/platform.h (glibc or musl, no third-party libraries).
// Reads /proc, /etc and package databases directly. Only two external tools are used, both optional:
//   systemctl  (service list)      rpm  (RPM-based distros: the rpm database is not a text file)
//   curl       (only for https:// ServerUrl; plain http:// uses a built-in socket client)
// The parsing is in linux_parse.cpp (tested on any OS); this file is the thin system-call layer.
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>

#include "../../core/platform.h"
#include "linux_parse.h"
#include "platform_linux.h"

// ---------------------------------------------------------------------------------------------- stop + console
static volatile sig_atomic_t gStop = 0;
static bool gConsole = true;  // log lines always go to stdout: journald, cron redirects or a terminal collect them

static void OnSignal(int) { gStop = 1; }
void LinuxInstallSignalHandlers() {
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = OnSignal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);
}
void LinuxSetConsole(bool on) { gConsole = on; }

static std::string Env(const char* name) {
    const char* v = getenv(name);
    return v ? v : "";
}

static bool MkdirP(const std::string& path) {
    if (path.empty()) return false;
    std::string cur;
    for (size_t i = 0; i <= path.size(); ++i) {
        if (i == path.size() || path[i] == '/') {
            if (!cur.empty() && mkdir(cur.c_str(), 0755) != 0 && errno != EEXIST) return false;
        }
        if (i < path.size()) cur += path[i];
    }
    return true;
}

static std::string Run(const char* cmd) {  // stdout of a fixed shell command ("" if it fails or does not exist)
    FILE* p = popen(cmd, "r");
    if (!p) return {};
    std::string out;
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, p)) > 0) out.append(buf, n);
    int rc = pclose(p);
    return rc == 0 ? out : std::string();
}

namespace plat {

// ---------------------------------------------------------------------------------------------- files, time
std::string DataDir() {
    std::string d = Env("INVENTORY_AGENT_DATA");
    if (d.empty()) d = "/var/lib/inventory-agent";
    MkdirP(d);
    return d;
}
std::string ConfigPath() {
    std::string c = Env("INVENTORY_AGENT_CONFIG");
    return c.empty() ? "/etc/inventory-agent/agent.conf" : c;
}
std::string Join(const std::string& dir, const std::string& name) { return dir + "/" + name; }

std::string ReadFile(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");  // /proc files report size 0: read until EOF
    if (!f) return {};
    std::string s;
    char buf[16384];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, n);
    fclose(f);
    return s;
}
bool WriteFile(const std::string& path, const std::string& data, bool append) {
    FILE* f = fopen(path.c_str(), append ? "ab" : "wb");
    if (!f) return false;
    bool ok = fwrite(data.data(), 1, data.size(), f) == data.size();
    ok = (fclose(f) == 0) && ok;
    return ok;
}
bool MakeDir(const std::string& path) { return MkdirP(path); }
bool Remove(const std::string& path) { return unlink(path.c_str()) == 0; }

std::vector<std::string> ListFiles(const std::string& dir, const std::string& ext) {
    std::set<std::string> names;
    if (DIR* d = opendir(dir.c_str())) {
        while (dirent* e = readdir(d)) {
            std::string n = e->d_name;
            if (n.size() > ext.size() && n.compare(n.size() - ext.size(), ext.size(), ext) == 0) names.insert(n);
        }
        closedir(d);
    }
    return {names.begin(), names.end()};
}

std::string NowIso() {
    timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    tm t;
    time_t sec = ts.tv_sec;
    gmtime_r(&sec, &t);
    char b[48];
    snprintf(b, sizeof b, "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour,
             t.tm_min, t.tm_sec, ts.tv_nsec / 1000000);
    return b;
}

bool Wait(unsigned ms) {  // sleeps in short slices so SIGTERM/SIGINT end it within 200 ms
    unsigned waited = 0;
    while (!gStop && waited < ms) {
        unsigned slice = std::min(200u, ms - waited);
        timespec ts{(time_t)(slice / 1000), (long)(slice % 1000) * 1000000L};
        nanosleep(&ts, nullptr);
        waited += slice;
    }
    return gStop != 0;
}

void LogLine(const std::string& line) {
    if (!gConsole) return;
    std::string l = line;
    while (!l.empty() && (l.back() == '\n' || l.back() == '\r')) l.pop_back();
    l += '\n';
    fwrite(l.data(), 1, l.size(), stdout);
    fflush(stdout);
}
const char* AgentName() { return "linux-cpp"; }

// ---------------------------------------------------------------------------------------------- HTTP
struct Url { std::string scheme, host, port, path; };
static bool ParseUrl(std::string u, Url& out) {
    while (!u.empty() && u.back() == '/') u.pop_back();
    size_t s = u.find("://");
    if (s == std::string::npos) return false;
    out.scheme = u.substr(0, s);
    std::string rest = u.substr(s + 3);
    size_t slash = rest.find('/');
    std::string hostport = rest.substr(0, slash);
    out.path = (slash == std::string::npos ? "" : rest.substr(slash)) + "/api/v1/inventory";
    if (hostport.empty()) return false;
    if (hostport[0] == '[') {  // [::1]:8080
        size_t e = hostport.find(']');
        if (e == std::string::npos) return false;
        out.host = hostport.substr(1, e - 1);
        out.port = e + 2 < hostport.size() ? hostport.substr(e + 2) : "";
    } else {
        size_t c = hostport.rfind(':');
        out.host = c == std::string::npos ? hostport : hostport.substr(0, c);
        out.port = c == std::string::npos ? "" : hostport.substr(c + 1);
    }
    if (out.port.empty()) out.port = out.scheme == "https" ? "443" : "80";
    return out.scheme == "http" || out.scheme == "https";
}

static int ConnectTo(const Url& u, std::string& err) {
    addrinfo hints;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    int rc = getaddrinfo(u.host.c_str(), u.port.c_str(), &hints, &res);
    if (rc != 0) { err = std::string("cannot resolve ") + u.host + ": " + gai_strerror(rc); return -1; }
    int fd = -1;
    for (addrinfo* a = res; a && fd < 0; a = a->ai_next) {
        int s = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (s < 0) continue;
        int fl = fcntl(s, F_GETFL, 0);
        fcntl(s, F_SETFL, fl | O_NONBLOCK);
        int c = connect(s, a->ai_addr, a->ai_addrlen);
        if (c != 0 && errno == EINPROGRESS) {
            pollfd p{s, POLLOUT, 0};
            int pr = poll(&p, 1, 10000);  // 10 s to connect
            int soerr = 0;
            socklen_t sl = sizeof soerr;
            if (pr == 1 && getsockopt(s, SOL_SOCKET, SO_ERROR, &soerr, &sl) == 0 && soerr == 0) c = 0;
            else errno = pr == 0 ? ETIMEDOUT : (soerr ? soerr : errno);
        }
        if (c == 0) {
            fcntl(s, F_SETFL, fl);
            timeval tv{30, 0};  // 30 s per send, 60 s for the answer
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
            tv.tv_sec = 60;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            fd = s;
        } else {
            err = std::string("connect failed: ") + strerror(errno);
            close(s);
        }
    }
    freeaddrinfo(res);
    return fd;
}

static int HttpPostPlain(const Url& u, const std::string& apiKey, const std::string& body, std::string& err) {
    int fd = ConnectTo(u, err);
    if (fd < 0) return 0;
    std::string req = "POST " + u.path + " HTTP/1.1\r\nHost: " + u.host + (u.port == "80" ? "" : ":" + u.port) +
                      "\r\nUser-Agent: InventoryAgent/2.0\r\nContent-Type: application/json; charset=utf-8\r\n" +
                      (apiKey.empty() ? "" : "X-API-Key: " + apiKey + "\r\n") +
                      "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n";
    req += body;
    size_t sent = 0;
    while (sent < req.size()) {
        ssize_t n = send(fd, req.data() + sent, req.size() - sent, MSG_NOSIGNAL);
        if (n <= 0) { err = std::string("send failed: ") + strerror(errno); close(fd); return 0; }
        sent += (size_t)n;
    }
    std::string head;
    char buf[1024];
    while (head.find("\r\n") == std::string::npos && head.size() < 4096) {
        ssize_t n = recv(fd, buf, sizeof buf, 0);
        if (n <= 0) break;
        head.append(buf, (size_t)n);
    }
    close(fd);
    int status = 0;  // "HTTP/1.1 201 Created"
    if (head.compare(0, 5, "HTTP/") == 0) {
        size_t sp = head.find(' ');
        if (sp != std::string::npos) status = atoi(head.c_str() + sp + 1);
    }
    if (status == 0) err = head.empty() ? "no answer from the server" : "unexpected answer from the server";
    return status;
}

// https:// goes through curl: a TLS library cannot be linked into a static, dependency-free binary. The key goes to curl
// in a private (0600) config file that is deleted right after, never on the command line.
static int HttpPostCurl(const Url& u, const std::string& apiKey, const std::string& body, std::string& err) {
    if (access("/usr/bin/curl", X_OK) != 0 && access("/bin/curl", X_OK) != 0 && access("/usr/local/bin/curl", X_OK) != 0) {
        err = "https:// needs curl, which is not installed (or use an http:// ServerUrl)";
        return 0;
    }
    std::string dir = DataDir(), bodyFile = dir + "/post.tmp", cfgFile = dir + "/curl.tmp";
    auto esc = [](const std::string& s) {
        std::string o;
        for (char c : s) { if (c == '"' || c == '\\') o += '\\'; if (c != '\n' && c != '\r') o += c; }
        return o;
    };
    std::string cfg = "silent\nshow-error\noutput = \"/dev/null\"\nwrite-out = \"%{http_code}\"\nmax-time = 60\nconnect-timeout = 10\n"
                      "request = \"POST\"\nurl = \"" + esc(u.scheme + "://" + u.host + ":" + u.port + u.path) + "\"\n"
                      "header = \"Content-Type: application/json; charset=utf-8\"\n";
    if (!apiKey.empty()) cfg += "header = \"X-API-Key: " + esc(apiKey) + "\"\n";
    cfg += "data-binary = \"@" + esc(bodyFile) + "\"\n";
    int fd = open(cfgFile.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) { err = "cannot write curl config"; return 0; }
    bool ok = write(fd, cfg.data(), cfg.size()) == (ssize_t)cfg.size();
    close(fd);
    if (!ok || !WriteFile(bodyFile, body, false)) { unlink(cfgFile.c_str()); err = "cannot write temp files in " + dir; return 0; }
    chmod(bodyFile.c_str(), 0600);
    std::string out = Run(("curl -K '" + cfgFile + "' 2>/dev/null").c_str());
    unlink(cfgFile.c_str());
    unlink(bodyFile.c_str());
    int status = atoi(out.c_str());
    if (status == 0) err = "curl could not reach the server";
    return status;
}

int HttpPost(const std::string& serverUrl, const std::string& apiKey, const std::string& body, std::string& err) {
    Url u;
    if (!ParseUrl(serverUrl, u)) { err = "ServerUrl is not a valid http(s) address"; return 0; }
    return u.scheme == "https" ? HttpPostCurl(u, apiKey, body, err) : HttpPostPlain(u, apiKey, body, err);
}

// ---------------------------------------------------------------------------------------------- identity
static const char* ArchName() {
    utsname u;
    if (uname(&u) != 0) return "";
    std::string m = u.machine;
    if (m == "x86_64" || m == "amd64") return "x64";
    if (m == "aarch64" || m == "arm64") return "arm64";
    if (m.compare(0, 3, "arm") == 0) return "arm";
    if (m.size() == 4 && m[0] == 'i' && m[2] == '8' && m[3] == '6') return "x86";
    return "";
}

Machine MachineInfo() {
    Machine m;
    m.os_family = "linux";
    m.arch = ArchName();
    char host[256] = "";
    if (gethostname(host, sizeof host - 1) != 0) strcpy(host, "unknown");
    m.hostname = host;
    std::string id = ReadFile("/etc/machine-id");
    if (linuxparse::MachineIdToUuid(id).empty()) id = ReadFile("/var/lib/dbus/machine-id");
    m.id = linuxparse::MachineIdToUuid(id);  // empty: the server derives an id from the host name
    auto rel = linuxparse::OsRelease(ReadFile("/etc/os-release"));
    std::string pretty = rel.count("PRETTY_NAME") ? rel["PRETTY_NAME"] : "Linux";
    utsname u;
    m.os = pretty + (uname(&u) == 0 ? std::string(" (kernel ") + u.release + ")" : "");
    return m;
}

// ---------------------------------------------------------------------------------------------- services, processes
std::vector<Svc> Services() {
    if (access("/run/systemd/system", F_OK) != 0) return {};  // not booted with systemd
    std::string units = Run("systemctl list-units --type=service --all --no-legend --no-pager --plain 2>/dev/null");
    std::string files = Run("systemctl list-unit-files --type=service --no-legend --no-pager --plain 2>/dev/null");
    return linuxparse::Systemd(units, files);
}

static bool AllDigits(const char* s) {
    if (!*s) return false;
    for (; *s; ++s)
        if (*s < '0' || *s > '9') return false;
    return true;
}
static std::string ReadLink(const std::string& p) {
    char buf[PATH_MAX];
    ssize_t n = readlink(p.c_str(), buf, sizeof buf - 1);
    return n > 0 ? std::string(buf, (size_t)n) : std::string();
}

std::vector<Proc> Processes() {
    std::vector<Proc> out;
    DIR* d = opendir("/proc");
    if (!d) return out;
    while (dirent* e = readdir(d)) {
        if (!AllDigits(e->d_name)) continue;
        std::string base = std::string("/proc/") + e->d_name;
        std::string comm = ReadFile(base + "/comm");
        while (!comm.empty() && (comm.back() == '\n' || comm.back() == '\r')) comm.pop_back();
        if (comm.empty()) continue;  // exited while we were scanning
        Proc p;
        p.name = comm;
        p.pid = (unsigned)atol(e->d_name);
        p.path = ReadLink(base + "/exe");  // empty for kernel threads, and for other users' processes unless root
        if (p.path.size() > 10 && p.path.compare(p.path.size() - 10, 10, " (deleted)") == 0) p.path.resize(p.path.size() - 10);
        out.push_back(std::move(p));
    }
    closedir(d);
    std::sort(out.begin(), out.end(), [](const Proc& a, const Proc& b) { return a.pid < b.pid; });
    return out;
}

// ---------------------------------------------------------------------------------------------- ports
// socket inode -> owning pid, from /proc/<pid>/fd (complete as root; other users' sockets stay unowned otherwise)
static std::map<unsigned long, unsigned> InodeOwners(const std::set<unsigned long>& wanted) {
    std::map<unsigned long, unsigned> owner;
    if (wanted.empty()) return owner;
    DIR* d = opendir("/proc");
    if (!d) return owner;
    while (dirent* e = readdir(d)) {
        if (!AllDigits(e->d_name)) continue;
        std::string fdDir = std::string("/proc/") + e->d_name + "/fd";
        DIR* f = opendir(fdDir.c_str());
        if (!f) continue;
        while (dirent* fe = readdir(f)) {
            if (fe->d_name[0] == '.') continue;
            long ino = linuxparse::SocketInode(ReadLink(fdDir + "/" + fe->d_name));
            if (ino >= 0 && wanted.count((unsigned long)ino) && !owner.count((unsigned long)ino))
                owner[(unsigned long)ino] = (unsigned)atol(e->d_name);
        }
        closedir(f);
    }
    closedir(d);
    return owner;
}

std::vector<Port> Ports(const std::vector<Proc>& procs) {
    struct Src { const char* file; const char* proto; bool udp; };
    const Src srcs[] = {{"/proc/net/tcp", "TCP", false}, {"/proc/net/tcp6", "TCP6", false},
                        {"/proc/net/udp", "UDP", true}, {"/proc/net/udp6", "UDP6", true}};
    std::vector<Port> out;
    std::vector<unsigned long> inodes;
    std::set<unsigned long> want;
    std::set<std::string> seen;  // one row per protocol + address + port (SO_REUSEPORT gives several sockets)
    for (auto& s : srcs) {
        for (auto& r : linuxparse::ProcNet(ReadFile(s.file), s.udp)) {
            if (!seen.insert(std::string(s.proto) + "|" + r.address + "|" + std::to_string(r.port)).second) continue;
            Port p;
            p.protocol = s.proto;
            p.address = r.address;
            p.port = r.port;
            out.push_back(p);
            inodes.push_back(r.inode);
            if (r.inode) want.insert(r.inode);
        }
    }
    auto owner = InodeOwners(want);
    std::map<unsigned, const Proc*> byPid;
    for (auto& p : procs) byPid[p.pid] = &p;
    for (size_t i = 0; i < out.size(); ++i) {
        auto o = owner.find(inodes[i]);
        if (o == owner.end()) continue;
        out[i].pid = o->second;
        if (auto it = byPid.find(o->second); it != byPid.end()) {
            out[i].name = it->second->name;
            out[i].path = it->second->path;
        }
    }
    return out;
}

// ---------------------------------------------------------------------------------------------- software
std::vector<Soft> Software() {
    if (access("/var/lib/dpkg/status", R_OK) == 0) return linuxparse::Dpkg(ReadFile("/var/lib/dpkg/status"));
    if (access("/lib/apk/db/installed", R_OK) == 0) return linuxparse::Apk(ReadFile("/lib/apk/db/installed"));
    if (access("/var/lib/pacman/local", R_OK) == 0) {
        std::vector<Soft> out;
        if (DIR* d = opendir("/var/lib/pacman/local")) {
            while (dirent* e = readdir(d)) {
                if (e->d_name[0] == '.') continue;
                Soft s;
                if (linuxparse::PacmanDesc(ReadFile(std::string("/var/lib/pacman/local/") + e->d_name + "/desc"), s)) out.push_back(s);
            }
            closedir(d);
        }
        return out;
    }
    // RPM (RHEL, Fedora, SUSE): the database is not a text file, so ask rpm. The command is fixed text.
    std::string rpm = Run("rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n' 2>/dev/null");
    if (!rpm.empty()) return linuxparse::Rpm(rpm);
    return {};
}

}  // namespace plat
