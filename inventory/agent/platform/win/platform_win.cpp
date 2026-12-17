// Windows implementation of core/platform.h: Win32 files and time, WinHTTP, and the collectors
// (registry, SCM, ToolHelp, IP Helper). Wide (UTF-16) calls internally; everything leaving this file is UTF-8.
#ifndef UNICODE
#define UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <winhttp.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdio>
#include <map>
#include <set>

#include "../../core/platform.h"
#include "platform_win.h"

// ---------- UTF-8 helpers ----------
std::string U8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}
std::wstring W(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

// ---------- stop event, console ----------
static HANDLE gStopEvt = nullptr;
static bool gConsole = false;
void WinInitStop() { gStopEvt = CreateEventW(nullptr, TRUE, FALSE, nullptr); }
void WinSignalStop() { if (gStopEvt) SetEvent(gStopEvt); }
void WinSetConsole(bool on) { gConsole = on; }

std::wstring WinExeDir() {
    wchar_t buf[MAX_PATH];
    DWORD n = GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring p(buf, n);
    return p.substr(0, p.find_last_of(L'\\'));
}

namespace plat {

// ---------- files, time, waiting ----------
std::string DataDir() {
    wchar_t buf[MAX_PATH];
    // INVENTORY_AGENT_DATA keeps the log and buffer in a folder of your choice (run.bat uses .data\agent in the repo).
    DWORD o = GetEnvironmentVariableW(L"INVENTORY_AGENT_DATA", buf, MAX_PATH);
    if (o > 0 && o < MAX_PATH) {
        std::wstring d(buf, o);
        CreateDirectoryW(d.c_str(), nullptr);
        return U8(d);
    }
    DWORD n = GetEnvironmentVariableW(L"ProgramData", buf, MAX_PATH);
    std::wstring d = n ? std::wstring(buf, n) : L"C:\\ProgramData";
    d += L"\\InventoryAgent";
    CreateDirectoryW(d.c_str(), nullptr);
    return U8(d);
}
std::string ConfigPath() { return U8(WinExeDir() + L"\\config.ini"); }
std::string Join(const std::string& dir, const std::string& name) { return dir + "\\" + name; }

std::string ReadFile(const std::string& path) {
    HANDLE h = CreateFileW(W(path).c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER sz{};
    GetFileSizeEx(h, &sz);
    std::string s((size_t)sz.QuadPart, '\0');
    DWORD got = 0;
    ::ReadFile(h, s.data(), (DWORD)s.size(), &got, nullptr);
    CloseHandle(h);
    s.resize(got);
    return s;
}
bool WriteFile(const std::string& path, const std::string& data, bool append) {
    HANDLE h = CreateFileW(W(path).c_str(), append ? FILE_APPEND_DATA : GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           append ? OPEN_ALWAYS : CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD put = 0;
    bool ok = ::WriteFile(h, data.data(), (DWORD)data.size(), &put, nullptr) && put == data.size();
    CloseHandle(h);
    return ok;
}
bool MakeDir(const std::string& path) { return CreateDirectoryW(W(path).c_str(), nullptr) != 0; }
bool Remove(const std::string& path) { return DeleteFileW(W(path).c_str()) != 0; }
std::vector<std::string> ListFiles(const std::string& dir, const std::string& ext) {
    std::set<std::wstring> names;
    WIN32_FIND_DATAW fd;
    if (HANDLE h = FindFirstFileW(W(dir + "\\*" + ext).c_str(), &fd); h != INVALID_HANDLE_VALUE) {
        do names.insert(fd.cFileName); while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::vector<std::string> out;
    for (auto& n : names) out.push_back(U8(n));
    return out;
}
std::string NowIso() {
    SYSTEMTIME t;
    GetSystemTime(&t);
    char b[40];
    snprintf(b, sizeof b, "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute,
             t.wSecond, t.wMilliseconds);
    return b;
}
bool Wait(unsigned ms) { return WaitForSingleObject(gStopEvt, ms) == WAIT_OBJECT_0; }
void LogLine(const std::string& line) {
    if (gConsole) fputs(line.c_str(), stdout), fflush(stdout);
    WriteFile(Join(DataDir(), "agent.log"), line, true);
}
const char* AgentName() { return "windows-cpp"; }

// ---------- HTTP (WinHTTP) ----------
int HttpPost(const std::string& serverUrl, const std::string& apiKey, const std::string& body, std::string& error) {
    std::wstring url = W(serverUrl);
    while (!url.empty() && url.back() == L'/') url.pop_back();
    url += L"/api/v1/inventory";
    wchar_t host[256], path[2048];
    URL_COMPONENTSW uc{sizeof uc};
    uc.lpszHostName = host; uc.dwHostNameLength = 256;
    uc.lpszUrlPath = path; uc.dwUrlPathLength = 2048;
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) { error = "ServerUrl is not a valid http(s) address"; return 0; }
    int status = 0;
    HINTERNET ses = WinHttpOpen(L"InventoryAgent/2.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_NO_PROXY_NAME,
                                WINHTTP_NO_PROXY_BYPASS, 0);
    HINTERNET con = ses ? WinHttpConnect(ses, std::wstring(host, uc.dwHostNameLength).c_str(), uc.nPort, 0) : nullptr;
    HINTERNET req = con ? WinHttpOpenRequest(con, L"POST", path, nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                             uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0) : nullptr;
    if (req) {
        WinHttpSetTimeouts(ses, 10000, 10000, 30000, 60000);
        std::wstring hdr = L"Content-Type: application/json; charset=utf-8\r\n";
        if (!apiKey.empty()) hdr += L"X-API-Key: " + W(apiKey) + L"\r\n";
        if (WinHttpSendRequest(req, hdr.c_str(), (DWORD)-1L, (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0) &&
            WinHttpReceiveResponse(req, nullptr)) {
            DWORD code = 0, sz = sizeof code;
            if (WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX,
                                    &code, &sz, WINHTTP_NO_HEADER_INDEX))
                status = (int)code;
        } else {
            error = "WinHTTP error " + std::to_string(GetLastError());
        }
    } else {
        error = "WinHTTP could not start (error " + std::to_string(GetLastError()) + ")";
    }
    if (req) WinHttpCloseHandle(req);
    if (con) WinHttpCloseHandle(con);
    if (ses) WinHttpCloseHandle(ses);
    return status;
}

// ---------- identity ----------
static std::wstring RegStr(HKEY k, const wchar_t* val) {
    DWORD type = 0, sz = 0;
    if (RegQueryValueExW(k, val, nullptr, &type, nullptr, &sz) != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ))
        return {};
    std::wstring s(sz / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(k, val, nullptr, nullptr, (LPBYTE)s.data(), &sz) != ERROR_SUCCESS) return {};
    s.resize(wcslen(s.c_str()));
    return s;
}
static std::wstring MachineGuid() {
    HKEY k;
    std::wstring g;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Cryptography", 0, KEY_READ | KEY_WOW64_64KEY, &k) == ERROR_SUCCESS) {
        g = RegStr(k, L"MachineGuid");
        RegCloseKey(k);
    }
    return g;
}
static std::wstring Hostname() {
    wchar_t b[256];
    DWORD n = 256;
    return GetComputerNameExW(ComputerNameDnsHostname, b, &n) ? std::wstring(b, n) : L"unknown";
}
static std::wstring OsString() {
    typedef LONG(WINAPI * RtlGetVersionFn)(OSVERSIONINFOW*);
    OSVERSIONINFOW v{sizeof v};
    auto fn = (RtlGetVersionFn)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetVersion");
    if (fn) fn(&v);
    wchar_t b[96];
    swprintf(b, 96, L"Windows %lu.%lu build %lu", v.dwMajorVersion, v.dwMinorVersion, v.dwBuildNumber);
    return b;
}
static const char* WinArch() {
    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64: return "x64";
        case PROCESSOR_ARCHITECTURE_ARM64: return "arm64";
        case PROCESSOR_ARCHITECTURE_INTEL: return "x86";
        case PROCESSOR_ARCHITECTURE_ARM: return "arm";
    }
    return "";
}
Machine MachineInfo() { return {U8(MachineGuid()), U8(Hostname()), U8(OsString()), "windows", WinArch()}; }

// File/product version of an executable (cached per path). Empty if unavailable.
static std::wstring VersionOf(const std::wstring& path) {
    static std::map<std::wstring, std::wstring> cache;
    if (path.empty()) return {};
    if (auto it = cache.find(path); it != cache.end()) return it->second;
    std::wstring ver;
    DWORD h = 0, sz = GetFileVersionInfoSizeW(path.c_str(), &h);
    if (sz) {
        std::vector<BYTE> data(sz);
        if (GetFileVersionInfoW(path.c_str(), 0, sz, data.data())) {
            struct LT { WORD lang, cp; }* tr = nullptr;
            UINT n = 0;
            if (VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", (LPVOID*)&tr, &n) && n >= sizeof(LT)) {
                wchar_t q[64];
                swprintf(q, 64, L"\\StringFileInfo\\%04x%04x\\ProductVersion", tr->lang, tr->cp);
                wchar_t* v = nullptr;
                if (VerQueryValueW(data.data(), q, (LPVOID*)&v, &n) && v) ver = v;
            }
            if (ver.empty()) {
                VS_FIXEDFILEINFO* fi = nullptr;
                if (VerQueryValueW(data.data(), L"\\", (LPVOID*)&fi, &n) && fi) {
                    wchar_t b[64];
                    swprintf(b, 64, L"%u.%u.%u.%u", HIWORD(fi->dwProductVersionMS), LOWORD(fi->dwProductVersionMS),
                             HIWORD(fi->dwProductVersionLS), LOWORD(fi->dwProductVersionLS));
                    ver = b;
                }
            }
        }
    }
    cache[path] = ver;
    return ver;
}

// ---------- collectors ----------
std::vector<Svc> Services() {
    std::vector<Svc> out;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE | SC_MANAGER_CONNECT);
    if (!scm) return out;
    DWORD need = 0, count = 0, resume = 0;
    EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, nullptr, 0, &need, &count, &resume, nullptr);
    std::vector<BYTE> buf(need + 4096);
    resume = 0;
    if (EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, buf.data(), (DWORD)buf.size(),
                              &need, &count, &resume, nullptr)) {
        auto* e = (ENUM_SERVICE_STATUS_PROCESSW*)buf.data();
        for (DWORD i = 0; i < count; ++i) {
            Svc s{U8(e[i].lpServiceName), U8(e[i].lpDisplayName), "Unknown", "Unknown"};
            switch (e[i].ServiceStatusProcess.dwCurrentState) {
                case SERVICE_STOPPED: s.status = "Stopped"; break;
                case SERVICE_START_PENDING: s.status = "StartPending"; break;
                case SERVICE_STOP_PENDING: s.status = "StopPending"; break;
                case SERVICE_RUNNING: s.status = "Running"; break;
                case SERVICE_CONTINUE_PENDING: s.status = "ContinuePending"; break;
                case SERVICE_PAUSE_PENDING: s.status = "PausePending"; break;
                case SERVICE_PAUSED: s.status = "Paused"; break;
            }
            if (SC_HANDLE h = OpenServiceW(scm, e[i].lpServiceName, SERVICE_QUERY_CONFIG)) {
                DWORD n = 0;
                QueryServiceConfigW(h, nullptr, 0, &n);
                std::vector<BYTE> cb(n);
                if (n && QueryServiceConfigW(h, (LPQUERY_SERVICE_CONFIGW)cb.data(), n, &n)) {
                    switch (((LPQUERY_SERVICE_CONFIGW)cb.data())->dwStartType) {
                        case SERVICE_BOOT_START: s.start = "Boot"; break;
                        case SERVICE_SYSTEM_START: s.start = "System"; break;
                        case SERVICE_AUTO_START: s.start = "Automatic"; break;
                        case SERVICE_DEMAND_START: s.start = "Manual"; break;
                        case SERVICE_DISABLED: s.start = "Disabled"; break;
                    }
                }
                CloseServiceHandle(h);
            }
            out.push_back(std::move(s));
        }
    }
    CloseServiceHandle(scm);
    return out;
}

std::vector<Proc> Processes() {
    std::vector<Proc> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{sizeof pe};
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        Proc p{U8(pe.szExeFile), pe.th32ProcessID, "", ""};
        std::wstring wpath;
        if (HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID)) {
            wchar_t path[32768];
            DWORD n = 32768;
            if (QueryFullProcessImageNameW(h, 0, path, &n)) wpath.assign(path, n);  // protected: stays empty
            CloseHandle(h);
        }
        p.path = U8(wpath);
        p.version = U8(VersionOf(wpath));
        out.push_back(std::move(p));
    }
    CloseHandle(snap);
    return out;
}

// Listening TCP ports and bound UDP ports, joined to the owning process.
std::vector<Port> Ports(const std::vector<Proc>& procs) {
    std::map<unsigned, const Proc*> byPid;
    for (auto& p : procs) byPid[p.pid] = &p;
    std::vector<Port> out;
    auto add = [&](const char* proto, int family, const void* addr, DWORD portNet, DWORD pid) {
        wchar_t a[64] = L"";
        InetNtopW(family, (void*)addr, a, 64);
        Port r{proto, U8(a), (unsigned)ntohs((u_short)portNet), pid, "", "", ""};
        if (auto it = byPid.find(pid); it != byPid.end()) {
            r.name = it->second->name;
            r.path = it->second->path;
            r.version = it->second->version;
        } else if (pid == 4) r.name = "System";
        out.push_back(std::move(r));
    };
    auto fetch = [&](auto getTable, ULONG family, auto cls, auto body) {
        ULONG sz = 0;
        getTable(nullptr, &sz, TRUE, family, cls, 0);
        for (int tries = 0; tries < 3; ++tries) {
            std::vector<BYTE> buf(sz + 4096);
            sz = (ULONG)buf.size();
            if (getTable(buf.data(), &sz, TRUE, family, cls, 0) == NO_ERROR) { body(buf.data()); return; }
        }
    };
    fetch(GetExtendedTcpTable, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, [&](BYTE* b) {
        auto* t = (MIB_TCPTABLE_OWNER_PID*)b;
        for (DWORD i = 0; i < t->dwNumEntries; ++i)
            add("TCP", AF_INET, &t->table[i].dwLocalAddr, t->table[i].dwLocalPort, t->table[i].dwOwningPid);
    });
    fetch(GetExtendedTcpTable, AF_INET6, TCP_TABLE_OWNER_PID_LISTENER, [&](BYTE* b) {
        auto* t = (MIB_TCP6TABLE_OWNER_PID*)b;
        for (DWORD i = 0; i < t->dwNumEntries; ++i)
            add("TCP6", AF_INET6, t->table[i].ucLocalAddr, t->table[i].dwLocalPort, t->table[i].dwOwningPid);
    });
    fetch(GetExtendedUdpTable, AF_INET, UDP_TABLE_OWNER_PID, [&](BYTE* b) {
        auto* t = (MIB_UDPTABLE_OWNER_PID*)b;
        for (DWORD i = 0; i < t->dwNumEntries; ++i)
            add("UDP", AF_INET, &t->table[i].dwLocalAddr, t->table[i].dwLocalPort, t->table[i].dwOwningPid);
    });
    fetch(GetExtendedUdpTable, AF_INET6, UDP_TABLE_OWNER_PID, [&](BYTE* b) {
        auto* t = (MIB_UDP6TABLE_OWNER_PID*)b;
        for (DWORD i = 0; i < t->dwNumEntries; ++i)
            add("UDP6", AF_INET6, t->table[i].ucLocalAddr, t->table[i].dwLocalPort, t->table[i].dwOwningPid);
    });
    return out;
}

std::vector<Soft> Software() {
    std::map<std::wstring, Soft> uniq;
    const REGSAM views[] = {KEY_WOW64_64KEY, KEY_WOW64_32KEY};
    for (REGSAM view : views) {
        HKEY root;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0,
                          KEY_READ | view, &root) != ERROR_SUCCESS) continue;
        wchar_t name[256];
        for (DWORD i = 0;; ++i) {
            DWORD n = 256;
            if (RegEnumKeyExW(root, i, name, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            HKEY k;
            if (RegOpenKeyExW(root, name, 0, KEY_READ | view, &k) != ERROR_SUCCESS) continue;
            std::wstring dn = RegStr(k, L"DisplayName"), dv = RegStr(k, L"DisplayVersion"), pub = RegStr(k, L"Publisher");
            RegCloseKey(k);
            if (!dn.empty()) uniq[dn + L"|" + dv] = Soft{U8(dn), U8(dv), U8(pub)};
        }
        RegCloseKey(root);
    }
    std::vector<Soft> out;
    for (auto& kv : uniq) out.push_back(kv.second);
    return out;
}

}  // namespace plat
