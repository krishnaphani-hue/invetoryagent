// Windows service, installer and setup GUI for the Inventory Agent. The collection itself is in core/ and
// platform_win.cpp; this file only runs it as a service (or in a console) and installs/uninstalls the service.
#ifndef UNICODE
#define UNICODE
#define _UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <shellapi.h>

#include <cstdio>
#include <string>

#include "../../core/agent.h"
#include "../../core/platform.h"
#include "platform_win.h"

static const wchar_t* kServiceName = L"InventoryAgent";

// ---------- Windows service plumbing ----------
static SERVICE_STATUS_HANDLE gStatusHandle;
static void SetState(DWORD state, DWORD accepted = 0) {
    SERVICE_STATUS st{SERVICE_WIN32_OWN_PROCESS, state, accepted, NO_ERROR, 0, 0, state == SERVICE_START_PENDING ? 3000u : 0u};
    SetServiceStatus(gStatusHandle, &st);
}
static DWORD WINAPI CtrlHandler(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN) {
        SetState(SERVICE_STOP_PENDING);
        WinSignalStop();
        return NO_ERROR;
    }
    return ctrl == SERVICE_CONTROL_INTERROGATE ? NO_ERROR : ERROR_CALL_NOT_IMPLEMENTED;
}
static void WINAPI ServiceMain(DWORD, LPWSTR*) {
    gStatusHandle = RegisterServiceCtrlHandlerExW(kServiceName, CtrlHandler, nullptr);
    if (!gStatusHandle) return;
    WinInitStop();
    SetState(SERVICE_START_PENDING);
    SetState(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
    RunAgent();
    SetState(SERVICE_STOPPED);
}
static BOOL WINAPI ConsoleCtrl(DWORD) { WinSignalStop(); return TRUE; }

// ---------- install / uninstall (shared by CLI and GUI) ----------
static const wchar_t* kInstallSubdir = L"\\InventoryAgent";

static bool IsElevated() {
    HANDLE tok;
    TOKEN_ELEVATION e{};
    DWORD n = 0;
    bool r = false;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        r = GetTokenInformation(tok, TokenElevation, &e, sizeof e, &n) && e.TokenIsElevated;
        CloseHandle(tok);
    }
    return r;
}
static std::wstring InstallDir() {
    wchar_t b[MAX_PATH];
    DWORD n = GetEnvironmentVariableW(L"ProgramFiles", b, MAX_PATH);
    return (n ? std::wstring(b, n) : std::wstring(L"C:\\Program Files")) + kInstallSubdir;
}
static std::wstring Err(const wchar_t* what) {
    return std::wstring(what) + L" (error " + std::to_wstring(GetLastError()) + L")";
}
static void StopAndWait(SC_HANDLE s) {
    SERVICE_STATUS st{};
    ControlService(s, SERVICE_CONTROL_STOP, &st);
    for (int i = 0; i < 30; ++i) {
        if (!QueryServiceStatus(s, &st) || st.dwCurrentState == SERVICE_STOPPED) break;
        Sleep(500);
    }
}
static bool CopyPayload(const std::wstring& dst, std::wstring& msg) {
    std::wstring src = WinExeDir();
    if (_wcsicmp(src.c_str(), dst.c_str()) == 0) return true;
    CreateDirectoryW(dst.c_str(), nullptr);
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW((src + L"\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) { msg = Err(L"Cannot read installer folder"); return false; }
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::wstring n = fd.cFileName;
        auto ends = [&](const wchar_t* e) { size_t l = wcslen(e); return n.size() >= l && _wcsicmp(n.c_str() + n.size() - l, e) == 0; };
        if (ends(L".obj") || ends(L".pdb") || ends(L".log") || ends(L".sql")) continue;
        bool keepExisting = _wcsicmp(n.c_str(), L"config.ini") == 0;  // never overwrite user settings
        if (!CopyFileW((src + L"\\" + n).c_str(), (dst + L"\\" + n).c_str(), keepExisting) &&
            !(keepExisting && GetLastError() == ERROR_FILE_EXISTS)) {
            msg = Err((L"Cannot copy " + n).c_str());
            FindClose(h);
            return false;
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return true;
}
static bool DoInstall(std::wstring& msg) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) { msg = Err(L"Administrator rights are required"); return false; }
    std::wstring dir = InstallDir(), bin = L"\"" + dir + L"\\InventoryAgent.exe\"";
    SC_HANDLE s = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
    if (s) StopAndWait(s);  // release the exe so it can be replaced
    if (!CopyPayload(dir, msg)) { if (s) CloseServiceHandle(s); CloseServiceHandle(scm); return false; }
    if (s) {
        ChangeServiceConfigW(s, SERVICE_NO_CHANGE, SERVICE_AUTO_START, SERVICE_NO_CHANGE, bin.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
    } else {
        s = CreateServiceW(scm, kServiceName, L"Inventory Agent", SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                           SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, bin.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
        if (!s) { msg = Err(L"CreateService failed"); CloseServiceHandle(scm); return false; }
    }
    SC_ACTION act{SC_ACTION_RESTART, 5000};
    SERVICE_FAILURE_ACTIONSW fa{86400, nullptr, nullptr, 1, &act};
    ChangeServiceConfig2W(s, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
    SERVICE_DESCRIPTIONW d{(LPWSTR)L"Collects services, processes, ports and installed software into PostgreSQL."};
    ChangeServiceConfig2W(s, SERVICE_CONFIG_DESCRIPTION, &d);
    bool started = StartServiceW(s, 0, nullptr) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING;
    msg = started ? L"Inventory Agent is installed and running.\n\nFiles: " + dir + L"\nSettings: " + dir + L"\\config.ini\nLog: " + W(plat::DataDir()) + L"\\agent.log"
                  : Err(L"Installed, but the service failed to start");
    CloseServiceHandle(s);
    CloseServiceHandle(scm);
    return started;
}
static bool DoUninstall(std::wstring& msg) {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS) : nullptr;
    if (!s) { msg = Err(L"Service not found or administrator rights required"); if (scm) CloseServiceHandle(scm); return false; }
    StopAndWait(s);
    bool ok = DeleteService(s) != 0;
    msg = ok ? L"Inventory Agent service removed.\n\nCollected data in the database and files in " + InstallDir() + L" were left in place."
             : Err(L"DeleteService failed");
    CloseServiceHandle(s);
    CloseServiceHandle(scm);
    return ok;
}
static bool ServiceExists() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    SC_HANDLE s = scm ? OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS) : nullptr;
    bool r = s != nullptr;
    if (s) CloseServiceHandle(s);
    if (scm) CloseServiceHandle(scm);
    return r;
}

// ---------- GUI setup (double-click) ----------
static int SetupGui() {
    if (!IsElevated()) {  // relaunch self with a UAC prompt
        wchar_t me[MAX_PATH];
        GetModuleFileNameW(nullptr, me, MAX_PATH);
        SHELLEXECUTEINFOW sei{sizeof sei};
        sei.lpVerb = L"runas";
        sei.lpFile = me;
        sei.lpParameters = L"--setup";
        sei.nShow = SW_SHOWNORMAL;
        if (!ShellExecuteExW(&sei)) {
            MessageBoxW(nullptr, L"Administrator rights are required to install the Inventory Agent service.",
                        L"Inventory Agent Setup", MB_ICONWARNING | MB_OK);
            return 1;
        }
        return 0;
    }
    std::wstring msg;
    if (ServiceExists()) {
        int r = MessageBoxW(nullptr,
            L"Inventory Agent is already installed.\n\nYes = Reinstall / update\nNo = Uninstall\nCancel = Close",
            L"Inventory Agent Setup", MB_ICONQUESTION | MB_YESNOCANCEL);
        if (r == IDYES) { bool ok = DoInstall(msg); MessageBoxW(nullptr, msg.c_str(), L"Inventory Agent Setup", ok ? MB_ICONINFORMATION : MB_ICONERROR); return ok ? 0 : 1; }
        if (r == IDNO) { bool ok = DoUninstall(msg); MessageBoxW(nullptr, msg.c_str(), L"Inventory Agent Setup", ok ? MB_ICONINFORMATION : MB_ICONERROR); return ok ? 0 : 1; }
        return 0;
    }
    int r = MessageBoxW(nullptr,
        (L"Install Inventory Agent as a Windows service?\n\nIt will start automatically at boot and report services, running "
         L"applications, ports and installed software to the server (or database) set in config.ini.\n\nInstall location:\n" + InstallDir()).c_str(),
        L"Inventory Agent Setup", MB_ICONQUESTION | MB_OKCANCEL);
    if (r != IDOK) return 0;
    bool ok = DoInstall(msg);
    MessageBoxW(nullptr, msg.c_str(), L"Inventory Agent Setup", ok ? MB_ICONINFORMATION : MB_ICONERROR);
    return ok ? 0 : 1;
}

static void AttachParentConsole() {
    if (AttachConsole(ATTACH_PARENT_PROCESS)) {
        FILE* f;
        freopen_s(&f, "CONOUT$", "w", stdout);
        freopen_s(&f, "CONOUT$", "w", stderr);
    }
}

int wmain(int argc, wchar_t** argv) {
    if (argc > 1) {
        std::wstring a = argv[1];
        if (a == L"--setup") return SetupGui();
        AttachParentConsole();
        SetConsoleOutputCP(CP_UTF8);
        std::wstring msg;
        if (a == L"--install") { bool ok = DoInstall(msg); fputws((msg + L"\n").c_str(), ok ? stdout : stderr); return ok ? 0 : 1; }
        if (a == L"--uninstall") { bool ok = DoUninstall(msg); fputws((msg + L"\n").c_str(), ok ? stdout : stderr); return ok ? 0 : 1; }
        if (a == L"--console") {
            WinSetConsole(true);
            WinInitStop();
            SetConsoleCtrlHandler(ConsoleCtrl, TRUE);
            RunAgent();
            return 0;
        }
        fputs("Usage: InventoryAgent [--setup | --console | --install | --uninstall]\n", stderr);
        return 2;
    }
    SERVICE_TABLE_ENTRYW table[] = {{(LPWSTR)kServiceName, ServiceMain}, {nullptr, nullptr}};
    if (!StartServiceCtrlDispatcherW(table)) {
        if (GetLastError() == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) return SetupGui();  // launched by a user, not the SCM
        return 1;
    }
    return 0;
}