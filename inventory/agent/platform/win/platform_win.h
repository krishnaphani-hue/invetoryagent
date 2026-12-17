// Windows-only helpers shared by platform_win.cpp and service_win.cpp.
#pragma once
#include <string>

std::string U8(const std::wstring& w);
std::wstring W(const std::string& s);
std::wstring WinExeDir();          // folder of InventoryAgent.exe
void WinInitStop();                // create the stop event (service start or --console)
void WinSignalStop();              // ask RunAgent to finish
void WinSetConsole(bool on);       // echo log lines to the console
