// Data model shared by every platform. All strings are UTF-8.
#pragma once
#include <string>
#include <vector>

struct Svc { std::string name, display, status, start; };
struct Proc { std::string name; unsigned pid = 0; std::string path, version; };
struct Port { std::string protocol, address; unsigned port = 0; unsigned pid = 0; std::string name, path, version; };
struct Soft { std::string name, version, publisher; };
struct Machine { std::string id, hostname, os, os_family, arch; };  // os_family: windows|linux|macos; arch: x64|arm64|arm|x86
