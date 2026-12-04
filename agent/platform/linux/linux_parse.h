// Linux text parsers. Pure functions over strings: no system calls, so they are tested on any OS
// (tests/linux_parse_test.cpp) and the Linux layer only has to feed them file contents or command output.
#pragma once
#include <map>
#include <string>
#include <vector>

#include "../../core/model.h"

namespace linuxparse {

std::map<std::string, std::string> OsRelease(const std::string& text);   // /etc/os-release (quotes removed)
std::string MachineIdToUuid(const std::string& raw);                      // 32 hex chars -> 8-4-4-4-12, else ""

// Installed software
std::vector<Soft> Dpkg(const std::string& statusFile);                    // /var/lib/dpkg/status
std::vector<Soft> Apk(const std::string& installedDb);                    // /lib/apk/db/installed
std::vector<Soft> Rpm(const std::string& qfOutput);                       // rpm -qa --qf '%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n'
bool PacmanDesc(const std::string& desc, Soft& out);                      // /var/lib/pacman/local/<pkg>/desc

// Listening sockets from /proc/net/{tcp,tcp6,udp,udp6}
struct NetRow { std::string address; unsigned port = 0; unsigned long inode = 0; };
std::vector<NetRow> ProcNet(const std::string& text, bool udp);           // TCP: state LISTEN; UDP: bound (state 07)
std::string FormatIPv6(const unsigned char b[16]);                        // RFC 5952 text form
long SocketInode(const std::string& fdLink);                              // "socket:[123]" -> 123, else -1

// systemctl list-units / list-unit-files output (--plain --no-legend)
std::vector<Svc> Systemd(const std::string& listUnits, const std::string& listUnitFiles);

}  // namespace linuxparse
