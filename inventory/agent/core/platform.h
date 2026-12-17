// What the portable core needs from an operating system. One implementation per platform lives in platform/<os>/.
// Strings and paths are UTF-8; Join() builds a path in the platform's own style.
#pragma once
#include "model.h"

namespace plat {

// ---- files, time, waiting
std::string DataDir();                        // log and buffer folder (created if missing)
std::string ConfigPath();                     // config.ini / agent.conf location
std::string Join(const std::string& dir, const std::string& name);
std::string ReadFile(const std::string& path);                                   // "" if unreadable
bool WriteFile(const std::string& path, const std::string& data, bool append = false);
bool MakeDir(const std::string& path);
bool Remove(const std::string& path);
std::vector<std::string> ListFiles(const std::string& dir, const std::string& ext);  // file names, sorted
std::string NowIso();                         // UTC "YYYY-MM-DDTHH:MM:SS.mmmZ"
bool Wait(unsigned ms);                       // sleep up to ms; true = the agent was asked to stop
void LogLine(const std::string& line);        // append to the agent log (and echo to the console when interactive)

// ---- network
// HTTP status of POST <url>/api/v1/inventory, or 0 if the server could not be reached (error says why).
int HttpPost(const std::string& serverUrl, const std::string& apiKey, const std::string& body, std::string& error);

const char* AgentName();                      // "windows-cpp", "linux-cpp", ... (sent as machine.agent)

// ---- collection
Machine MachineInfo();
std::vector<Svc> Services();
std::vector<Proc> Processes();
std::vector<Port> Ports(const std::vector<Proc>& procs);
std::vector<Soft> Software();

}  // namespace plat
