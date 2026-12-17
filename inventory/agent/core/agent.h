// Portable agent core: config, JSON/SQL payloads, upload with retry and buffer, the collection loop.
#pragma once
#include <string>
#include <vector>
#include "model.h"

struct Config {
    std::string connInfo = "host=localhost port=5432 dbname=inventory user=agent password=change_me client_encoding=UTF8";
    std::string serverUrl, apiKey;  // ServerUrl set = send JSON over HTTP (no database); empty = write to PostgreSQL
    int intervalMinutes = 5;
    bool collectSoftware = true;
    std::string bufferDir;
};

void Log(const std::string& level, const std::string& msg);
Config ParseConfig(const std::string& text, const std::string& defaultBufferDir);
Config LoadConfig();

std::string BuildJson(const Machine& m, const std::string& collectedAt, bool withSoftware, const std::vector<Svc>& svcs,
                      const std::vector<Proc>& procs, const std::vector<Soft>& soft, const std::vector<Port>& ports);
std::string BuildScript(const Machine& m, const std::string& collectedAt, const std::vector<Svc>& svcs,
                        const std::vector<Proc>& procs, const std::vector<Soft>& soft, const std::vector<Port>& ports);

// Collect and upload every interval until plat::Wait reports a stop request. once=true runs a single cycle (for a
// timer or cron) and returns whether it was delivered.
bool RunAgent(bool once = false);
