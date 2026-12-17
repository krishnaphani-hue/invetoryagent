// Inventory Agent for Linux: command line.
//   inventory-agent                 run forever, collecting every IntervalMinutes (systemd service)
//   inventory-agent --once          one collection and upload, then exit 0 (delivered) or 1 (buffered/failed): timer or cron
//   inventory-agent --dry-run       collect and print the JSON delivery, send nothing (try it first)
//   inventory-agent --version | --help
// Settings: /etc/inventory-agent/agent.conf (INVENTORY_AGENT_CONFIG overrides); buffer in /var/lib/inventory-agent
// (INVENTORY_AGENT_DATA overrides). Run as root to see every process's sockets and executable paths.
#include <cstdio>
#include <cstring>
#include <string>

#include "../../core/agent.h"
#include "../../core/platform.h"
#include "platform_linux.h"

static const char* kVersion = "2.0";

static int DryRun() {
    Config cfg = ParseConfig(plat::ReadFile(plat::ConfigPath()), "");
    auto svcs = plat::Services();
    auto procs = plat::Processes();
    auto soft = cfg.collectSoftware ? plat::Software() : std::vector<Soft>{};
    auto ports = plat::Ports(procs);
    std::string json = BuildJson(plat::MachineInfo(), plat::NowIso(), cfg.collectSoftware, svcs, procs, soft, ports);
    fwrite(json.data(), 1, json.size(), stdout);
    fputc('\n', stdout);
    fprintf(stderr, "%zu software, %zu ports, %zu processes, %zu services\n", soft.size(), ports.size(), procs.size(), svcs.size());
    return 0;
}

int main(int argc, char** argv) {
    bool once = false, dry = false;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--once")) once = true;
        else if (!strcmp(argv[i], "--dry-run")) dry = true;
        else if (!strcmp(argv[i], "--version")) { printf("InventoryAgent %s (linux)\n", kVersion); return 0; }
        else if (!strcmp(argv[i], "--console")) {}  // accepted for parity with the Windows agent: logging is always on stdout
        else {
            fprintf(stderr, "Usage: inventory-agent [--once | --dry-run | --version]\n");
            return !strcmp(argv[i], "--help") ? 0 : 2;
        }
    }
    LinuxInstallSignalHandlers();
    if (dry) return DryRun();
    return RunAgent(once) ? 0 : (once ? 1 : 0);
}
