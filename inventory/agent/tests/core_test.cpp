// Tests for the portable core (core/agent.cpp) with an in-memory fake platform. No OS calls, no network, no database.
// Build: see tests\build_tests.bat (MSVC) or the CMake target `core_test`. Exit code 0 = all passed.
#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "../core/agent.h"
#include "../core/platform.h"

// ---------------------------------------------------------------- fake platform
static std::map<std::string, std::string> gFiles;      // path -> content
static std::string gConfig;
static std::vector<int> gHttpStatus;                    // scripted answers, then repeats the last
static std::vector<std::string> gPosted;                // bodies the server "received" with 2xx
static std::vector<std::string> gLog;
static int gClock = 0, gHttpCalls = 0;

namespace plat {
std::string DataDir() { return "/data"; }
std::string ConfigPath() { return "/cfg"; }
std::string Join(const std::string& d, const std::string& n) { return d + "/" + n; }
std::string ReadFile(const std::string& p) { return p == "/cfg" ? gConfig : (gFiles.count(p) ? gFiles[p] : ""); }
bool WriteFile(const std::string& p, const std::string& d, bool a) { if (a) gFiles[p] += d; else gFiles[p] = d; return true; }
bool MakeDir(const std::string&) { return true; }
bool Remove(const std::string& p) { return gFiles.erase(p) > 0; }
std::vector<std::string> ListFiles(const std::string& dir, const std::string& ext) {
    std::set<std::string> names;
    for (auto& kv : gFiles) {
        const std::string& p = kv.first;
        if (p.rfind(dir + "/", 0) == 0 && p.size() > ext.size() && p.compare(p.size() - ext.size(), ext.size(), ext) == 0)
            names.insert(p.substr(dir.size() + 1));
    }
    return {names.begin(), names.end()};
}
std::string NowIso() { char b[40]; snprintf(b, sizeof b, "2026-01-01T00:00:%02d.000Z", gClock++ % 60); return b; }
bool Wait(unsigned ms) { return ms >= 60000; }  // retry delays pass; the interval wait ends the run (one cycle)
void LogLine(const std::string& l) { gLog.push_back(l); }
int HttpPost(const std::string&, const std::string&, const std::string& body, std::string& err) {
    int st = gHttpStatus.empty() ? 201 : gHttpStatus[std::min<size_t>(gHttpCalls, gHttpStatus.size() - 1)];
    ++gHttpCalls;
    if (st == 0) { err = "connection refused"; return 0; }
    if (st >= 200 && st < 300) gPosted.push_back(body);
    return st;
}
const char* AgentName() { return "test-cpp"; }
Machine MachineInfo() { return {"43690069-62f5-4a7c-b02a-c0dd35ba4901", "host\"1", "TestOS 1.0", "", ""}; }
std::vector<Svc> Services() { return {{"svc", "Service \\ \"x\"", "Running", "Auto"}}; }
std::vector<Proc> Processes() { return {{"p.exe", 7, "", ""}}; }
std::vector<Port> Ports(const std::vector<Proc>&) { return {{"TCP", "0.0.0.0", 22, 7, "p.exe", "", ""}}; }
std::vector<Soft> Software() { return {{"App\tOne", "1.0", ""}}; }
}  // namespace plat

// ---------------------------------------------------------------- tiny harness
static int failures = 0;
#define CHECK(cond) do { if (!(cond)) { ++failures; printf("FAIL line %d: %s\n", __LINE__, #cond); } } while (0)

static void reset(const std::string& cfg) {
    gFiles.clear(); gPosted.clear(); gLog.clear(); gHttpStatus.clear(); gHttpCalls = 0; gClock = 0; gConfig = cfg;
}
static bool contains(const std::string& s, const std::string& part) { return s.find(part) != std::string::npos; }
static size_t buffered(const char* ext) { return plat::ListFiles("/data/buffer", ext).size(); }

static void test_config() {
    Config c = ParseConfig("\xEF\xBB\xBF# comment\n[agent]\nServerUrl = http://x:1 \r\nApiKey=k\nIntervalMinutes=0\n"
                           "CollectInstalledSoftware=false\nBufferDirectory=/b\nbogus\n", "/default");
    CHECK(c.serverUrl == "http://x:1" && c.apiKey == "k");
    CHECK(c.intervalMinutes == 1);                       // minimum 1
    CHECK(!c.collectSoftware && c.bufferDir == "/b");
    Config d = ParseConfig("", "/default");
    CHECK(d.serverUrl.empty() && d.intervalMinutes == 5 && d.collectSoftware && d.bufferDir == "/default");
}

static void test_json() {
    Machine m{"", "h", "os", "", ""};
    std::string j = BuildJson(m, "T", false, {{"a\"b", "", "Stopped", "Auto"}}, {}, {}, {});
    CHECK(contains(j, "\"machine\":{\"hostname\":\"h\",\"os\":\"os\",\"agent\":\"test-cpp\"}"));   // no id when unknown
    CHECK(contains(j, "\"name\":\"a\\\"b\"") && contains(j, "\"display_name\":null"));
    CHECK(!contains(j, "installed_software"));                                                    // omitted, not empty
    std::string fam = BuildJson({"", "h", "os", "linux", "arm"}, "T", false, {}, {}, {}, {});
    CHECK(contains(fam, "\"os\":\"os\",\"os_family\":\"linux\",\"arch\":\"arm\",\"agent\""));
    std::string np = BuildJson(m, "T", false, {}, {}, {}, {{"TCP", "::", 80, 0, "", "", ""}});
    CHECK(contains(np, "\"port\":80,\"pid\":null"));                                            // unknown owner: null, not 0
    std::string k = BuildJson({"i", "h", "o", "", ""}, "T", true, {}, {}, {{"n\x01", "", ""}}, {});
    CHECK(contains(k, "\"id\":\"i\"") && contains(k, "\"installed_software\":[{\"name\":\"n\\u0001\",\"version\":null,\"publisher\":null}]"));
}

static void test_sql() {
    std::string s = BuildScript({"id", "ho'st", "os", "", ""}, "T", {}, {}, {{"it's", "", "pub"}}, {});
    CHECK(contains(s, "'ho''st'") && contains(s, "'it''s',NULL,'pub'") && contains(s, "'id'::uuid"));
}

static void run_once(const std::string& cfg, std::vector<int> http) {
    gConfig = cfg; gHttpStatus = http; gHttpCalls = 0; RunAgent();
}

static void test_upload_ok() {
    reset("ServerUrl=http://x\nBufferDirectory=/data/buffer\n");
    run_once(gConfig, {201});
    CHECK(gPosted.size() == 1 && buffered(".json") == 0);
    CHECK(contains(gPosted[0], "\"hostname\":\"host\\\"1\"") && contains(gPosted[0], "\"collected_at\":\"2026-01-01T00:00:"));
    CHECK(contains(gPosted[0], "\"name\":\"App\\tOne\"") && contains(gPosted[0], "\"display_name\":\"Service \\\\ \\\"x\\\"\""));
}

static void test_outage_buffers_then_replays_in_order() {
    reset("ServerUrl=http://x\nBufferDirectory=/data/buffer\n");
    run_once(gConfig, {0});                                       // down: 3 attempts, then buffered
    CHECK(gPosted.empty() && buffered(".json") == 1 && gHttpCalls == 3);
    run_once(gConfig, {0});
    CHECK(buffered(".json") == 2);
    std::string firstBuffered = plat::ListFiles("/data/buffer", ".json")[0];
    std::string firstBody = gFiles["/data/buffer/" + firstBuffered];
    gHttpCalls = 0;
    run_once(gConfig, {201});                                     // back up: oldest first, then the new one
    CHECK(gPosted.size() == 3 && buffered(".json") == 0);
    CHECK(gPosted[0] == firstBody);
}

static void test_auth_failure_keeps_data() {
    reset("ServerUrl=http://x\nBufferDirectory=/data/buffer\n");
    run_once(gConfig, {401});
    CHECK(buffered(".json") == 1);
    bool hinted = false;
    for (auto& l : gLog) hinted |= contains(l, "check ApiKey");
    CHECK(hinted);
}

static void test_bad_body_is_dropped_not_buffered() {
    reset("ServerUrl=http://x\nBufferDirectory=/data/buffer\n");
    run_once(gConfig, {422});
    CHECK(buffered(".json") == 0 && gPosted.empty());
}

static void test_buffer_is_capped() {
    reset("ServerUrl=http://x\nBufferDirectory=/data/buffer\n");
    for (int i = 0; i < 60; ++i) { gClock = i; run_once(gConfig, {503}); }
    CHECK(buffered(".json") == 50);
}

static void test_once_runs_a_single_cycle_and_reports_delivery() {
    reset("ServerUrl=http://x\nBufferDirectory=/data/buffer\n");
    gHttpStatus = {201};
    CHECK(RunAgent(true) && gPosted.size() == 1);
    reset("ServerUrl=http://x\nBufferDirectory=/data/buffer\n");
    gHttpStatus = {503};
    CHECK(!RunAgent(true) && gPosted.empty() && buffered(".json") == 1);                          // timer sees a failure
}

static void test_no_url_without_postgres_mode() {
    reset("IntervalMinutes=1\n");
    RunAgent();
#ifndef INVENTORY_POSTGRES
    bool said = false;
    for (auto& l : gLog) said |= contains(l, "no PostgreSQL mode");
    CHECK(said && gPosted.empty());
#endif
}

int main() {
    test_config(); test_json(); test_sql(); test_upload_ok(); test_outage_buffers_then_replays_in_order();
    test_auth_failure_keeps_data(); test_bad_body_is_dropped_not_buffered(); test_buffer_is_capped();
    test_no_url_without_postgres_mode(); test_once_runs_a_single_cycle_and_reports_delivery();
    printf(failures ? "%d check(s) FAILED\n" : "all core tests passed\n", failures);
    return failures ? 1 : 0;
}
