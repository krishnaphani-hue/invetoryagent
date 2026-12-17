# Inventory Agent

A background Windows service that records what is running on a machine and stores it in PostgreSQL.
Written in C++17 against the Win32 API, with UTF-8 used for all text that leaves the process.

Every cycle (default 5 minutes) it collects:

| Data | Fields |
|---|---|
| Windows services | name, display name, status, start type |
| Running processes | name, PID, executable path, file version |
| Listening ports | protocol (TCP/TCP6/UDP/UDP6), address, port, owning PID, application, path, version |
| Installed software | name, version, publisher (registry uninstall keys, 64-bit and 32-bit) |

Each row carries a machine ID and a collection timestamp, so you can query any machine at any point in time.

See [docs/DESIGN.md](docs/DESIGN.md) for architecture and design decisions.

## Requirements

- Windows 10/11 x64 (tested on Windows 11)
- To build: Visual Studio 2022 Build Tools (C++ workload) and PostgreSQL 16 (for `libpq` headers and libraries)
- To run: a reachable PostgreSQL server and `libpq.dll` with its dependencies beside the exe (`build.bat` copies them)

## Build

```bat
build.bat
```

Output goes to `out\`: `InventoryAgent.exe`, `config.ini` and the libpq DLLs. Run `build.bat` from this folder; it finds the newest installed PostgreSQL by itself (set `PG` to override).

## Set up the database

New database (run as the `postgres` superuser):

```
psql -U postgres -v agent_password=your-password -f schema.sql
```

Existing database from an earlier version (adds the `listening_ports` table and `processes.version`):

```
psql -U postgres -d inventory -f migrate_ports.sql
```

`schema.sql` creates the `inventory` database, the tables, and a limited `agent` user with
INSERT, UPDATE and SELECT only. Use the same password in `config.ini`. (`run.bat` in the repo root does all of this and runs the agent as a background process.)

## Install

Double-click `out\InventoryAgent.exe`. Windows asks for administrator rights, then a dialog offers to install.
Installing copies the files to `C:\Program Files\InventoryAgent`, registers the `InventoryAgent` service
(automatic start, restart on failure) and starts it. Running it again offers reinstall or uninstall.

Command line equivalents (run from an elevated shell):

| Command | Effect |
|---|---|
| `InventoryAgent.exe --setup` | Open the setup dialog |
| `InventoryAgent.exe --install` | Install or update the service without a dialog |
| `InventoryAgent.exe --uninstall` | Stop and remove the service (data and files are kept) |
| `InventoryAgent.exe --console` | Run in the foreground and log to the console; stop with Ctrl+C |

## Configure

Edit `config.ini` beside the installed exe, then restart the service. The file is UTF-8; lines starting with `#` are comments.

| Key | Default | Meaning |
|---|---|---|
| `ServerUrl` | empty | Set it to send JSON over HTTP to the Asset Inventory Server (`POST /api/v1/inventory`, WinHTTP; `https://` works). No database needed. When set, `ConnectionString` is ignored. |
| `ApiKey` | empty | Sent as `X-API-Key` (the server's `INGEST_API_KEY`). A wrong key keeps data buffered. |
| `ConnectionString` | local `inventory` DB as `agent` | libpq connection string (PostgreSQL mode, used when `ServerUrl` is empty) |
| `IntervalMinutes` | `5` | Minutes between collections (minimum 1) |
| `CollectInstalledSoftware` | `true` | Set `false` to skip the registry software scan |
| `BufferDirectory` | `C:\ProgramData\InventoryAgent\buffer` | Where snapshots wait when the database or server is down (`.sql` or `.json`) |

Logs are written to `C:\ProgramData\InventoryAgent\agent.log`.

## View the data

- `.\view.ps1` prints the latest inventory as tables (needs `psql`).
- Or use pgAdmin 4 and open the `inventory` database.

Useful queries:

```sql
-- Listening ports with the application and version
select protocol, port, process_name as application, version, path, pid
from listening_ports
where collected_at = (select max(collected_at) from listening_ports)
order by port, protocol;

-- Currently running services
select name, display_name, start_type from services
where collected_at = (select max(collected_at) from services) and status = 'Running';
```

## Project layout

| File | Purpose |
|---|---|
| `core/` | Portable code (UTF-8, no OS calls): config, JSON and SQL payloads, upload with retry and buffer, the loop. Talks to the OS only through `core/platform.h`. |
| `platform/win/` | Windows layer: `platform_win.cpp` (files, WinHTTP, registry/SCM/IP Helper collectors) and `service_win.cpp` (service, install, setup dialog, `wmain`). Future: `platform/linux`, `platform/macos`. |
| `platform/linux/` | Linux layer (phase 3): `linux_parse.cpp` (pure text parsers: `/proc/net`, dpkg, apk, rpm, pacman, systemctl; tested on any OS), `platform_linux.cpp` (POSIX calls, socket HTTP client), `main_linux.cpp` (`--once`, `--dry-run`). Build on Linux with `platform/linux/build.sh`. |
| `tests/core_test.cpp` | Tests of the core with an in-memory fake platform: `testsuild_tests.bat` (or CMake target `core_test`) |
| `CMakeLists.txt` | CMake build (Windows target + tests); `build.bat` stays the simple way to build on Windows |
| `build.bat` | MSVC build script |
| `InventoryAgent.manifest` | Sets the process code page to UTF-8 |
| `config.ini` | Settings template |
| `schema.sql` | Full database setup |
| `migrate_ports.sql` | Upgrade for databases created before ports were added |
| `view.ps1` | Prints the latest data as tables |
| `docs/DESIGN.md` | Design document |

## Known limitations

- The database password is stored in plain text in `config.ini`. Restrict file permissions, or put an API in front of the database.
- Each cycle stores a full snapshot, so tables grow quickly (about 900 rows per cycle on a typical PC).
- Processes owned by other accounts hide their path from a non-elevated user. The service runs as LocalSystem and sees them.
- The Windows `System` process (ports 139, 445, 5985) has no executable, so it has no version.

## Linux (C++ collector, in progress)

Written in `platform/linux/`; the parsers are tested here on Windows, the system-call layer needs a Linux machine to build and run.

```sh
sudo apt install g++                      # or: dnf install gcc-c++ / apk add g++
sh platform/linux/build.sh                # runs the parser/core tests, then builds out/linux-<arch>/InventoryAgent
out/linux-$(uname -m)/InventoryAgent --dry-run | head -c 600     # print the JSON it would send; sends nothing
sudo out/linux-$(uname -m)/InventoryAgent --dry-run >/dev/null   # as root: every process's sockets and paths
```

Sources of data (no Python): software from `/var/lib/dpkg/status`, `/lib/apk/db/installed`, `/var/lib/pacman/local`, or `rpm -qa`;
listening ports from `/proc/net/{tcp,tcp6,udp,udp6}` joined to processes through `/proc/<pid>/fd`; processes from `/proc`;
services from `systemctl`; identity from `/etc/machine-id`. Upload: plain `http://` with a built-in socket client; `https://`
through `curl` if installed. Settings: `/etc/inventory-agent/agent.conf` (`ServerUrl`, `ApiKey`, `IntervalMinutes`,
`CollectInstalledSoftware`, `BufferDirectory`).
