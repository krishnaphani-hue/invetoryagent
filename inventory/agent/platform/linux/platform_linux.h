// Linux-only helpers shared by platform_linux.cpp and main_linux.cpp.
#pragma once

void LinuxInstallSignalHandlers();  // SIGTERM/SIGINT end the loop cleanly; SIGPIPE is ignored
void LinuxSetConsole(bool on);      // log lines to stdout (default on)
