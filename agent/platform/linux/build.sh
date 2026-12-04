#!/bin/sh
# Builds and tests the Linux agent natively on a Linux machine (needs g++ 7+ and make-free: one command).
#   Debian/Ubuntu: sudo apt install g++      RHEL/Fedora: sudo dnf install gcc-c++      Alpine: apk add g++
# Output: out/linux-<arch>/InventoryAgent  (arch = uname -m). The C++ runtime is linked statically; glibc stays dynamic.
set -eu
cd "$(dirname "$0")/../.."
OUT="out/linux-$(uname -m)"
CXX="${CXX:-g++}"
mkdir -p "$OUT"
FLAGS="-std=c++17 -O2 -Wall -Wextra"

echo "== tests of the portable parts"
$CXX $FLAGS tests/core_test.cpp core/agent.cpp -o "$OUT/core_test" && "$OUT/core_test"
$CXX $FLAGS tests/linux_parse_test.cpp platform/linux/linux_parse.cpp -o "$OUT/linux_parse_test" && "$OUT/linux_parse_test"

echo "== agent"
$CXX $FLAGS -static-libstdc++ -static-libgcc core/agent.cpp platform/linux/platform_linux.cpp \
    platform/linux/linux_parse.cpp platform/linux/main_linux.cpp -o "$OUT/InventoryAgent"
strip "$OUT/InventoryAgent" 2>/dev/null || true
ls -l "$OUT/InventoryAgent"
echo "Try:  $OUT/InventoryAgent --dry-run | head -c 600"
