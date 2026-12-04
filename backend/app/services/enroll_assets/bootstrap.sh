#!/bin/sh
# Asset Inventory enrollment for Linux and macOS (POSIX sh; needs curl or wget).
# It tells the inventory server what this computer is, waits for a person to approve, then downloads the matching
# agent package and checks its SHA-256. It sends facts only: OS name and version, CPU architecture, package manager,
# init system, Python version, whether you are root, whether the agent is installed, and the host name.
# It installs NOTHING unless you pass --install (run it with sudo for that).
#
#   sh bootstrap.sh                      report, wait for approval, download and verify
#   sudo sh bootstrap.sh --install       ... and then run the generated installer
#   SERVER_URL=http://host:8080 API_KEY=... OUT_DIR=/tmp/ia WAIT_MINUTES=30 sh bootstrap.sh
set -u

SERVER_URL=${SERVER_URL:-"__SERVER_URL__"}
API_KEY=${API_KEY:-}
WAIT_MINUTES=${WAIT_MINUTES:-30}
INSTALL=0
[ "${1:-}" = "--install" ] && INSTALL=1
SERVER_URL=${SERVER_URL%/}

die() { echo "$1" >&2; exit "${2:-1}"; }

# --- http helpers: http_post URL FILE > body, http_get URL > body, http_save URL OUTFILE
if command -v curl >/dev/null 2>&1; then
    http_post() { curl -fsS --max-time 120 -H 'Content-Type: application/json; charset=utf-8' ${API_KEY:+-H "X-API-Key: $API_KEY"} --data-binary "@$2" "$1"; }
    http_get()  { curl -fsS --max-time 30 ${API_KEY:+-H "X-API-Key: $API_KEY"} "$1"; }
    http_save() { curl -fsS --max-time 300 ${API_KEY:+-H "X-API-Key: $API_KEY"} -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
    http_post() { wget -q -O - --timeout=120 --header='Content-Type: application/json; charset=utf-8' ${API_KEY:+--header="X-API-Key: $API_KEY"} --post-file="$2" "$1"; }
    http_get()  { wget -q -O - --timeout=30 ${API_KEY:+--header="X-API-Key: $API_KEY"} "$1"; }
    http_save() { wget -q -O "$2" --timeout=300 ${API_KEY:+--header="X-API-Key: $API_KEY"} "$1"; }
else
    die "Neither curl nor wget is installed."
fi

# JSON-safe text: drop quotes, backslashes and control characters, cap the length
clean() { printf '%s' "$1" | tr -d '"\\\000-\037' | cut -c1-100; }
jget() { printf '%s' "$2" | sed -n "s/.*\"$1\" *: *\"\\([^\"]*\\)\".*/\\1/p" | head -n 1; }   # string field of a flat reply

# --- facts
KERNEL=$(uname -s 2>/dev/null || echo unknown)
ARCH=$(uname -m 2>/dev/null || echo unknown)
BITS=$(getconf LONG_BIT 2>/dev/null || echo "")
HOST=$(hostname 2>/dev/null || echo "")
CAPTION=""; VERSION=""; OSID=""; LIKE=""
if [ "$KERNEL" = "Darwin" ]; then
    CAPTION="macOS $(sw_vers -productVersion 2>/dev/null)"; VERSION=$(sw_vers -productVersion 2>/dev/null)
    INIT=launchd; PKG=""
    if command -v brew >/dev/null 2>&1; then PKG=brew; fi
else
    if [ -r /etc/os-release ]; then
        CAPTION=$(. /etc/os-release; echo "${PRETTY_NAME:-}")
        VERSION=$(. /etc/os-release; echo "${VERSION_ID:-}")
        OSID=$(. /etc/os-release; echo "${ID:-}")
        LIKE=$(. /etc/os-release; echo "${ID_LIKE:-}")
    fi
    if [ -d /run/systemd/system ]; then INIT=systemd
    elif command -v rc-service >/dev/null 2>&1; then INIT=openrc
    elif [ -d /etc/init.d ]; then INIT=sysv
    else INIT=none; fi
    PKG=""
    for t in dpkg-query rpm apk pacman; do
        if command -v "$t" >/dev/null 2>&1; then PKG=$t; break; fi
    done
    [ "$PKG" = "dpkg-query" ] && PKG=dpkg
fi
# python3: on macOS /usr/bin/python3 is a stub that pops up an installer unless the Command Line Tools exist
PYV=""
if command -v python3 >/dev/null 2>&1; then
    if [ "$KERNEL" != "Darwin" ] || [ "$(command -v python3)" != "/usr/bin/python3" ] || xcode-select -p >/dev/null 2>&1; then
        PYV=$(python3 -c 'import sys; print("%d.%d.%d" % sys.version_info[:3])' 2>/dev/null || true)
    fi
fi
ADMIN=false; [ "$(id -u)" -eq 0 ] && ADMIN=true
HAVE=false; [ -d /opt/inventory-agent ] || [ -d /usr/local/inventory-agent ] && HAVE=true

TMP=$(mktemp -d 2>/dev/null || echo "/tmp/inventory-enroll.$$"); mkdir -p "$TMP"
BODY="$TMP/facts.json"
printf '{"os_family":"%s","os_caption":"%s","os_version":"%s","cpu_arch":"%s","os_arch":"%s","os_id":"%s","os_id_like":"%s","pkg_manager":"%s","init_system":"%s","python_version":"%s","is_admin":%s,"agent_installed":%s,"hostname":"%s"}' \
    "$(clean "$(echo "$KERNEL" | tr 'A-Z' 'a-z')")" "$(clean "$CAPTION")" "$(clean "$VERSION")" "$(clean "$ARCH")" \
    "$(clean "${BITS:-}")" "$(clean "$OSID")" "$(clean "$LIKE")" "$(clean "$PKG")" "$(clean "$INIT")" "$(clean "$PYV")" \
    "$ADMIN" "$HAVE" "$(clean "$HOST")" > "$BODY"

case "$SERVER_URL" in
    http://localhost*|http://127.0.0.1*|https://*) ;;
    http://*) echo "Note: this server address is plain http. The package contains an API key; prefer https." >&2 ;;
esac

# --- 1. report facts, get the diagnosis
echo "Reporting this computer to $SERVER_URL ..."
PLAN=$(http_post "$SERVER_URL/api/v1/enroll/diagnose" "$BODY") || die "Could not get a diagnosis from the server." 1
ID=$(jget id "$PLAN"); VARIANT=$(jget variant "$PLAN")
echo
echo "Diagnosis:  OS = $(jget os_family "$PLAN")   architecture = $(jget arch "$PLAN")   package = ${VARIANT:-none}"
case "$PLAN" in *'"supported":true'*|*'"supported": true'*) ;; *)
    echo "$PLAN" | grep -o '"notes":\[[^]]*\]' | sed 's/"notes":\[//; s/\]$//' >&2
    die "No agent package fits this computer." 2;;
esac
echo "$PLAN" | grep -o '"warnings":\[[^]]*\]' | sed 's/"warnings":\[//; s/\]$//; s/","/\n  Warning: /g; s/^"/  Warning: /; s/"$//' | grep . || true

# --- 2. wait for a person to approve
echo
echo "Waiting for approval. Open $SERVER_URL/enroll and approve request $ID ..."
END=$(( $(date +%s) + WAIT_MINUTES * 60 )); STATE=""; STATUS=""
while [ "$(date +%s)" -lt "$END" ]; do
    STATE=$(http_get "$SERVER_URL/api/v1/enroll/$ID") || STATE=""
    STATUS=$(jget status "$STATE")
    [ "$STATUS" = "approved" ] && break
    [ "$STATUS" = "rejected" ] && die "The request was rejected." 3
    sleep 10
done
[ "$STATUS" = "approved" ] || die "Timed out waiting for approval. Run this script again." 4

# --- 3. download and verify
OUT_DIR=${OUT_DIR:-"$TMP/pkg"}; mkdir -p "$OUT_DIR"
PKGFILE="$OUT_DIR/InventoryAgentPackage.tar.gz"
echo "Approved. Downloading the package ..."
http_save "$SERVER_URL/api/v1/enroll/$ID/package" "$PKGFILE" || die "Download failed." 5
WANT=$(jget package_sha256 "$STATE")
if command -v sha256sum >/dev/null 2>&1; then GOT=$(sha256sum "$PKGFILE" | cut -d' ' -f1); else GOT=$(shasum -a 256 "$PKGFILE" | cut -d' ' -f1); fi
[ "$GOT" = "$WANT" ] || { rm -f "$PKGFILE"; die "The downloaded package does not match the approved SHA-256. It was deleted." 5; }
echo "SHA-256 matches the approved package: $GOT"
tar -xzf "$PKGFILE" -C "$OUT_DIR" || die "Could not unpack the package." 5

# --- 4. install (only on request)
if [ "$INSTALL" -eq 1 ]; then
    exec sh "$OUT_DIR/install.sh"
fi
echo
echo "Package verified and unpacked to $OUT_DIR"
echo "To install it, run:  sudo sh $OUT_DIR/install.sh"
