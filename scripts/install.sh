#!/usr/bin/env bash
# =========================================================================
# PQ-TLS Server installer
# =========================================================================
# Builds the pinned dependencies (scripts/build-deps.sh) and the server,
# then installs:
#   <prefix>/bin/pq-tls-server
#   <prefix>/lib/liboqs.so*                  (found via RUNPATH $ORIGIN/../lib)
#   <prefix>/lib/ossl-modules/oqsprovider.so (OpenSSL < 3.5 only)
#   /etc/pq-tls-server/pq-tls-server.conf    (kept if it already exists)
#   /etc/systemd/system/pq-tls-server.service
# and creates the system user pq-tls.
#
# Usage:
#   sudo scripts/install.sh                  # prefix /usr/local
#   sudo scripts/install.sh --prefix /opt/pq-tls
#
# Under sudo, the dependencies and the server are built as the calling user
# (in vendor/ and build-install/), so the checkout gets no root-owned files.
#
# Requirements: OpenSSL >= 3.0 with headers (libssl-dev / openssl-devel),
# CMake >= 3.16, a C compiler, make or ninja, git, curl. OpenSSL >= 3.5
# negotiates the ML-KEM hybrid groups natively; on 3.0-3.4 oqs-provider is
# built and installed, and the unit sets OPENSSL_MODULES to find it.
#
# Environment: BUILD_DIR (default <repo>/build-install), VENDOR_DIR (default
# <repo>/vendor), UNIT_DIR (default /etc/systemd/system).
# =========================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PREFIX="/usr/local"
CONF_DIR="/etc/pq-tls-server"
LOG_DIR="/var/log/pq-tls-server"
BUILD="${BUILD_DIR:-$ROOT/build-install}"
VENDOR="${VENDOR_DIR:-$ROOT/vendor}"
UNIT_DIR="${UNIT_DIR:-/etc/systemd/system}"

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
info()  { echo -e "${GREEN}[INFO]${NC}  $*"; }
warn()  { echo -e "${YELLOW}[WARN]${NC}  $*"; }
error() { echo -e "${RED}[ERROR]${NC} $*" >&2; }

while [[ $# -gt 0 ]]; do
    case "$1" in
        --prefix)
            [[ $# -ge 2 && "$2" == /* ]] || { error "--prefix needs an absolute path"; exit 1; }
            PREFIX="${2%/}"; shift 2 ;;
        --help|-h) sed -n '2,29p' "$0"; exit 0 ;;
        *) error "Unknown option: $1"; exit 1 ;;
    esac
done

if [[ $EUID -ne 0 ]]; then
    error "This script must be run as root (sudo $0)"
    exit 1
fi

# Build steps run as the user who called sudo.
as_user() {
    if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then
        sudo -u "$SUDO_USER" -H -- "$@"
    else
        "$@"
    fi
}

info "Checking dependencies..."
missing=0
for c in cmake git openssl; do
    command -v "$c" >/dev/null || { error "$c is required but not found"; missing=1; }
done
command -v cc >/dev/null || command -v gcc >/dev/null || command -v clang >/dev/null ||
    { error "a C compiler is required"; missing=1; }
command -v make >/dev/null || command -v ninja >/dev/null ||
    { error "make or ninja is required"; missing=1; }
[[ $missing -eq 0 ]] || exit 1

OPENSSL_VER="$(openssl version | awk '{print $2}')"
NEED_PROVIDER=0
if ! awk -v v="$OPENSSL_VER" 'BEGIN { split(v, p, "."); exit !(p[1] > 3 || (p[1] == 3 && p[2] >= 5)) }'; then
    NEED_PROVIDER=1
fi
if [[ $NEED_PROVIDER -eq 1 ]]; then
    info "  OpenSSL $OPENSSL_VER: building oqs-provider for the ML-KEM TLS groups"
else
    info "  OpenSSL $OPENSSL_VER: native ML-KEM TLS groups"
fi

info "Building pinned dependencies (scripts/build-deps.sh)..."
if [[ $NEED_PROVIDER -eq 1 ]]; then
    as_user env VENDOR_DIR="$VENDOR" "$ROOT/scripts/build-deps.sh"
else
    as_user env VENDOR_DIR="$VENDOR" "$ROOT/scripts/build-deps.sh" --no-provider
fi

info "Building PQ-TLS Server in $BUILD..."
as_user cmake -S "$ROOT" -B "$BUILD" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX="$PREFIX" \
    -DOQS_INCLUDE_DIR="$VENDOR/liboqs/include" \
    -DOQS_LIBRARY="$VENDOR/liboqs/lib/liboqs.so" >/dev/null
as_user cmake --build "$BUILD" -j "$(nproc 2>/dev/null || echo 4)"

info "Installing the server and liboqs into $PREFIX"
cmake --install "$BUILD" --prefix "$PREFIX" --component runtime
# cmake --install wrote its manifest into the (user's) build directory.
chown --reference="$BUILD" "$BUILD"/install_manifest*.txt 2>/dev/null || true
command -v ldconfig >/dev/null && ldconfig

UNIT_ENV=""
if [[ $NEED_PROVIDER -eq 1 ]]; then
    install -Dm755 "$VENDOR/oqs-provider/build/lib/oqsprovider.so" \
        "$PREFIX/lib/ossl-modules/oqsprovider.so"
    UNIT_ENV="Environment=OPENSSL_MODULES=$PREFIX/lib/ossl-modules"
    info "  oqs-provider: $PREFIX/lib/ossl-modules/oqsprovider.so"
fi

if ! id -u pq-tls >/dev/null 2>&1; then
    info "Creating system user 'pq-tls'"
    useradd --system --no-create-home --shell /usr/sbin/nologin pq-tls
fi

# The service may rewrite its configuration (first-run setup, dashboard
# settings: temp file + rename) and the certificate store, so both
# directories belong to group pq-tls. Private keys stay 0640.
install -d -m 0770 -o root -g pq-tls "$CONF_DIR" "$CONF_DIR/certs"
install -d -m 0750 -o pq-tls -g pq-tls "$LOG_DIR"
if [[ ! -f "$CONF_DIR/pq-tls-server.conf" ]]; then
    info "Installing default config to $CONF_DIR/"
    install -m 0640 -o root -g pq-tls "$ROOT/etc/pq-tls-server.conf" "$CONF_DIR/pq-tls-server.conf"
else
    warn "Config already exists at $CONF_DIR/pq-tls-server.conf (not overwritten)"
fi
for k in "$CONF_DIR"/certs/*.key "$CONF_DIR"/certs/*key*.pem; do
    [[ -f "$k" ]] || continue
    chgrp pq-tls "$k" && chmod 0640 "$k"
    info "  $k: group pq-tls, mode 0640"
done

if [[ -d "$UNIT_DIR" ]]; then
    info "Installing systemd unit to $UNIT_DIR/pq-tls-server.service"
    sed -e "s#/usr/local/bin/pq-tls-server#$PREFIX/bin/pq-tls-server#" \
        -e "s#^\# @ENVIRONMENT@\$#$UNIT_ENV#" \
        "$ROOT/etc/systemd/pq-tls-server.service" >"$UNIT_DIR/pq-tls-server.service"
    chmod 0644 "$UNIT_DIR/pq-tls-server.service"
    if [[ -d /run/systemd/system ]]; then
        systemctl daemon-reload
    else
        warn "systemd is not running: run 'systemctl daemon-reload' later"
    fi
fi

echo ""
info "Installation complete!"
echo ""
echo "Next steps:"
echo "  1. Certificate and key in $CONF_DIR/certs/ (server.crt, server.key),"
echo "     readable by group pq-tls. For a test certificate:"
echo "       sudo $ROOT/scripts/gen-certs.sh --group pq-tls $CONF_DIR/certs"
echo "  2. Edit $CONF_DIR/pq-tls-server.conf (backend = ...)"
echo "  3. sudo systemctl enable --now pq-tls-server"
echo "     Reload certificates: sudo systemctl reload pq-tls-server"
echo ""
