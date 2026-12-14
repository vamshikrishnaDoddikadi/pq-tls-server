#!/usr/bin/env bash
# =========================================================================
# Generate self-signed TLS certificates for PQ-TLS Server
# =========================================================================
# Creates a CA + server certificate suitable for testing.
# For production, use certificates from a real CA (Let's Encrypt, etc.).
#
# Usage:
#   scripts/gen-certs.sh                       # writes ./certs/
#   scripts/gen-certs.sh DIR                   # writes DIR/
#   sudo scripts/gen-certs.sh --group pq-tls /etc/pq-tls-server/certs
#
# Files: ca.crt, ca.key, server.crt, server.key. The keys are mode 0600 for
# the current user; --group GROUP makes server.key 0640 for that group (the
# systemd service runs as group pq-tls). For Docker, run the container as
# your user (docker run --user "$(id -u):$(id -g)", PQ_UID/PQ_GID in
# docker-compose.yml) so it can read the key.
# =========================================================================

set -euo pipefail

KEY_GROUP=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --group) [[ $# -ge 2 ]] || { echo "--group needs a group name" >&2; exit 2; }
                 KEY_GROUP="$2"; shift 2 ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        -*) echo "unknown option: $1" >&2; exit 2 ;;
        *) break ;;
    esac
done
CERT_DIR="${1:-./certs}"
DAYS=365
HOSTNAME="${HOSTNAME:-localhost}"

mkdir -p "$CERT_DIR"

echo "Generating certificates in $CERT_DIR/"

# --- CA ---
echo "[1/3] Creating CA..."
openssl req -x509 -newkey rsa:4096 -sha256 \
    -days "$DAYS" -nodes \
    -keyout "$CERT_DIR/ca.key" \
    -out "$CERT_DIR/ca.crt" \
    -subj "/C=US/ST=CA/O=PQ-TLS/CN=PQ-TLS CA" \
    2>/dev/null

# --- Server key + CSR ---
echo "[2/3] Creating server certificate..."
openssl req -newkey rsa:2048 -sha256 -nodes \
    -keyout "$CERT_DIR/server.key" \
    -out "$CERT_DIR/server.csr" \
    -subj "/C=US/ST=CA/O=PQ-TLS/CN=$HOSTNAME" \
    2>/dev/null

# --- Sign with CA ---
echo "[3/3] Signing server certificate..."
cat > "$CERT_DIR/ext.cnf" <<EOF
authorityKeyIdentifier=keyid,issuer
basicConstraints=CA:FALSE
keyUsage=digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:$HOSTNAME,DNS:localhost,IP:127.0.0.1
EOF

openssl x509 -req -sha256 \
    -in "$CERT_DIR/server.csr" \
    -CA "$CERT_DIR/ca.crt" \
    -CAkey "$CERT_DIR/ca.key" \
    -CAcreateserial \
    -out "$CERT_DIR/server.crt" \
    -days "$DAYS" \
    -extfile "$CERT_DIR/ext.cnf" \
    2>/dev/null

# Cleanup
rm -f "$CERT_DIR/server.csr" "$CERT_DIR/ext.cnf" "$CERT_DIR/ca.srl"

# Set permissions
chmod 600 "$CERT_DIR/server.key" "$CERT_DIR/ca.key"
chmod 644 "$CERT_DIR/server.crt" "$CERT_DIR/ca.crt"
if [[ -n "$KEY_GROUP" ]]; then
    chgrp "$KEY_GROUP" "$CERT_DIR/server.key"
    chmod 640 "$CERT_DIR/server.key"
fi

echo ""
echo "Certificates generated:"
echo "  CA cert:      $CERT_DIR/ca.crt"
echo "  Server cert:  $CERT_DIR/server.crt"
echo "  Server key:   $CERT_DIR/server.key"
echo ""
echo "Usage:"
echo "  pq-tls-server --cert $CERT_DIR/server.crt --key $CERT_DIR/server.key --backend 127.0.0.1:8080"
