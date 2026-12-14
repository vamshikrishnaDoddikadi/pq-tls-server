#!/usr/bin/env bash
# =========================================================================
# End-to-end tests of the management API: certificates (generate, upload,
# apply with validation, backup and rollback), saving the configuration
# (only changed settings, never command-line values, failures reported),
# backend validation, ACL updates, status and log endpoints.
#
# Usage: tests/e2e/mgmt-api.sh [path/to/pq-tls-server]
# Ports: E2E_PORT (default 25440) .. E2E_PORT+3, E2E_BACKEND_PORT (default
# 25450) and E2E_BACKEND_PORT+1, all on 127.0.0.1.
# Requires: openssl CLI, curl, python3.
# =========================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:-$ROOT/build/bin/pq-tls-server}"
WORK="$(mktemp -d)"
PORT="${E2E_PORT:-25440}"
MGMT=$((PORT + 1))
PORT_B=$((PORT + 2))
MGMT_B=$((PORT + 3))
BACKEND="${E2E_BACKEND_PORT:-25450}"
BACKEND2=$((BACKEND + 1))
PASS=0
FAIL=0
SKIP=0
PIDS=()

cleanup() {
    chmod -R u+w "$WORK" 2>/dev/null
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    wait 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

ok()   { echo "  PASS  $1"; PASS=$((PASS + 1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL + 1)); }
skip() { echo "  SKIP  $1"; SKIP=$((SKIP + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

wait_port() {
    for _ in $(seq 1 150); do
        (echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

# The management restart re-executes the server (same PID): wait until the
# port has closed and is open again.
wait_restart() {
    for _ in $(seq 1 100); do
        (echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null || break
        sleep 0.05
    done
    wait_port "$1"
}

# api METHOD URL_PATH [JSON] -> body in $BODY, status in $CODE (server A)
TOKEN=""
api_on() {
    local port=$1 method=$2 path=$3 data=${4:-}
    local args=(-s -m 30 -o "$WORK/resp" -w '%{http_code}' -X "$method"
                -H "Content-Type: application/json")
    [ -n "$TOKEN" ] && args+=(-H "Authorization: Bearer $TOKEN")
    [ -n "$data" ] && args+=(--data-binary "$data")
    CODE=$(curl "${args[@]}" "http://127.0.0.1:$port$path")
    BODY=$(cat "$WORK/resp" 2>/dev/null)
}
api() { api_on "$MGMT" "$@"; }

# jq-like: json_get 'EXPR' (EXPR uses d) < json
json_get() { python3 -c "import json,sys; d=json.load(sys.stdin); print($1)" 2>/dev/null; }

# Subject CN of the certificate served on a port
served_cn() {
    echo | timeout 10 openssl s_client -connect "127.0.0.1:$1" 2>/dev/null |
        openssl x509 -noout -subject -nameopt multiline 2>/dev/null |
        sed -n 's/^ *commonName *= *//p'
}

pem_json() { python3 -c 'import json,sys; print(json.dumps(open(sys.argv[1]).read()))' "$1"; }

login() {
    TOKEN=""
    api_on "$1" POST /api/auth/login '{"username":"admin","password":"e2e-Passw0rd"}'
    TOKEN=$(json_get 'd["token"]' <<<"$BODY")
}

# --- fixtures --------------------------------------------------------------
echo "== setup (work dir $WORK)"
mkcert() {   # mkcert NAME CN [openssl req args...]
    local n=$1 cn=$2; shift 2
    openssl req -x509 -nodes -days 2 -subj "/CN=$cn" -addext "subjectAltName=DNS:$cn" \
        -keyout "$WORK/$n-key.pem" -out "$WORK/$n.pem" "$@" 2>/dev/null
}
mkcert live localhost -newkey ec -pkeyopt ec_paramgen_curve:P-256
mkcert other other -newkey ec -pkeyopt ec_paramgen_curve:P-256
mkcert weak weak -newkey rsa:512
mkdir -p "$WORK/live" "$WORK/store" "$WORK/ro"
cp "$WORK/live.pem" "$WORK/live/cert.pem"
cp "$WORK/live-key.pem" "$WORK/live/key.pem"

HASH=$(python3 -c '
import hashlib, os
salt = os.urandom(16)
key = hashlib.pbkdf2_hmac("sha256", b"e2e-Passw0rd", salt, 600000, 32)
print("600000$%s$%s" % (salt.hex(), key.hex()))')

python3 "$ROOT/tests/e2e/echo_backend.py" "$BACKEND" &
PIDS+=($!)
python3 "$ROOT/tests/e2e/echo_backend.py" "$BACKEND2" &
PIDS+=($!)
wait_port "$BACKEND" && wait_port "$BACKEND2" || { echo "backend did not start"; exit 1; }

CONF="$WORK/server.conf"
cat >"$CONF" <<EOF
# hand-written configuration: this comment must survive dashboard saves
[listen]
address = 127.0.0.1
port = $PORT

[tls]
cert = $WORK/live/cert.pem
key = $WORK/live/key.pem
handshake_timeout = 2000

[upstream]
# the file backend
backend = 127.0.0.1:$BACKEND
timeout = 5000

[server]
workers = 2
max_connections = 64
drain_timeout = 1000

[logging]
level = info

[health]
port = $MGMT

[mgmt]
localhost_only = true
admin_user = admin
admin_pass_hash = $HASH
cert_store = $WORK/store
EOF

# A backend and a trusted proxy given on the command line only.
"$BIN" --config "$CONF" -b "127.0.0.1:$BACKEND2" -T 10.9.0.0/16 >"$WORK/server.log" 2>&1 &
SERVER=$!
PIDS+=($SERVER)
wait_port "$PORT" && wait_port "$MGMT" || { echo "server did not start"; cat "$WORK/server.log"; exit 1; }
URL="https://127.0.0.1:$PORT"

login "$MGMT"
[ -n "$TOKEN" ] || { echo "login failed: $CODE $BODY"; exit 1; }

# --- tests -----------------------------------------------------------------
echo "== status"
api GET /api/mgmt/status
want_version=$(grep -m1 '^project' "$ROOT/CMakeLists.txt" | grep -o 'VERSION [0-9.]*' | cut -d' ' -f2)
check "status reports the build version ($want_version)" \
    '[ "$(json_get "d[\"version\"]" <<<"$BODY")" = "$want_version" ]'
# Only X25519MLKEM768 offered, so a completed handshake negotiated it
# (OpenSSL 3.0 with oqs-provider prints no group line for it).
PROVIDER_ARGS=()
if [ -n "${OPENSSL_MODULES:-}" ] && [ -f "$OPENSSL_MODULES/oqsprovider.so" ]; then
    PROVIDER_ARGS=(-provider default -provider oqsprovider)
fi
if echo | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" -groups X25519MLKEM768 \
        "${PROVIDER_ARGS[@]}" 2>&1 | grep -q "^New, TLSv1.3"; then
    check "status reports PQ available while X25519MLKEM768 is negotiated" \
        '[ "$(json_get "d[\"pq_available\"]" <<<"$BODY")" = True ] &&
         [ "$(json_get "d[\"oqs_available\"]" <<<"$BODY")" = True ]'
elif [ "${E2E_REQUIRE_PQ:-0}" = 1 ]; then
    bad "status reports PQ available: no X25519MLKEM768 handshake (E2E_REQUIRE_PQ=1)"
else
    skip "status reports PQ available (no PQ-capable openssl CLI)"
fi

echo "== logs"
# one access-log line per connection: fill the 512-entry ring (~75 KB)
urls=()
for i in $(seq 1 560); do urls+=("$URL/$i"); done
curl -sk -H "Connection: close" "${urls[@]}" >/dev/null
api GET "/api/logs/recent?lines=512"
check "logs/recent returns 512 entries of a full ring" \
    '[ "$(json_get "len(d)" <<<"$BODY")" = 512 ]'

echo "== certificate generation"
api POST /api/certs/generate '{"cn":"gen1","sans":"gen1,127.0.0.1","days":30}'
check "generate without PQ_KEY_PASSPHRASE succeeds" '[ "$CODE" = 200 ]'
check "generated key is unencrypted and mode 0600" \
    'head -1 "$WORK/store/gen1-key.pem" | grep -q "BEGIN PRIVATE KEY" &&
     [ "$(stat -c %a "$WORK/store/gen1-key.pem")" = 600 ]'
check "generated certificate is ECDSA P-256 by default" \
    'openssl x509 -in "$WORK/store/gen1.pem" -noout -text | grep -q "prime256v1"'
api POST /api/certs/generate '{"cn":"gen2","key_type":"dsa"}'
check "unknown key type -> 400, no file left behind" \
    '[ "$CODE" = 400 ] && [ ! -e "$WORK/store/gen2.pem" ] && [ ! -e "$WORK/store/gen2-key.pem" ]'
api POST /api/certs/generate '{"cn":"../evil"}'
check "path traversal in the name -> 400" '[ "$CODE" = 400 ] && [ ! -e "$WORK/evil.pem" ]'

echo "== certificate apply"
cp "$WORK/live/cert.pem" "$WORK/cert.before"
api POST /api/certs/gen1/apply
check "apply generated certificate -> 200 reloaded" \
    '[ "$CODE" = 200 ] && [ "$(json_get "d[\"reloaded\"]" <<<"$BODY")" = True ]'
check "server now serves CN=gen1" '[ "$(served_cn "$PORT")" = gen1 ]'
check "generated certificate verifies for its SAN" \
    'curl -s -o /dev/null --cacert "$WORK/store/gen1.pem" --resolve "gen1:$PORT:127.0.0.1" "https://gen1:$PORT/"'
check "previous certificate kept as .bak" 'cmp -s "$WORK/live/cert.pem.bak" "$WORK/cert.before"'

cp "$WORK/live/cert.pem" "$WORK/cert.gen1"
cp "$WORK/live.pem" "$WORK/store/mismatch.pem"
cp "$WORK/other-key.pem" "$WORK/store/mismatch-key.pem"
api POST /api/certs/mismatch/apply
check "mismatched cert/key -> 400 with the reason" \
    '[ "$CODE" = 400 ] && grep -qi "does not belong" <<<"$BODY"'
check "mismatched pair: live files untouched, still serving gen1" \
    'cmp -s "$WORK/live/cert.pem" "$WORK/cert.gen1" && [ "$(served_cn "$PORT")" = gen1 ]'

cp "$WORK/weak.pem" "$WORK/store/weak.pem"
cp "$WORK/weak-key.pem" "$WORK/store/weak-key.pem"
api POST /api/certs/weak/apply
check "certificate TLS refuses (RSA-512) -> error, reloaded false, restored" \
    '[ "$CODE" = 422 ] && [ "$(json_get "d[\"restored\"]" <<<"$BODY")" = True ]'
check "after the failed reload the files on disk are the previous ones" \
    'cmp -s "$WORK/live/cert.pem" "$WORK/cert.gen1" && [ "$(served_cn "$PORT")" = gen1 ]'

echo "== certificate upload"
CERT=$(pem_json "$WORK/other.pem")
KEY=$(pem_json "$WORK/other-key.pem")
api POST /api/certs/upload "{\"name\":\"up1\",\"cert_pem\":$CERT,\"key_pem\":$KEY}"
check "upload into a store outside /etc/pq-tls-server" \
    '[ "$CODE" = 200 ] && cmp -s "$WORK/store/up1.pem" "$WORK/other.pem" &&
     [ "$(stat -c %a "$WORK/store/up1-key.pem")" = 600 ]'
LIVEKEY=$(pem_json "$WORK/live-key.pem")
api POST /api/certs/upload "{\"name\":\"up2\",\"cert_pem\":$CERT,\"key_pem\":$LIVEKEY}"
check "upload of a mismatched pair -> 400, nothing stored" \
    '[ "$CODE" = 400 ] && [ ! -e "$WORK/store/up2.pem" ]'
openssl pkey -in "$WORK/other-key.pem" -aes256 -passout pass:x -out "$WORK/enc-key.pem" 2>/dev/null
ENC=$(pem_json "$WORK/enc-key.pem")
api POST /api/certs/upload "{\"name\":\"up3\",\"cert_pem\":$CERT,\"key_pem\":$ENC}"
check "upload of an encrypted key -> 400 saying so" '[ "$CODE" = 400 ] && grep -qi encrypted <<<"$BODY"'
api POST /api/certs/upload "{\"name\":\"../up4\",\"cert_pem\":$CERT}"
check "upload with a traversal name -> 400" '[ "$CODE" = 400 ] && [ ! -e "$WORK/up4.pem" ]'

if openssl genpkey -algorithm ML-DSA-87 -out "$WORK/pq87-key.pem" 2>/dev/null; then
    openssl req -x509 -key "$WORK/pq87-key.pem" -days 2 -subj /CN=pq87 \
        -addext subjectAltName=DNS:pq87 -out "$WORK/pq87.pem" 2>/dev/null
    size=$(wc -c <"$WORK/pq87.pem")
    CERT=$(pem_json "$WORK/pq87.pem")
    KEY=$(pem_json "$WORK/pq87-key.pem")
    api POST /api/certs/upload "{\"name\":\"pq87\",\"cert_pem\":$CERT,\"key_pem\":$KEY}"
    check "ML-DSA-87 certificate ($size bytes) uploaded intact" \
        '[ "$CODE" = 200 ] && cmp -s "$WORK/store/pq87.pem" "$WORK/pq87.pem"'
    TRUNC=$(python3 -c 'import json,sys; print(json.dumps(open(sys.argv[1]).read()[:8191]))' "$WORK/pq87.pem")
    api POST /api/certs/upload "{\"name\":\"pq87t\",\"cert_pem\":$TRUNC,\"key_pem\":$KEY}"
    check "truncated PEM -> 400, nothing stored" '[ "$CODE" = 400 ] && [ ! -e "$WORK/store/pq87t.pem" ]'
    api GET /api/certs
    check "store lists the ML-DSA-87 key type by name" \
        '[ "$(json_get "[c[\"key_type\"] for c in d[\"store\"] if c[\"filename\"]==\"pq87.pem\"][0]" <<<"$BODY")" = ML-DSA-87 ]'
    api POST /api/certs/pq87/apply
    check "apply the ML-DSA-87 certificate -> served with an ML-DSA signature" \
        '[ "$CODE" = 200 ] && echo | timeout 10 openssl s_client -connect "127.0.0.1:$PORT" 2>&1 |
         grep -qi "Peer signature type: mldsa87"'
    api POST /api/certs/generate '{"cn":"pq65","key_type":"mldsa65"}'
    check "generate ML-DSA-65" '[ "$CODE" = 200 ] && [ "$(json_get "d[\"key_type\"]" <<<"$BODY")" = ML-DSA-65 ]'
    api POST /api/certs/pq65/apply
    check "apply the generated ML-DSA-65 certificate" \
        '[ "$CODE" = 200 ] && [ "$(served_cn "$PORT")" = pq65 ]'
else
    skip "ML-DSA certificates (openssl CLI without ML-DSA)"
fi
api POST /api/certs/gen1/apply
check "re-apply gen1" '[ "$CODE" = 200 ] && [ "$(served_cn "$PORT")" = gen1 ]'

echo "== backend validation"
for host in '127.0.0.1;weight=1' 'tls://127.0.0.1' 'a b # c'; do
    api PUT /api/config/upstreams "{\"backends\":[{\"host\":\"$host\",\"port\":$BACKEND}]}"
    check "backend host '$host' -> 400" '[ "$CODE" = 400 ]'
done
check "rejected backends are not in the file" '! grep -q "weight=1:\|tls://\|# c" "$CONF"'

echo "== ACL"
api PUT /api/config/acl '{"mode":"blocklist","entries":["127.0.0.2/32"]}'
check "blocklist set" '[ "$CODE" = 200 ]'
api PUT /api/config/acl '{"mode":"disabled"}'
api PUT /api/config/acl '{"mode":"blocklist"}'
api GET /api/config
check "mode-only update keeps the entries" \
    '[ "$(json_get "d[\"acl\"][\"entries\"]" <<<"$BODY")" = "['"'"'127.0.0.2/32'"'"']" ]'
check "127.0.0.2 is still blocked" \
    '! curl -sk -m 5 -o /dev/null --interface 127.0.0.2 "$URL/"'
api PUT /api/config/acl '{"mode":"blocklist","entries":"127.0.0.3"}'
check "entries that are not an array -> 400" '[ "$CODE" = 400 ]'
api PUT /api/config/acl '{"mode":"disabled","entries":[]}'
check "127.0.0.2 allowed again once the ACL is disabled" \
    'curl -sk -m 5 -o /dev/null --interface 127.0.0.2 "$URL/"'

echo "== saving the configuration"
api PUT /api/config/upstreams \
    "{\"backends\":[{\"host\":\"127.0.0.1\",\"port\":$BACKEND,\"weight\":2},{\"host\":\"127.0.0.1\",\"port\":$BACKEND2}]}"
check "upstreams saved" '[ "$CODE" = 200 ] && [ "$(json_get "d[\"saved\"]" <<<"$BODY")" = True ]'
check "comments of the hand-written file survive" \
    'grep -q "this comment must survive" "$CONF" && grep -q "# the file backend" "$CONF"'
check "file holds only the file backend, with the new weight" \
    '[ "$(grep -c "^backend" "$CONF")" = 1 ] && grep -q "^backend = 127.0.0.1:$BACKEND;weight=2$" "$CONF"'
check "command-line backend and trusted proxy not written" \
    '! grep -q "$BACKEND2" "$CONF" && ! grep -q "10.9.0.0" "$CONF"'
check "admin account still in the saved file" 'grep -q "^admin_pass_hash = $HASH$" "$CONF"'

api POST /api/mgmt/restart '{"confirm":true}'
wait_restart "$PORT" && wait_port "$MGMT"
login "$MGMT"
api GET /api/config
# -b on the command line replaces the file's backend list (CLI overrides the file),
# so after the restart only the command-line backend is active, exactly once.
check "after restart: the command-line backend replaces the file's, once" \
    '[ "$(json_get "len(d[\"upstreams\"][\"backends\"])" <<<"$BODY")" = 1 ] &&
     [ "$(json_get "d[\"upstreams\"][\"backends\"][0][\"port\"]" <<<"$BODY")" = "$BACKEND2" ]'
check "after restart: trusted proxy once, not twice" \
    '[ "$(json_get "d[\"listen\"][\"trusted_proxies\"]" <<<"$BODY")" = "['"'"'10.9.0.0/16'"'"']" ]'
check "after restart: still serving the applied certificate" '[ "$(served_cn "$PORT")" = gen1 ]'
check "config_file reported" '[ "$(json_get "d[\"config_file\"]" <<<"$BODY")" = "$CONF" ]'

echo "== unwritable configuration"
if [ "$(id -u)" = 0 ]; then
    skip "unwritable configuration (running as root)"
else
    CONF_B="$WORK/ro/server.conf"
    cat >"$CONF_B" <<EOF
[listen]
address = 127.0.0.1
port = $PORT_B
[tls]
cert = $WORK/live.pem
key = $WORK/live-key.pem
[upstream]
backend = 127.0.0.1:$BACKEND
[server]
workers = 2
drain_timeout = 1000
[health]
port = $MGMT_B
[mgmt]
localhost_only = true
EOF
    chmod 444 "$CONF_B"
    chmod 555 "$WORK/ro"
    "$BIN" --config "$CONF_B" >"$WORK/server-b.log" 2>&1 &
    PIDS+=($!)
    wait_port "$PORT_B" && wait_port "$MGMT_B" || { echo "server B did not start"; cat "$WORK/server-b.log"; }
    sleep 0.3
    SETUP_TOKEN=$(grep -i -A4 "setup token" "$WORK/server-b.log" | grep -oE '[0-9a-f]{32,}' | head -1)
    TOKEN=""
    SETUP="{\"setup_token\":\"$SETUP_TOKEN\",\"username\":\"admin\",\"password\":\"e2e-Passw0rd\"}"
    api_on "$MGMT_B" POST /api/auth/setup "$SETUP"
    check "setup with a read-only config -> 500 naming the file" \
        '[ "$CODE" = 500 ] && grep -q "$CONF_B" <<<"$BODY"'
    api_on "$MGMT_B" GET /api/auth/status
    check "no admin account was created" '[ "$(json_get "d[\"needs_setup\"]" <<<"$BODY")" = True ]'
    chmod 755 "$WORK/ro"
    chmod 644 "$CONF_B"
    api_on "$MGMT_B" POST /api/auth/setup "$SETUP"
    check "setup succeeds once the file is writable" \
        '[ "$CODE" = 200 ] && grep -q "^admin_pass_hash" "$CONF_B"'
    TOKEN=$(json_get 'd["token"]' <<<"$BODY")
    chmod 444 "$CONF_B"
    chmod 555 "$WORK/ro"
    api_on "$MGMT_B" PUT /api/config/rate_limit '{"per_ip":50}'
    check "runtime change that cannot be saved -> 500, saved:false" \
        '[ "$CODE" = 500 ] && [ "$(json_get "d[\"saved\"]" <<<"$BODY")" = False ]'
    api_on "$MGMT_B" PUT /api/config/server '{"workers":7}'
    check "restart-only change that cannot be saved -> 500" '[ "$CODE" = 500 ]'
    api_on "$MGMT_B" GET /api/config
    check "... and is undone" \
        '[ "$(json_get "d[\"server\"][\"workers\"]" <<<"$BODY")" = 2 ] &&
         [ "$(json_get "d[\"config_writable\"]" <<<"$BODY")" = False ]'
    chmod 755 "$WORK/ro"
    chmod 644 "$CONF_B"
fi

kill "$SERVER" 2>/dev/null
sleep 0.5
echo
echo "e2e-mgmt-api: $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
