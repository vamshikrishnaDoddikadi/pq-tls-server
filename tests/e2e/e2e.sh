#!/usr/bin/env bash
# =========================================================================
# End-to-end tests: real TLS handshakes through a running pq-tls-server.
#
# Usage: tests/e2e/e2e.sh [path/to/pq-tls-server]
#
# Requires: openssl CLI, curl, python3. For the post-quantum checks the
# OpenSSL CLI must be able to negotiate X25519MLKEM768: either OpenSSL >= 3.5
# or oqs-provider reachable via OPENSSL_MODULES. Without it those checks are
# skipped (the server itself is always tested).
# =========================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:-$ROOT/build/bin/pq-tls-server}"
WORK="$(mktemp -d)"
PORT="${E2E_PORT:-28443}"
PQ_PORT=$((PORT + 1))
TRUST_PORT=$((PORT + 2))
OCSP_PORT=$((PORT + 3))
BTLS_PORT=$((PORT + 4))
BACKEND_PORT="${E2E_BACKEND_PORT:-28080}"
BACKEND_TLS_PORT=$((BACKEND_PORT + 1))
BACKEND_PQ_PORT=$((BACKEND_PORT + 2))
PASS=0
FAIL=0
SKIP=0
PIDS=()

cleanup() {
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
    for _ in $(seq 1 100); do
        (echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

# --- client helpers --------------------------------------------------------
PROVIDER_ARGS=()
if [ -n "${OPENSSL_MODULES:-}" ] && [ -f "$OPENSSL_MODULES/oqsprovider.so" ]; then
    PROVIDER_ARGS=(-provider default -provider oqsprovider)
fi

# tls_request PORT GROUPS RAW_REQUEST -> response on stdout
tls_request() {
    printf '%b' "$3" | timeout 10 openssl s_client -quiet -connect "127.0.0.1:$1" \
        -groups "$2" "${PROVIDER_ARGS[@]}" -servername localhost 2>/dev/null
}

pq_client_available() {
    echo | timeout 5 openssl s_client -connect "127.0.0.1:$PORT" -groups X25519MLKEM768 \
        "${PROVIDER_ARGS[@]}" 2>&1 | grep -q "CONNECTED"
}

# --- fixtures --------------------------------------------------------------
echo "== setup (work dir $WORK)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=localhost" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
head -c 3000000 /dev/urandom >"$WORK/big.bin"

E2E_BIG_FILE="$WORK/big.bin" python3 "$ROOT/tests/e2e/echo_backend.py" "$BACKEND_PORT" &
PIDS+=($!)
wait_port "$BACKEND_PORT" || { echo "backend did not start"; exit 1; }

cat >"$WORK/server.conf" <<EOF
[listen]
address = 127.0.0.1
port = $PORT
[tls]
cert = $WORK/cert.pem
key = $WORK/key.pem
handshake_timeout = 2000
[upstream]
backend = 127.0.0.1:$BACKEND_PORT
timeout = 5000
[server]
workers = 2
max_connections = 64
drain_timeout = 3000
[logging]
level = info
EOF

"$BIN" --config "$WORK/server.conf" >"$WORK/server.log" 2>&1 &
SERVER=$!
PIDS+=($SERVER)
wait_port "$PORT" || { echo "server did not start"; cat "$WORK/server.log"; exit 1; }

URL="https://127.0.0.1:$PORT"

# --- tests -----------------------------------------------------------------
echo "== TLS & key exchange"
if pq_client_available; then
    out=$(tls_request "$PORT" X25519MLKEM768 'GET /pq HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n')
    check "PQ client negotiates X25519MLKEM768" 'grep -qi "X-PQ-KEM: X25519MLKEM768" <<<"$out"'
    HAVE_PQ=1
else
    skip "PQ client negotiates X25519MLKEM768 (no PQ-capable openssl CLI)"
    HAVE_PQ=0
fi
out=$(tls_request "$PORT" X25519 'GET /c HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n')
check "classical client still served (hybrid policy)" 'grep -qi "X-PQ-KEM: none" <<<"$out"'
check "TLS 1.2 refused by default" \
    '! echo | timeout 5 openssl s_client -connect 127.0.0.1:$PORT -tls1_2 2>/dev/null | grep -q "Cipher is ECDHE"'

echo "== header rewriting"
out=$(curl -sk "$URL/a" -H "X-Forwarded-For: 6.6.6.6" -H "X-PQ-KEM: spoofed" -H "X_Real_IP: 7.7.7.7")
check "spoofed X-Forwarded-For removed" '! grep -q "6.6.6.6" <<<"$out"'
check "spoofed X-PQ-* removed"         '! grep -q "spoofed" <<<"$out"'
check "underscore variant removed"     '! grep -q "7.7.7.7" <<<"$out"'
check "authoritative X-Forwarded-For"  'grep -qi "X-Forwarded-For: 127.0.0.1" <<<"$out"'
check "X-Forwarded-Proto: https"       'grep -qi "X-Forwarded-Proto: https" <<<"$out"'

out=$(curl -sk "$URL/one" "$URL/two" -H "X-Forwarded-For: 6.6.6.6")
check "keep-alive: every request rewritten" \
    '[ "$(grep -ci "X-Forwarded-For: 127.0.0.1" <<<"$out")" = 2 ] && ! grep -q "6.6.6.6" <<<"$out"'

out=$(curl -sk "$URL/post" --data-binary 'X-Forwarded-For: 9.9.9.9')
check "request body forwarded verbatim" 'grep -q "9.9.9.9" <<<"$out"'

out=$(tls_request "$PORT" X25519 'POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n')
check "CL+TE smuggling attempt rejected with 400" 'grep -q "400 Bad Request" <<<"$out"'

echo "== streaming"
got=$(curl -sk "$URL/big" | sha256sum | cut -d" " -f1)
want=$(sha256sum "$WORK/big.bin" | cut -d" " -f1)
check "3 MB response delivered intact" '[ "$got" = "$want" ]'

echo "== robustness"
python3 - "$PORT" <<'PY' &
import socket, sys, time
socks = [socket.create_connection(("127.0.0.1", int(sys.argv[1]))) for _ in range(20)]
time.sleep(6)
PY
IDLE=$!
sleep 0.5
start=$(date +%s%N)
code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 "$URL/while-idle")
ms=$(( ($(date +%s%N) - start) / 1000000 ))
check "20 idle connections do not block service (${ms}ms)" '[ "$code" = 200 ] && [ $ms -lt 2000 ]'

start=$(date +%s)
python3 - "$PORT" <<'PY'
import socket, sys
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
s.settimeout(10)
try:
    s.recv(1)
except Exception:
    pass
PY
el=$(( $(date +%s) - start ))
check "stalled handshake cut off by handshake_timeout (${el}s)" '[ $el -le 4 ]'
wait $IDLE 2>/dev/null

kill -HUP "$SERVER"
sleep 1
code=$(curl -sk -o /dev/null -w "%{http_code}" "$URL/after-reload")
check "SIGHUP reload keeps serving" '[ "$code" = 200 ] && grep -q "TLS configuration reloaded" "$WORK/server.log"'

echo "== --require-pq"
sed -e "s/^port = $PORT/port = $PQ_PORT/" -e 's/^\[tls\]/[tls]\nrequire_pq = true/' \
    "$WORK/server.conf" >"$WORK/pq.conf"
"$BIN" --config "$WORK/pq.conf" >"$WORK/pq.log" 2>&1 &
PQ_SERVER=$!
PIDS+=($PQ_SERVER)
if wait_port "$PQ_PORT"; then
    out=$(tls_request "$PQ_PORT" X25519 'GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n')
    check "classical-only client refused" '! grep -q "200 OK" <<<"$out"'
    if [ "$HAVE_PQ" = 1 ]; then
        out=$(tls_request "$PQ_PORT" X25519MLKEM768 'GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n')
        check "PQ client accepted" 'grep -q "200 OK" <<<"$out"'
    else
        skip "PQ client accepted (no PQ-capable openssl CLI)"
    fi
elif grep -q "no post-quantum key exchange is available" "$WORK/pq.log"; then
    ok "--require-pq refuses to start without PQ support"
else
    bad "--require-pq server failed unexpectedly"; cat "$WORK/pq.log"
fi

echo "== trusted upstream proxy"
sed -e "s/^port = $PORT/port = $TRUST_PORT/" -e 's/^\[listen\]/[listen]\ntrusted_proxy = 127.0.0.0\/8/' \
    "$WORK/server.conf" >"$WORK/trust.conf"
"$BIN" --config "$WORK/trust.conf" >"$WORK/trust.log" 2>&1 &
PIDS+=($!)
if wait_port "$TRUST_PORT"; then
    out=$(curl -sk "https://127.0.0.1:$TRUST_PORT/t" -H "X-Forwarded-For: 1.1.1.1, 203.0.113.9" \
          -H "X-Real-IP: 6.6.6.6" -H "X-Forwarded-Proto: http" -H "X-PQ-KEM: spoofed")
    check "trusted peer: chain kept and extended" \
        'grep -qi "X-Forwarded-For: 1.1.1.1, 203.0.113.9, 127.0.0.1" <<<"$out"'
    check "trusted peer: X-Real-IP is the right-most untrusted hop" \
        'grep -qi "X-Real-IP: 203.0.113.9" <<<"$out" && ! grep -q "6.6.6.6" <<<"$out"'
    check "trusted peer: X-Forwarded-Proto kept, X-PQ-* still replaced" \
        'grep -qi "X-Forwarded-Proto: http\$" <<<"$(tr -d "\r" <<<"$out")" && ! grep -q "spoofed" <<<"$out"'
else
    bad "server with trusted_proxy failed to start"; cat "$WORK/trust.log"
fi

echo "== OCSP stapling"
# A small CA, a leaf with an OCSP URI, and responses from `openssl ocsp`.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=e2e CA" \
    -keyout "$WORK/ca.key" -out "$WORK/ca.pem" -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign,digitalSignature 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" \
    -keyout "$WORK/leaf.key" -out "$WORK/leaf.csr" 2>/dev/null
printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nauthorityInfoAccess=OCSP;URI:http://127.0.0.1:9/\n" >"$WORK/leaf.ext"
openssl x509 -req -in "$WORK/leaf.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
    -days 2 -out "$WORK/leaf.pem" -extfile "$WORK/leaf.ext" 2>/dev/null
cat "$WORK/leaf.pem" "$WORK/ca.pem" >"$WORK/chain.pem"
serial=$(openssl x509 -in "$WORK/leaf.pem" -noout -serial | cut -d= -f2)
exp=$(date -u -d "+2 days" +%y%m%d%H%M%SZ)
printf "V\t%s\t\t%s\tunknown\t/CN=localhost\n" "$exp" "$serial" >"$WORK/good.idx"
printf "R\t%s\t%s\t%s\tunknown\t/CN=localhost\n" "$exp" "$(date -u +%y%m%d%H%M%SZ)" "$serial" >"$WORK/revoked.idx"
openssl ocsp -issuer "$WORK/ca.pem" -cert "$WORK/leaf.pem" -reqout "$WORK/ocsp.req" -no_nonce 2>/dev/null
for st in good revoked; do
    openssl ocsp -index "$WORK/$st.idx" -rsigner "$WORK/ca.pem" -rkey "$WORK/ca.key" -CA "$WORK/ca.pem" \
        -reqin "$WORK/ocsp.req" -respout "$WORK/$st.ocsp" -ndays 1 >/dev/null 2>&1
done
ocsp_status() {
    echo | timeout 5 openssl s_client -connect "127.0.0.1:$OCSP_PORT" -status -CAfile "$WORK/ca.pem" \
        -servername localhost 2>/dev/null | grep -E "Cert Status|no responses? sent"
}
cp "$WORK/revoked.ocsp" "$WORK/staple.ocsp"
sed -e "s/^port = $PORT/port = $OCSP_PORT/" -e "s|^cert = .*|cert = $WORK/chain.pem|" \
    -e "s|^key = .*|key = $WORK/leaf.key\nocsp_response = $WORK/staple.ocsp|" \
    "$WORK/server.conf" >"$WORK/ocsp.conf"
"$BIN" --config "$WORK/ocsp.conf" >"$WORK/ocsp.log" 2>&1 &
OCSP_SERVER=$!
PIDS+=($OCSP_SERVER)
if wait_port "$OCSP_PORT"; then
    check "revoked response: not stapled, server still starts" \
        'ocsp_status | grep -Eq "no responses? sent" && grep -q "REVOKED" "$WORK/ocsp.log"'
    cp "$WORK/good.ocsp" "$WORK/staple.ocsp"
    kill -HUP "$OCSP_SERVER"
    sleep 1
    check "fresh response + SIGHUP: stapled, status good" 'ocsp_status | grep -q "Cert Status: good"'
    cp "$WORK/revoked.ocsp" "$WORK/staple.tmp" && mv "$WORK/staple.tmp" "$WORK/staple.ocsp"
    for _ in $(seq 1 15); do ocsp_status | grep -Eq "no responses? sent" && break; sleep 1; done
    check "replaced response file picked up without SIGHUP" \
        'ocsp_status | grep -Eq "no responses? sent" && grep -q "OCSP response file .* changed" "$WORK/ocsp.log"'
else
    bad "server with ocsp_response failed to start"; cat "$WORK/ocsp.log"
fi
printf 'not ocsp' >"$WORK/bad.ocsp"
sed "s|ocsp_response = .*|ocsp_response = $WORK/bad.ocsp|" "$WORK/ocsp.conf" >"$WORK/ocsp-bad.conf"
check "malformed OCSP response refused at startup" \
    '! timeout 5 "$BIN" --config "$WORK/ocsp-bad.conf" >"$WORK/ocsp-bad.log" 2>&1 && grep -q "not a DER-encoded OCSP response" "$WORK/ocsp-bad.log"'

echo "== TLS to backends"
# Backend certificate for the name backend.test only (no IP SAN), issued by the e2e CA.
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=backend.test" \
    -keyout "$WORK/backend.key" -out "$WORK/backend.csr" 2>/dev/null
printf "subjectAltName=DNS:backend.test\n" >"$WORK/backend.ext"
openssl x509 -req -in "$WORK/backend.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
    -days 2 -out "$WORK/backend.pem" -extfile "$WORK/backend.ext" 2>/dev/null
E2E_BIG_FILE="$WORK/big.bin" python3 "$ROOT/tests/e2e/echo_backend.py" "$BACKEND_TLS_PORT" \
    "$WORK/backend.pem" "$WORK/backend.key" &
PIDS+=($!)
wait_port "$BACKEND_TLS_PORT" || bad "TLS backend did not start"

# start_btls NAME BACKEND_LINE [EXTRA_UPSTREAM_LINES]: server on BTLS_PORT (stops the previous one)
BTLS_SERVER=""
start_btls() {
    [ -n "$BTLS_SERVER" ] && { kill "$BTLS_SERVER" 2>/dev/null; wait "$BTLS_SERVER" 2>/dev/null; }
    sed -e "s/^port = $PORT/port = $BTLS_PORT/" \
        -e "s|^backend = .*|backend = $2\ntls_ca = $WORK/ca.pem${3:+\\n$3}|" \
        "$WORK/server.conf" >"$WORK/$1.conf"
    "$BIN" --config "$WORK/$1.conf" >"$WORK/$1.log" 2>&1 &
    BTLS_SERVER=$!
    PIDS+=($BTLS_SERVER)
    wait_port "$BTLS_PORT"
}
BURL="https://127.0.0.1:$BTLS_PORT"

if start_btls btls "tls://127.0.0.1:$BACKEND_TLS_PORT;sni=backend.test"; then
    out=$(curl -sk "$BURL/via-tls" -H "X-Forwarded-For: 6.6.6.6")
    check "tls:// backend verified by name (sni=), request rewritten" \
        'grep -q "path=/via-tls" <<<"$out" && grep -qi "X-Forwarded-For: 127.0.0.1" <<<"$out" && ! grep -q 6.6.6.6 <<<"$out"'
    got=$(curl -sk "$BURL/big" | sha256sum | cut -d" " -f1)
    check "3 MB response through a TLS backend intact" '[ "$got" = "$want" ]'
    head -c 200000 /dev/urandom | base64 -w0 >"$WORK/post.txt"
    out=$(curl -sk "$BURL/post" --data-binary @"$WORK/post.txt")
    check "200 KB request body through a TLS backend intact" 'grep -qF "$(tail -c 64 "$WORK/post.txt")" <<<"$out"'
    out=$(curl -sk "$BURL/k1" "$BURL/k2")
    check "keep-alive over a TLS backend" '[ "$(grep -c "path=/k" <<<"$out")" = 2 ]'
else
    bad "server with a tls:// backend failed to start"; cat "$WORK/btls.log"
fi

if start_btls btls-nosni "tls://127.0.0.1:$BACKEND_TLS_PORT"; then
    code=$(curl -sk -o /dev/null -w "%{http_code}" "$BURL/x")
    check "certificate not valid for the address: 502, reason logged" \
        '[ "$code" = 502 ] && grep -q "certificate verification failed" "$WORK/btls-nosni.log"'
else
    bad "server (tls:// backend without sni) failed to start"; cat "$WORK/btls-nosni.log"
fi

if start_btls btls-noverify "tls://127.0.0.1:$BACKEND_TLS_PORT" "tls_verify = false"; then
    code=$(curl -sk -o /dev/null -w "%{http_code}" "$BURL/x")
    check "tls_verify = false: connects, warns at startup" \
        '[ "$code" = 200 ] && grep -q "verification is DISABLED" "$WORK/btls-noverify.log"'
else
    bad "server (tls_verify = false) failed to start"; cat "$WORK/btls-noverify.log"
fi

if [ "$HAVE_PQ" = 1 ]; then
    timeout 60 openssl s_server -quiet -www -accept "127.0.0.1:$BACKEND_PQ_PORT" -cert "$WORK/backend.pem" \
        -key "$WORK/backend.key" -groups X25519MLKEM768 "${PROVIDER_ARGS[@]}" >/dev/null 2>&1 &
    PIDS+=($!)
    wait_port "$BACKEND_PQ_PORT"
    if start_btls btls-pq "tls://127.0.0.1:$BACKEND_PQ_PORT;sni=backend.test"; then
        code=$(curl -sk -o /dev/null -w "%{http_code}" "$BURL/")
        for _ in $(seq 1 30); do grep -q "upstream_group=" "$WORK/btls-pq.log" && break; sleep 0.1; done
        check "post-quantum key exchange to the backend too" \
            '[ "$code" = 200 ] && grep -q "upstream_group=X25519MLKEM768" "$WORK/btls-pq.log"'
    else
        bad "server (PQ TLS backend) failed to start"; cat "$WORK/btls-pq.log"
    fi
else
    skip "post-quantum key exchange to the backend (no PQ-capable openssl CLI)"
fi
[ -n "$BTLS_SERVER" ] && { kill "$BTLS_SERVER" 2>/dev/null; wait "$BTLS_SERVER" 2>/dev/null; }

echo "== shutdown"
kill -TERM "$SERVER"
for _ in $(seq 1 50); do kill -0 "$SERVER" 2>/dev/null || break; sleep 0.1; done
check "SIGTERM: graceful exit" '! kill -0 $SERVER 2>/dev/null && wait $SERVER'

echo
echo "e2e: $PASS passed, $FAIL failed, $SKIP skipped"
if [ "$FAIL" -ne 0 ]; then
    echo "--- server log ---"; tail -40 "$WORK/server.log"
    exit 1
fi
