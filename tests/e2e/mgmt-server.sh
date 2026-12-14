#!/usr/bin/env bash
# =========================================================================
# End-to-end tests for the management server (dashboard / REST API / auth).
#
# Usage: tests/e2e/mgmt-server.sh [path/to/pq-tls-server]
#
# Ports: E2E_PORT .. E2E_PORT+15 (default 25340) and E2E_BACKEND_PORT
# (default 25390), all on 127.0.0.1. Requires openssl, python3.
# Client sockets use source addresses 127.0.0.x to act as several clients.
# =========================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$(realpath "${1:-$ROOT/build/bin/pq-tls-server}")"
WORK="$(mktemp -d)"
PORT="${E2E_PORT:-25340}"
BACKEND_PORT="${E2E_BACKEND_PORT:-25390}"
A_TLS=$PORT;          A_MGMT=$((PORT + 1))     # main instance (-l file, JSON, level=error)
B_TLS=$((PORT + 2));  B_MGMT=$((PORT + 3))     # TOTP
C_TLS=$((PORT + 4));  C_MGMT=$((PORT + 5))     # [mgmt] enabled = false
D_TLS=$((PORT + 6));  D_MGMT=$((PORT + 7))     # [mgmt] allow
E_TLS=$((PORT + 8));  E_MGMT=$((PORT + 9))     # management port already taken
F_TLS=$((PORT + 10)); F_MGMT=$((PORT + 11))    # daemon mode
G_TLS=$((PORT + 12)); G_MGMT=$((PORT + 13))    # -H only: default bind
H_TLS=$((PORT + 14)); H_MGMT=$((PORT + 15))    # leftover localhost_only line
PASS=0
FAIL=0
SKIP=0
PIDS=()
MC=(python3 "$ROOT/tests/e2e/mgmt_client.py")

cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    if [ -s "$WORK/f.pid" ]; then kill "$(cat "$WORK/f.pid")" 2>/dev/null; fi
    wait 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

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

# req PORT METHOD PATH [args] -> response (status line first); status PORT ... -> status only
req()    { "${MC[@]}" req "$@"; }
status() { "${MC[@]}" req "$@" | head -1; }
body()   { "${MC[@]}" req "$@" | sed '1,/^$/d'; }
json()   { python3 -c 'import json,sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"; }
token_in() { grep -oE 'admin account: [0-9a-f]{32}' "$1" | tail -1 | awk '{print $NF}'; }
lt()     { python3 -c 'import sys; v=sys.argv[1]; sys.exit(0 if v!="timeout" and float(v)<float(sys.argv[2]) else 1)' "$1" "$2"; }

conf() {   # conf NAME TLS MGMT [extra lines]
    cat >"$WORK/$1.conf" <<EOF
[listen]
address = 127.0.0.1
port = $2
[tls]
cert = $WORK/cert.pem
key = $WORK/key.pem
[upstream]
backend = 127.0.0.1:$BACKEND_PORT
[health]
port = $3
$4
EOF
}

start() {   # start NAME [args] -> PID in LAST_PID
    "$BIN" "${@:2}" >"$WORK/$1.out" 2>&1 &
    LAST_PID=$!
    PIDS+=("$LAST_PID")
}

# --- fixtures --------------------------------------------------------------
echo "== setup (work dir $WORK)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=localhost" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
python3 "$ROOT/tests/e2e/echo_backend.py" "$BACKEND_PORT" >/dev/null 2>&1 &
PIDS+=($!)
wait_port "$BACKEND_PORT" || { echo "backend did not start"; exit 1; }

conf a "$A_TLS" "$A_MGMT" "[logging]
file = $WORK/a.log
level = error
json = true
[mgmt]
bind = 127.0.0.1
allow = 127.0.0.0/8
origin = https://admin.example.com
cert_store = $WORK/certs"
mkdir -p "$WORK/certs"
start a --config "$WORK/a.conf"
A_PID=$LAST_PID
wait_port "$A_MGMT" || { echo "server did not start"; cat "$WORK/a.out" "$WORK/a.log"; exit 1; }
sleep 0.3

# --- D1: bind address ------------------------------------------------------
echo "== bind address (default 127.0.0.1, --mgmt-bind, failed bind is fatal)"
conf g "$G_TLS" 0 ""
start g --config "$WORK/g.conf" -H "$G_MGMT"
wait_port "$G_MGMT"
listeners="$(ss -Hltn "sport = :$G_MGMT" 2>/dev/null)"
check "-H without [mgmt] bind listens on 127.0.0.1 only" \
    '[[ "$listeners" == *"127.0.0.1:$G_MGMT"* && "$listeners" != *"0.0.0.0:$G_MGMT"* && "$listeners" != *"*:$G_MGMT"* ]]'
check "startup log names the real address" "grep -q 'Management dashboard on http://127.0.0.1:$G_MGMT' '$WORK/g.out'"
kill "$LAST_PID" 2>/dev/null; wait "$LAST_PID" 2>/dev/null
"$BIN" --config "$WORK/g.conf" -H "$G_MGMT" --mgmt-bind not-an-address >"$WORK/g2.out" 2>&1
check "--mgmt-bind rejects a non-address" "[ $? -ne 0 ] && grep -q 'invalid value .not-an-address. for --mgmt-bind' '$WORK/g2.out'"
start g3 --config "$WORK/g.conf" -H "$G_MGMT" --mgmt-bind 127.0.0.1
check "--mgmt-bind 127.0.0.1 serves /health" "wait_port $G_MGMT && [ \"\$(status $G_MGMT GET /health)\" = 200 ]"
kill "$LAST_PID" 2>/dev/null; wait "$LAST_PID" 2>/dev/null

python3 -c 'import socket,sys,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(); time.sleep(60)' "$E_MGMT" &
HOLDER=$!
PIDS+=("$HOLDER")
wait_port "$E_MGMT"
conf e "$E_TLS" "$E_MGMT" ""
timeout 20 "$BIN" --config "$WORK/e.conf" >"$WORK/e.out" 2>&1
rc=$?
check "management port in use: server exits with an error" "[ $rc -ne 0 ] && [ $rc -ne 124 ]"
check "...and says why" "grep -q 'Cannot listen on management port 127.0.0.1:$E_MGMT' '$WORK/e.out'"
kill "$HOLDER" 2>/dev/null; wait "$HOLDER" 2>/dev/null

# earlier versions saved 'localhost_only = false' everywhere; the line still decides
# (false would mean 0.0.0.0, so the test uses true over a bind line)
conf h "$H_TLS" "$H_MGMT" "[mgmt]
bind = 0.0.0.0
localhost_only = true"
start h --config "$WORK/h.conf"
wait_port "$H_MGMT"
check "a leftover localhost_only line is reported at startup with how to replace it" \
    "grep -q \"from the deprecated line 'localhost_only = true' in \\[mgmt\\] of $WORK/h.conf (it overrides the 'bind' line above it).*Replace it with 'bind = 127.0.0.1'\" '$WORK/h.out'"
kill "$LAST_PID" 2>/dev/null; wait "$LAST_PID" 2>/dev/null

# --- D3: setup token and audit through the logger ---------------------------
echo "== setup token and audit events in the configured log (file, JSON, any level)"
TOK="$(token_in "$WORK/a.log")"
check "setup token is in the -l/[logging] file even at level=error" '[ -n "$TOK" ]'
check "nothing is written to stderr instead" "! grep -q 'setup token' '$WORK/a.out'"

conf f "$F_TLS" "$F_MGMT" "[logging]
file = $WORK/f.log
[server]
pid_file = $WORK/f.pid"
"$BIN" --config "$WORK/f.conf" -d >"$WORK/f.out" 2>&1
wait_port "$F_MGMT"
for _ in $(seq 1 50); do [ -s "$WORK/f.log" ] && grep -q 'admin account' "$WORK/f.log" && break; sleep 0.1; done
check "daemon mode: setup token reaches the log file" '[ -n "$(token_in "$WORK/f.log")" ]'
[ -s "$WORK/f.pid" ] && kill "$(cat "$WORK/f.pid")" 2>/dev/null

st="$(status "$A_MGMT" POST /api/auth/setup -d '{"username":"admin","password":"password123"}')"
check "setup without the token is refused" '[ "$st" = 403 ]'
resp="$(req "$A_MGMT" POST /api/auth/setup -d "{\"username\":\"admin\",\"password\":\"password123\",\"setup_token\":\"$TOK\"}")"
check "setup with the logged token succeeds" '[ "$(head -1 <<<"$resp")" = 200 ]'
check "setup sets no cookie" "! grep -qi '^set-cookie' <<<\"\$resp\""
check "saved config keeps [mgmt] bind and allow" \
    "grep -q '^bind = 127.0.0.1' '$WORK/a.conf' && grep -q '^allow = 127.0.0.0/8' '$WORK/a.conf' && ! grep -q localhost_only '$WORK/a.conf'"
resp="$(req "$A_MGMT" POST /api/auth/login -d '{"username":"admin","password":"password123"}')"
T="$(sed '1,/^$/d' <<<"$resp" | json token)"
check "login returns a token" '[ ${#T} -eq 64 ]'
check "login sets no cookie" "! grep -qi '^set-cookie' <<<\"\$resp\""

FORGED='x\n[AUDIT 2001-01-01T00:00:00] ip=203.0.113.9 user=admin event=LOGIN_SUCCESS'
status "$A_MGMT" POST /api/auth/login -s 127.0.0.4 -d "{\"username\":\"$FORGED\",\"password\":\"x\"}" >/dev/null
sleep 0.2
check "failed login is audited in the log file" "grep -q 'AUDIT event=LOGIN_FAIL ip=127.0.0.4' '$WORK/a.log'"
check "a newline in the username cannot forge an audit line" "python3 - '$WORK/a.log' <<'EOF'
import json, sys
msgs = [json.loads(l)['msg'] for l in open(sys.argv[1]) if l.strip()]
forged = [m for m in msgs if m.startswith('[AUDIT 2001')]
escaped = [m for m in msgs if 'user=\"x\\\\x0a[AUDIT 2001' in m]
sys.exit(0 if escaped and not forged else 1)
EOF"
check "every log line is JSON with an ISO 8601 timestamp and offset" "python3 - '$WORK/a.log' <<'EOF'
import json, re, sys
lines = open(sys.argv[1]).read().splitlines()
ok = bool(lines)
for l in lines:
    try:
        ts = json.loads(l)['ts']
    except Exception:
        ok = False; break
    ok = ok and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d', ts) is not None
sys.exit(0 if ok else 1)
EOF"

# --- D2: CSRF ----------------------------------------------------------------
echo "== CSRF: Bearer only; login and setup refuse foreign origins"
check "a session cookie does not authenticate" \
    "[ \"\$(status $A_MGMT GET /api/config -H 'Cookie: mgmt_token=$T')\" = 401 ]"
check "cross-origin text/plain POST with the cookie is refused" \
    "[ \"\$(status $A_MGMT POST /api/config/tls/reload -H 'Cookie: mgmt_token=$T' -H 'Content-Type: text/plain' -H 'Origin: http://127.0.0.1:9999' -d '{}')\" != 200 ]"
check "a Bearer request is not refused for its Origin (no foreign page can send the header)" \
    "[ \"\$(status $A_MGMT PUT /api/config/rate_limit -H 'Authorization: Bearer $T' -H 'Origin: http://127.0.0.1:9999' -H 'Sec-Fetch-Site: same-site' -d '{}')\" = 200 ]"
check "scripts without Origin still work with the token" \
    "[ \"\$(status $A_MGMT PUT /api/config/rate_limit -H 'Authorization: Bearer $T' -d '{}')\" = 200 ]"
GOOD='{"username":"admin","password":"password123"}'
r="$(req "$A_MGMT" POST /api/auth/login -s 127.0.0.40 -H 'Origin: http://127.0.0.1:9999' -d "$GOOD")"
check "login from another origin is refused (403), naming Origin, Host and the fix" \
    '[ "$(head -1 <<<"$r")" = 403 ] && grep -q "Origin http://127.0.0.1:9999 does not match the Host header (127.0.0.1:$A_MGMT)" <<<"$r" && grep -q "proxy_set_header Host" <<<"$r" && grep -q "\[mgmt\] origin = http://127.0.0.1:9999" <<<"$r"'
check "setup from another origin (or Origin: null) is refused (403)" \
    "[ \"\$(status $A_MGMT POST /api/auth/setup -s 127.0.0.41 -H 'Origin: http://evil.example' -d '{}')\" = 403 ] && [ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.0.41 -H 'Origin: null' -d '$GOOD')\" = 403 ]"
check "login with Origin = Host is accepted" \
    "[ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.0.42 -H 'Origin: http://127.0.0.1:$A_MGMT' -H 'Sec-Fetch-Site: same-origin' -d '$GOOD')\" = 200 ]"
check "behind a proxy that rewrites Host: an X-Forwarded-Host that matches Origin is accepted" \
    "[ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.0.43 -H 'Origin: https://proxy.example' -H 'X-Forwarded-Host: proxy.example' -d '$GOOD')\" = 200 ]"
check "...and so is an [mgmt] origin entry (nginx default: no X-Forwarded-Host)" \
    "[ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.0.44 -H 'Origin: https://admin.example.com' -H 'Sec-Fetch-Site: same-origin' -d '$GOOD')\" = 200 ]"
h="$(req "$A_MGMT" OPTIONS /api/config -H 'Origin: http://evil.example' -H 'Access-Control-Request-Method: PUT')"
check "CORS preflight grants nothing" "! grep -qi '^access-control-allow' <<<\"\$h\""

# --- Host names ------------------------------------------------------------------
echo "== Host names (DNS rebinding)"
hosts_ok() {   # every Host given is served for an anonymous request
    for h in "$@"; do
        [ "$(status "$A_MGMT" GET /api/auth/status -H "Host: $h")" = 200 ] || return 1
    done
}
FOREIGN="Host: rebind.example:$A_MGMT"
check "a foreign Host is refused (421) for status, stats, streams and login" \
    "[ \"\$(status $A_MGMT GET /api/auth/status -H '$FOREIGN')\" = 421 ] && [ \"\$(status $A_MGMT GET /api/stats -H '$FOREIGN')\" = 421 ] && [ \"\$(status $A_MGMT GET /api/stream -t 2 -H '$FOREIGN')\" = 421 ] && [ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.0.45 -H '$FOREIGN' -d '$GOOD')\" = 421 ]"
check "...with a message that says how to allow a name" \
    "body $A_MGMT GET /api/stats -H '$FOREIGN' | grep -q \"Unknown Host 'rebind.example:$A_MGMT'.*\\[mgmt\\] origin\""
check "IP literals, localhost and [mgmt] origin hosts are served" \
    "hosts_ok 127.0.0.1:$A_MGMT 127.0.0.1 localhost:$A_MGMT '[::1]:$A_MGMT' ADMIN.example.com admin.example.com:443"
check "probes, the dashboard and a valid session do not depend on Host" \
    "[ \"\$(status $A_MGMT GET /health -H '$FOREIGN')\" = 200 ] && [ \"\$(status $A_MGMT GET /metrics -H '$FOREIGN')\" = 200 ] && [ \"\$(status $A_MGMT GET / -H '$FOREIGN')\" = 200 ] && [ \"\$(status $A_MGMT GET /api/config -H '$FOREIGN' -H 'Authorization: Bearer $T')\" = 200 ]"
check "an invalid token does not lift the Host check" \
    "[ \"\$(status $A_MGMT GET /api/stats -H '$FOREIGN' -H 'Authorization: Bearer $(printf '%064d' 7)')\" = 421 ]"

# --- HTTP parsing ------------------------------------------------------------
echo "== request parsing (header case, query strings, limits)"
n=30
for name in Content-Length content-length Content-length CONTENT-LENGTH; do
    n=$((n + 1))
    check "body behind a late '$name' header is read" \
        "[ \"\$(\"\${MC[@]}\" split $A_MGMT $name 127.0.0.$n)\" = 401 ]"
done
check "'authorization: bearer' (lower case) authenticates" \
    "[ \"\$(status $A_MGMT GET /api/config -H 'authorization: bearer $T')\" = 200 ]"
r="$(req "$A_MGMT" GET '/api/mgmt/status?_=123' -H "Authorization: Bearer $T")"
check "query string does not break API routing" \
    "[ \"\$(head -1 <<<\"\$r\")\" = 200 ] && grep -q '^content-type: application/json' <<<\"\$r\""
r="$(req "$A_MGMT" GET /api/nosuch)"
check "unknown /api/ path -> JSON 404, not the SPA" \
    "[ \"\$(head -1 <<<\"\$r\")\" = 404 ] && grep -q '^content-type: application/json' <<<\"\$r\""
check "SPA still served for other paths" "[ \"\$(status $A_MGMT GET /some/page)\" = 200 ]"
big="$(head -c 70000 /dev/zero | tr '\0' a)"
check "request over 64 KiB refused (413)" "[ \"\$(status $A_MGMT POST /api/auth/login -d '$big')\" = 413 ]"
check "Transfer-Encoding refused (501)" \
    "[ \"\$(status $A_MGMT POST /api/auth/login -H 'Transfer-Encoding: chunked')\" = 501 ]"
r="$("${MC[@]}" rawreq "$A_MGMT" 'GET /health HTTP/1.1\nHost: x\n\n')"
check "a request with bare LF line ends is answered at once ($r)" '[[ "$r" == "200 15 "* ]] && lt "${r##* }" 2'
r1="$("${MC[@]}" rawreq "$A_MGMT" 'POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length : 2\r\n\r\n{}')"
r2="$("${MC[@]}" rawreq "$A_MGMT" 'POST /api/auth/login HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n')"
r3="$("${MC[@]}" rawreq "$A_MGMT" 'GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n folded\r\n\r\n')"
check "whitespace before a colon or a folded line is refused (400: $r1 / $r2 / $r3)" \
    '[[ "$r1" == "400 33 "* && "$r2" == "400 33 "* && "$r3" == "400 33 "* ]]'
r="$(req "$A_MGMT" HEAD /health)"
check "HEAD /health: 200 with the length and no body" \
    '[ "$(head -1 <<<"$r")" = 200 ] && grep -q "^content-length: 15" <<<"$r" && [ -z "$(sed "1,/^$/d" <<<"$r")" ]'
check "HEAD / and HEAD /metrics are answered too" \
    "[ \"\$(status $A_MGMT HEAD /)\" = 200 ] && [ \"\$(status $A_MGMT HEAD /metrics)\" = 200 ]"
r="$(req "$A_MGMT" GET "http://127.0.0.1:$A_MGMT/api/auth/status")"
check "an absolute-form target is routed on its path" \
    "[ \"\$(head -1 <<<\"\$r\")\" = 200 ] && grep -q '^content-type: application/json' <<<\"\$r\""

# --- availability --------------------------------------------------------------
echo "== availability (slow or silent clients, PBKDF2 work)"
lat="$("${MC[@]}" idle "$A_MGMT" 1)"
check "one idle connection does not delay /health ($lat s)" 'lt "$lat" 0.5'
lat="$("${MC[@]}" idle "$A_MGMT" 40)"
check "40 idle connections do not delay /health ($lat s)" 'lt "$lat" 0.5'
lat="$("${MC[@]}" trickle "$A_MGMT" 8 2)"
check "a client trickling 1 byte / 2 s does not block /health, /metrics, the API ($lat s)" 'lt "$lat" 1'
lat="$("${MC[@]}" logins "$A_MGMT" 6)"
check "/health answers while 6 PBKDF2 logins run ($lat s)" 'lt "$lat" 0.5'
cut="$("${MC[@]}" cutoff "$A_MGMT")"
check "a request that takes longer than 10 s is dropped (${cut} s)" 'lt "$cut" 13'

before="$("${MC[@]}" fds "$A_PID")"
"${MC[@]}" options "$A_MGMT" /api/logs/stream 100
sleep 0.3
after="$("${MC[@]}" fds "$A_PID")"
check "OPTIONS /api/logs/stream leaks no descriptors ($before -> $after)" '[ $((after - before)) -lt 5 ]'
before="$("${MC[@]}" fds "$A_PID")"
"${MC[@]}" gets "$A_MGMT" /api/logs/stream 50
"${MC[@]}" gets "$A_MGMT" /api/logs/stream 50 "$(printf '%064d' 7)"
sleep 0.3
after="$("${MC[@]}" fds "$A_PID")"
check "refused GET /api/logs/stream (no token, a bad token) leaks no descriptors ($before -> $after)" \
    '[ $((after - before)) -lt 5 ]'

res="$("${MC[@]}" streams "$A_MGMT" "$T")"
check "anonymous streams: 4 per client address ($res)" '[[ "$res" == *"same_addr=200,200,200,200,503"* ]]'
check "anonymous stream pool is bounded" '[[ "$res" == *"pool_full=503"* ]]'
check "admin log stream still served while anonymous streams fill their pool" '[[ "$res" == *"admin_logs=200"* ]]'
check "authenticated /api/stream uses the reserved slots" '[[ "$res" == *"admin_metrics=200"* ]]'
sleep 3   # stream threads notice the closed clients
check "anonymous /api/stream still works" "[ \"\$(\"\${MC[@]}\" req $A_MGMT GET /api/stream -t 2 | head -1)\" = 200 ]"
check "anonymous /api/stats answers without a token (README: no auth)" \
    "[ \"\$(status $A_MGMT GET /api/stats)\" = 200 ] && body $A_MGMT GET /api/stats | grep -q '\"pq_negotiations\"'"
# level=error and nothing logged meanwhile: a closed stream must still free its slot
res="$("${MC[@]}" cycle "$A_MGMT" "$T" /api/logs/stream 10)"
check "10 log streams opened and closed on a quiet server: each served ($res)" \
    '[ "$res" = "200,200,200,200,200,200,200,200,200,200" ]'
res="$("${MC[@]}" cycle "$A_MGMT" "$T" /api/stream 10)"
check "10 authenticated metrics streams opened and closed: each served ($res)" \
    '[ "$res" = "200,200,200,200,200,200,200,200,200,200" ]'
res="$("${MC[@]}" streams "$A_MGMT" "$T")"
check "...and the reserved slots are all back" '[[ "$res" == *"admin_logs=200"* && "$res" == *"admin_metrics=200"* ]]'
sleep 3

res="$("${MC[@]}" evict "$A_MGMT")"
check "a flood of idle connections from 20 addresses does not cut off a slow upload ($res)" \
    '[ "$res" = "401,401,401" ]'

# --- login limiter --------------------------------------------------------------
echo "== login limiter"
codes=""
for _ in 1 2 3 4 5 6; do
    codes+="$(status "$A_MGMT" POST /api/auth/login -s 127.0.0.2 -d '{"username":"admin","password":"bad"}') "
done
check "repeated failures from one address are throttled ($codes)" '[[ "$codes" == *429* ]]'
t_block=$(date +%s)          # the first lockout lasts 300 s (MGMT_LOGIN_LOCKOUT_SEC)
check "throttled address cannot log in with the right password" \
    "[ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.0.2 -d '{\"username\":\"admin\",\"password\":\"password123\"}')\" = 429 ]"
check "other addresses are unaffected" \
    "[ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.0.3 -d '{\"username\":\"admin\",\"password\":\"password123\"}')\" = 200 ]"
res="$("${MC[@]}" fill "$A_MGMT" 300)"
check "failed logins from 300 addresses ($res) do not lock out the admin at a new address" \
    "[ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.40.7 -d '$GOOD')\" = 200 ]"
check "...nor at an address that has failed once" \
    "[ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.10.5 -d '$GOOD')\" = 200 ]"
# On a slow build (Debug, ASan, small container) the 300 logins, each with the
# deliberately slow password hash, can outlast the 300 s lockout; then the
# lockout has simply ended and the check proves nothing.
el=$(( $(date +%s) - t_block ))
if [ "$el" -lt 280 ]; then
    check "...while the throttled address stays throttled (${el}s after the lockout began)" \
        "[ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.0.2 -d '$GOOD')\" = 429 ]"
else
    skip "...while the throttled address stays throttled: the flood took ${el}s, longer than the 300 s lockout"
fi

# --- TOTP ----------------------------------------------------------------------
echo "== TOTP 2FA (second instance)"
SECRET=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
HASH="$("${MC[@]}" pbkdf2 password123)"
conf b "$B_TLS" "$B_MGMT" "[mgmt]
admin_user = admin
admin_pass_hash = $HASH
totp_secret = $SECRET"
start b --config "$WORK/b.conf"
wait_port "$B_MGMT"
check "auth status tells the UI that a code is needed" \
    "[ \"\$(body $B_MGMT GET /api/auth/status | json totp_required)\" = True ]"
r1="$(req "$B_MGMT" POST /api/auth/login -s 127.0.0.5 -d '{"username":"admin","password":"password123"}')"
r2="$(req "$B_MGMT" POST /api/auth/login -s 127.0.0.6 -d '{"username":"admin","password":"wrong"}')"
check "right password without a code is refused" '[ "$(head -1 <<<"$r1")" = 401 ]'
check "no oracle: same answer for a wrong password and a missing code" \
    '[ "$(sed "1,/^$/d" <<<"$r1")" = "$(sed "1,/^$/d" <<<"$r2")" ]'
code="$("${MC[@]}" totp "$SECRET")"
check "password + current code accepted" \
    "[ \"\$(status $B_MGMT POST /api/auth/login -s 127.0.0.7 -d '{\"username\":\"admin\",\"password\":\"password123\",\"totp_code\":\"$code\"}')\" = 200 ]"
check "the same code cannot be used twice" \
    "[ \"\$(status $B_MGMT POST /api/auth/login -s 127.0.0.8 -d '{\"username\":\"admin\",\"password\":\"password123\",\"totp_code\":\"$code\"}')\" = 401 ]"

# --- [mgmt] enabled = false / allow -------------------------------------------
echo "== [mgmt] enabled = false and [mgmt] allow"
conf c "$C_TLS" "$C_MGMT" "[mgmt]
enabled = false"
start c --config "$WORK/c.conf"
wait_port "$C_MGMT"
check "disabled: /health still served" "[ \"\$(status $C_MGMT GET /health)\" = 200 ]"
check "disabled: /metrics still served" "[ \"\$(status $C_MGMT GET /metrics)\" = 200 ]"
check "disabled: no dashboard" "[ \"\$(status $C_MGMT GET /)\" = 404 ]"
check "disabled: no API or setup" "[ \"\$(status $C_MGMT GET /api/auth/status)\" = 404 ] && [ \"\$(status $C_MGMT POST /api/auth/setup -d '{}')\" = 404 ]"
check "disabled: no setup token printed" "! grep -q 'admin account' '$WORK/c.out'"

conf d "$D_TLS" "$D_MGMT" "[mgmt]
allow = 127.0.0.2/32"
start d --config "$WORK/d.conf"
wait_port "$D_MGMT"
check "allow list: listed client served" "[ \"\$(status $D_MGMT GET /health -s 127.0.0.2)\" = 200 ]"
check "allow list: other client refused (/health, /metrics, API)" \
    "[ \"\$(status $D_MGMT GET /health -s 127.0.0.3)\" = 403 ] && [ \"\$(status $D_MGMT GET /metrics)\" = 403 ] && [ \"\$(status $D_MGMT GET /api/auth/status)\" = 403 ]"

# --- restart -----------------------------------------------------------------------
echo "== restart endpoint (stop from a request handler)"
check "restart accepted" \
    "[ \"\$(status $A_MGMT POST /api/mgmt/restart -H 'Authorization: Bearer $T' -d '{\"confirm\":true}')\" = 200 ]"
back=""
for _ in $(seq 1 40); do   # the old socket may still queue connections for a moment
    sleep 0.5
    [ "$(status "$A_MGMT" GET /health -t 2)" = 200 ] && { back=1; break; }
done
check "server is back after the re-exec (same process)" '[ -n "$back" ] && kill -0 $A_PID'
[ -n "$back" ] || tail -20 "$WORK/a.out" "$WORK/a.log"
check "the saved admin survives the restart" \
    "[ \"\$(status $A_MGMT POST /api/auth/login -s 127.0.0.9 -d '{\"username\":\"admin\",\"password\":\"password123\"}')\" = 200 ]"

echo
echo "e2e-mgmt-server: $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
