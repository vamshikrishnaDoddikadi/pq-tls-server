#!/usr/bin/env bash
# =========================================================================
# End-to-end tests of the proxy data path: what reaches the backend in
# http mode (header trust, request smuggling, non-HTTP input, CONNECT),
# timeouts (head, body rate, idle with slow readers), answers held back
# while a response is in flight, half-close, graceful drain, 502/504 and
# backend health.
#
# Usage: tests/e2e/proxy.sh [path/to/pq-tls-server]
#   ports: E2E_PORT (default 25160) .. +12, E2E_BACKEND_PORT (default 25180) .. +6
#
# Requires: openssl CLI, curl, python3.
# =========================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:-$ROOT/build/bin/pq-tls-server}"
WORK="$(mktemp -d)"
PORT="${E2E_PORT:-25160}"
P_COUNT=$PORT; P_PY=$((PORT + 1)); P_RFC=$((PORT + 2)); P_TRUST=$((PORT + 3))
P_ECHO=$((PORT + 4)); P_BANNER=$((PORT + 5)); P_DRAIN=$((PORT + 6)); P_HEALTH=$((PORT + 7))
MGMT_PORT=$((PORT + 9))
P_SLOWH=$((PORT + 10)); P_SLOWT=$((PORT + 11)); P_DRAIN2=$((PORT + 12))
BPORT="${E2E_BACKEND_PORT:-25180}"
B_COUNT=$BPORT; B_PY=$((BPORT + 1)); B_RFC=$((BPORT + 2)); B_ECHO=$((BPORT + 3))
B_BANNER=$((BPORT + 4)); B_RFC2=$((BPORT + 5)); B_SOURCE=$((BPORT + 6))
PASS=0
FAIL=0
SKIP=0
PIDS=()
SERVERS=()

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

CLIENT="$ROOT/tests/e2e/proxy_client.py"
client() { timeout 30 python3 -I "$CLIENT" "$@" 2>>"$WORK/client.err"; }
# first_line RESPONSE
first_line() { head -n1 <<<"$1" | tr -d '\r'; }
lines() { [ -f "$1" ] && wc -l <"$1" || echo 0; }
# wait_lines FILE N: until FILE has more than N lines (2 s)
wait_lines() { for _ in $(seq 1 20); do [ "$(lines "$1")" -gt "$2" ] && return 0; sleep 0.1; done; return 1; }
# new_entries FILE N: lines after the first N
new_entries() { tail -n +$(($2 + 1)) "$1" 2>/dev/null; }

# backend MODE PORT LOG
backend() {
    python3 -I "$ROOT/tests/e2e/proxy_backend.py" "$1" "$2" "$3" &
    PIDS+=($!)
    LAST_BACKEND=$!
    wait_port "$2" || { echo "backend $1 on $2 did not start"; exit 1; }
}

# [IDLE=ms] [DRAIN=ms] server NAME PORT MODE BACKEND_LINES [EXTRA_LINES]
server() {
    cat >"$WORK/$1.conf" <<EOF
[listen]
address = 127.0.0.1
port = $2
$( [ -n "${6:-}" ] && echo "$6" )
[tls]
cert = $WORK/cert.pem
key = $WORK/key.pem
handshake_timeout = 2000
[upstream]
$4
timeout = ${IDLE:-4000}
connect_timeout = 1000
mode = $3
[server]
workers = 2
max_connections = 64
drain_timeout = ${DRAIN:-8000}
[logging]
level = info
access_log = true
${5:-}
EOF
    "$BIN" --config "$WORK/$1.conf" >"$WORK/$1.log" 2>&1 &
    PIDS+=($!)
    SERVERS+=($!)
    LAST_SERVER=$!
    wait_port "$2" || { echo "server $1 did not start"; cat "$WORK/$1.log"; exit 1; }
}

# --- fixtures --------------------------------------------------------------
echo "== setup (work dir $WORK)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=localhost" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null

L_COUNT="$WORK/count.jsonl"; L_PY="$WORK/py.jsonl"; L_RFC="$WORK/rfc.jsonl"; L_BANNER="$WORK/banner.jsonl"
backend count  "$B_COUNT"  "$L_COUNT"
backend pyhttp "$B_PY"     "$L_PY"
backend rfc    "$B_RFC"    "$L_RFC"
backend echo   "$B_ECHO"   "$WORK/echo.jsonl"
backend banner "$B_BANNER" "$L_BANNER"
backend rfc    "$B_RFC2"   "$WORK/rfc2.jsonl"
RFC2=$LAST_BACKEND
backend source "$B_SOURCE" "$WORK/source.jsonl"

server count  "$P_COUNT"  http "backend = 127.0.0.1:$B_COUNT"
server py     "$P_PY"     http "backend = 127.0.0.1:$B_PY"
server rfc    "$P_RFC"    http "backend = 127.0.0.1:$B_RFC"
server trust  "$P_TRUST"  http "backend = 127.0.0.1:$B_RFC" "" "trusted_proxy = 127.0.0.0/8"
server echo   "$P_ECHO"   tcp  "backend = 127.0.0.1:$B_ECHO"
server banner "$P_BANNER" tcp  "backend = 127.0.0.1:$B_BANNER"
server drain  "$P_DRAIN"  http "backend = 127.0.0.1:$B_RFC"
DRAIN_SERVER=$LAST_SERVER
server health "$P_HEALTH" http "backend = 127.0.0.1:$B_RFC
backend = 127.0.0.1:$B_RFC2" "[health]
port = $MGMT_PORT
[mgmt]
localhost_only = true"
IDLE=1000 server slowh "$P_SLOWH" http "backend = 127.0.0.1:$B_RFC"
IDLE=1000 server slowt "$P_SLOWT" tcp  "backend = 127.0.0.1:$B_SOURCE"
DRAIN=1500 server drain2 "$P_DRAIN2" http "backend = 127.0.0.1:$B_RFC"
DRAIN2_SERVER=$LAST_SERVER
wait_port "$MGMT_PORT" || bad "management port did not open"
sleep 1                                          # first health check

SPOOF='X-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\nX-PQ-KEM: spoofed-pq\r\n'

# --- tests -----------------------------------------------------------------
echo "== http mode never relays non-HTTP input unrewritten"
# nothing_relayed NAME PAYLOAD: proxy answers 400, the backend gets 0 bytes
# (one line per backend connection; health probes add more zero lines)
nothing_relayed() {
    local n out
    n=$(lines "$L_COUNT")
    out=$(client send "$P_COUNT" --wait 2 "$2")
    wait_lines "$L_COUNT" "$n"
    check "$1: 400, nothing reaches the backend" \
        '[ "$(first_line "$out")" = "HTTP/1.1 400 Bad Request" ] && [ "$(lines "$L_COUNT")" -gt "$n" ] &&
         ! new_entries "$L_COUNT" "$n" | grep -qv "^{\"bytes\": 0}\$"'
}
nothing_relayed "leading space"     " GET / HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n"
nothing_relayed "leading tab"       "\tGET / HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n"
nothing_relayed "leading VT"        "\x0bGET / HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n"
nothing_relayed "leading form feed" "\x0cGET / HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n"
nothing_relayed "leading 0x85"      "\x85GET / HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n"
nothing_relayed "empty line + space" "\r\n GET / HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n"
# h2c prior knowledge: preface + SETTINGS + HEADERS(x-forwarded-for: 6.6.6.6)
nothing_relayed "h2c prior-knowledge preface" \
    'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00\x00\x00\x1c\x01\x05\x00\x00\x00\x01\x82\x84\x86\x00\x0fx-forwarded-for\x076.6.6.6'
nothing_relayed "binary protocol (TLS record)" '\x16\x03\x01\x00\x05hello'

n=$(lines "$L_PY")
out=$(client send "$P_PY" " GET /lead HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n")
sleep 0.3
check "Python http.server backend: leading space cannot smuggle spoofed headers" \
    '[ "$(first_line "$out")" = "HTTP/1.1 400 Bad Request" ] && ! new_entries "$L_PY" "$n" | grep -q 6.6.6.6'

echo "== request smuggling"
# Framing the backend would read differently is refused by the proxy itself.
SMUG="GET /smuggled HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n"
nothing_relayed "CL.0 via Content_Length" \
    "POST /front HTTP/1.1\r\nHost: t\r\nContent_Length: 98\r\n\r\n$SMUG"
nothing_relayed "TE.0 via Transfer_Encoding" \
    "POST /front HTTP/1.1\r\nHost: t\r\nTransfer_Encoding: chunked\r\n\r\n28;x /smug HTTP/1.1\r\n$SPOOF\r\n0\r\n\r\n"
nothing_relayed "Transfer-Encoding: chunked;" \
    "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked;\r\n\r\n0\r\n\r\n"
nothing_relayed "Transfer-Encoding: gzip, chunked;x=1" \
    "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: gzip, chunked;x=1\r\n\r\n0\r\n\r\n"
# PRX-R9: the head was valid but never left the proxy; it used to be counted
# as forwarded, so the 400 was held back for an answer that never came.
nothing_relayed "bad chunk size in the same TLS record as the head" \
    "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n"
# statuses RESPONSE: the status lines, space-separated
statuses() { grep -a "^HTTP/1\.1 " <<<"$1" | tr -d '\r' | paste -sd' ' -; }
out=$(client send "$P_RFC" "GET /v1 HTTP/1.1\r\nHost: t\r\n\r\nGET /v2 HTTP/1.1\r\nHost: t\r\nContent_Length: 3\r\n\r\nabc")
check "bad request pipelined in one TLS record behind a valid one: 200, then 400 ($(statuses "$out"))" \
    '[ "$(statuses "$out")" = "HTTP/1.1 200 OK HTTP/1.1 400 Bad Request" ]'

echo "== CONNECT is refused in http mode"
# The rfc backend answers CONNECT with 200 and goes on parsing HTTP, like a Go
# catch-all handler: a tunnel opened on that 200 would carry every later
# request to it unrewritten (PRX-R2).
n=$(lines "$L_RFC")
out=$(client send "$P_RFC" --wait 2 "CONNECT t:443 HTTP/1.1\r\nHost: t:443\r\n\r\n" \
    "GET /c-smuggled HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n")
sleep 0.3
check "CONNECT: 405 with Allow from the proxy, nothing reaches the backend" \
    '[ "$(statuses "$out")" = "HTTP/1.1 405 Method Not Allowed" ] && grep -q "^Allow: GET, HEAD" <<<"$out" &&
     [ "$(lines "$L_RFC")" = "$n" ]'
out=$(client send "$P_RFC" --wait 2 \
    "GET /c1 HTTP/1.1\r\nHost: t\r\n\r\nCONNECT t:443 HTTP/1.1\r\nHost: t:443\r\n\r\nGET /c-smuggled HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n" \
    "GET /c-smuggled HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n")
sleep 0.3
e=$(new_entries "$L_RFC" "$n")
check "CONNECT pipelined behind a GET: 200, then 405; only the GET reaches the backend" \
    '[ "$(statuses "$out")" = "HTTP/1.1 200 OK HTTP/1.1 405 Method Not Allowed" ] &&
     [ "$(wc -l <<<"$e")" = 1 ] && grep -q "\"/c1\"" <<<"$e"'

echo "== header names with other separators"
n=$(lines "$L_RFC")
client send "$P_RFC" "GET /dots HTTP/1.1\r\nHost: t\r\nX.Forwarded.For: 6.6.6.6\r\nX~Real~IP: 6.6.6.6\r\nX.PQ.KEM: spoofed-pq\r\nConnection: close\r\n\r\n" >/dev/null
sleep 0.3
check "X.Forwarded.For, X~Real~IP, X.PQ.KEM dropped (CGI gateways read them as X_FORWARDED_FOR ...)" \
    'new_entries "$L_RFC" "$n" | grep -q "/dots" && ! new_entries "$L_RFC" "$n" | grep -q -e 6.6.6.6 -e spoofed-pq'

n=$(lines "$L_RFC")
out=$(client send "$P_RFC" "GET /up HTTP/1.1\r\nHost: t\r\nConnection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n\r\n")
sleep 0.3
check "Upgrade: h2c and HTTP2-Settings removed, request served" \
    '[ "$(first_line "$out")" = "HTTP/1.1 200 OK" ] && new_entries "$L_RFC" "$n" | grep -q "/up" && ! new_entries "$L_RFC" "$n" | grep -qi -e h2c -e http2-settings'
check "WebSocket upgrade still tunnels (101, bytes relayed both ways)" \
    '[ "$(client ws "$P_RFC")" = "status=101 echo=ok" ]'


res=$(client random "$P_RFC" "$L_RFC" 40)
check "40 rounds of random pipelining across TLS records: every request rewritten ($res)" '[ "$res" = "mismatched=0" ]'

echo "== trusted load balancer"
n=$(lines "$L_RFC")
client send "$P_TRUST" "GET /lb HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 203.0.113.9\r\nX_Forwarded_For: 6.6.6.6\r\nX_Forwarded_Proto: http\r\nConnection: close\r\n\r\n" >/dev/null
sleep 0.3
e=$(new_entries "$L_RFC" "$n")
check "client X_Forwarded_For behind a trusted LB: dropped, X-Real-IP is the LB's client" \
    'grep -q "\"X-Real-IP\", \"203.0.113.9\"" <<<"$e" && grep -q "\"X-Forwarded-For\", \"203.0.113.9, 127.0.0.1\"" <<<"$e" && ! grep -q 6.6.6.6 <<<"$e"'
check "client X_Forwarded_Proto behind a trusted LB: dropped, X-Forwarded-Proto: https added" \
    'grep -q "\"X-Forwarded-Proto\", \"https\"" <<<"$e" && ! grep -qi "x_forwarded_proto" <<<"$e"'

echo "== timeouts (request head 2 s, idle 4 s)"
res=$(client trickle "$P_RFC" crlf 0.5 10)
s=$(sed -n 's/^closed=\([0-9]*\).*/\1/p' <<<"$res")
check "empty lines trickled: cut by the head timeout with 408 ($res)" \
    '[ -n "$s" ] && [ "$s" -le 3 ] && grep -q "first=HTTP/1.1 408" <<<"$res"'
res=$(client trickle "$P_RFC" head 0.4 10)
s=$(sed -n 's/^closed=\([0-9]*\).*/\1/p' <<<"$res")
check "head trickled: 408 after the head timeout ($res)" \
    '[ -n "$s" ] && [ "$s" -le 3 ] && grep -q "first=HTTP/1.1 408" <<<"$res"'
res=$(client trickle "$P_RFC" record 0.5 12)
s=$(sed -n 's/^closed=\([0-9]*\).*/\1/p' <<<"$res")
check "TLS record trickled byte by byte: closed by the idle timeout ($res)" \
    '[ -n "$s" ] && [ "$s" -le 6 ]'

# These wait for timeouts, so they run side by side.
G='GET /p HTTP/1.1\r\nHost: t\r\n\r\n'
P300=$(for _ in $(seq 300); do printf '%s' "$G"; done)
UPG='GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n'
bg() { local f=$1; shift; "$@" >"$WORK/$f.out" & BG+=($!); }
BG=()
bg body   client trickle "$P_RFC" body 0.5 10
bg body1k client trickle "$P_RFC" body1k 0.5 6
bg crlf   client send "$P_RFC" --wait 6 "POST /sleep?ms=3500 HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\n\r\nabc\r\n"
bg head   client send "$P_RFC" --wait 8 "HEAD /h HTTP/1.1\r\nHost: t\r\n\r\nGET /chunked HTTP/1.1\r\nHost: t\r\n\r\nGET /hang HTTP/1.1\r\nHost: t\r\n\r\n"
bg part   client send "$P_RFC" --wait 7 "GET /partial HTTP/1.1\r\nHost: t\r\n\r\n"
bg part400 client send "$P_RFC" --wait 7 "GET /partial HTTP/1.1\r\nHost: t\r\n\r\nGET /x HTTP/1.1\r\nHost: t\r\nContent_Length: 1\r\n\r\nx"
bg many   client send "$P_RFC" --wait 7 "$P300""GET /hang HTTP/1.1\r\nHost: t\r\n\r\n"
bg manyws client send "$P_RFC" --wait 7 "$P300$UPG""GET /x HTTP/1.1\r\nHost: t\r\n$SPOOF\r\n"
bg slowh  client slowread "$P_SLOWH" http 16777216 4
bg slowt  client slowread "$P_SLOWT" tcp 16777216 4
wait "${BG[@]}"
res=$(cat "$WORK/body.out")
s=$(sed -n 's/^closed=\([0-9]*\).*/\1/p' <<<"$res")
check "request body trickled (1 byte per 0.5 s): 408 once it falls below 500 bytes/s ($res)" \
    '[ -n "$s" ] && [ "$s" -le 4 ] && grep -q "first=HTTP/1.1 408" <<<"$res"'
check "request body at 2 KiB/s for longer than the head timeout: not cut ($(cat "$WORK/body1k.out"))" \
    '[ "$(cat "$WORK/body1k.out")" = open ]'
check "empty line after a POST body, backend slower than the head timeout: answered ($(statuses "$(cat "$WORK/crlf.out")"))" \
    '[ "$(statuses "$(cat "$WORK/crlf.out")")" = "HTTP/1.1 200 OK" ]'
check "keep-alive across HEAD (no body) and chunked responses: still tracked, pipelined /hang gets 504" \
    '[ "$(statuses "$(cat "$WORK/head.out")")" = "HTTP/1.1 200 OK HTTP/1.1 200 OK HTTP/1.1 504 Gateway Timeout" ]'
# codes FILE: every status line start, also inside a body
codes() { grep -ao "HTTP/1\.1 [0-9]*" "$1" | paste -sd' ' -; }
check "backend hangs mid-response: no 504 inside the partial body ($(codes "$WORK/part.out"))" \
    '[ "$(codes "$WORK/part.out")" = "HTTP/1.1 200" ] && grep -q partial "$WORK/part.out"'
check "bad request pipelined behind a response that stalls: no 400 inside it ($(codes "$WORK/part400.out"))" \
    '[ "$(codes "$WORK/part400.out")" = "HTTP/1.1 200" ] && grep -q partial "$WORK/part400.out"'
check "300 pipelined requests (over the 256 followed) + /hang: all answered, no 504 guessed" \
    '[ "$(statuses "$(cat "$WORK/many.out")" | grep -o "200 OK" | wc -l)" = 300 ] && ! grep -q " 504 " "$WORK/many.out"'
check "Upgrade after 300 pipelined requests: no tunnel, the next request is still rewritten" \
    'grep -q "101 Switching" "$WORK/manyws.out" && grep -q "X-Forwarded-For: 127.0.0.1" "$WORK/manyws.out" &&
     ! grep -q 6.6.6.6 "$WORK/manyws.out"'
check "http: client reading 40 KB/s for 4x the idle timeout gets the whole body ($(cat "$WORK/slowh.out"))" \
    '[ "$(cat "$WORK/slowh.out")" = got=16777216 ]'
check "tcp: client reading 40 KB/s for 4x the idle timeout gets the whole stream ($(cat "$WORK/slowt.out"))" \
    '[ "$(cat "$WORK/slowt.out")" = got=16777216 ]'
res=$(client pipeline "$P_RFC" 5)
check "pipelining for longer than the head timeout is not cut off ($res)" \
    'sent=$(sed -n "s/sent=\([0-9]*\).*/\1/p" <<<"$res"); [ -n "$sent" ] && [ "$res" = "sent=$sent answered=$sent" ]'

echo "== backend failures"
out=$(client send "$P_RFC" --wait 3 "GET /close HTTP/1.1\r\nHost: t\r\n\r\n")
check "backend closes without answering: 502" '[ "$(first_line "$out")" = "HTTP/1.1 502 Bad Gateway" ]'
start=$(date +%s)
out=$(client send "$P_RFC" --wait 9 "GET /hang HTTP/1.1\r\nHost: t\r\n\r\n")
el=$(( $(date +%s) - start ))
check "backend never answers: 504 after the idle timeout (${el}s)" \
    '[ "$(first_line "$out")" = "HTTP/1.1 504 Gateway Timeout" ] && [ $el -ge 3 ] && [ $el -le 7 ]'
out=$(client send "$P_RFC" --wait 3 "GET /k HTTP/1.1\r\nHost: t\r\n\r\n" "GET /close HTTP/1.1\r\nHost: t\r\n\r\n")
check "reused connection closed by the backend: close relayed, no 502 (client may retry)" \
    '[ "$(grep -c "HTTP/1.1 " <<<"$out")" = 1 ] && grep -q "HTTP/1.1 200" <<<"$out"'
check "502/504 answers are logged" \
    'grep -q "closed the connection without answering: answered .* with HTTP 502" "$WORK/rfc.log" && grep -q "did not answer in time: answered .* with HTTP 504" "$WORK/rfc.log"'
check "rejections that could not be answered are logged as such, not as sent" \
    'grep -q "HTTP 400 not sent" "$WORK/rfc.log"'

echo "== half-close"
out=$(client fin "$P_RFC" "GET /chunked HTTP/1.1\r\nHost: t\r\n\r\n")
check "http: client half-close with a bare FIN still gets the response" \
    'grep -q "HTTP/1.1 200" <<<"$out" && grep -q " world" <<<"$out"'
check "tcp: client bare-FIN half-close, 50000 echoed bytes still delivered" \
    '[ "$(client tcpfin "$P_ECHO" 50000)" = 50000 ]'
n=$(lines "$L_BANNER")
res=$(client banner "$P_BANNER" 100000)
wait_lines "$L_BANNER" "$n"
check "tcp: backend half-close passed on, client data sent afterwards still delivered" \
    '[ "$res" = "read=b'"'"'BANNER\\n'"'"' close_notify=True sent=100000" ] && new_entries "$L_BANNER" "$n" | grep -q "^{\"bytes\": 100000}\$"'

echo "== graceful drain (drain_timeout 8 s)"
client send "$P_DRAIN" --wait 12 "GET /sleep?ms=3000 HTTP/1.1\r\nHost: t\r\n\r\n" >"$WORK/drain.out" &
DC=$!
timeout 10 python3 -I -c "import socket,ssl,sys,time
c=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);c.check_hostname=False;c.verify_mode=ssl.CERT_NONE
s=c.wrap_socket(socket.create_connection(('127.0.0.1',$P_DRAIN)),server_hostname='l')
s.sendall(b'GET /idle HTTP/1.1\r\nHost: t\r\n\r\n');s.recv(65536);t=time.time();s.settimeout(9)
try:
    while s.recv(65536): pass
except Exception: pass
open('$WORK/idle.out','w').write('%.1f'%(time.time()-t))" &
IC=$!
sleep 0.7
kill -TERM "$DRAIN_SERVER"
start=$(date +%s)
wait "$DC"; wait "$IC"
for _ in $(seq 1 100); do kill -0 "$DRAIN_SERVER" 2>/dev/null || break; sleep 0.1; done
el=$(( $(date +%s) - start ))
check "in-flight request with a 3 s backend completes during drain" \
    'grep -q "HTTP/1.1 200" "$WORK/drain.out" && grep -q slept "$WORK/drain.out"'
check "idle keep-alive connection closed during drain before its idle timeout ($(cat "$WORK/idle.out" 2>/dev/null)s)" \
    '[ -f "$WORK/idle.out" ] && [ "$(cut -d. -f1 "$WORK/idle.out")" -le 3 ]'
check "server exits once the request is done (${el}s), before drain_timeout" \
    '! kill -0 "$DRAIN_SERVER" 2>/dev/null && [ $el -le 6 ]'

client send "$P_DRAIN2" --wait 6 "GET /hang HTTP/1.1\r\nHost: t\r\n\r\n" >"$WORK/drain2.out" &
DC=$!
sleep 0.5
kill -TERM "$DRAIN2_SERVER"
wait "$DC"
for _ in $(seq 1 50); do kill -0 "$DRAIN2_SERVER" 2>/dev/null || break; sleep 0.1; done
check "drain timeout closes a request still waiting for the backend: logged as such, no 502 claimed" \
    'grep -q "Closed .*: drain timeout" "$WORK/drain2.log" && ! grep -q "without answering" "$WORK/drain2.log" &&
     ! grep -q "HTTP/1.1 502" "$WORK/drain2.out"'

echo "== backend health"
kill "$RFC2"; wait "$RFC2" 2>/dev/null
got502=0
for _ in 1 2 3 4; do
    code=$(curl -sk -o /dev/null -w "%{http_code}" "https://127.0.0.1:$P_HEALTH/x")
    [ "$code" = 502 ] && { got502=1; break; }
done
metric() { curl -s "http://127.0.0.1:$MGMT_PORT/metrics" | grep "^pqtls_upstream_up{backend=\"127.0.0.1:$1\"}" | awk '{print $2}'; }
check "failed connect: backend logged DOWN at once" \
    '[ $got502 = 1 ] && grep -q "Backend 127.0.0.1:$B_RFC2 is DOWN" "$WORK/health.log"'
check "pqtls_upstream_up: 0 for the dead backend, 1 for the live one" \
    '[ "$(metric $B_RFC2)" = 0 ] && [ "$(metric $B_RFC)" = 1 ]'
backend rfc "$B_RFC2" "$WORK/rfc2.jsonl"
for _ in $(seq 1 150); do grep -q "Backend 127.0.0.1:$B_RFC2 is UP" "$WORK/health.log" && break; sleep 0.1; done
check "backend back: logged UP, pqtls_upstream_up 1" \
    'grep -q "Backend 127.0.0.1:$B_RFC2 is UP" "$WORK/health.log" && [ "$(metric $B_RFC2)" = 1 ]'

echo "== shutdown"
for p in "${SERVERS[@]}"; do kill -TERM "$p" 2>/dev/null; done
for p in "${SERVERS[@]}"; do wait "$p" 2>/dev/null; done
check "no sanitizer reports" '! grep -l -e "ERROR: AddressSanitizer" -e "ERROR: LeakSanitizer" -e "runtime error:" "$WORK"/*.log'

echo
echo "e2e-proxy: $PASS passed, $FAIL failed, $SKIP skipped"
if [ "$FAIL" -ne 0 ]; then
    for l in rfc count health; do echo "--- $l.log ---"; tail -15 "$WORK/$l.log"; done
    [ -s "$WORK/client.err" ] && { echo "--- client errors ---"; tail -20 "$WORK/client.err"; }
    exit 1
fi
