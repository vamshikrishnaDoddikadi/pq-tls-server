#!/usr/bin/env bash
# =========================================================================
# End-to-end checks for the accept-path security features: ACL, per-IP rate
# limiting, how refusals are logged and counted, /metrics format, and the
# live max_connections limit.
#
# Usage: tests/e2e/security.sh [path/to/pq-tls-server]
#
# Ports: E2E_PORT (TLS, default 25240; the management port is E2E_PORT + 1)
# and E2E_BACKEND_PORT (default 25250). Clients connect from 127.0.0.1-.6,
# which Linux routes over loopback. Requires curl and python3.
# =========================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:-$ROOT/build/bin/pq-tls-server}"
WORK="$(mktemp -d)"
PORT="${E2E_PORT:-25240}"
MGMT_PORT=$((PORT + 1))
BACKEND_PORT="${E2E_BACKEND_PORT:-25250}"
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

MURL="http://127.0.0.1:$MGMT_PORT"
metric() { curl -s --max-time 5 "$MURL/metrics" | awk -v n="$1" '$1 == n {print $2}'; }
log_count() { grep -c "$1" "$WORK/server.log"; }

# client.py MODE SRC N [SECS]: TCP clients from source address SRC.
#   probe: N connects, print "<refused> <accepted>" (refused = closed by the
#          server within 1 s without data, accepted = left waiting)
#   flood: N connect + reset as fast as possible
#   hold:  N connections kept open for SECS seconds
cat >"$WORK/client.py" <<'PY'
import socket, sys, time
mode, port, src, n = sys.argv[1], int(sys.argv[2]), sys.argv[3], int(sys.argv[4])
def conn():
    s = socket.socket()
    s.bind((src, 0))
    s.connect(("127.0.0.1", port))
    return s
if mode == "probe":
    refused = accepted = 0
    for _ in range(n):
        s = conn()
        s.settimeout(1.0)
        try:
            refused += s.recv(1) == b""
        except socket.timeout:
            accepted += 1
        except ConnectionError:
            refused += 1
        s.close()
    print(refused, accepted)
elif mode == "flood":
    for _ in range(n):
        s = conn()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
        s.close()
elif mode == "hold":
    socks = [conn() for _ in range(n)]
    print("held", flush=True)
    time.sleep(float(sys.argv[5]))
PY
client() { python3 "$WORK/client.py" "$1" "$PORT" "${@:2}"; }

# Prometheus text format 0.0.4 checks; extra arguments are required families.
cat >"$WORK/promcheck.py" <<'PY'
import re, sys, urllib.request
resp = urllib.request.urlopen(sys.argv[1], timeout=5)
ctype, body = resp.headers.get("Content-Type", ""), resp.read().decode()
errs = []
if not ctype.startswith("text/plain") or "version=0.0.4" not in ctype:
    errs.append("Content-Type %r" % ctype)
if not body.endswith("\n"):
    errs.append("no trailing newline (truncated?)")
SAMPLE = re.compile(r'^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{([a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\\n]|\\[\\"n])*",?)*\})? (\S+)$')
helps, types, sampled, series = set(), {}, set(), set()
for line in body.split("\n"):
    if not line:
        continue
    if line.startswith("# HELP "):
        name = line.split(" ")[2]
        if name in helps: errs.append("second HELP for " + name)
        helps.add(name)
    elif line.startswith("# TYPE "):
        _, _, name, t = (line.split(" ") + [""])[:4]
        if name in types: errs.append("second TYPE for " + name)
        if name in sampled: errs.append("TYPE after samples of " + name)
        if t not in ("counter", "gauge", "histogram", "summary", "untyped"): errs.append("bad TYPE " + line)
        if t == "counter" and not name.endswith("_total"): errs.append("counter not named *_total: " + name)
        types[name] = t
    elif not line.startswith("#"):
        m = SAMPLE.match(line)
        if not m:
            errs.append("unparsable sample %r" % line); continue
        name, val = m.group(1), m.group(4)
        try:
            if types.get(name) == "counter" and float(val) < 0: errs.append("negative counter " + name)
        except ValueError:
            errs.append("bad value %r" % line)
        if name not in types or name not in helps: errs.append("sample without HELP/TYPE: " + name)
        if line.rsplit(" ", 1)[0] in series: errs.append("duplicate series " + name)
        series.add(line.rsplit(" ", 1)[0])
        sampled.add(name)
errs += ["missing " + r for r in sys.argv[2:] if r not in sampled]
for e in errs: print("    " + e)
sys.exit(1 if errs else 0)
PY

# --- fixtures --------------------------------------------------------------
echo "== setup (work dir $WORK)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=localhost" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null

python3 "$ROOT/tests/e2e/echo_backend.py" "$BACKEND_PORT" &
PIDS+=($!)
wait_port "$BACKEND_PORT" || { echo "backend did not start"; exit 1; }

cat >"$WORK/server.conf" <<EOF
[listen]
address = 127.0.0.1
port = $PORT
[tls]
cert = $WORK/cert.pem
key = $WORK/key.pem
handshake_timeout = 10000
[upstream]
backend = 127.0.0.1:$BACKEND_PORT
timeout = 5000
[server]
workers = 2
max_connections = 64
drain_timeout = 1000
[logging]
level = info
[rate_limit]
per_ip = 1
burst = 3
[acl]
mode = blocklist
entry = 127.0.0.4
[health]
port = $MGMT_PORT
[mgmt]
enabled = true
localhost_only = true
EOF

"$BIN" --config "$WORK/server.conf" >"$WORK/server.log" 2>&1 &
SERVER=$!
PIDS+=($SERVER)
{ wait_port "$PORT" && wait_port "$MGMT_PORT"; } || { echo "server did not start"; cat "$WORK/server.log"; exit 1; }

# --- tests -----------------------------------------------------------------
echo "== /metrics format"
check "exposition format valid, new refusal metrics present" \
    'python3 "$WORK/promcheck.py" "$MURL/metrics" pqtls_acl_denied_total pqtls_rate_limited_total \
        pqtls_rate_limiter_tracked_ips pqtls_rate_limiter_evictions_total pqtls_max_connections'

echo "== ACL"
code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 "https://127.0.0.1:$PORT/ok")
check "allowed client served" '[ "$code" = 200 ]'
read -r refused accepted < <(client probe 127.0.0.4 20)
check "blocked client refused at once (20/20)" '[ "$refused" = 20 ] && [ "$accepted" = 0 ]'
check "pqtls_acl_denied_total counts them" '[ "$(metric pqtls_acl_denied_total)" = 20 ]'
check "ACL denials logged at info level, throttled" \
    'n=$(log_count "ACL denied 127.0.0.4"); [ "$n" -ge 1 ] && [ "$n" -le 3 ]'

echo "== rate limiting"
start=$(date +%s)
client flood 127.0.0.2 2000
el=$(( $(date +%s) - start + 1 ))
limited=$(metric pqtls_rate_limited_total)
check "flood from one address refused (${limited:-0} of 2000)" '[ "${limited:-0}" -ge 1990 ]'
check "rate limiter tracks the flooding client" '[ "$(metric pqtls_rate_limiter_tracked_ips)" -ge 1 ] 2>/dev/null'
lines=$(log_count "Rate limited 127.0.0.2")
check "refusals logged at most once a second ($lines lines in ~${el}s)" \
    '[ "$lines" -ge 1 ] && [ "$lines" -le $((el + 1)) ]'
logged_total() {
    grep -oE "\(([0-9]+) connection\(s\) refused|Rate limiter: [0-9]+ more" "$WORK/server.log" |
        grep -oE "[0-9]+" | awk '{s += $1} END {print s + 0}'
}
for _ in $(seq 1 15); do [ "$(logged_total)" = "$limited" ] && break; sleep 1; done
check "logged counts add up to the metric ($(logged_total) = $limited)" '[ "$(logged_total)" = "$limited" ]'

echo "== live max_connections"
TOKEN=$(python3 - "$WORK/server.log" <<'PY'
import re, sys
m = re.search(r"setup token.*?\b([0-9a-f]{32})\b", open(sys.argv[1]).read(), re.S | re.I)
print(m.group(1) if m else "")
PY
)
SESSION=$(curl -s --max-time 10 -X POST "$MURL/api/auth/setup" -H 'Content-Type: application/json' \
    -d "{\"setup_token\":\"$TOKEN\",\"username\":\"admin\",\"password\":\"e2e-security-9\"}" |
    python3 -c 'import json, sys; print(json.load(sys.stdin).get("token", ""))' 2>/dev/null)
put_max() {
    curl -s --max-time 10 -X PUT "$MURL/api/config/server" -H "Authorization: Bearer $SESSION" \
        -H 'Content-Type: application/json' -d "{\"max_connections\":$1}" >/dev/null
}
stats_max() {
    curl -s --max-time 5 "$MURL/api/stats" -H "Authorization: Bearer $SESSION" |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["max_connections"])' 2>/dev/null
}
if [ -n "$SESSION" ]; then
    put_max 2
    check "PUT max_connections=2: /metrics and /api/stats report 2" \
        '[ "$(metric pqtls_max_connections)" = 2 ] && [ "$(stats_max)" = 2 ]'

    python3 "$WORK/client.py" hold "$PORT" 127.0.0.6 2 8 >"$WORK/hold.out" &
    HOLD_PID=$!
    PIDS+=($HOLD_PID)
    for _ in $(seq 1 50); do grep -q held "$WORK/hold.out" && break; sleep 0.1; done
    sleep 0.3
    over0=$(metric pqtls_overload_rejected_total)
    read -r refused _ < <(client probe 127.0.0.3 1)
    over1=$(metric pqtls_overload_rejected_total)
    check "lowered limit enforced: third connection refused as overload" \
        '[ "$refused" = 1 ] && [ $((over1 - over0)) = 1 ]'

    acl0=$(metric pqtls_acl_denied_total)
    client probe 127.0.0.4 5 >/dev/null
    over2=$(metric pqtls_overload_rejected_total)
    check "slots full: blocked client counted as ACL denial, takes no slot" \
        '[ $(( $(metric pqtls_acl_denied_total) - acl0 )) = 5 ] && [ "$over2" = "$over1" ]'

    rl0=$(metric pqtls_rate_limited_total)
    client probe 127.0.0.5 10 >/dev/null
    rl=$(( $(metric pqtls_rate_limited_total) - rl0 ))
    over=$(( $(metric pqtls_overload_rejected_total) - over2 ))
    check "slots full: rate-limited client counted as such ($rl rate limited, $over overload)" \
        '[ "$rl" -ge 6 ] && [ "$over" -le 4 ]'

    kill "$HOLD_PID" 2>/dev/null
    put_max 64
    check "PUT max_connections=64: back to 64" '[ "$(metric pqtls_max_connections)" = 64 ]'
else
    bad "admin setup through the management API failed (no session)"
fi

echo "== shutdown"
kill -TERM "$SERVER"
for _ in $(seq 1 50); do kill -0 "$SERVER" 2>/dev/null || break; sleep 0.1; done
check "SIGTERM: graceful exit" '! kill -0 $SERVER 2>/dev/null && wait $SERVER'
check "no sanitizer reports" '! grep -qE "ERROR: [A-Za-z]+Sanitizer|runtime error:" "$WORK/server.log"'

echo
echo "e2e-security: $PASS passed, $FAIL failed, $SKIP skipped"
if [ "$FAIL" -ne 0 ]; then
    echo "--- server log ---"; tail -40 "$WORK/server.log"
    exit 1
fi
