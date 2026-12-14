#!/usr/bin/env bash
# =========================================================================
# End-to-end tests of the crypto-agility promises against a running server:
#   - /api/algorithms reports what TLS really offers (groups, require_pq)
#     and the registry providers that failed their start-up self test
#   - the negotiation audit log is fed by real TLS handshakes and readable
#     only with authentication (/api/algorithms/negotiations)
#   - `benchmark`, `agility` and bench_runner: machine-readable output,
#     strict argument checking, failures reported with a non-zero exit
#   - the plugin loader refuses untrusted plugin files and paths (bench_runner -p)
#
# Usage: tests/e2e/crypto-bench.sh [path/to/pq-tls-server] [path/to/bench_runner]
#   Ports: E2E_PORT (default 25640, uses PORT..PORT+5) and E2E_BACKEND_PORT
#   (default 25660).  bench_runner defaults to the server's directory; the
#   loader checks also need <build>/test-plugins/good.so (built by CMake).
#
# Requires: openssl CLI, curl, python3.  PQ handshake checks are skipped
# when the OpenSSL CLI cannot negotiate X25519MLKEM768.
# =========================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:-$ROOT/build/bin/pq-tls-server}"
RUNNER="${2:-$(dirname "$BIN")/bench_runner}"
PLUGIN_SRC="$(dirname "$BIN")/../test-plugins/good.so"
WORK="$(mktemp -d)"
PORT="${E2E_PORT:-25640}"
MGMT_PORT=$((PORT + 1))
PQ_PORT=$((PORT + 2))
PQ_MGMT_PORT=$((PORT + 3))
BACKEND_PORT="${E2E_BACKEND_PORT:-25660}"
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
    for _ in $(seq 1 150); do
        (echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

PROVIDER_ARGS=()
if [ -n "${OPENSSL_MODULES:-}" ] && [ -f "$OPENSSL_MODULES/oqsprovider.so" ]; then
    PROVIDER_ARGS=(-provider default -provider oqsprovider)
fi

# handshake PORT GROUP -> 0 if a TLS 1.3 handshake with GROUP completed
handshake() {
    echo | timeout 10 openssl s_client -connect "127.0.0.1:$1" -groups "$2" \
        "${PROVIDER_ARGS[@]}" -servername localhost 2>/dev/null | grep -q "Cipher is TLS_"
}

# py SCRIPT ARGS... : run python3 isolated (-I), script on stdin
py() { python3 -I - "$@"; }

json_ok() { python3 -I -c 'import json,sys; json.load(open(sys.argv[1]))' "$1" 2>/dev/null; }

# --- fixtures --------------------------------------------------------------
echo "== setup (work dir $WORK)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=localhost" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
PASSWORD="e2e-crypto-bench-pw"
PWHASH=$(py "$PASSWORD" <<'PY'
import hashlib, os, sys
salt = os.urandom(16)
key = hashlib.pbkdf2_hmac("sha256", sys.argv[1].encode(), salt, 600000, 32)
print("600000$%s$%s" % (salt.hex(), key.hex()))
PY
)

python3 -I "$ROOT/tests/e2e/echo_backend.py" "$BACKEND_PORT" >"$WORK/backend.log" 2>&1 &
PIDS+=($!)
wait_port "$BACKEND_PORT" || { echo "backend did not start"; exit 1; }

write_conf() {   # FILE TLS_PORT MGMT_PORT GROUPS REQUIRE_PQ
    cat >"$1" <<EOF
[listen]
address = 127.0.0.1
port = $2
[tls]
cert = $WORK/cert.pem
key = $WORK/key.pem
groups = $4
require_pq = $5
handshake_timeout = 3000
[upstream]
backend = 127.0.0.1:$BACKEND_PORT
timeout = 5000
[server]
workers = 2
max_connections = 32
drain_timeout = 2000
[health]
port = $3
[mgmt]
localhost_only = true
admin_user = admin
admin_pass_hash = $PWHASH
[logging]
level = info
EOF
}

write_conf "$WORK/hybrid.conf" "$PORT" "$MGMT_PORT" "X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256" false
write_conf "$WORK/pqonly.conf" "$PQ_PORT" "$PQ_MGMT_PORT" "X25519MLKEM768:X25519" true

"$BIN" --config "$WORK/hybrid.conf" >"$WORK/hybrid.log" 2>&1 &
PIDS+=($!)
"$BIN" --config "$WORK/pqonly.conf" >"$WORK/pqonly.log" 2>&1 &
PIDS+=($!)
for p in "$PORT" "$MGMT_PORT" "$PQ_PORT" "$PQ_MGMT_PORT"; do
    wait_port "$p" || { echo "server did not start (port $p)"; cat "$WORK"/*.log; exit 1; }
done
API="http://127.0.0.1:$MGMT_PORT"
PQ_API="http://127.0.0.1:$PQ_MGMT_PORT"

HAVE_PQ=0
if handshake "$PORT" X25519MLKEM768; then HAVE_PQ=1; fi

# --- /api/algorithms --------------------------------------------------------
echo "== /api/algorithms reports what TLS offers"
curl -s "$API/api/algorithms" >"$WORK/alg.json"
check "/api/algorithms is valid JSON" 'json_ok "$WORK/alg.json"'
py "$WORK/alg.json" >"$WORK/alg.txt" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
t = d.get("tls", {})
groups = {g["name"]: g for g in t.get("groups", [])}
hyb = {h["tls_group"]: h for h in d.get("hybrid_kems", []) if h.get("tls_group")}
kems = {k["name"]: k for k in d.get("kem_providers", [])}
print("offered", t.get("offered_groups"))
print("require_pq", t.get("require_pq"), d.get("policy", {}).get("allow_classical"))
print("kex", t.get("key_exchange"))
for g in ("X25519MLKEM768", "SecP256r1MLKEM768", "X25519", "P-256"):
    e = groups.get(g, {})
    print("group", g, e.get("offered"), e.get("pq"))
for g in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"):
    print("hybrid", g, hyb.get(g, {}).get("construction"), hyb.get(g, {}).get("nist_level"))
print("x25519_level", kems.get("X25519", {}).get("nist_level"))
print("neglog", d.get("negotiation_log", {}).get("authentication_required"))
PY
check "offered groups = the configured PQ + classical groups" \
    'grep -q "^offered .*X25519MLKEM768" "$WORK/alg.txt" && grep -q "^offered .*SecP256r1MLKEM768" "$WORK/alg.txt"'
check "require_pq false and classical allowed (hybrid server)" 'grep -q "^require_pq False True" "$WORK/alg.txt"'
check "groups flagged pq / classical correctly" \
    'grep -q "^group X25519MLKEM768 True True" "$WORK/alg.txt" && grep -q "^group SecP256r1MLKEM768 True True" "$WORK/alg.txt" && grep -q "^group X25519 True False" "$WORK/alg.txt"'
check "SecP256r1MLKEM768 described as a TLS construction (CL-02/AGI-11)" \
    'grep -q "^hybrid SecP256r1MLKEM768 tls 3" "$WORK/alg.txt" && grep -q "^hybrid X25519MLKEM768 tls 3" "$WORK/alg.txt"'
check "SecP384r1MLKEM1024 in the registry" 'grep -q "^hybrid SecP384r1MLKEM1024 tls 5" "$WORK/alg.txt"'
check "classical X25519 has no NIST PQ level" 'grep -q "^x25519_level 0" "$WORK/alg.txt"'
check "audit log advertised as authenticated" 'grep -q "^neglog True" "$WORK/alg.txt"'
if openssl version | grep -qE "OpenSSL 3\.([5-9]|[1-9][0-9])"; then
    check "key exchange implementation named (OpenSSL native)" 'grep -q "^kex OpenSSL native" "$WORK/alg.txt"'
fi

# configured groups that are not offered are listed only with a session
PQ_TOKEN=$(curl -s -X POST "$PQ_API/api/auth/login" -H "Content-Type: application/json" \
    --data "{\"username\":\"admin\",\"password\":\"$PASSWORD\"}" |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null)
curl -s -H "Authorization: Bearer $PQ_TOKEN" "$PQ_API/api/algorithms" >"$WORK/alg-pq.json"
py "$WORK/alg-pq.json" >"$WORK/alg-pq.txt" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
t = d["tls"]
g = {x["name"]: x for x in t["groups"]}
print("require_pq", t["require_pq"], d["policy"]["allow_classical"])
print("x25519", g.get("X25519", {}).get("offered"))
print("offered", t["offered_groups"])
PY
check "--require-pq server: require_pq true, classical not allowed" 'grep -q "^require_pq True False" "$WORK/alg-pq.txt"'
check "--require-pq server: configured X25519 reported as not offered" 'grep -q "^x25519 False" "$WORK/alg-pq.txt"'

# --- negotiation audit log ----------------------------------------------------
echo "== negotiation audit log"
code=$(curl -s -o /dev/null -w '%{http_code}' "$API/api/algorithms/negotiations")
check "unauthenticated request refused (401)" '[ "$code" = 401 ]'
code=$(curl -s -o /dev/null -w '%{http_code}' -H "Authorization: Bearer 0000" "$API/api/algorithms/negotiations")
check "invalid token refused (401)" '[ "$code" = 401 ]'

GROUPS_DONE=()
for g in X25519 P-256 SecP256r1MLKEM768 X25519MLKEM768; do
    if [ "$HAVE_PQ" = 0 ] && [[ "$g" == *MLKEM* ]]; then continue; fi
    handshake "$PORT" "$g" && GROUPS_DONE+=("$g")
done
check "handshakes completed (${GROUPS_DONE[*]})" '[ ${#GROUPS_DONE[@]} -ge 2 ]'

TOKEN=$(curl -s -X POST "$API/api/auth/login" -H "Content-Type: application/json" \
    --data "{\"username\":\"admin\",\"password\":\"$PASSWORD\"}" |
    python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null)
check "admin login returns a token" '[ -n "$TOKEN" ]'
AUTH=(-H "Authorization: Bearer $TOKEN")

# entries are written right after the handshake; allow the threads a moment
for _ in $(seq 1 30); do
    curl -s "${AUTH[@]}" "$API/api/algorithms/negotiations" >"$WORK/neg.json"
    n=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["recorded"])' "$WORK/neg.json" 2>/dev/null || echo 0)
    [ "${n:-0}" -ge $(( ${#GROUPS_DONE[@]} + HAVE_PQ )) ] && break
    sleep 0.2
done
check "audit log is valid JSON" 'json_ok "$WORK/neg.json"'
py "$WORK/neg.json" "${GROUPS_DONE[@]}" >"$WORK/neg.txt" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
want = sys.argv[2:]
alias = {"P-256": "secp256r1", "X25519": "x25519"}
seen = {}
for e in d["entries"]:
    seen.setdefault(e["group"].lower(), e)
for g in want:
    e = seen.get(alias.get(g, g).lower())
    if not e:
        print("missing", g); continue
    ok = (e["client"].startswith("127.0.0.1:") and e["protocol"] == "TLSv1.3"
          and e["accepted"] and e["cipher"].startswith("TLS_")
          and e["pq"] == ("MLKEM" in g) and e["hybrid"] == ("MLKEM" in g)
          and e["time"].endswith("Z")
          # the client offered only g: its name, not a hex code (CB-02)
          and e["client_groups"].lower() == alias.get(g, g).lower())
    print("entry", g, "ok" if ok else "bad:" + json.dumps(e))
print("returned", d["returned"], "recorded", d["recorded"], "capacity", d["capacity"])
PY
for g in "${GROUPS_DONE[@]}"; do
    check "handshake with $g recorded (client, group, pq flag, cipher, protocol, time, offered group names)" \
        'grep -q "^entry $g ok" "$WORK/neg.txt"'
done
curl -s "${AUTH[@]}" "$API/api/algorithms/negotiations?limit=2" >"$WORK/neg2.json"
check "?limit=2 returns the 2 most recent entries" \
    'python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(d[\"returned\"]!=2 or len(d[\"entries\"])!=2)" "$WORK/neg2.json"'
code=$(curl -s -o /dev/null -w '%{http_code}' "${AUTH[@]}" "$API/api/algorithms/negotiations?limit=0")
check "?limit=0 rejected (400)" '[ "$code" = 400 ]'

if [ "$HAVE_PQ" = 1 ]; then
    handshake "$PQ_PORT" X25519MLKEM768
    check "--require-pq server refuses a classical-only client" '! handshake "$PQ_PORT" X25519'
    PQ_TOKEN=$(curl -s -X POST "$PQ_API/api/auth/login" -H "Content-Type: application/json" \
        --data "{\"username\":\"admin\",\"password\":\"$PASSWORD\"}" |
        python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("token",""))' 2>/dev/null)
    sleep 0.3
    curl -s -H "Authorization: Bearer $PQ_TOKEN" "$PQ_API/api/algorithms/negotiations" >"$WORK/neg-pq.json"
    py "$WORK/neg-pq.json" >"$WORK/neg-pq.txt" <<'PY'
import json, sys
e = json.load(open(sys.argv[1]))["entries"]
acc = [x for x in e if x["accepted"]]
ref = [x for x in e if not x["accepted"]]
print("accepted_pq", bool(acc) and all(x["pq"] and x["group"] == "X25519MLKEM768" for x in acc))
print("refused", len(ref), all(x["group"] == "none" and not x["pq"] and not x["hybrid"]
                               and x["client_groups"] == "x25519"
                               and x["client"].startswith("127.0.0.1:") for x in ref))
PY
    check "--require-pq server: accepted handshakes are all PQ" 'grep -q "^accepted_pq True" "$WORK/neg-pq.txt"'
    check "--require-pq refusal recorded (accepted false, group none, client offered x25519) (E9)" \
        'grep -q "^refused 1 True" "$WORK/neg-pq.txt"'
else
    skip "--require-pq audit checks (no PQ-capable openssl CLI)"
fi

# --- start-up self tests (CB-11) ---------------------------------------------------
echo "== start-up self tests"
if command -v cc >/dev/null 2>&1; then
    # A liboqs whose ML-DSA signing fails: the registry self tests must
    # report it (ERROR log line, /api/algorithms), and TLS keeps working.
    printf '%s\n' '#include <stddef.h>' '#include <stdint.h>' \
        'int OQS_SIG_sign(void *s, uint8_t *g, size_t *l, const uint8_t *m, size_t n, const uint8_t *k)' \
        '{ (void)s; (void)g; (void)l; (void)m; (void)n; (void)k; return -1; }' >"$WORK/failsign.c"
    cc -shared -fPIC -o "$WORK/failsign.so" "$WORK/failsign.c"
    write_conf "$WORK/st.conf" $((PORT + 4)) $((PORT + 5)) "X25519" false
    LD_PRELOAD="$WORK/failsign.so" ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verify_asan_link_order=0" \
        "$BIN" --config "$WORK/st.conf" >"$WORK/st.log" 2>&1 &
    ST_PID=$!
    PIDS+=($ST_PID)
    wait_port $((PORT + 5)) && wait_port $((PORT + 4))
    check "failed provider self tests logged at ERROR" \
        'grep -q "\[ERROR\].*self test failed for ML-DSA-44, ML-DSA-65, ML-DSA-87" "$WORK/st.log"'
    curl -s "http://127.0.0.1:$((PORT + 5))/api/algorithms" >"$WORK/st.json"
    check "/api/algorithms lists them in self_test_failures and as unavailable" \
        'python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); a={p[\"name\"]: p[\"available\"] for p in d[\"sig_providers\"]}; sys.exit(d[\"self_test_failures\"] != [\"ML-DSA-44\", \"ML-DSA-65\", \"ML-DSA-87\"] or a.get(\"ML-DSA-65\") or not a.get(\"Ed25519\"))" "$WORK/st.json"'
    check "TLS still works (the registry is not used by TLS)" 'handshake $((PORT + 4)) X25519'
    kill "$ST_PID" 2>/dev/null
    check "no self-test failure on the normal server" \
        'python3 -I -c "import json,sys; sys.exit(json.load(open(sys.argv[1]))[\"self_test_failures\"] != [])" "$WORK/alg.json" && ! grep -q "self test failed" "$WORK/hybrid.log"'
else
    skip "start-up self test checks (no C compiler for the liboqs shim)"
fi

# --- benchmark subcommand ----------------------------------------------------------
echo "== benchmark"
"$BIN" benchmark --iterations 20 --handshakes 3 --format json >"$WORK/b.json" 2>"$WORK/b.err"; rc=$?
check "benchmark --format json exits 0" '[ $rc -eq 0 ]'
check "benchmark --format json: stdout is exactly one JSON document" 'json_ok "$WORK/b.json"'
check "banner and progress went to stderr" 'grep -q "Iterations: 20" "$WORK/b.err" && ! grep -q "Iterations" "$WORK/b.json"'
py "$WORK/b.json" >"$WORK/b.txt" <<'PY'
import json, sys
d = json.load(open(sys.argv[1]))
rows = {(r["algorithm"], r["op"]): r for r in d["results"]}
for alg in ("X25519", "P-256", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768",
            "SecP256r1MLKEM768", "ML-DSA-44", "ML-DSA-65", "Ed25519"):
    ops = ("keygen", "sign", "verify") if alg.startswith(("ML-DSA", "Ed")) else ("keygen", "encaps", "decaps")
    print("alg", alg, all((alg, o) in rows for o in ops))
print("plausible", all(0.1 < r["median_us"] < 100000 and r["min_us"] <= r["median_us"] <= r["max_us"]
                       for r in d["results"]))
print("impl", sorted({r["implementation"] for r in d["results"]}))
print("kex", d["tls_key_exchange"])
print("handshake", [r["algorithm"] for r in d["results"] if r["op"] == "handshake"])
print("pqimpl", sorted({r["implementation"] for r in d["results"] if r["op"] != "handshake"
                        and r["algorithm"] in ("ML-KEM-768", "X25519MLKEM768")}))
PY
for alg in X25519 P-256 ML-KEM-512 ML-KEM-768 ML-KEM-1024 X25519MLKEM768 SecP256r1MLKEM768 ML-DSA-44 ML-DSA-65 Ed25519; do
    check "benchmark covers $alg" 'grep -q "^alg $alg True" "$WORK/b.txt"'
done
check "every result plausible (0.1 us .. 100 ms, min <= median <= max)" 'grep -q "^plausible True" "$WORK/b.txt"'
check "results labelled with the implementation measured" 'grep -q "^impl \[.*openssl" "$WORK/b.txt"'
if grep -q "^kex OpenSSL native" "$WORK/b.txt"; then
    check "OpenSSL >= 3.5: ML-KEM measured with OpenSSL (what TLS uses)" \
        'python3 -I -c "import json,sys; r=[x for x in json.load(open(sys.argv[1]))[\"results\"] if x[\"algorithm\"]==\"ML-KEM-768\"]; sys.exit(not r or any(x[\"implementation\"]!=\"openssl\" for x in r))" "$WORK/b.json"'
fi
# CB-09/PKG-R5: whenever the server can negotiate PQ groups, the benchmark
# (same binary, same provider discovery, oqs-provider on OpenSSL < 3.5)
# times them through EVP and runs the PQ handshakes.
if python3 -I -c 'import json,sys; sys.exit(not json.load(open(sys.argv[1]))["tls"]["pq_available"])' "$WORK/alg.json"; then
    check "PQ groups available to TLS: ML-KEM-768 / X25519MLKEM768 timed through OpenSSL EVP, provider named" \
        'grep -qE "^pqimpl \[(.openssl.|.oqs-provider.)\]$" "$WORK/b.txt"'
    check "TLS 1.3 handshakes timed per group incl. X25519MLKEM768" 'grep -q "^handshake .*X25519MLKEM768" "$WORK/b.txt"'
fi

"$BIN" benchmark --iterations 10 --handshakes 0 --format csv >"$WORK/b.csv" 2>/dev/null; rc=$?
check "benchmark --format csv exits 0" '[ $rc -eq 0 ]'
check "CSV: header on line 1, rectangular" \
    'head -1 "$WORK/b.csv" | grep -q "^operation,mean_us," && python3 -I -c "import csv,sys; r=list(csv.reader(open(sys.argv[1]))); sys.exit(len(r)<10 or len({len(x) for x in r})!=1)" "$WORK/b.csv"'
"$BIN" benchmark --iterations 10 --handshakes 0 --impl all --format csv >"$WORK/ball.csv" 2>/dev/null; rc=$?
check "--impl all reports liboqs (registry) and OpenSSL rows" \
    '[ $rc -eq 0 ] && grep -q ",registry:liboqs$" "$WORK/ball.csv" && grep -q ",openssl$" "$WORK/ball.csv"'
# CB-06: warm-up iterations must be discarded.  A shim makes the first
# three EVP_PKEY_generate() calls the benchmark makes take 30 ms (the X25519
# probe and its first iteration: a cold start that cannot be missed).  With
# --iterations 10 the default warm-up (5) must drop them; --warmup 0 shows
# that the check can see them.
if command -v cc >/dev/null 2>&1; then
    printf '%s\n' '#define _GNU_SOURCE' '#include <dlfcn.h>' '#include <unistd.h>' \
        'int EVP_PKEY_generate(void *c, void **k) {' \
        '    static int calls; int (*real)(void *, void **) = (int (*)(void *, void **))dlsym(RTLD_NEXT, "EVP_PKEY_generate");' \
        '    if (calls++ < 3) usleep(30000);' '    return real(c, k); }' >"$WORK/slowgen.c"
    cc -shared -fPIC -o "$WORK/slowgen.so" "$WORK/slowgen.c" -ldl
    slow_max() {   # ARGS... -> max_us of the X25519 keygen row
        LD_PRELOAD="$WORK/slowgen.so" ASAN_OPTIONS="${ASAN_OPTIONS:+$ASAN_OPTIONS:}verify_asan_link_order=0" \
            "$BIN" benchmark --impl openssl --iterations 10 --handshakes 0 --format json "$@" 2>/dev/null |
            python3 -I -c 'import json,sys; print([r["max_us"] for r in json.load(sys.stdin)["results"] if r["operation"]=="X25519 keygen"][0])' 2>/dev/null
    }
    m_warm=$(slow_max); m_cold=$(slow_max --warmup 0)
    check "warm-up discards a cold start (max ${m_warm:-?} us; without warm-up ${m_cold:-?} us)" \
        'python3 -I -c "import sys; w,c=float(sys.argv[1]),float(sys.argv[2]); sys.exit(not (w < 10000 and c >= 25000))" "${m_warm:-1e9}" "${m_cold:-0}"'
else
    skip "warm-up check (no C compiler for the shim)"
fi

echo "== argument validation"
for a in 0 -5 abc 10abc 4294967297 1e3 ""; do
    "$BIN" benchmark --iterations "$a" --format csv >"$WORK/o" 2>&1; rc=$?
    check "benchmark --iterations '$a' rejected (exit 2)" '[ $rc -eq 2 ]'
done
"$BIN" benchmark --format xml >"$WORK/o" 2>&1; rc=$?
check "benchmark --format xml rejected" '[ $rc -eq 2 ]'
"$BIN" benchmark --impl foo >"$WORK/o" 2>&1; rc=$?
check "benchmark --impl foo rejected" '[ $rc -eq 2 ]'
"$BIN" benchmark --bogus >"$WORK/o" 2>&1; rc=$?
check "benchmark unknown option rejected" '[ $rc -eq 2 ]'

echo "== agility"
"$BIN" agility -n 30 -w 3 -r 2 -o "$WORK/a.csv" -j "$WORK/a.json" >"$WORK/a.out" 2>"$WORK/a.err"; rc=$?
check "agility exits 0" '[ $rc -eq 0 ]'
check "agility -j file is valid JSON with KEM, hybrid and signature results" \
    'python3 -I -c "import json,sys; d=json.load(open(sys.argv[1])); sys.exit(not(d[\"kem_benchmarks\"] and d[\"hybrid_benchmarks\"] and len(d[\"sig_benchmarks\"])>=4))" "$WORK/a.json"'
check "agility -o file is rectangular CSV" \
    'python3 -I -c "import csv,sys; r=list(csv.reader(open(sys.argv[1]))); sys.exit(len(r)<2 or len({len(x) for x in r})!=1)" "$WORK/a.csv"'
check "agility covers signatures and the TLS hybrids" \
    'grep -q "ML-DSA-65" "$WORK/a.out" && grep -q "SecP256r1MLKEM768" "$WORK/a.out"'
check "agility reports run-to-run spread, not a CI of the mean" \
    'grep -q "spread%" "$WORK/a.out" && ! grep -qi "ci95" "$WORK/a.json"'
"$BIN" agility -n 5 -w 0 -r 1 -j /nonexistent/dir/x.json >"$WORK/o" 2>&1; rc=$?
check "agility: unwritable -j path reported (non-zero exit)" '[ $rc -ne 0 ] && grep -q "cannot write" "$WORK/o"'
"$BIN" agility -n 1000 -w 2147483000 >"$WORK/o" 2>&1; rc=$?
check "agility: warm-up overflow rejected" '[ $rc -eq 2 ]'
"$BIN" agility -c 99999 >"$WORK/o" 2>&1; rc=$?
check "agility: invalid CPU rejected" '[ $rc -eq 2 ]'

echo "== bench_runner and the plugin loader"
if [ -x "$RUNNER" ]; then
    "$RUNNER" -n 10 -w 1 -r 1 -o "$WORK/r.csv" -j "$WORK/r.json" >"$WORK/r.out" 2>&1; rc=$?
    check "bench_runner exits 0, JSON includes signature results" \
        '[ $rc -eq 0 ] && python3 -I -c "import json,sys; sys.exit(not json.load(open(sys.argv[1]))[\"sig_benchmarks\"])" "$WORK/r.json"'
    "$RUNNER" -n 3 -w 0 -r 1 -a ML-KEM-768 -o /nonexistent/x.csv >"$WORK/o" 2>&1; rc=$?
    check "bench_runner: unwritable export reported (non-zero exit)" '[ $rc -ne 0 ] && ! grep -q "CSV exported" "$WORK/o"'
    "$RUNNER" -n 3 -p relative/dir >"$WORK/o" 2>&1; rc=$?
    check "bench_runner: relative plugin directory refused" '[ $rc -ne 0 ]'
    if [ -f "$PLUGIN_SRC" ]; then
        mkdir -p "$WORK/plugins"
        chmod 0755 "$WORK/plugins"
        cp "$PLUGIN_SRC" "$WORK/plugins/toy.so" && chmod 0644 "$WORK/plugins/toy.so"
        "$RUNNER" -n 3 -w 0 -r 1 -p "$WORK/plugins/toy.so" -a TOY-KEM-1 >"$WORK/o" 2>&1; rc=$?
        check "trusted plugin loads and is benchmarked" '[ $rc -eq 0 ] && grep -q "Loaded 1 plugins" "$WORK/o" && grep -q "TOY-KEM-1" "$WORK/o"'
        "$RUNNER" -n 3 -w 0 -r 1 -p "$WORK/plugins" >"$WORK/o" 2>&1; rc=$?
        check "a directory is refused (only named plugin files load)" '[ $rc -ne 0 ] && ! grep -q "Loaded" "$WORK/o"'
        chmod 0666 "$WORK/plugins/toy.so"
        "$RUNNER" -n 3 -w 0 -r 1 -p "$WORK/plugins/toy.so" -a TOY-KEM-1 >"$WORK/o" 2>&1; rc=$?
        check "world-writable plugin refused" '[ $rc -ne 0 ] && ! grep -q "Loaded" "$WORK/o" && grep -q "world-writable" "$WORK/o"'
        chmod 0644 "$WORK/plugins/toy.so"; chmod 0777 "$WORK/plugins"
        "$RUNNER" -n 3 -w 0 -r 1 -p "$WORK/plugins/toy.so" >"$WORK/o" 2>&1; rc=$?
        check "plugin in a world-writable directory refused" '[ $rc -ne 0 ] && grep -q "writable by other users" "$WORK/o"'
        chmod 0755 "$WORK/plugins"
        # CB-04: a group-writable directory on the way (here holding a
        # symbolic link) lets other users redirect the load
        mkdir -p "$WORK/gw/sub" && chmod 0775 "$WORK/gw"
        cp "$WORK/plugins/toy.so" "$WORK/gw/sub/toy.so"
        "$RUNNER" -n 3 -w 0 -r 1 -p "$WORK/gw/sub/toy.so" >"$WORK/o" 2>&1; rc=$?
        check "plugin below a group-writable ancestor refused" '[ $rc -ne 0 ] && grep -q "directory $WORK/gw is writable by other users" "$WORK/o"'
        ln -s "$WORK/plugins" "$WORK/gw/link"
        "$RUNNER" -n 3 -w 0 -r 1 -p "$WORK/gw/link/toy.so" >"$WORK/o" 2>&1; rc=$?
        check "symbolic link in a group-writable directory refused" '[ $rc -ne 0 ] && grep -q "directory $WORK/gw is writable by other users" "$WORK/o"'
    else
        skip "plugin loader checks ($PLUGIN_SRC not built)"
    fi
else
    skip "bench_runner checks ($RUNNER not built)"
fi

echo
echo "e2e-crypto-bench: $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
