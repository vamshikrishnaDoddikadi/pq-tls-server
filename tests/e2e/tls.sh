#!/usr/bin/env bash
# =========================================================================
# End-to-end checks for the TLS core: handshake deadline, --require-pq
# accounting, key-share preference, SIGHUP reload of the config file, OCSP
# edge cases, session resumption across reloads (and its end when the
# trusted client CAs change), backend handshake deadline, pid files, daemon
# mode and the CLI.
#
# Usage: tests/e2e/tls.sh [path/to/pq-tls-server]
# Ports: E2E_PORT (default 25020) .. E2E_PORT+21, E2E_BACKEND_PORT (25060);
# all servers bind 127.0.0.1.
# Requires: openssl CLI, curl, python3 (and ss from iproute2, else /proc is
# read). Checks that need a PQ-capable openssl CLI (OpenSSL >= 3.5 or
# oqs-provider via OPENSSL_MODULES) are skipped without one, and fail with
# E2E_REQUIRE_PQ=1.
# =========================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$(realpath "${1:-$ROOT/build/bin/pq-tls-server}")"
WORK="$(mktemp -d)"
PORT="${E2E_PORT:-25020}"
BACKEND_PORT="${E2E_BACKEND_PORT:-25060}"
PASS=0
FAIL=0
SKIP=0
PIDS=()

# port_pid PORT: pid of the process listening on 127.0.0.1:PORT (daemons)
port_pid() {
    if command -v ss >/dev/null; then
        ss -Hltnp "sport = :$1" 2>/dev/null | sed -n 's/.*pid=\([0-9]*\).*/\1/p' | head -1
        return
    fi
    # without iproute2: the listening socket's inode, then the fd naming it
    local inode fd
    inode=$(awk -v p="$(printf ':%04X' "$1")" '$4 == "0A" && substr($2, length($2) - 4) == p { print $10; exit }' \
        /proc/net/tcp /proc/net/tcp6 2>/dev/null)
    [ -n "$inode" ] || return 0
    for fd in /proc/[0-9]*/fd/*; do
        [ "$(readlink "$fd" 2>/dev/null)" = "socket:[$inode]" ] && { fd=${fd#/proc/}; echo "${fd%%/*}"; return; }
    done
}
DAEMON_PORTS=()
cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    for port in "${DAEMON_PORTS[@]}"; do
        p=$(port_pid "$port"); [ -n "$p" ] && kill "$p" 2>/dev/null
    done
    for f in "$WORK"/*.pid; do
        [ -f "$f" ] && p=$(cat "$f" 2>/dev/null) && [ -n "$p" ] && kill "$p" 2>/dev/null
    done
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
# wait_log FILE PATTERN [tenths]: wait until PATTERN appears in FILE
wait_log() {
    for _ in $(seq 1 "${3:-50}"); do grep -q "$2" "$1" 2>/dev/null && return 0; sleep 0.1; done
    return 1
}

PROVIDER_ARGS=()
if [ -n "${OPENSSL_MODULES:-}" ] && [ -f "$OPENSSL_MODULES/oqsprovider.so" ]; then
    PROVIDER_ARGS=(-provider default -provider oqsprovider)
fi

# sclient PORT ARGS...: one handshake, s_client output on stdout
sclient() {
    local port=$1; shift
    echo | timeout 8 openssl s_client -connect "127.0.0.1:$port" -servername localhost \
        "${PROVIDER_ARGS[@]}" "$@" 2>&1
}
# sgroup PORT ARGS...: negotiated group, empty if the handshake failed
sgroup() {
    local out g groups=""; out=$(sclient "$@")
    grep -q "^New, TLSv1\|^Reused, TLSv1" <<<"$out" || return 0
    g=$(sed -n 's/^Negotiated TLS1.3 group: //p' <<<"$out" | head -1)
    if [ -n "$g" ] && [ "$g" != "<NULL>" ]; then echo "$g"; return; fi
    g=$(sed -n 's/^\(Peer\|Server\) Temp Key: \(ECDH, \)\{0,1\}\([^,]*\),.*/\3/p' <<<"$out" | head -1)
    if [ -n "$g" ]; then echo "$g"; return; fi
    # OpenSSL 3.0 names no group for an oqs-provider KEM: then it was the
    # only ML-KEM group the client offered (classical ones are named).
    while [ $# -gt 0 ]; do [ "$1" = -groups ] && groups=${2:-}; shift; done
    g=$(tr ':' '\n' <<<"$groups" | grep MLKEM)
    [ "$(grep -c . <<<"$g")" = 1 ] && echo "$g"
}
# no_pq WHAT: the openssl CLI cannot do PQ: SKIP, or FAIL with E2E_REQUIRE_PQ=1
no_pq() {
    if [ "${E2E_REQUIRE_PQ:-0}" = 1 ]; then
        bad "$1: no post-quantum handshake possible (E2E_REQUIRE_PQ=1; OpenSSL >= 3.5 or OPENSSL_MODULES)"
    else
        skip "$1 (no PQ-capable openssl CLI)"
    fi
}
# metric HEALTH_PORT NAME: value of one Prometheus sample
metric() { curl -s --max-time 5 "http://127.0.0.1:$1/metrics" | awk -v n="$2" '$1 == n { print $2 }'; }
# serial PORT: serial number of the certificate the server presents
# serial PORT [s_client args]: serial number of the certificate the server sends
serial() { local p=$1; shift; sclient "$p" "$@" | openssl x509 -noout -serial 2>/dev/null | cut -d= -f2; }

# conf PORT [extra [tls] lines] [extra sections]: a server configuration
conf() {
    cat <<EOF
[listen]
address = 127.0.0.1
port = $1
[tls]
cert = $WORK/chain.pem
key = $WORK/server.key
handshake_timeout = 2000
${2:-}
[upstream]
backend = 127.0.0.1:$BACKEND_PORT
timeout = 5000
[server]
workers = 2
max_connections = 64
drain_timeout = 1000
[logging]
level = info
${3:-}
EOF
}
health() { printf "[health]\nport = %s\n[mgmt]\nlocalhost_only = true\n" "$1"; }

# start NAME [args...]: server with $WORK/NAME.conf, log $WORK/NAME.log; sets SRV
start() {
    local name=$1; shift
    "$BIN" --config "$WORK/$name.conf" "$@" >"$WORK/$name.log" 2>&1 &
    SRV=$!
    PIDS+=("$SRV")
}
stop() { kill "$1" 2>/dev/null; wait "$1" 2>/dev/null; }

# --- fixtures --------------------------------------------------------------
echo "== setup (work dir $WORK)"
cd "$WORK" || exit 1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=tls CA" \
    -keyout ca.key -out ca.pem -addext basicConstraints=critical,CA:TRUE \
    -addext keyUsage=critical,keyCertSign,cRLSign,digitalSignature 2>/dev/null
# leaf NAME: key NAME.key, cert NAME.pem, chain NAME-chain.pem, OCSP NAME-good.ocsp
leaf() {
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=localhost" \
        -keyout "$1.key" -out "$1.csr" 2>/dev/null
    printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nauthorityInfoAccess=OCSP;URI:http://127.0.0.1:9/\n" >leaf.ext
    openssl x509 -req -in "$1.csr" -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 \
        -out "$1.pem" -extfile leaf.ext 2>/dev/null
    cat "$1.pem" ca.pem >"$1-chain.pem"
    local s; s=$(openssl x509 -in "$1.pem" -noout -serial | cut -d= -f2)
    printf "V\t%s\t\t%s\tunknown\t/CN=localhost\n" "$(date -u -d "+2 days" +%y%m%d%H%M%SZ)" "$s" >"$1.idx"
    openssl ocsp -issuer ca.pem -cert "$1.pem" -reqout "$1.req" -no_nonce 2>/dev/null
    openssl ocsp -index "$1.idx" -rsigner ca.pem -rkey ca.key -CA ca.pem -reqin "$1.req" \
        -respout "$1-good.ocsp" -ndays 1 >/dev/null 2>&1
    # the same response without a nextUpdate field
    openssl ocsp -index "$1.idx" -rsigner ca.pem -rkey ca.key -CA ca.pem -reqin "$1.req" \
        -respout "$1-nonext.ocsp" >/dev/null 2>&1
}
leaf leaf
leaf renewed
cp leaf-chain.pem chain.pem
cp leaf.key server.key

python3 "$ROOT/tests/e2e/echo_backend.py" "$BACKEND_PORT" &
PIDS+=($!)
wait_port "$BACKEND_PORT" || { echo "backend did not start"; exit 1; }

cat >trickle.py <<'PY'
# trickle.py PORT DELAY MAX: send a real ClientHello one byte every DELAY s
# (never completing it); print how long the server kept the connection.
import socket, ssl, sys, time
port, delay, max_s = int(sys.argv[1]), float(sys.argv[2]), float(sys.argv[3])
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
obj = ctx.wrap_bio(inc, out, server_hostname="localhost")
try:
    obj.do_handshake()
except ssl.SSLWantReadError:
    pass
hello = out.read()
s = socket.create_connection(("127.0.0.1", port)); s.settimeout(delay)
t0 = time.monotonic(); sent = 0
while time.monotonic() - t0 < max_s and sent < len(hello) - 1:
    try:
        s.send(hello[sent:sent + 1]); sent += 1
        if s.recv(1) == b"": break
    except socket.timeout:
        continue
    except OSError:
        break
print("%.1f" % (time.monotonic() - t0))
PY

HAVE_PQ=0
openssl_ge_35() {
    local v; v=$(openssl version | awk '{ print $2 }')
    [ "$(printf '%s\n3.5.0\n' "$v" | sort -V | head -1)" = 3.5.0 ]
}
# pq_probe PORT: does the openssl CLI negotiate X25519MLKEM768 with the server?
pq_probe() { [ "$HAVE_PQ" = 1 ] || { [ "$(sgroup "$1" -groups X25519MLKEM768)" = X25519MLKEM768 ] && HAVE_PQ=1; }; }

# --- handshake deadline ----------------------------------------------------
echo "== handshake deadline"
P=$PORT HP=$((PORT + 1))
{ conf "$P" "handshake_timeout = 1500"; health "$HP"; } >deadline.conf
sed -i 's/^max_connections = 64/max_connections = 4/' deadline.conf
start deadline; DL=$SRV
SERVER_PQ=1
if wait_port "$P"; then
    pq_probe "$P"
    grep -q "POST-QUANTUM KEY EXCHANGE IS NOT AVAILABLE" deadline.log && SERVER_PQ=0
    TR=()
    for i in 1 2 3 4; do python3 trickle.py "$P" 0.5 10 >"tr$i.out" & TR+=($!); done
    sleep 3.5
    code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 5 "https://127.0.0.1:$P/legit")
    for p in "${TR[@]}"; do wait "$p"; done
    worst=$(sort -n tr*.out | tail -1)
    check "trickled ClientHello cut off at handshake_timeout 1.5 s (longest ${worst}s)" \
        'awk -v w="$worst" "BEGIN { exit !(w < 3.0) }"'
    check "slots freed at the deadline: a normal client is served once the slow handshakes are cut (HTTP $code)" \
        '[ "$code" = 200 ]'
    check "timeout logged as such" 'grep -q "not completed within 1500 ms" deadline.log'
else
    bad "server for the deadline test did not start"; cat deadline.log
fi
stop "$DL"

# --- --require-pq refusals --------------------------------------------------
echo "== --require-pq refusals"
P=$((PORT + 2)) HP=$((PORT + 3))
{ conf "$P" "require_pq = true"; health "$HP"; } >rpq.conf
if [ "$SERVER_PQ" = 0 ]; then
    no_pq "--require-pq refusals (this server offers no post-quantum group)"
else
start rpq; RPQ=$SRV
if wait_port "$P"; then
    sclient "$P" -groups X25519 >/dev/null
    sclient "$P" -groups P-256 >/dev/null
    sleep 0.3
    rej=$(metric "$HP" pqtls_pq_rejected_total)
    check "classical clients refused under require_pq counted in pqtls_pq_rejected_total ($rej)" \
        '[ "$rej" = 2 ]'
    check "refusal logged with its reason" \
        '[ "$(grep -c "no post-quantum key exchange offered (--require-pq)" rpq.log)" = 2 ]'
    if [ "$HAVE_PQ" = 1 ]; then
        got=$(sgroup "$P" -groups X25519:X25519MLKEM768)
        check "require_pq: PQ-capable client with a classical key share ends on PQ ($got)" \
            '[[ "$got" == *MLKEM* ]]'
    else
        no_pq "require_pq HelloRetryRequest to PQ"
    fi
else
    bad "server for the require_pq test did not start"; cat rpq.log
fi
stop "$RPQ"

# A client that offers post-quantum groups, only none of the server's, is
# refused but not counted as one without post-quantum key exchange.
P=$((PORT + 18)) HP=$((PORT + 19))
{ conf "$P" "groups = SecP256r1MLKEM768:X25519
require_pq = true"; health "$HP"; } >rpq2.conf
start rpq2; RPQ=$SRV
if [ "$HAVE_PQ" = 1 ] && wait_port "$P" && grep -q "TLS key exchange groups: SecP256r1MLKEM768 " rpq2.log; then
    sclient "$P" -groups X25519MLKEM768 >/dev/null
    sleep 0.3
    rej=$(metric "$HP" pqtls_pq_rejected_total)
    check "require_pq: PQ client without a PQ group in common refused, not counted as non-PQ ($rej)" \
        '[ "$rej" = 0 ] && grep -q "none of the post-quantum groups it offers is enabled here" rpq2.log &&
         ! grep -q "no post-quantum key exchange offered" rpq2.log'
    sclient "$P" -groups X25519 >/dev/null
    sleep 0.3
    check "require_pq: classical client still counted" '[ "$(metric "$HP" pqtls_pq_rejected_total)" = 1 ]'
else
    skip "require_pq with no PQ group in common (needs SecP256r1MLKEM768 in the server, PQ in the openssl CLI)"
fi
stop "$RPQ"
fi

# --- key exchange groups ---------------------------------------------------
echo "== key exchange groups"
P=$((PORT + 4)) HP=$((PORT + 5))
{ conf "$P"; health "$HP"; } >groups.conf
start groups; GS=$SRV
if wait_port "$P"; then
    pq_probe "$P"
    if openssl_ge_35; then want="X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256"
    else want="X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256"; fi   # no tuples before 3.5
    check "default groups: PQ groups in their own preference tuple" \
        'grep -q "TLS key exchange groups: $want\$" groups.log'
    got=$(sgroup "$P" -groups X25519)
    check "classical-only client still served ($got)" '[ "$got" = X25519 ]'
    if [ "$HAVE_PQ" != 1 ]; then
        no_pq "key-share preference checks"
    elif openssl_ge_35; then
        got=$(sgroup "$P" -groups X25519:X25519MLKEM768)
        check "PQ-capable client sending an X25519 key share ends on PQ ($got)" '[ "$got" = X25519MLKEM768 ]'
        got=$(sgroup "$P" -groups P-256:SecP256r1MLKEM768)
        check "PQ-capable client sending a P-256 key share ends on PQ ($got)" '[ "$got" = SecP256r1MLKEM768 ]'
    else
        skip "key-share preference checks (preference tuples need OpenSSL >= 3.5)"
    fi
else
    bad "server with the default groups did not start"; cat groups.log
fi
stop "$GS"

# gstart NAME GROUPS_LINE: start a server with that [tls] line on PORT+6
gstart() {
    conf $((PORT + 6)) "$2" >"$1.conf"
    start "$1"
    wait_port $((PORT + 6)) || { bad "server $1 did not start"; cat "$1.log"; }
}
gstart gempty "groups ="
if [ "$HAVE_PQ" = 1 ]; then
    got=$(sgroup $((PORT + 6)) -groups SecP256r1MLKEM768)
    check "empty groups = the documented default, SecP256r1MLKEM768 offered ($got)" \
        '[ "$got" = SecP256r1MLKEM768 ]'
else
    check "empty groups = the documented default" 'grep -q "groups: X25519MLKEM768:SecP256r1MLKEM768" gempty.log'
fi
stop "$SRV"

gstart gdup "groups = X25519:P-256:prime256v1"
check "alias listed twice: reported as such, not as unsupported" \
    'grep -q "Skipping TLS groups prime256v1: the same group is already listed" gdup.log &&
     ! grep -q "not supported" gdup.log && { ! openssl_ge_35 || ! grep -q "oqs-provider not available" gdup.log; }'
stop "$SRV"

gstart gopt "groups = ?X25519MLKEM768:?bogus:X25519"
check "unknown ?optional group reported and not listed as offered" \
    'grep -q "Skipping TLS groups bogus: not supported" gopt.log && grep "TLS key exchange groups:" gopt.log | grep -qv bogus'
stop "$SRV"

if [ "$HAVE_PQ" = 1 ] && openssl_ge_35; then
    conf $((PORT + 6)) "groups = DEFAULT" >gdef.conf
    health $((PORT + 7)) >>gdef.conf
    start gdef
    if wait_port $((PORT + 6)); then
        got=$(sgroup $((PORT + 6)))
        avail=$(metric $((PORT + 7)) pqtls_pq_available)
        check "groups = DEFAULT: PQ negotiated ($got) and reported available ($avail), no false warning" \
            '[ "$got" = X25519MLKEM768 ] && [ "$avail" = 1 ] && ! grep -q "NOT AVAILABLE" gdef.log'
    else
        bad "server with groups = DEFAULT did not start"; cat gdef.log
    fi
    stop "$SRV"
elif [ "$HAVE_PQ" != 1 ]; then
    no_pq "groups = DEFAULT"
else
    skip "groups = DEFAULT (PQ in OpenSSL's DEFAULT list needs OpenSSL >= 3.5)"
fi

if [ "$HAVE_PQ" = 1 ] && openssl_ge_35; then
    gstart gdefpq "groups = DEFAULT
require_pq = true"
    check "groups = DEFAULT + require_pq: DEFAULT's PQ group offered, classical refused" \
        'grep -q "TLS key exchange groups: X25519MLKEM768  (post-quantum required)" gdefpq.log &&
         [ "$(sgroup $((PORT + 6)) -groups X25519MLKEM768)" = X25519MLKEM768 ] &&
         [ -z "$(sgroup $((PORT + 6)) -groups X25519)" ]'
    stop "$SRV"
    conf $((PORT + 6)) "groups = DEFAULT:-X25519MLKEM768
require_pq = true" >gdefrm.conf
    timeout 10 "$BIN" --config gdefrm.conf >gdefrm.log 2>&1
    check "groups = DEFAULT:-X25519MLKEM768 + require_pq: refused, no PQ group left" \
        'grep -q "no post-quantum key exchange is available.*contains no post-quantum group" gdefrm.log'
    gstart gdefrm2 "groups = DEFAULT:-X25519MLKEM768"
    check "groups = DEFAULT:-X25519MLKEM768: the removal applies, reported as not post-quantum" \
        'grep -q "POST-QUANTUM KEY EXCHANGE IS NOT AVAILABLE" gdefrm2.log &&
         [ -z "$(sgroup $((PORT + 6)) -groups X25519MLKEM768)" ] && [ "$(sgroup $((PORT + 6)) -groups X25519)" = X25519 ]'
    stop "$SRV"
else
    skip "DEFAULT and -name entries under require_pq (need OpenSSL >= 3.5 and a PQ-capable openssl CLI)"
fi

conf $((PORT + 6)) "groups = X25519:P-256
require_pq = true" >gnopq.conf
timeout 10 "$BIN" --config gnopq.conf >gnopq.log 2>&1
check "require_pq with a classical-only list: refused, the cause named" \
    'grep -q "no post-quantum key exchange is available.*contains no post-quantum group" gnopq.log &&
     ! grep -q "use OpenSSL >= 3.5" gnopq.log'

# --- OCSP ------------------------------------------------------------------
echo "== OCSP"
ocsp_status() {
    sclient "$1" -status -CAfile ca.pem | grep -E "Cert Status|no responses? sent"
}
P=$((PORT + 8)) HP=$((PORT + 9))
{ conf "$P" "ocsp_response = $WORK/staple.ocsp"; health "$HP"; } >ocsp.conf
cp leaf-good.ocsp staple.ocsp
start ocsp; OS=$SRV
if wait_port "$P"; then
    check "response for the certificate stapled" 'ocsp_status "$P" | grep -q "Cert Status: good"'
    old=$(serial "$P")
    # Renewal: new certificate and key, the OCSP file still for the old one.
    cp renewed-chain.pem chain.pem && cp renewed.key server.key
    kill -HUP "$OS"
    wait_log ocsp.log "TLS configuration reloaded"
    new=$(serial "$P")
    check "renewed certificate applied on SIGHUP although the OCSP file is for the old one" \
        '[ -n "$new" ] && [ "$new" != "$old" ] && [ "$new" = "$(openssl x509 -in renewed.pem -noout -serial | cut -d= -f2)" ]'
    check "the stale response is not stapled and the reason is logged" \
        'ocsp_status "$P" | grep -Eq "no responses? sent" && grep -q "WARN.*not a response for this server certificate" ocsp.log'
    check "metrics: nothing stapled" '[ "$(metric "$HP" pqtls_ocsp_stapling)" = 0 ]'
else
    bad "server with ocsp_response did not start"; cat ocsp.log
fi
stop "$OS"
start ocsp
OS=$SRV
check "restart with an OCSP file for another certificate still starts" 'wait_port "$P"'
stop "$OS"
cp leaf-chain.pem chain.pem && cp leaf.key server.key

cp leaf-nonext.ocsp staple.ocsp
start ocsp; OS=$SRV
if wait_port "$P"; then
    check "response without nextUpdate: stapled, next update exported as +Inf" \
        'ocsp_status "$P" | grep -q "Cert Status: good" && [ "$(metric "$HP" pqtls_ocsp_stapling)" = 1 ] &&
         [ "$(metric "$HP" pqtls_ocsp_next_update_timestamp_seconds)" = "+Inf" ]'
else
    bad "server with an OCSP response without nextUpdate did not start"; cat ocsp.log
fi
stop "$OS"

# --- SIGHUP reload ---------------------------------------------------------
echo "== SIGHUP reload"
P=$((PORT + 10)) HP=$((PORT + 11))
{ conf "$P"; health "$HP"; } >reload.conf
start reload; RS=$SRV; LOG=reload.log
# hupw PID LOG N: SIGHUP, then wait until N reloads have finished (every
# reload ends with one of these lines); LOG_FROM = first line of this one
hupw() {
    LOG_FROM=$(($(wc -l <"$2") + 1))
    kill -HUP "$1"
    for _ in $(seq 1 50); do
        [ "$(grep -c "TLS configuration reloaded\|TLS reload FAILED" "$2")" -ge "$3" ] && return 0
        sleep 0.1
    done
}
hup() { hupw "$RS" reload.log "$1"; }
# since PATTERN: PATTERN logged by the last hupw
since() { tail -n "+$LOG_FROM" "$LOG" | grep -q "$1"; }
req='GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n'
if wait_port "$P"; then
    printf '%b' "$req" | timeout 8 openssl s_client -connect "127.0.0.1:$P" -groups X25519 \
        -sess_out sess.pem -ign_eof >first.out 2>&1
    hup 1
    out=$(printf '%b' "$req" | timeout 8 openssl s_client -connect "127.0.0.1:$P" -groups X25519 \
        -sess_in sess.pem -ign_eof 2>&1)
    check "TLS session resumed across a reload" 'grep -q "^Reused, TLSv1.3" <<<"$out" && grep -q "200 OK" <<<"$out"'

    # The [tls] change: require_pq, or (without PQ support) a P-256-only list.
    if [ "$SERVER_PQ" = 1 ]; then tighten="require_pq = true" applied="post-quantum required)" required=1
    else tighten="groups = P-256" applied="groups: P-256)" required=0; fi
    check "before: classical client served" '[ "$(sgroup "$P" -groups X25519)" = X25519 ]'
    sed -i "s/^\[tls\]/[tls]\n$tighten/" reload.conf
    hup 2
    check "'$tighten' added to the file + SIGHUP: X25519 client refused" \
        '[ -z "$(sgroup "$P" -groups X25519)" ] && [ "$(metric "$HP" pqtls_pq_required)" = $required ]'
    check "the reload says what it applied" 'grep -q "TLS configuration reloaded (.*$applied" reload.log'

    # An unusable file (here an invalid value) while the certificate is
    # renewed: the renewal is still applied, the file's [tls] changes are not.
    # Read the certificate with a group the tightened server accepts: OpenSSL
    # 3.0's default client groups are classical even with oqs-provider loaded.
    if [ "$SERVER_PQ" = 1 ]; then cgroups=X25519MLKEM768; else cgroups=P-256; fi
    old=$(serial "$P" -groups "$cgroups")
    cp renewed-chain.pem chain.pem && cp renewed.key server.key
    sed -i 's/^\[tls\]/[tls]\nmin_version = 1.1/' reload.conf
    hup 3
    check "invalid value: reported with file:line, running configuration kept" \
        'grep -q "Reload: cannot use" reload.log && grep -q "reload.conf:[0-9]*: invalid value .1.1. for \[tls\] min_version" reload.log &&
         [ -z "$(sgroup "$P" -groups X25519)" ] && [ "$(metric "$HP" pqtls_pq_required)" = $required ]'
    new=$(serial "$P" -groups "$cgroups")
    if [ "$SERVER_PQ" = 1 ] && [ "$HAVE_PQ" != 1 ]; then
        no_pq "renewed certificate read back from a require_pq server"
    else
        check "a renewed certificate is loaded on SIGHUP although the file cannot be used" \
            '[ -n "$new" ] && [ "$new" != "$old" ] && [ "$new" = "$(openssl x509 -in renewed.pem -noout -serial | cut -d= -f2)" ] &&
             since "\[tls\] changes in .*reload.conf not applied; re-reading the certificate"'
    fi
    cp leaf-chain.pem chain.pem && cp leaf.key server.key
    if [ "$HAVE_PQ" = 1 ] && [ "$SERVER_PQ" = 1 ]; then
        check "PQ client still served" '[ "$(sgroup "$P" -groups X25519MLKEM768)" = X25519MLKEM768 ]'
    else
        no_pq "PQ client still served after the reload"
    fi

    sed -i -e '/^min_version = 1.1/d' -e "/^$tighten\$/d" -e "s/^port = $P/port = $((P + 50))/" reload.conf
    hup 4
    check "'$tighten' removed again: classical client served" '[ "$(sgroup "$P" -groups X25519)" = X25519 ]'
    check "a changed [listen] port is reported as needing a restart" \
        'grep -q "settings in \[listen\] .* changed; they take effect after a restart" reload.log'

    # A file that parses but whose [tls] settings cannot be built (a key that
    # does not match the certificate): nothing of it applies, not even
    # require_pq / the groups the connections check themselves.
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out other.key 2>/dev/null
    sed -i -e "s/^port = $((P + 50))/port = $P/" -e "s/^\[tls\]/[tls]\n$tighten/" \
        -e "s|^key = .*|key = $WORK/other.key|" reload.conf
    hup 5
    out=$(printf '%b' "$req" | timeout 8 openssl s_client -connect "127.0.0.1:$P" -groups X25519 -ign_eof 2>&1)
    check "'$tighten' with an unusable key + SIGHUP: refused as a whole, classical client still served" \
        'since "the \[tls\] settings of .*reload.conf cannot be used" && since "TLS configuration reloaded" &&
         grep -q "200 OK" <<<"$out" && [ "$(metric "$HP" pqtls_pq_required)" = 0 ]'
    sed -i -e "/^$tighten\$/d" -e "s|^key = .*|key = $WORK/server.key|" reload.conf

    # [mgmt] and [server] daemonize are read at startup only: say so.
    echo "enabled = false" >>reload.conf
    hup 6
    check "a changed [mgmt] setting is reported as needing a restart" \
        'since "settings in \[mgmt\] .* changed; they take effect after a restart"'
    sed -i -e '/^enabled = false$/d' -e 's/^\[server\]/[server]\ndaemonize = true/' reload.conf
    hup 7
    check "a changed [server] daemonize is reported as needing a restart" \
        'since "settings in \[server\] .* changed; they take effect after a restart"'
else
    bad "server for the reload test did not start"; cat reload.log
fi
stop "$RS"

# --- client certificates: no resumption past a policy change ----------------
echo "== client certificates and session resumption"
# Client CAs A and B; alice has a certificate from A.
for c in A B; do
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj "/CN=client CA $c" \
        -keyout "client$c.key" -out "client$c.pem" -addext basicConstraints=critical,CA:TRUE \
        -addext keyUsage=critical,keyCertSign,digitalSignature 2>/dev/null
done
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=alice" \
    -keyout alice.key -out alice.csr 2>/dev/null
printf "extendedKeyUsage=clientAuth\n" >alice.ext
openssl x509 -req -in alice.csr -CA clientA.pem -CAkey clientA.key -CAcreateserial -days 2 \
    -out alice.pem -extfile alice.ext 2>/dev/null
cp clientA.pem clients.pem
P=$((PORT + 15))
conf "$P" "ca = $WORK/clients.pem
client_auth = false" >mtls.conf
start mtls; MS=$SRV; LOG=mtls.log
# mreq OUT ARGS...: one request; s_client output in OUT
mreq() {
    local out=$1; shift
    printf '%b' "$req" | timeout 8 openssl s_client -connect "127.0.0.1:$P" -servername localhost \
        -CAfile ca.pem -ign_eof "$@" >"$out" 2>&1
}
resumed() { grep -q "^Reused, TLSv1.3" "$1" && grep -q "200 OK" "$1"; }
if wait_port "$P"; then
    mreq anon.out -sess_out anon.sess
    sed -i 's/^client_auth = false/client_auth = true/' mtls.conf
    hupw "$MS" mtls.log 1
    mreq anon2.out -sess_in anon.sess
    check "client_auth turned on + SIGHUP: a session from before is not resumed" \
        'grep -q "200 OK" anon.out && ! grep -q "^Reused" anon2.out && ! grep -q "200 OK" anon2.out'

    mreq alice.out -cert alice.pem -key alice.key -sess_out alice.sess
    hupw "$MS" mtls.log 2
    mreq alice2.out -sess_in alice.sess
    check "client certificate session resumed across a reload that changes nothing" \
        'grep -q "200 OK" alice.out && resumed alice2.out'

    cp clientB.pem clients.pem          # CA A no longer trusted, same path
    hupw "$MS" mtls.log 3
    mreq alice3.out -sess_in alice.sess
    mreq alice4.out -cert alice.pem -key alice.key
    check "CA file contents replaced + SIGHUP: alice's session is not resumed, nor her new handshake" \
        '! grep -q "^Reused" alice3.out && ! grep -q "200 OK" alice3.out && ! grep -q "200 OK" alice4.out'
else
    bad "server with client_auth did not start"; cat mtls.log
fi
stop "$MS"

# --- backend TLS handshake deadline -----------------------------------------
echo "== backend TLS handshake deadline"
cat >trickle_backend.py <<'PY'
# trickle_backend.py PORT: accept, read the ClientHello, then announce a
# 16 KiB handshake record and send it one byte every 0.3 s.
import socket, sys, threading, time
def serve(c):
    try:
        c.recv(4096)
        c.sendall(bytes([0x16, 0x03, 0x03, 0x40, 0x00]))
        for _ in range(200):
            time.sleep(0.3); c.sendall(b"\x02")
    except OSError:
        pass
    c.close()
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", int(sys.argv[1]))); s.listen(8)
while True:
    threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
PY
python3 trickle_backend.py $((PORT + 16)) &
PIDS+=($!)
P=$((PORT + 17))
conf "$P" >btls.conf
sed -i -e "s|^backend = .*|backend = tls://127.0.0.1:$((PORT + 16))|" \
    -e 's/^timeout = 5000/timeout = 5000\nconnect_timeout = 1000\ntls_verify = false/' btls.conf
start btls; BS=$SRV
if wait_port "$P" && wait_port $((PORT + 16)); then
    t0=$(date +%s%N)
    code=$(curl -sk -o /dev/null -w "%{http_code}" --max-time 8 "https://127.0.0.1:$P/")
    ms=$((($(date +%s%N) - t0) / 1000000))
    check "trickling tls:// backend: 502 at connect_timeout 1 s (HTTP $code after ${ms} ms)" \
        '[ "$code" = 502 ] && [ "$ms" -lt 4000 ] && wait_log btls.log "TLS handshake not completed within 1000 ms"'
else
    bad "server with a tls:// backend did not start"; cat btls.log
fi
stop "$BS"

# --- command line -----------------------------------------------------------
echo "== command line"
out=$("$BIN" --version 2>&1); rc=$?
check "--version prints the version and exits 0" '[ $rc = 0 ] && grep -q "^pq-tls-server [0-9][0-9.]*$" <<<"$out" && grep -q "liboqs" <<<"$out"'

# A config file that fails to load names itself in the error: proof it was read.
printf "[tls]\nmin_version = 9\n" >cli-bad.conf
for form in "-fFILE" "--conf=FILE" "-vf FILE" "--conf FILE"; do
    # shellcheck disable=SC2086
    out=$(timeout 10 "$BIN" ${form/FILE/cli-bad.conf} 2>&1)
    check "config file given as '$form' is loaded" 'grep -q "cli-bad.conf:2: invalid value" <<<"$out"'
done

# -b / -T replace the file's lists. The listen port is taken (by the test
# backend), so the server prints its configuration (-v) and exits.
conf "$BACKEND_PORT" >cli.conf
sed -i -e "s/^backend = .*/backend = 127.0.0.1:1/" -e 's/^\[listen\]/[listen]\ntrusted_proxy = 10.0.0.1/' cli.conf
out=$(timeout 10 "$BIN" -f cli.conf -v -b "127.0.0.1:$BACKEND_PORT" -T 10.9.9.9 2>&1)
check "-b replaces the file's backends" \
    'grep -q "Upstreams:    1" <<<"$out" && grep -q "127.0.0.1:$BACKEND_PORT (weight" <<<"$out" && ! grep -q "127.0.0.1:1 (weight" <<<"$out"'
check "-T replaces the file's trusted proxies" 'grep -q "Trusted proxies: 10.9.9.9$" <<<"$out"'
long=$(printf 'X25519:%0600d' 0)
out=$(timeout 10 "$BIN" -f cli.conf -g "$long" 2>&1); rc=$?
check "overlong --groups is rejected instead of cut short" '[ $rc != 0 ] && grep -q "value for --groups is too long" <<<"$out"'

# --- daemon mode -----------------------------------------------------------
echo "== daemon mode"
P=$((PORT + 12)); P2=$((PORT + 13))
DAEMON_PORTS+=("$P" "$P2")
conf "$P" >daemon.conf
sed -i -e "s|^cert = .*|cert = chain.pem|" -e "s|^key = .*|key = server.key|" daemon.conf
# relative paths everywhere: config, cert, key, log, pid file
timeout 20 "$BIN" -d -f daemon.conf --log daemon.log --pid-file daemon.pid >daemon.out 2>&1; rc=$?
check "daemon with relative paths: parent exits 0 once listening" \
    '[ $rc = 0 ] && wait_port "$P" && [ "$(sgroup "$P" -groups X25519)" = X25519 ]'
dpid=$(cat daemon.pid 2>/dev/null)
check "pid file names the running daemon" '[ -n "$dpid" ] && [ "$dpid" = "$(port_pid "$P")" ]'
kill -HUP "$dpid" 2>/dev/null
check "kill -HUP \$(cat pidfile) reloads, relative paths still valid" \
    'wait_log daemon.log "TLS configuration reloaded" && ! grep -q "Reload: cannot use\|reload FAILED" daemon.log'

sed "s/^port = $P/port = $P2/" daemon.conf >daemon2.conf
timeout 20 "$BIN" -d -f daemon2.conf --log daemon2.log --pid-file daemon.pid >daemon2.out 2>&1; rc=$?
check "second daemon with the same pid file: exit 1, pid file untouched" \
    '[ $rc = 1 ] && grep -q "held by a running instance" daemon2.out && [ "$(cat daemon.pid)" = "$dpid" ] && [ -z "$(port_pid "$P2")" ]'

openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out wrong.key 2>/dev/null
sed "s|^key = .*|key = wrong.key|" daemon2.conf >daemon3.conf
timeout 20 "$BIN" -d -f daemon3.conf --pid-file daemon3.pid >daemon3.out 2>&1; rc=$?
check "daemon whose startup fails: exit 1, the error on stderr, no pid file" \
    '[ $rc = 1 ] && grep -q "private key\|Private key" daemon3.out && [ ! -e daemon3.pid ]'

kill "$dpid" 2>/dev/null
for _ in $(seq 1 50); do [ -e daemon.pid ] || break; sleep 0.1; done
check "pid file removed when the daemon stops" '[ ! -e daemon.pid ] && [ -z "$(port_pid "$P")" ]'

# In the foreground (systemd Type=simple) a pid file that cannot be written
# only warns, as before pid files were written outside daemon mode.
P=$((PORT + 20))
conf "$P" "" "[server]
pid_file = $WORK/no-such-dir/pq.pid" >pidfg.conf
start pidfg; PF=$SRV
check "foreground with an unwritable pid_file: starts, with a warning" \
    'wait_port "$P" && grep -q "Cannot open pid file .*no-such-dir/pq.pid" pidfg.log &&
     grep -q "Continuing without a pid file" pidfg.log'
stop "$PF"

# --- configuration file ----------------------------------------------------
echo "== configuration file"
# cfgfail NAME TEXT: the server must refuse TEXT (appended to a valid config)
cfgfail() { { conf $((PORT + 14)); printf '%b' "$2"; } >"$1.conf"; timeout 10 "$BIN" -f "$1.conf" >"$1.log" 2>&1; }
cfgfail upper '[TLS]\nrequire_pq = true\n'
check "[TLS] (wrong case) refused with file:line" '[ $? != 0 ] && grep -q "upper.conf:[0-9]*: unknown section \[TLS\]" upper.log'
cfgfail dash '[tls]\nrequire-pq = true\n'
check "mistyped key require-pq refused with file:line" '[ $? != 0 ] && grep -q "dash.conf:[0-9]*: unknown key .require-pq. in \[tls\]" dash.log'
cfgfail acl '[acl]\nmode = blocklist\nentry = 10.0.0.0/33\n'
check "malformed [acl] entry refused with file:line" '[ $? != 0 ] && grep -q "acl.conf:[0-9]*: invalid value .10.0.0.0/33. for \[acl\] entry" acl.log'
{ echo "require_pq = true"; conf $((PORT + 14)); } >nosec.conf
timeout 10 "$BIN" -f nosec.conf >nosec.log 2>&1
check "key before the first [section] refused with file:line" \
    '[ $? != 0 ] && grep -q "nosec.conf:1: key .require_pq. outside any \[section\]" nosec.log'

cat >unix_backend.py <<'PY'
import socketserver, sys
class H(socketserver.StreamRequestHandler):
    def handle(self):
        while self.rfile.readline() not in (b"\r\n", b"\n", b""):
            pass
        self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: close\r\n\r\nunix backend\n")
socketserver.UnixStreamServer(sys.argv[1], H).serve_forever()
PY
python3 unix_backend.py "$WORK/app.sock" &
PIDS+=($!)
P=$((PORT + 14))
conf "$P" "groups = X25519:P-256   # classical only, for this test" >inline.conf
sed -i "s|^backend = .*|backend = unix:$WORK/app.sock;weight=2|" inline.conf
start inline; IS=$SRV
if wait_port "$P"; then
    check "inline '# comment' is not part of the value" 'grep -q "TLS key exchange groups: X25519:P-256$" inline.log'
    out=$(curl -sk --max-time 5 "https://127.0.0.1:$P/u")
    check "unix:/path;weight=N backend works" 'grep -q "unix backend" <<<"$out"'
else
    bad "server with an inline comment and a weighted unix: backend did not start"; cat inline.log
fi
stop "$IS"

echo
echo "e2e-tls: $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ] || exit 1
