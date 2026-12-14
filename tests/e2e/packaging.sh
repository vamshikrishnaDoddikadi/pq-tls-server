#!/usr/bin/env bash
# =========================================================================
# Packaging and deployment checks: what README / INSTALL / the Dockerfile /
# docker-compose.yml / the Helm chart / install.sh / the systemd unit and
# the helper scripts promise.
#
# Usage: tests/e2e/packaging.sh [path/to/pq-tls-server]
#
# Sections (PKG_SECTIONS="a b ..." selects; a selected section whose tools
# are missing FAILS, while by default it is SKIPPED):
#   modes     scripts the docs run directly are executable in git; a
#             core.autocrlf=true checkout keeps LF scripts and current assets
#   gencerts  scripts/gen-certs.sh output, modes and --group
#   pq        the server negotiates X25519MLKEM768 with a PQ client
#             (E2E_REQUIRE_PQ=1: no PQ-capable openssl CLI = FAIL)
#   install-cmake  `cmake --install` of the build: RUNPATH, bundled liboqs
#   systemd   the unit passes systemd-analyze verify
#   scripts   the Makefile (make, make test, make bench), benchmark-suite.sh
#             (per-group TLS phase) and mesh-load-test.sh
#   helm      chart lint / template: defaults, README values, cert, ingress
#   docker    the runtime image: README docker run, PQ, HEALTHCHECK
#   compose   docker-compose.yml: backend reachable, dashboard port
#   helm-pod  the Helm-rendered config in the image under the chart's
#             securityContext (read-only root, uid 10001, no capabilities)
#   install   (only when selected; needs network) scripts/install.sh in
#             debian:trixie (OpenSSL 3.5) and ubuntu:24.04 (OpenSSL 3.0)
#
# Environment: E2E_PORT (first port, default 25740, uses +0..+9),
# E2E_BACKEND_PORT (default 25770), PKG_IMAGE (default pqfix-server:test),
# PKG_BUILD=1 (docker build PKG_IMAGE first), PKG_HELM_IMAGE (used when no
# helm binary is installed, default alpine/helm:3.16.3). Containers,
# volumes, networks and compose projects are named $PKG_PREFIX-* (default
# pqfix-pkg); host ports are published on 127.0.0.1 only.
# =========================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:-$ROOT/build/bin/pq-tls-server}"
[ -e "$BIN" ] && BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"   # the script cd's to $WORK
WORK="$(mktemp -d)"
P="${E2E_PORT:-25740}"
BPORT="${E2E_BACKEND_PORT:-25770}"
IMAGE="${PKG_IMAGE:-pqfix-server:test}"
HELM_IMAGE="${PKG_HELM_IMAGE:-alpine/helm:3.16.3}"
N="${PKG_PREFIX:-pqfix-pkg}"
NET=$N-net
PROJ=$N-compose
PASS=0
FAIL=0
SKIP=0
PIDS=()
CONTAINERS=()   # containers this run started (removed on exit)
VOLUMES=()      # docker volumes this run created (removed on exit)
NET_CREATED=0
COMPOSE_UP=0

cleanup() {
    for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null; done
    wait 2>/dev/null
    if have docker; then
        for c in "${CONTAINERS[@]}"; do docker rm -f -v "$c" >/dev/null 2>&1; done
        for v in "${VOLUMES[@]}"; do docker volume rm "$v" >/dev/null 2>&1; done
        if [ "$COMPOSE_UP" = 1 ]; then
            compose down -v -t 15 >/dev/null 2>&1
            docker image rm "$PROJ-pq-tls-server" >/dev/null 2>&1
        fi
        [ "$NET_CREATED" = 1 ] && docker network rm "$NET" >/dev/null 2>&1
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

ok()   { echo "  PASS  $1"; PASS=$((PASS + 1)); }
bad()  { echo "  FAIL  $1"; FAIL=$((FAIL + 1)); }
skip() { echo "  SKIP  $1"; SKIP=$((SKIP + 1)); }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
have() { command -v "$1" >/dev/null 2>&1; }

# want SECTION: run it? (default: everything except install)
want() {
    if [ -n "${PKG_SECTIONS:-}" ]; then
        [[ " $PKG_SECTIONS " == *" $1 "* ]]
    else
        [ "$1" != install ]
    fi
}
# missing WHAT: prerequisite missing -> FAIL if the section was selected
missing() {
    if [ -n "${PKG_SECTIONS:-}" ]; then bad "$1"; else skip "$1"; fi
}

wait_port() {
    for _ in $(seq 1 100); do
        (echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

PROVIDER_ARGS=()
if [ -n "${OPENSSL_MODULES:-}" ] && [ -f "$OPENSSL_MODULES/oqsprovider.so" ]; then
    PROVIDER_ARGS=(-provider default -provider oqsprovider)
fi
# TLS client: the openssl CLI, or (PKG_OPENSSL_IMAGE) the one in an image
# with OpenSSL >= 3.5, run on the host network.
OSSL=(openssl)
if [ -n "${PKG_OPENSSL_IMAGE:-}" ]; then
    OSSL=(docker run --rm -i --network host --memory=256m "$PKG_OPENSSL_IMAGE" openssl)
    PROVIDER_ARGS=()
fi

# group_of PORT GROUPS -> negotiated group, as the openssl CLI reports it
group_of() {
    echo | timeout 20 "${OSSL[@]}" s_client -connect "127.0.0.1:$1" -groups "$2" \
        "${PROVIDER_ARGS[@]}" -servername localhost 2>&1 |
        sed -n -e 's/^Negotiated TLS1.3 group: //p' -e 's/^\(Server\|Peer\) Temp Key: \([^,]*\).*/\2/p' |
        head -1
}
# pq_kem PORT: the X-PQ-KEM header the proxy sent for a PQ client
pq_kem() {
    printf 'GET /pq HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n' |
        timeout 20 "${OSSL[@]}" s_client -quiet -connect "127.0.0.1:$1" -groups X25519MLKEM768 \
        "${PROVIDER_ARGS[@]}" -servername localhost 2>/dev/null |
        sed -n 's/^X-PQ-KEM: *\([^[:space:]]*\).*/\1/Ip' | head -1
}
# client_pq: can the TLS client offer X25519MLKEM768 at all? (It fails
# before connecting if not.)
client_pq() {
    ! echo | timeout 20 "${OSSL[@]}" s_client -connect "127.0.0.1:$P" -groups X25519MLKEM768 \
        "${PROVIDER_ARGS[@]}" 2>&1 | grep -qiE 'SSL_CONF_cmd|groups.*(fail|error)|Error setting'
}
# no_pq_client WHAT: the TLS client cannot do PQ -> FAIL under E2E_REQUIRE_PQ=1
no_pq_client() {
    if [ "${E2E_REQUIRE_PQ:-0}" = 1 ]; then
        bad "$1: the TLS client cannot offer X25519MLKEM768 (OpenSSL >= 3.5, OPENSSL_MODULES or PKG_OPENSSL_IMAGE)"
    else
        skip "$1 (no PQ-capable openssl CLI)"
    fi
}
http_code() { curl -s -m 10 -o /dev/null -w '%{http_code}' "$@"; }
# dash_setup MGMT_PORT LOGTEXT: dashboard first-run setup with the token
# from the server log -> HTTP status; dash_login MGMT_PORT -> HTTP status
dash_setup() {
    local tok; tok=$(grep -i "setup token" <<<"$2" | grep -oE '[0-9a-f]{32,}' | tail -1)
    http_code -H 'Content-Type: application/json' "http://127.0.0.1:$1/api/auth/setup" --data-binary \
        "{\"setup_token\":\"$tok\",\"username\":\"admin\",\"password\":\"pkg-Passw0rd-1\"}"
}
dash_login() {
    http_code -H 'Content-Type: application/json' "http://127.0.0.1:$1/api/auth/login" \
        --data-binary '{"username":"admin","password":"pkg-Passw0rd-1"}'
}
# wait_health PORT: until GET /health on PORT answers 200
wait_health() {
    for _ in $(seq 1 100); do
        [ "$(http_code "http://127.0.0.1:$1/health")" = 200 ] && return 0
        sleep 0.2
    done
    return 1
}
# health_of CONTAINER: Docker health status once it is no longer "starting"
health_of() {
    local st=""
    for _ in $(seq 1 30); do
        st=$(docker inspect -f "{{.State.Health.Status}}" "$1" 2>/dev/null)
        [ "$st" = healthy ] && break
        sleep 1
    done
    echo "$st"
}
metric() { curl -s -m 5 "http://127.0.0.1:$1/metrics" | awk -v m="$2" '$1==m {print $2}'; }

echo "== packaging e2e (work dir $WORK)"
cd "$WORK" || exit 1

# --- modes ---------------------------------------------------------------
if want modes; then
    echo "== file modes"
    if git -C "$ROOT" rev-parse >/dev/null 2>&1; then
        nonexec=$(git -C "$ROOT" ls-files -s -- 'scripts/*.sh' 'tools/*.sh' 'tests/e2e/*.sh' |
                  awk '$1 != "100755" {print $4}' | tr '\n' ' ')
        check "scripts the docs run are executable in git (${nonexec:-all 100755})" '[ -z "$nonexec" ]'
        # A Windows checkout (core.autocrlf=true) of the committed tree
        git -c core.autocrlf=true clone -q "$ROOT" crlf >/dev/null 2>&1
        crs=$(cd crlf 2>/dev/null && git ls-files -z '*.sh' '*.py' scripts/deps.env Dockerfile |
              xargs -0 grep -l $'\r' | tr '\n' ' ')
        check "core.autocrlf=true checkout: scripts keep LF (${crs:-no CRLF})" '[ -d crlf ] && [ -z "$crs" ]'
        check "core.autocrlf=true checkout: static_assets.c matches src/mgmt/static (--check)" \
            'bash crlf/tools/embed_assets.sh --check >/dev/null 2>&1'
    else
        missing "file modes (not a git checkout)"
    fi
fi

# --- gencerts --------------------------------------------------------------
if want gencerts; then
    echo "== scripts/gen-certs.sh"
    mkdir -p gc && (cd gc && "$ROOT/scripts/gen-certs.sh" >gen.log 2>&1)
    check "runs as documented (scripts/gen-certs.sh) and writes ./certs" \
        '[ -s gc/certs/server.crt ] && [ -s gc/certs/server.key ] && [ -s gc/certs/ca.crt ]'
    check "server.key is 0600" '[ "$(stat -c %a gc/certs/server.key)" = 600 ]'
    check "server.crt chains to ca.crt for localhost and 127.0.0.1" \
        'openssl verify -CAfile gc/certs/ca.crt -purpose sslserver gc/certs/server.crt >/dev/null 2>&1 &&
         openssl x509 -in gc/certs/server.crt -noout -ext subjectAltName 2>/dev/null | grep -q "DNS:localhost" &&
         openssl x509 -in gc/certs/server.crt -noout -ext subjectAltName 2>/dev/null | grep -q "127.0.0.1"'
    "$ROOT/scripts/gen-certs.sh" --group "$(id -gn)" gc/grp >/dev/null 2>&1
    check "--group GROUP makes server.key 0640 for that group" \
        '[ "$(stat -c %a:%G gc/grp/server.key)" = "640:$(id -gn)" ]'
    E="$ROOT/examples/certs"
    check "demo certificate (examples/demo.conf) chains to the demo CA, valid for another year" \
        'openssl verify -CAfile "$E/ca-cert.pem" -purpose sslserver "$E/server-cert.pem" >/dev/null 2>&1 &&
         openssl x509 -in "$E/server-cert.pem" -noout -checkend $((365 * 86400)) >/dev/null &&
         openssl x509 -in "$E/ca-cert.pem" -noout -checkend $((365 * 86400)) >/dev/null &&
         [ "$(openssl pkey -in "$E/server-key.pem" -pubout 2>/dev/null)" = "$(openssl x509 -in "$E/server-cert.pem" -noout -pubkey)" ]'
fi
CERTS="$WORK/gc/certs"
[ -s "$CERTS/server.key" ] || bash "$ROOT/scripts/gen-certs.sh" "$CERTS" >/dev/null 2>&1

# --- pq ----------------------------------------------------------------------
SERVER_UP=0
SRV_PID=""
if want pq || want scripts; then
    if [ -x "$BIN" ]; then
        python3 "$ROOT/tests/e2e/echo_backend.py" "$BPORT" &
        PIDS+=($!)
        cat >srv.conf <<EOF
[listen]
address = 127.0.0.1
port = $P
[tls]
cert = $CERTS/server.crt
key = $CERTS/server.key
[upstream]
backend = 127.0.0.1:$BPORT
[health]
port = $((P + 7))
[mgmt]
bind = 127.0.0.1
localhost_only = true
EOF
        "$BIN" --config srv.conf >srv.log 2>&1 &
        SRV_PID=$!
        PIDS+=($SRV_PID)
        wait_port "$BPORT" && wait_port "$P" && wait_port $((P + 7)) && SERVER_UP=1
    fi
fi
if want pq; then
    echo "== post-quantum handshake (no skip with E2E_REQUIRE_PQ=1)"
    if [ ! -x "$BIN" ]; then
        if [ "${E2E_REQUIRE_PQ:-0}" = 1 ]; then bad "server binary $BIN"; else missing "server binary $BIN"; fi
    elif [ "$SERVER_UP" != 1 ]; then
        bad "server starts"; tail -5 srv.log
    elif ! client_pq; then
        no_pq_client "PQ handshake"
    else
        check "X25519MLKEM768 negotiated and passed to the backend (X-PQ-KEM)" \
            '[ "$(pq_kem "$P")" = X25519MLKEM768 ]'
        check "server log reports group=X25519MLKEM768 pq=yes" \
            'grep -q "group=X25519MLKEM768 pq=yes" srv.log'
    fi
fi

# --- install-cmake -------------------------------------------------------------
if want install-cmake; then
    echo "== cmake --install (runtime component)"
    BDIR="$(cd "$(dirname "$BIN")/.." 2>/dev/null && pwd)"
    if [ -f "$BDIR/cmake_install.cmake" ] && have cmake && have readelf; then
        DESTDIR="$WORK/dest" cmake --install "$BDIR" --prefix /opt/pqt --component runtime >inst.log 2>&1
        IB="$WORK/dest/opt/pqt/bin/pq-tls-server"
        check "installs bin/pq-tls-server" '[ -x "$IB" ]'
        check "installed binary has RUNPATH \$ORIGIN/../lib" \
            'readelf -d "$IB" | grep -E "R(UN)?PATH" | grep -q "\$ORIGIN/../lib"'
        oqs_dir=$(sed -n 's/^OQS_LIBRARY:FILEPATH=//p' "$BDIR/CMakeCache.txt" | xargs -r dirname)
        if [ -n "$oqs_dir" ] && ! [[ "$oqs_dir" =~ ^/usr/lib|^/lib ]]; then
            check "bundles liboqs (lib/liboqs.so.*) from $oqs_dir" \
                'ls "$WORK"/dest/opt/pqt/lib/liboqs.so.* >/dev/null 2>&1'
        fi
        check "installed binary finds liboqs without LD_LIBRARY_PATH" \
            '! env -u LD_LIBRARY_PATH ldd "$IB" | grep -q "not found"'
        check "installed binary runs (--help)" 'env -u LD_LIBRARY_PATH "$IB" --help >/dev/null 2>&1'
        # A liboqs in a directory with other content (e.g. /usr/local/lib):
        # only its library files are bundled.
        oqs_inc=$(sed -n 's/^OQS_INCLUDE_DIR:PATH=//p' "$BDIR/CMakeCache.txt")
        if [ -n "$oqs_dir" ] && [ -n "$oqs_inc" ]; then
            mkdir -p fakelib/lib/python3/site-packages/x fakelib/lib/cmake/liboqs
            cp -P "$oqs_dir"/liboqs.so* fakelib/lib/
            cmake -S "$ROOT" -B fakelib/b -DCMAKE_BUILD_WITH_INSTALL_RPATH=ON \
                -DOQS_LIBRARY="$WORK/fakelib/lib/liboqs.so" \
                -DOQS_INCLUDE_DIR="$oqs_inc" >fakelib/cmake.log 2>&1 &&
                mkdir -p fakelib/b/bin && cp "$BIN" fakelib/b/bin/ &&
                DESTDIR="$WORK/dest2" cmake --install fakelib/b --prefix /opt/pqt --component runtime \
                    >fakelib/inst.log 2>&1
            check "bundles only the liboqs files, not the directory tree around them" \
                'ls "$WORK"/dest2/opt/pqt/lib/liboqs.so.* >/dev/null 2>&1 &&
                 [ -z "$(find "$WORK/dest2/opt/pqt/lib" -mindepth 1 -type d)" ]'
        fi
    else
        missing "cmake --install (no CMake build dir next to $BIN)"
    fi
fi

# --- systemd -------------------------------------------------------------------
if want systemd; then
    echo "== systemd unit"
    U="$ROOT/etc/systemd/pq-tls-server.service"
    if have systemd-analyze && [ -x "$BIN" ]; then
        sed "s#/usr/local/bin/pq-tls-server#$BIN#" "$U" >pq-tls-server.service
        out=$(systemd-analyze verify "$WORK/pq-tls-server.service" 2>&1)
        check "systemd-analyze verify: no warnings ($(head -1 <<<"$out"))" '[ -z "$out" ]'
    else
        missing "systemd-analyze verify (systemd-analyze or server binary missing)"
    fi
    check "StartLimitIntervalSec/StartLimitBurst are in [Unit]" \
        'awk "/^\[/{s=\$0} /^StartLimit(IntervalSec|Burst)=/{print s}" "$U" | sort -u | grep -qx "\[Unit\]"'
    check "Documentation= is the project repository" \
        'grep -qx "Documentation=https://github.com/vamshikrishnaDoddikadi/pq-tls-server" "$U"'
    check "the config directory is writable (first-run setup saves the config)" \
        'grep -E "^ReadWritePaths=" "$U" | grep -q "/etc/pq-tls-server" && ! grep -q "^ReadOnlyPaths=/etc/pq-tls-server" "$U"'
fi

# --- scripts -------------------------------------------------------------------
if want scripts; then
    echo "== Makefile, scripts/benchmark-suite.sh, scripts/mesh-load-test.sh"
    oqs_inc=$(sed -n 's/^OQS_INCLUDE_DIR:PATH=//p' "$(dirname "$BIN")/../CMakeCache.txt" 2>/dev/null)
    oqs_lib=$(sed -n 's/^OQS_LIBRARY:FILEPATH=//p' "$(dirname "$BIN")/../CMakeCache.txt" 2>/dev/null)
    if [ "$SERVER_UP" = 1 ] && have make && [ -n "$oqs_inc" ]; then
        mkdir -p src && (cd "$ROOT" && tar --exclude=./build --exclude=./vendor --exclude=./.git -cf - .) | tar -xf - -C src
        (cd src && make -j4 all bench OQS_INC="$oqs_inc" OQS_LIB="$(dirname "$oqs_lib")" >make.log 2>&1)
        rc=$?
        check "Makefile: make (server + unit tests) and make bench link (rc=$rc)" \
            '[ "$rc" = 0 ] && [ -x src/build/bin/pq-tls-server ] && [ -x src/build/bin/pq-tls-tests ]'
        (cd src && timeout 600 make test test-registry OQS_INC="$oqs_inc" OQS_LIB="$(dirname "$oqs_lib")" \
            >make-test.log 2>&1)
        rc=$?
        check "Makefile: make test and make test-registry pass, the plugin loader tests run (rc=$rc)" \
            '[ "$rc" = 0 ] && grep -q "plugin_loader\.\.\..*PASS" src/make-test.log'
        (cd src && BENCH_PORT=$((P + 8)) BENCH_BACKEND_PORT=$((BPORT + 1)) SERVER_BIN="$BIN" \
            LD_LIBRARY_PATH="$(dirname "$oqs_lib"):${LD_LIBRARY_PATH:-}" timeout 300 \
            scripts/benchmark-suite.sh --quick --iterations 5 --tls-seconds 1 \
            --groups X25519:X25519MLKEM768 --output-dir "$WORK/bench" >bench.log 2>&1)
        rc=$?
        cfg=$(ls "$WORK"/bench/*/tls_X25519MLKEM768/config.json 2>/dev/null | head -1)
        check "benchmark-suite.sh finds build/bin/bench_runner by default and completes (rc=$rc)" \
            '[ "$rc" = 0 ] && ls "$WORK"/bench/*/micro_results.csv >/dev/null 2>&1'
        if client_pq; then
            check "per-group TLS phase really negotiates X25519MLKEM768" \
                '[ -n "$cfg" ] && grep -q "\"negotiated\": \"X25519MLKEM768\"" "$cfg"'
            check "openssl s_time measured connections for that group" \
                'grep -qE "[1-9][0-9]* connections" "$(dirname "$cfg")/openssl_s_time.log"'
        else
            no_pq_client "benchmark per-group PQ phase"
        fi
        timeout 120 bash "$ROOT/scripts/mesh-load-test.sh" -p "$P" -m $((P + 7)) --phase burst \
            --burst 5 >mesh.log 2>&1
        rc=$?
        check "mesh-load-test.sh --phase burst completes (rc=$rc)" \
            '[ "$rc" = 0 ] && ! grep -q "unbound variable" mesh.log'
        check "mesh-load-test.sh reports the negotiated protocol and cipher" \
            'grep "Negotiated" mesh.log | grep -q "TLSv1.3 | TLS_"'
    else
        missing "helper scripts (server, make or the liboqs build paths missing)"
    fi
fi

# --- helm ----------------------------------------------------------------------
H=()
CHART=""
VDIR=""
if have helm; then
    H=(helm); CHART="$ROOT/deploy/helm/pq-tls-server"; VDIR="$WORK"
elif have docker && docker image inspect "$HELM_IMAGE" >/dev/null 2>&1; then
    H=(docker run --rm --memory=1g -v "$ROOT/deploy/helm:/c:ro" -v "$WORK:/w:ro" "$HELM_IMAGE")
    CHART=/c/pq-tls-server; VDIR=/w
fi
render() { "${H[@]}" template t "$CHART" "$@" 2>&1; }

if want helm || want helm-pod; then
    # README "Production Configuration" values
    cat >prod.yaml <<'EOF'
replicaCount: 3
backends:
  - address: "backend-v1:8080"
    weight: 3
  - address: "backend-v2:8080"
    weight: 1
groups: "X25519MLKEM768:X25519"
rateLimit:
  perIp: 50
  burst: 100
acl:
  mode: allowlist
  entries:
    - "10.0.0.0/8"
    - "192.168.0.0/16"
autoscaling:
  enabled: true
  minReplicas: 3
  maxReplicas: 20
  targetCPUUtilizationPercentage: 70
serviceMonitor:
  enabled: true
  interval: 30s
ingress:
  enabled: true
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: pq-tls.example.com
      paths:
        - path: /
          pathType: Prefix
EOF
    printf 'ingress:\n  tls:\n    - secretName: pq-tls-dashboard\n      hosts: [pq-tls.example.com]\n' >prod-tls.yaml
fi
if want helm; then
    echo "== Helm chart"
    if [ ${#H[@]} -eq 0 ]; then
        missing "helm (no helm binary and no $HELM_IMAGE image)"
    else
        out=$(render)
        check "defaults: refused with a helpful message (no backend)" \
            'grep -q "No backend configured: set at least one" <<<"$out"'
        out=$(render --set "backends[0].address=my-backend:8080" --set existingTlsSecret=pq-tls-tls)
        check "README quick start (--set backends, existingTlsSecret) renders" 'grep -q "^kind: Deployment" <<<"$out"'
        appv=$(sed -n 's/^appVersion: *"\{0,1\}\([^"]*\)"\{0,1\}/\1/p' "$ROOT/deploy/helm/pq-tls-server/Chart.yaml")
        check "image defaults to vamshikrishna/pq-tls-server:<appVersion $appv> (what CI publishes)" \
            'grep -q "image: \"vamshikrishna/pq-tls-server:$appv\"" <<<"$out" &&
             grep -q "images: vamshikrishna/pq-tls-server" "$ROOT/.github/workflows/ci.yml"'
        check "existingTlsSecret: no chart Secret, the pod mounts it" \
            '! grep -q "^kind: Secret" <<<"$out" && grep -q "secretName: pq-tls-tls" <<<"$out"'
        check "pod seccompProfile RuntimeDefault (restricted PSS)" \
            'grep -A1 "seccompProfile:" <<<"$out" | grep -q "type: RuntimeDefault"'
        check "rendered config: [mgmt] bind = 0.0.0.0 and [health] port for the probes" \
            'grep -A1 "\[mgmt\]" <<<"$out" | grep -q "bind = 0.0.0.0" && grep -A1 "\[health\]" <<<"$out" | grep -q "port = 9090"'
        check "probes GET /health on the mgmt port" \
            '[ "$(grep -c "path: /health" <<<"$out")" = 2 ]'
        check "default groups put the PQ hybrids in their own preference tuple" \
            'grep -q "groups = X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256" <<<"$out"'
        sum1=$(grep "checksum/config:" <<<"$out")
        sum2=$(render --set "backends[0].address=other:8080" --set existingTlsSecret=x | grep "checksum/config:")
        check "checksum/config annotation changes with the config" '[ -n "$sum1" ] && [ "$sum1" != "$sum2" ]'

        out=$(render --set "backends[0].address=my-backend:8080")
        crt=$(awk '/^kind: Secret/{s=1} s && /^  tls.crt:/{print $2; exit}' <<<"$out" | base64 -d 2>/dev/null)
        check "no certificate given: a self-signed one for the Service name is generated" \
            'openssl x509 -noout -ext subjectAltName <<<"$crt" 2>/dev/null | grep -q "DNS:t-pq-tls-server-tls"'
        out=$(render --set "backends[0].address=my-backend:8080" --set tls.selfSigned=false)
        check "tls.selfSigned=false and no certificate: refused with a helpful message" \
            'grep -q "No TLS certificate: set existingTlsSecret" <<<"$out"'

        out=$(render -f "$VDIR/prod.yaml")
        check "ingress without tls (README production values): refused, the dashboard is plain HTTP" \
            'grep -q "configure ingress.tls" <<<"$out"'
        out=$(render -f "$VDIR/prod.yaml" -f "$VDIR/prod-tls.yaml")
        check "README production values + ingress.tls render (rate limit, ACL, ingress tls)" \
            'grep -q "per_ip = 50" <<<"$out" && grep -q "entry = 10.0.0.0/8" <<<"$out" &&
             awk "/^kind: Ingress/{i=1} i && /^  tls:/{f=1} END{exit !f}" <<<"$out"'
        # A values file makes numbers float64: 1000000 must not become 1e+06
        printf 'server:\n  maxConnections: 1000000\n  drainTimeoutMs: 1200000\nrateLimit:\n  perIp: 1000000\n  burst: 2000000\nbackends:\n  - address: "b:80"\n    weight: 1000000\n' >big.yaml
        out=$(render -f "$VDIR/big.yaml")
        check "numbers from a values file render as integers (max_connections = 1000000, no 1e+06)" \
            'grep -q "max_connections = 1000000" <<<"$out" && grep -q "drain_timeout = 1200000" <<<"$out" &&
             grep -q "per_ip = 1000000" <<<"$out" && grep -q "weight=1000000" <<<"$out" && ! grep -q "e+0" <<<"$out"'
        out=$(render --set "backends[0].address=b:80" --set serviceAccount.create=false)
        check "serviceAccount.create=false: no ServiceAccount rendered (the pod uses default)" \
            '! grep -q "^kind: ServiceAccount" <<<"$out" && grep -q "serviceAccountName: default" <<<"$out"'
        out=$(render --set "backends[0].address=b:80" --set service.type=LoadBalancer --set "mgmtAllow[0]=10.0.0.0/8")
        check "service.type=LoadBalancer publishes the TLS Service only; the mgmt Service stays ClusterIP" \
            '[ "$(grep -c "^  type: LoadBalancer" <<<"$out")" = 1 ] && [ "$(grep -c "^  type: ClusterIP" <<<"$out")" = 1 ]'
        check "mgmtAllow renders [mgmt] allow entries" 'grep -q "^    allow = 10.0.0.0/8$" <<<"$out"'
        out=$(render --set "backends[0].address=b:80")
        check "writable config: an init container copies it to an emptyDir, the server runs --config there" \
            'grep -q "^      initContainers:" <<<"$out" && grep -q "emptyDir: {}" <<<"$out" &&
             grep -qF "args: [\"--config\", \"/var/lib/pq-tls-server/pq-tls-server.conf\"]" <<<"$out"'
        out=$(render --set "backends[0].address=b:80" --set persistence.existingClaim=pq-state)
        check "persistence.existingClaim: that PersistentVolumeClaim instead of the emptyDir" \
            'grep -q "claimName: pq-state" <<<"$out" && ! grep -q "emptyDir" <<<"$out"'
        out=$("${H[@]}" lint "$CHART" --set "backends[0].address=my-backend:8080" 2>&1)
        check "helm lint (with a backend): 0 failed" 'grep -q "0 chart(s) failed" <<<"$out"'
    fi
fi

# --- docker --------------------------------------------------------------------
DOCKER_OK=0
if want docker || want compose || want helm-pod; then
    if have docker && docker info >/dev/null 2>&1; then
        if [ "${PKG_BUILD:-0}" = 1 ]; then
            echo "== docker build -t $IMAGE"
            (cd "$ROOT" && docker build --memory=3g -q -t "$IMAGE" . >"$WORK/docker-build.log" 2>&1) ||
                bad "docker build (see the log above)"
        fi
        if docker image inspect "$IMAGE" >/dev/null 2>&1; then
            DOCKER_OK=1
            docker network create "$NET" >/dev/null 2>&1 && NET_CREATED=1
            CONTAINERS+=($N-nginx)
            docker run -d --name $N-nginx --network "$NET" --memory=256m nginx:alpine >/dev/null
        fi
    fi
fi
docker_missing() { missing "$1 (docker or image $IMAGE not available; PKG_BUILD=1 builds it)"; }

if want docker; then
    echo "== Docker image"
    if [ "$DOCKER_OK" != 1 ]; then
        docker_missing "docker image checks"
    else
        check "image runs as UID 10001" '[ "$(docker image inspect -f "{{.Config.User}}" "$IMAGE")" = 10001:10001 ]'
        check "no private keys in the image" \
            '[ -z "$(docker run --rm --memory=256m --entrypoint /bin/sh "$IMAGE" -c "find /app /etc/pq-tls-server -name \"*.key\" -o -name \"*key*.pem\"")" ]'
        check "--add-host=host.docker.internal:host-gateway resolves (Linux docker run)" \
            'docker run --rm --memory=256m --add-host=host.docker.internal:host-gateway --entrypoint getent "$IMAGE" hosts host.docker.internal >/dev/null'

        CONTAINERS+=($N-nobackend)
        docker run -d --name $N-nobackend --memory=512m --user "$(id -u):$(id -g)" \
            -v "$CERTS:/etc/pq-tls-server/certs:ro" "$IMAGE" >/dev/null
        timeout 30 docker wait $N-nobackend >/dev/null 2>&1
        check "without --backend: exits with a clear message (no phantom default backend)" \
            'docker logs $N-nobackend 2>&1 | grep -q "at least one upstream backend is required"'

        # README docker run, with the certs gen-certs.sh wrote
        CONTAINERS+=($N-run)
        docker run -d --name $N-run --network "$NET" --memory=1g --user "$(id -u):$(id -g)" \
            --health-interval=2s --health-start-period=1s \
            -p "127.0.0.1:$((P + 1)):8443" -p "127.0.0.1:$((P + 2)):9090" \
            -v "$CERTS:/etc/pq-tls-server/certs:ro" "$IMAGE" --backend $N-nginx:80 >/dev/null
        wait_port $((P + 1)); wait_port $((P + 2)); sleep 1
        check "README docker run with gen-certs.sh output and --user starts" \
            '[ "$(docker inspect -f "{{.State.Running}}" $N-run)" = true ]'
        if client_pq; then
            check "X25519MLKEM768 negotiated through the published port" \
                '[ "$(group_of $((P + 1)) X25519MLKEM768)" = X25519MLKEM768 ]'
            check "SecP256r1MLKEM768 negotiated" '[ "$(group_of $((P + 1)) SecP256r1MLKEM768)" = SecP256r1MLKEM768 ]'
        else
            no_pq_client "PQ handshake through the container"
        fi
        check "classical X25519 fallback" '[ "$(group_of $((P + 1)) X25519)" = X25519 ]'
        check "request proxied to the backend container (200)" \
            '[ "$(http_code --cacert "$CERTS/ca.crt" https://localhost:$((P + 1))/)" = 200 ]'
        check "dashboard port answers /health" \
            '[ "$(curl -s -m 5 http://127.0.0.1:$((P + 2))/health)" = "{\"status\":\"ok\"}" ]'
        check "only the --backend upstream is used (no 127.0.0.1:8080 from the image config)" \
            '! docker logs $N-run 2>&1 | grep -q "127.0.0.1:8080"'
        check "the image config is copied to the state volume on the first start" \
            'docker logs $N-run 2>&1 | grep -q "copied /etc/pq-tls-server/pq-tls-server.conf to /var/lib/pq-tls-server/pq-tls-server.conf"'
        code=$(dash_setup $((P + 2)) "$(docker logs $N-run 2>&1)")
        check "dashboard first-run setup creates the admin account (HTTP $code)" '[ "$code" = 200 ]'
        st=$(health_of $N-run)
        check "HEALTHCHECK reports healthy ($st)" '[ "$st" = healthy ]'
        f1=$(metric $((P + 2)) pqtls_handshake_failures_total)
        sleep 7   # >= 3 more health checks
        f2=$(metric $((P + 2)) pqtls_handshake_failures_total)
        check "health checks are not counted as failed TLS handshakes ($f1 -> $f2)" \
            '[ -n "$f1" ] && [ "$f1" = "$f2" ] && ! docker logs $N-run 2>&1 | grep -qi "handshake failed"'
        docker restart -t 15 $N-run >/dev/null 2>&1
        wait_health $((P + 2))
        code=$(dash_login $((P + 2)))
        check "the admin account survives a container restart (login HTTP $code)" '[ "$code" = 200 ]'

        # HEALTHCHECK with mounted configurations: the shipped sample (no
        # [health] port) and one whose dashboard port is not 9090
        printf '[listen]\nport = 8443\n[tls]\ncert = %s\nkey = %s\n[upstream]\nbackend = %s\n[health]\nport = 9191 # dashboard\n' \
            /etc/pq-tls-server/certs/server.crt /etc/pq-tls-server/certs/server.key "$N-nginx:80" >hc-9191.conf
        cp "$ROOT/etc/pq-tls-server.conf" hc-sample.conf
        for c in sample 9191; do
            CONTAINERS+=("$N-hc-$c")
            docker run -d --name "$N-hc-$c" --network "$NET" --memory=512m --user "$(id -u):$(id -g)" \
                --health-interval=2s --health-start-period=1s \
                -v "$WORK/hc-$c.conf:/etc/pq-tls-server/pq-tls-server.conf:ro" \
                -v "$CERTS:/etc/pq-tls-server/certs:ro" "$IMAGE" >/dev/null
        done
        st=$(health_of $N-hc-sample)
        check "HEALTHCHECK with the mounted sample config (no [health] port): $st" '[ "$st" = healthy ]'
        st=$(health_of $N-hc-9191)
        check "HEALTHCHECK with a mounted config's [health] port = 9191: $st, over HTTP" \
            '[ "$st" = healthy ] && ! docker logs $N-hc-9191 2>&1 | grep -qi "handshake failed"'
        docker rm -f -v "$N-hc-sample" "$N-hc-9191" >/dev/null 2>&1
        docker stop -t 15 $N-run >/dev/null
        check "SIGTERM: graceful exit (code 0)" '[ "$(docker inspect -f "{{.State.ExitCode}}" $N-run)" = 0 ]'
        docker rm -f -v $N-run >/dev/null 2>&1
    fi
fi

# --- compose -------------------------------------------------------------------
compose() {
    PQ_UID="$(id -u)" PQ_GID="$(id -g)" PQ_TLS_BIND=127.0.0.1 PQ_TLS_PORT=$((P + 3)) \
        PQ_MGMT_PORT=$((P + 4)) docker compose -p "$PROJ" -f "$ROOT/docker-compose.yml" \
        --project-directory "$WORK/compose" "$@"
}
if want compose; then
    echo "== docker-compose.yml"
    if [ "$DOCKER_OK" != 1 ] || ! docker compose version >/dev/null 2>&1; then
        docker_missing "docker compose"
    else
        mkdir -p compose && cp -r "$CERTS" compose/certs
        check "compose file is valid" 'compose config -q'
        # Use the image under test instead of building again.
        docker tag "$IMAGE" "$PROJ-pq-tls-server"
        COMPOSE_UP=1
        compose up -d --no-build >compose.log 2>&1
        wait_port $((P + 3)); wait_port $((P + 4)); sleep 2
        check "compose: the proxy reaches the backend service (200)" \
            '[ "$(http_code --cacert compose/certs/ca.crt https://localhost:$((P + 3))/)" = 200 ]'
        check "compose: the published dashboard port answers /health" \
            '[ "$(curl -s -m 5 http://127.0.0.1:$((P + 4))/health)" = "{\"status\":\"ok\"}" ]'
        check "compose: dashboard published on 127.0.0.1 only" \
            '[ "$(compose port pq-tls-server 9090)" = "127.0.0.1:$((P + 4))" ]'
        check "compose: the plaintext backend has no published port" \
            '! compose port backend 80 2>/dev/null | grep -q ":[1-9]"'
        check "compose: the server container is not restarting" \
            '[ "$(docker inspect -f "{{.RestartCount}}" "$(compose ps -q pq-tls-server)")" = 0 ]'
        code=$(dash_setup $((P + 4)) "$(compose logs pq-tls-server 2>&1)")
        check "compose: dashboard first-run setup creates the admin account (HTTP $code)" '[ "$code" = 200 ]'
        compose down -t 15 >/dev/null 2>&1
        compose up -d --no-build >>compose.log 2>&1
        wait_health $((P + 4))
        code=$(dash_login $((P + 4)))
        check "compose: the admin account survives down + up, in the state volume (login HTTP $code)" \
            '[ "$code" = 200 ]'
        compose down -v -t 15 >/dev/null 2>&1
        docker image rm "$PROJ-pq-tls-server" >/dev/null 2>&1
        COMPOSE_UP=0
    fi
fi

# --- helm-pod ------------------------------------------------------------------
if want helm-pod; then
    echo "== Helm-rendered pod (read-only root, uid 10001, no capabilities)"
    if [ "$DOCKER_OK" != 1 ] || [ ${#H[@]} -eq 0 ]; then
        docker_missing "Helm pod emulation"
    else
        out=$(render --set "backends[0].address=$N-nginx:80")
        awk '/pq-tls-server.conf: \|/{f=1; next} f && /^[^ ]/{f=0} f && /^---/{f=0} f {sub(/^    /, ""); print}' \
            <<<"$out" >pod.conf
        mkdir -p podcerts
        awk '/^kind: Secret/{s=1} s && /^  tls.crt:/{print $2; exit}' <<<"$out" | base64 -d >podcerts/tls.crt
        awk '/^kind: Secret/{s=1} s && /^  tls.key:/{print $2; exit}' <<<"$out" | base64 -d >podcerts/tls.key
        chmod 644 podcerts/tls.key   # a Secret volume's default mode
        # The init container's command and the server's args, as rendered
        jsonargs() { python3 -c 'import json,sys; sys.stdout.write("".join(a + "\0" for a in json.load(sys.stdin)))'; }
        mapfile -d '' initcmd < <(sed -n 's/^ *command: //p' <<<"$out" | head -1 | jsonargs)
        mapfile -d '' srvargs < <(sed -n 's/^ *args: //p' <<<"$out" | head -1 | jsonargs)
        VOLUMES+=("$N-podstate")   # the emptyDir
        docker volume create "$N-podstate" >/dev/null
        sec=(--memory=512m --read-only --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges
             -v "$N-podstate:/var/lib/pq-tls-server")
        docker run --rm "${sec[@]}" -v "$WORK/pod.conf:/etc/pq-tls-server/pq-tls-server.conf:ro" \
            --entrypoint "${initcmd[0]:-false}" "$IMAGE" "${initcmd[@]:1}" >podinit.log 2>&1
        rc=$?
        check "init container copies the chart's config to the writable volume (rc=$rc)" \
            '[ "$rc" = 0 ] && [ "${srvargs[*]}" = "--config /var/lib/pq-tls-server/pq-tls-server.conf" ]'
        CONTAINERS+=($N-pod)
        docker run -d --name $N-pod "${sec[@]}" --network "$NET" \
            -p "127.0.0.1:$((P + 5)):8443" -p "127.0.0.1:$((P + 6)):9090" \
            -v "$WORK/podcerts:/etc/pq-tls-server/certs:ro" "$IMAGE" "${srvargs[@]}" >/dev/null
        wait_port $((P + 5)); wait_health $((P + 6))
        check "readiness/liveness probe: GET /health = 200" \
            '[ "$(http_code http://127.0.0.1:$((P + 6))/health)" = 200 ]'
        code=$(dash_setup $((P + 6)) "$(docker logs $N-pod 2>&1)")
        check "pod: dashboard first-run setup works under the read-only root (HTTP $code)" '[ "$code" = 200 ]'
        docker restart -t 15 $N-pod >/dev/null 2>&1
        wait_health $((P + 6))
        code=$(dash_login $((P + 6)))
        check "pod: the admin account survives a container restart (login HTTP $code)" '[ "$code" = 200 ]'
        if client_pq; then
            check "pod: X25519MLKEM768 negotiated" '[ "$(group_of $((P + 5)) X25519MLKEM768)" = X25519MLKEM768 ]'
        else
            no_pq_client "pod: PQ handshake"
        fi
        check "pod: request proxied with the chart's self-signed certificate (200)" \
            '[ "$(http_code --cacert podcerts/tls.crt https://localhost:$((P + 5))/)" = 200 ]'
        docker rm -f -v $N-pod >/dev/null 2>&1
    fi
fi

# --- install -------------------------------------------------------------------
# scripts/install.sh as README/INSTALL describe it: a user builds in their
# checkout under /home, then `sudo scripts/install.sh`. Then the installed
# service is started the way the unit's ExecStart does, as user pq-tls with
# /home inaccessible (ProtectHome=yes), and must offer X25519MLKEM768.
install_test() {  # install_test NAME IMAGE
    local name="$1" img="$2" log="$WORK/install-$1.log"
    CONTAINERS+=("$N-install-$name")
    docker run --rm --name "$N-install-$name" --memory=3g \
        -v "$ROOT:/src:ro" -v "$WORK/install.sh:/t/install.sh:ro" "$img" bash /t/install.sh >"$log" 2>&1
    sed -n 's/^RESULT //p' "$log" >"$WORK/install-$name.res"
    while read -r key val; do
        check "install ($name): $key" '[ "$val" = ok ]'
    done <"$WORK/install-$name.res"
    [ -s "$WORK/install-$name.res" ] || { bad "install ($name) ran (see $log)"; tail -20 "$log"; }
}
if want install; then
    echo "== scripts/install.sh in containers"
    if ! have docker; then
        missing "install.sh containers (docker)"
    else
        cat >install.sh <<'EOF'
set -u
export DEBIAN_FRONTEND=noninteractive
r() { if [ "$2" = 0 ]; then echo "RESULT $1 ok"; else echo "RESULT $1 fail($2)"; fi; }
apt-get update -qq && apt-get install -y -qq --no-install-recommends build-essential cmake \
    ninja-build git ca-certificates curl xxd libssl-dev pkg-config python3 openssl sudo procps >/dev/null
echo "openssl: $(openssl version)"
useradd -m dev
mkdir /home/dev/pq-tls-server && cp -a /src/. /home/dev/pq-tls-server/
rm -rf /home/dev/pq-tls-server/build /home/dev/pq-tls-server/build-* /home/dev/pq-tls-server/vendor
chown -R dev:dev /home/dev/pq-tls-server && chmod 0700 /home/dev
cd /home/dev/pq-tls-server
SUDO_USER=dev ./scripts/install.sh >/tmp/i1.log 2>&1; rc=$?; r "sudo-scripts-install.sh-exits-0" $rc
[ $rc = 0 ] || tail -30 /tmp/i1.log
r "no-root-owned-files-left-in-the-checkout" "$(find /home/dev/pq-tls-server -user root | wc -l)"
U=/etc/systemd/system/pq-tls-server.service
grep -q '^ExecStart=/usr/local/bin/pq-tls-server ' $U; r "unit-ExecStart-uses-the-prefix" $?
env -u LD_LIBRARY_PATH su -s /bin/sh pq-tls -c '/usr/local/bin/pq-tls-server --help' >/dev/null 2>&1
r "installed-binary-runs-as-pq-tls-with-home-0700" $?
# start it like systemd would: user pq-tls, WorkingDirectory, the unit's Environment=
envline=$(sed -n 's/^Environment=//p' $U)
./scripts/gen-certs.sh --group pq-tls /etc/pq-tls-server/certs >/dev/null 2>&1
sed -i 's/^port = 8443/port = 25750/; s/^address = 0.0.0.0/address = 127.0.0.1/' /etc/pq-tls-server/pq-tls-server.conf
python3 -m http.server --bind 127.0.0.1 8080 >/dev/null 2>&1 & BK=$!
cd /etc/pq-tls-server && su -s /bin/sh pq-tls -c "env $envline /usr/local/bin/pq-tls-server --config /etc/pq-tls-server/pq-tls-server.conf" >/tmp/srv.log 2>&1 &
SV=$!
cd /home/dev/pq-tls-server
for i in $(seq 1 50); do (echo >/dev/tcp/127.0.0.1/25750) 2>/dev/null && break; sleep 0.2; done
PA=""
if [ -n "$envline" ]; then export ${envline}; PA="-provider default -provider oqsprovider"; fi
g=$(echo | timeout 8 openssl s_client -connect 127.0.0.1:25750 -groups X25519MLKEM768 $PA 2>&1 |
    sed -n -e 's/^Negotiated TLS1.3 group: //p' -e 's/^\(Server\|Peer\) Temp Key: \([^,]*\).*/\2/p' | head -1)
echo "negotiated: $g"; head -5 /tmp/srv.log
grep -q "group=X25519MLKEM768 pq=yes" /tmp/srv.log; r "installed-service-negotiates-X25519MLKEM768-(server-log)" $?
kill $SV $BK 2>/dev/null; sleep 1
SUDO_USER=dev ./scripts/install.sh --prefix /opt/pqtls >/tmp/i2.log 2>&1; r "install.sh---prefix-/opt/pqtls" $?
grep -q '^ExecStart=/opt/pqtls/bin/pq-tls-server ' $U; r "unit-ExecStart-follows---prefix" $?
env -u LD_LIBRARY_PATH /opt/pqtls/bin/pq-tls-server --help >/dev/null 2>&1; r "prefix-binary-finds-its-liboqs" $?
EOF
        install_test debian debian:trixie
        install_test ubuntu ubuntu:24.04
    fi
fi

if [ -n "$SRV_PID" ]; then
    kill "$SRV_PID" 2>/dev/null; wait "$SRV_PID" 2>/dev/null
    check "server log: no sanitizer report" '! grep -qiE "Sanitizer|runtime error" srv.log'
fi

echo
echo "e2e-packaging: $PASS passed, $FAIL failed, $SKIP skipped"
[ "$FAIL" -eq 0 ]
