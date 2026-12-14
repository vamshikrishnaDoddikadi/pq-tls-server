#!/usr/bin/env bash
# ============================================================================
# ML-KEM Hybrid Benchmark Suite — Orchestrator
# ============================================================================
# Drives the test matrix: algorithms × workloads × network conditions
#
# Usage:
#   ./scripts/benchmark-suite.sh [--quick|--full|--micro-only]
#   ./scripts/benchmark-suite.sh --full --cpu-pin 2 --output-dir ./results
#
# Phases:
#   1  algorithm microbenchmarks (bench_runner)
#   2  TLS handshakes per key-exchange group: for each group a pq-tls-server
#      is started that offers only that group, and openssl s_time (plus
#      wrk2/wrk/h2load when installed) runs against it offering the same
#      group. The negotiated group is checked and written to config.json.
#   3  (--full, needs tc and passwordless sudo) phase 2 under netem delay /
#      loss on the loopback interface; the qdisc is removed on exit
#   4  analysis of the microbenchmarks (scripts/benchmark-analyze.py)
#
# Requirements:
#   - bench_runner (built with `make bench` if missing) and a built server
#     (default build/bin/pq-tls-server; set SERVER_BIN)
#   - openssl CLI, python3 (test backend); optional wrk2/wrk/h2load
#   - OpenSSL >= 3.5, or oqs-provider via OPENSSL_MODULES, for the PQ groups
#   - Python 3 + pandas + matplotlib (for analysis)
#
# Environment: BUILD_DIR (default <repo>/build/bin), SERVER_BIN,
# BENCH_PORT (default 18443), BENCH_BACKEND_PORT (default 18080).
# ============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_DIR="$(dirname "$SCRIPT_DIR")"
BUILD_DIR="${BUILD_DIR:-${PROJECT_DIR}/build/bin}"
BENCH_BIN="${BUILD_DIR}/bench_runner"
SERVER_BIN="${SERVER_BIN:-${BUILD_DIR}/pq-tls-server}"
SERVER_PORT="${BENCH_PORT:-18443}"
BACKEND_PORT="${BENCH_BACKEND_PORT:-18080}"
TLS_SECONDS=30

# Real TLS 1.3 key-exchange groups (classical baseline first)
GROUPS_TO_TEST=(X25519 X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024)

# Defaults
MODE="quick"
CPU_PIN=-1
ITERATIONS=1000
WARMUP=100
OUTPUT_DIR="${PROJECT_DIR}/benchmark-results"
TIMESTAMP=$(date +%Y%m%d_%H%M%S)

# ---- Parse arguments ----
while [[ $# -gt 0 ]]; do
    case "$1" in
        --quick)       MODE="quick"; ITERATIONS=100; WARMUP=10; shift ;;
        --full)        MODE="full"; ITERATIONS=5000; WARMUP=500; shift ;;
        --micro-only)  MODE="micro"; shift ;;
        --cpu-pin)     CPU_PIN="$2"; shift 2 ;;
        --iterations)  ITERATIONS="$2"; shift 2 ;;
        --output-dir)  OUTPUT_DIR="$2"; shift 2 ;;
        --tls-seconds) TLS_SECONDS="$2"; shift 2 ;;
        --groups)      IFS=: read -r -a GROUPS_TO_TEST <<<"$2"; shift 2 ;;
        --help|-h)
            echo "Usage: $0 [--quick|--full|--micro-only] [--cpu-pin N] [--iterations N] [--output-dir DIR]"
            echo "          [--tls-seconds N] [--groups G1:G2:...]"
            exit 0 ;;
        *) echo "Unknown option: $1"; exit 1 ;;
    esac
done

RESULTS_DIR="${OUTPUT_DIR}/${TIMESTAMP}"

# ---- Colors ----
RED='\033[0;31m'; GREEN='\033[0;32m'; CYAN='\033[0;36m'; NC='\033[0m'

log() { echo -e "${CYAN}[bench]${NC} $*"; }
ok()  { echo -e "${GREEN}[OK]${NC} $*"; }
err() { echo -e "${RED}[ERR]${NC} $*" >&2; }

# ---- Setup ----
log "ML-KEM Hybrid Benchmark Suite"
log "Mode: ${MODE}, Iterations: ${ITERATIONS}, CPU pin: ${CPU_PIN}"
log "Results: ${RESULTS_DIR}"

mkdir -p "${RESULTS_DIR}"

WORK="$(mktemp -d)"
SERVER_PID=""
BACKEND_PID=""
NETEM_ON=0
cleanup() {
    if [[ ${NETEM_ON} -eq 1 ]]; then sudo -n tc qdisc del dev lo root 2>/dev/null || true; fi
    if [[ -n "${SERVER_PID}" ]]; then kill "${SERVER_PID}" 2>/dev/null || true; fi
    if [[ -n "${BACKEND_PID}" ]]; then kill "${BACKEND_PID}" 2>/dev/null || true; fi
    wait 2>/dev/null || true
    rm -rf "${WORK}"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# ---- Check prerequisites ----
if [[ ! -x "${BENCH_BIN}" ]]; then
    log "Building bench_runner..."
    cd "${PROJECT_DIR}"
    make bench 2>&1 || {
        err "Failed to build bench_runner. Run 'make bench' first."
        exit 1
    }
fi
if [[ ! -x "${BENCH_BIN}" ]]; then
    err "bench_runner not found at ${BENCH_BIN} (set BUILD_DIR)"
    exit 1
fi

# ---- Phase 1: Microbenchmarks ----
log "Phase 1: Algorithm Microbenchmarks"
log "  Running all KEM + SIG + Hybrid benchmarks..."

BENCH_ARGS=(-n "${ITERATIONS}" -w "${WARMUP}" -v)
if [[ ${CPU_PIN} -ge 0 ]]; then
    BENCH_ARGS+=(-c "${CPU_PIN}")
fi

"${BENCH_BIN}" "${BENCH_ARGS[@]}" \
    -o "${RESULTS_DIR}/micro_results.csv" \
    -j "${RESULTS_DIR}/micro_results.json" \
    2>&1 | tee "${RESULTS_DIR}/micro_output.log"

ok "Microbenchmarks complete"

# ---- TLS benchmark helpers ----
wait_port() {
    for _ in $(seq 1 100); do
        (echo >"/dev/tcp/127.0.0.1/$1") 2>/dev/null && return 0
        sleep 0.1
    done
    return 1
}

PROVIDER_ARGS=()
if [[ -n "${OPENSSL_MODULES:-}" && -f "${OPENSSL_MODULES}/oqsprovider.so" ]]; then
    PROVIDER_ARGS=(-provider default -provider oqsprovider)
fi

# client_conf GROUP: an OpenSSL config that makes every client (s_time has
# no -groups option; wrk and h2load neither) offer only GROUP.
client_conf() {
    local f="${WORK}/client-$1.cnf"
    {
        echo "openssl_conf = init"
        echo "[init]"
        echo "ssl_conf = ssl_sect"
        if [[ ${#PROVIDER_ARGS[@]} -gt 0 ]]; then
            echo "providers = prov_sect"
            echo "[prov_sect]"
            echo "default = prov_on"
            echo "oqsprovider = prov_on"
            echo "[prov_on]"
            echo "activate = 1"
        fi
        echo "[ssl_sect]"
        echo "system_default = sys_sect"
        echo "[sys_sect]"
        echo "Groups = $1"
    } >"$f"
    echo "$f"
}

tls_setup() {
    if [[ ! -x "${SERVER_BIN}" ]]; then
        err "Server binary not found: ${SERVER_BIN} (build it, or set SERVER_BIN)"
        exit 1
    fi
    bash "${SCRIPT_DIR}/gen-certs.sh" "${WORK}/certs" >/dev/null
    mkdir -p "${WORK}/www" && echo ok >"${WORK}/www/health"
    python3 -m http.server --bind 127.0.0.1 --directory "${WORK}/www" "${BACKEND_PORT}" \
        >"${WORK}/backend.log" 2>&1 &
    BACKEND_PID=$!
    wait_port "${BACKEND_PORT}" || { err "backend did not start on ${BACKEND_PORT}"; exit 1; }
}

# run_tls_bench GROUP OUTDIR SECONDS: a server offering only GROUP, then
# the clients offering only GROUP.
run_tls_bench() {
    local group="$1" out="$2" secs="$3" negotiated conf
    mkdir -p "${out}"
    if (echo >"/dev/tcp/127.0.0.1/${SERVER_PORT}") 2>/dev/null; then
        err "port ${SERVER_PORT} is already in use (set BENCH_PORT)"
        exit 1
    fi
    printf '[listen]\naddress = 127.0.0.1\nport = %s\n[tls]\ncert = %s\nkey = %s\ngroups = %s\n[upstream]\nbackend = 127.0.0.1:%s\n[logging]\naccess_log = false\n' \
        "${SERVER_PORT}" "${WORK}/certs/server.crt" "${WORK}/certs/server.key" "${group}" \
        "${BACKEND_PORT}" >"${out}/server.conf"
    "${SERVER_BIN}" --config "${out}/server.conf" >"${out}/server.log" 2>&1 &
    SERVER_PID=$!
    if ! wait_port "${SERVER_PORT}"; then
        err "    server did not start with -g ${group} (see ${out}/server.log)"
        kill "${SERVER_PID}" 2>/dev/null || true
        wait "${SERVER_PID}" 2>/dev/null || true
        SERVER_PID=""
        return 0
    fi
    local hs
    hs=$(echo | timeout 10 openssl s_client -connect "127.0.0.1:${SERVER_PORT}" \
        -groups "${group}" "${PROVIDER_ARGS[@]}" 2>&1) || true
    negotiated=$(sed -n -e 's/^Negotiated TLS1.3 group: //p' \
        -e 's/^\(Server\|Peer\) Temp Key: \([^,]*\).*/\2/p' <<<"${hs}" | head -1)
    # OpenSSL < 3.5 does not print KEM groups; the server offers only
    # ${group}, so a completed TLS 1.3 handshake used it.
    if [[ -z "${negotiated}" ]] && grep -q '^New, TLSv1.3, Cipher is TLS_' <<<"${hs}"; then
        negotiated="${group}"
    fi
    printf '{\n    "group": "%s",\n    "negotiated": "%s",\n    "seconds": %s,\n    "server_port": %s,\n    "timestamp": "%s"\n}\n' \
        "${group}" "${negotiated:-none}" "${secs}" "${SERVER_PORT}" "$(date -Iseconds)" \
        >"${out}/config.json"

    if [[ -z "${negotiated}" ]]; then
        err "    ${group}: no handshake (the client or the server lacks this group); skipped"
    else
        log "    negotiated ${negotiated}; openssl s_time (${secs}s)..."
        conf=$(client_conf "${group}")
        OPENSSL_CONF="${conf}" timeout $((secs + 10)) openssl s_time \
            -connect "127.0.0.1:${SERVER_PORT}" -new -time "${secs}" \
            >"${out}/openssl_s_time.log" 2>&1 || true
        if command -v wrk2 &>/dev/null; then
            for RATE in 100 500 1000 5000; do
                log "    wrk2 @ ${RATE} req/s (${secs}s)..."
                OPENSSL_CONF="${conf}" wrk2 -t4 -c50 -d"${secs}s" -R"${RATE}" --latency \
                    "https://127.0.0.1:${SERVER_PORT}/health" >"${out}/wrk2_rate${RATE}.log" 2>&1 || true
            done
        elif command -v wrk &>/dev/null; then
            log "    wrk (no rate limiting, ${secs}s)..."
            OPENSSL_CONF="${conf}" wrk -t4 -c50 -d"${secs}s" \
                "https://127.0.0.1:${SERVER_PORT}/health" >"${out}/wrk_results.log" 2>&1 || true
        fi
        if command -v h2load &>/dev/null; then
            log "    h2load (10000 requests)..."
            OPENSSL_CONF="${conf}" h2load -n 10000 -c 10 -m 10 \
                "https://127.0.0.1:${SERVER_PORT}/health" >"${out}/h2load_results.log" 2>&1 || true
        fi
    fi
    kill "${SERVER_PID}" 2>/dev/null || true
    wait "${SERVER_PID}" 2>/dev/null || true
    SERVER_PID=""
}

if [[ "${MODE}" == "micro" ]]; then
    log "Micro-only mode, skipping the TLS and network phases"
else
    tls_setup

    # ---- Phase 2: TLS Handshake Benchmarks ----
    log "Phase 2: TLS Handshake Benchmarks (one server per group)"
    for GROUP in "${GROUPS_TO_TEST[@]}"; do
        log "  Group: ${GROUP}"
        run_tls_bench "${GROUP}" "${RESULTS_DIR}/tls_${GROUP}" "${TLS_SECONDS}"
    done
    ok "TLS handshake benchmarks complete"

    # ---- Phase 3: Network Condition Simulation (requires sudo/tc) ----
    if [[ "${MODE}" == "full" ]] && command -v tc &>/dev/null && sudo -n true 2>/dev/null; then
        log "Phase 3: Network Condition Simulation (netem on lo)"

        # Network conditions: name, delay(ms), loss(%), bandwidth
        declare -A NET_CONDITIONS=(
            ["regional"]="20ms 0% 1gbit"
            ["continental"]="80ms 0% 100mbit"
            ["lossy"]="150ms 1% 50mbit"
        )

        for COND_NAME in "${!NET_CONDITIONS[@]}"; do
            read -r DELAY LOSS BW <<< "${NET_CONDITIONS[$COND_NAME]}"
            log "  Condition: ${COND_NAME} (delay=${DELAY}, loss=${LOSS}, bw=${BW})"
            NETEM_ON=1
            sudo -n tc qdisc replace dev lo root netem delay "${DELAY}" loss "${LOSS}" rate "${BW}"
            for GROUP in "${GROUPS_TO_TEST[@]}"; do
                log "    ${GROUP} under ${COND_NAME}"
                run_tls_bench "${GROUP}" "${RESULTS_DIR}/net_${COND_NAME}/${GROUP}" 15
            done
            sudo -n tc qdisc del dev lo root 2>/dev/null || true
            NETEM_ON=0
        done

        ok "Network simulation benchmarks complete"
    else
        log "Skipping network simulation (needs --full, tc and passwordless sudo)"
    fi
fi

# ---- Phase 4: Analysis ----
log "Phase 4: Analysis"

ANALYSIS_SCRIPT="${PROJECT_DIR}/scripts/benchmark-analyze.py"
if [[ -f "${ANALYSIS_SCRIPT}" ]] && command -v python3 &>/dev/null; then
    python3 "${ANALYSIS_SCRIPT}" \
        --input "${RESULTS_DIR}" \
        --output "${RESULTS_DIR}/analysis" \
        2>&1 | tee "${RESULTS_DIR}/analysis.log" || true
    ok "Analysis complete"
else
    log "Skipping analysis (python3 or analysis script not found)"
fi

# ---- Summary ----
echo ""
echo "============================================================="
echo "  Benchmark Complete"
echo "  Results: ${RESULTS_DIR}/"
echo ""
echo "  Files:"
ls -la "${RESULTS_DIR}/" 2>/dev/null | tail -n +2 || true
echo "============================================================="
