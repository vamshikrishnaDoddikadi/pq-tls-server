#!/usr/bin/env bash
# =========================================================================
# End-to-end tests of the management dashboard (the embedded SPA).
#
# Usage: tests/e2e/frontend.sh [path/to/pq-tls-server]
#
# Without a browser: every file under src/mgmt/static is served from the
# binary byte-for-byte with the right type, nothing is loaded from other
# origins, the first-run and 2FA status the login screens rely on.
# With headless Chrome/Chromium (google-chrome-stable, chromium, or $CHROME):
# frontend_ui.py drives the SPA itself (setup wizard, dashboard with live
# data, every page, error reporting with stubbed API answers, escaping,
# ACL, logs, TLS groups, certificates, CSP, login with and without 2FA).
# Without one those checks are skipped (they fail with E2E_REQUIRE_BROWSER=1,
# as in CI).
#
# Ports: E2E_PORT (default 25580) .. E2E_PORT+4, E2E_BACKEND_PORT (25590).
# =========================================================================
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="${1:-$ROOT/build/bin/pq-tls-server}"
WORK="$(mktemp -d)"
PORT="${E2E_PORT:-25580}"
MGMT_A=$((PORT + 1))
PORT_B=$((PORT + 2))
MGMT_B=$((PORT + 3))
CDP_PORT=$((PORT + 4))
BACKEND_PORT="${E2E_BACKEND_PORT:-25590}"
TOTP_SECRET=JBSWY3DPEHPK3PXP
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

# write_conf FILE TLS_PORT MGMT_PORT [extra [mgmt] lines...]
write_conf() {
    local f="$1" tls="$2" mgmt="$3"; shift 3
    cat >"$f" <<EOF
[listen]
address = 127.0.0.1
port = $tls
[tls]
cert = $WORK/cert.pem
key = $WORK/key.pem
[upstream]
backend = 127.0.0.1:$BACKEND_PORT
[server]
workers = 2
max_connections = 64
[health]
port = $mgmt
[logging]
level = debug
[mgmt]
localhost_only = true
cert_store = $WORK/store
EOF
    for l in "$@"; do echo "$l" >>"$f"; done
}

# start_server CONF LOG -> PID in $STARTED
start_server() {
    "$BIN" --config "$1" </dev/null >"$2" 2>&1 &
    STARTED=$!
    PIDS+=($STARTED)
}

# --- fixtures --------------------------------------------------------------
echo "== setup (work dir $WORK)"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=localhost" -keyout "$WORK/key.pem" -out "$WORK/cert.pem" 2>/dev/null
mkdir -p "$WORK/store"
# a store file whose name is markup: the UI must show it as text
cp "$WORK/cert.pem" "$WORK/store/<img src=x onerror=alert(1)>.pem"

python3 "$ROOT/tests/e2e/echo_backend.py" "$BACKEND_PORT" >/dev/null 2>&1 &
PIDS+=($!)
wait_port "$BACKEND_PORT" || { echo "backend did not start"; exit 1; }

write_conf "$WORK/a.conf" "$PORT" "$MGMT_A"
start_server "$WORK/a.conf" "$WORK/a.log"
wait_port "$MGMT_A" || { echo "server did not start"; cat "$WORK/a.log"; exit 1; }
URL="http://127.0.0.1:$MGMT_A"
SETUP_TOKEN=""
for _ in $(seq 1 50); do
    SETUP_TOKEN=$(grep -i -A4 "setup token" "$WORK/a.log" | grep -oE '[0-9a-f]{32}' | head -1)
    [ -n "$SETUP_TOKEN" ] && break
    sleep 0.1
done

# --- embedded assets -------------------------------------------------------
echo "== embedded assets"
check "src/mgmt/static_assets.c is in sync with src/mgmt/static" \
    'bash "$ROOT/tools/embed_assets.sh" --check'

type_for() {
    case "$1" in
        *.html) echo "text/html" ;;
        *.css)  echo "text/css" ;;
        *.js)   echo "application/javascript" ;;
        *)      echo "" ;;
    esac
}
n=0; mism=""
while IFS= read -r -d '' f; do
    rel="${f#"$ROOT/src/mgmt/static/"}"
    n=$((n + 1))
    hdr=$(curl -s -o "$WORK/asset" -D - "$URL/$rel")
    want=$(type_for "$rel")
    if ! cmp -s "$WORK/asset" "$f" || ! grep -qi "^Content-Type: $want" <<<"$hdr"; then
        mism="$mism $rel"
    fi
done < <(find "$ROOT/src/mgmt/static" -type f ! -name '.*' -print0)
check "all $n static files served byte-for-byte with the right Content-Type${mism:+ (bad:$mism)}" \
    '[ -z "$mism" ] && [ "$n" -gt 0 ]'

hdr=$(curl -s -D - -o "$WORK/chart.js" "$URL/vendor/chart.min.js")
check "Chart.js is embedded and served as JavaScript" \
    'grep -qi "^Content-Type: application/javascript" <<<"$hdr" && head -c 64 "$WORK/chart.js" | grep -q "Chart.js v4"'

hdr=$(curl -s -D - -o "$WORK/index.html" "$URL/")
check "dashboard page served at /" \
    'grep -q "^HTTP/1.1 200" <<<"$hdr" && grep -q "js/app.js" "$WORK/index.html"'
csp=$(grep -i "^Content-Security-Policy:" <<<"$hdr")
check "CSP allows no other origin (no CDN, no web fonts)" \
    '[ -n "$csp" ] && ! grep -qiE "https?:" <<<"$csp"'
want="script-src 'self';"
check "CSP allows no inline script ($want)" '[[ "$csp" == *"$want"* ]]'
inline=$(grep -rnoE "[[:space:]\"']on[a-z]+[[:space:]]*=" "$ROOT/src/mgmt/static/index.html" \
         "$ROOT/src/mgmt/static/js" | head -3 | tr '\n' ' ')
check "no inline event handlers in the dashboard's markup${inline:+ ($inline)}" '[ -z "$inline" ]'
used=$(grep -rhoE 'var\(--[a-z0-9-]+' --exclude-dir=vendor "$ROOT/src/mgmt/static" | sed 's/^var(//' | sort -u)
defined=$(grep -rhoE '^[[:space:]]*--[a-z0-9-]+:' "$ROOT/src/mgmt/static/css" | tr -d ' :' | sort -u)
missing=$(comm -23 <(echo "$used") <(echo "$defined") | tr '\n' ' ')
check "every CSS variable the dashboard uses is defined${missing:+ (missing: $missing)}" '[ -z "$missing" ]'
check "index.html loads nothing from other origins" \
    '! grep -qiE "<(script|link)[^>]+(src|href)=\"(https?:)?//" "$WORK/index.html"'
code=$(curl -s -o /dev/null -w '%{http_code}' "$URL/vendor/no-such-file.js")
check "a missing asset is a 404, not the HTML page ($code)" '[ "$code" = 404 ]'
code=$(curl -s -o /dev/null -w '%{http_code}' "$URL/some/client/route")
check "other paths still get the SPA ($code)" '[ "$code" = 200 ]'

echo "== first run and login status"
st=$(curl -s "$URL/api/auth/status")
check "first run: setup needed, setup token in the log" \
    'grep -q "\"needs_setup\":true" <<<"$st" && [ -n "$SETUP_TOKEN" ]'
check "status says when a 2FA code is needed (off here)" 'grep -q "\"totp_required\":false" <<<"$st"'

# --- browser -----------------------------------------------------------------
CHROME="${CHROME:-$(command -v google-chrome-stable || command -v google-chrome || \
                    command -v chromium || command -v chromium-browser || true)}"
UI_PASSWORD="Corr3ct-Horse-Battery!"    # the account frontend_ui.py creates

# ui PHASE URL ARG: run one frontend_ui.py phase, turn its lines into results
ui() {
    timeout 300 python3 "$ROOT/tests/e2e/frontend_ui.py" "$1" "$CDP_PORT" "$2" "$3" \
        >"$WORK/ui.out" 2>&1 &
    local pid=$!
    PIDS+=($pid)
    wait "$pid"
    while IFS= read -r line; do
        case "$line" in
            "PASS  "*) ok "ui: ${line#PASS  }" ;;
            "FAIL  "*) bad "ui: ${line#FAIL  }" ;;
            *) echo "        $line" ;;
        esac
    done <"$WORK/ui.out"
    grep -qE '^(PASS|FAIL) ' "$WORK/ui.out" || bad "ui: $1 checks did not run"
}

HAVE_UI=0
if [ -n "$CHROME" ] && [ -n "$SETUP_TOKEN" ]; then
    sandbox=(); [ "$(id -u)" = 0 ] && sandbox=(--no-sandbox)
    TMPDIR="$WORK" "$CHROME" --headless=new --no-first-run --no-default-browser-check --disable-gpu \
        --disable-extensions --disable-background-networking --disable-component-update \
        --disable-sync --remote-debugging-address=127.0.0.1 --remote-debugging-port="$CDP_PORT" \
        --host-resolver-rules="MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE localhost" \
        --user-data-dir="${E2E_CHROME_PROFILE:-$WORK/chrome}" "${sandbox[@]}" about:blank \
        >"$WORK/chrome.log" 2>&1 &
    chrome_pid=$!
    PIDS+=($chrome_pid)
    # A cold start on a busy CI runner can take well over wait_port's 10 s;
    # stop waiting early if Chrome has already exited.
    for _ in $(seq 1 300); do
        (echo >"/dev/tcp/127.0.0.1/$CDP_PORT") 2>/dev/null && { HAVE_UI=1; break; }
        kill -0 "$chrome_pid" 2>/dev/null || break
        sleep 0.1
    done
    if [ "$HAVE_UI" != 1 ]; then
        echo "        $CHROME did not open its debugging port; its last output:"
        tail -n 20 "$WORK/chrome.log" | sed 's/^/        | /'
    fi
fi
if [ "$HAVE_UI" = 1 ]; then
    echo "== dashboard in headless Chrome (setup wizard, every page)"
    ui setup "$URL" "$SETUP_TOKEN"
elif [ "${E2E_REQUIRE_BROWSER:-0}" = 1 ]; then
    bad "browser checks: no headless Chrome/Chromium started (E2E_REQUIRE_BROWSER=1; set CHROME=...)"
else
    skip "browser checks (no headless Chrome/Chromium found; set CHROME=...)"
    out=$(curl -s -X POST "$URL/api/auth/setup" -H 'Content-Type: application/json' \
          -d "{\"username\":\"admin\",\"password\":\"$UI_PASSWORD\",\"setup_token\":\"$SETUP_TOKEN\"}")
    check "setup over the API" 'grep -q "\"token\"" <<<"$out"'
fi

# server B: the admin created on A, plus 2FA
write_conf "$WORK/b.conf" "$PORT_B" "$MGMT_B" \
    "$(grep '^admin_user' "$WORK/a.conf")" "$(grep '^admin_pass_hash' "$WORK/a.conf")" \
    "totp_secret = $TOTP_SECRET"
start_server "$WORK/b.conf" "$WORK/b.log"
wait_port "$MGMT_B" || { echo "server B did not start"; cat "$WORK/b.log"; }
if [ "$HAVE_UI" = 1 ]; then
    echo "== dashboard in headless Chrome (2FA login)"
    ui 2fa "http://127.0.0.1:$MGMT_B" "$TOTP_SECRET"
fi

echo "== 2FA status"
st=$(curl -s "http://127.0.0.1:$MGMT_B/api/auth/status")
check "status says a 2FA code is needed" 'grep -q "\"totp_required\":true" <<<"$st"'
out=$(curl -s -X POST "http://127.0.0.1:$MGMT_B/api/auth/login" -H 'Content-Type: application/json' \
      -d "{\"username\":\"admin\",\"password\":\"$UI_PASSWORD\"}")
check "2FA: the password alone does not log in" '! grep -q "\"token\"" <<<"$out"'

echo
echo "e2e-frontend: $PASS passed, $FAIL failed, $SKIP skipped"
if [ "$FAIL" -ne 0 ]; then
    echo "--- server A log ---"; tail -20 "$WORK/a.log"
    [ -f "$WORK/b.log" ] && { echo "--- server B log ---"; tail -20 "$WORK/b.log"; }
    exit 1
fi
