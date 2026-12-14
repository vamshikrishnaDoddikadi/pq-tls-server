#!/bin/bash
# Docker HEALTHCHECK: GET /health on the dashboard port of the configuration
# the server (PID 1) runs with: [health] port, or -H / --health-port on its
# command line. Without one, the TLS port must accept a connection (logged by
# the server as a failed handshake: set [health] port to avoid that).
cd /proc/1/cwd 2>/dev/null || true
# without --config: the entrypoint's copy (PID 1 is an init, docker run --init)
conf=${PQ_STATE_DIR:-/var/lib/pq-tls-server}/pq-tls-server.conf hport="" lport=""
[ -e "$conf" ] || conf=/etc/pq-tls-server/pq-tls-server.conf
mapfile -d '' args </proc/1/cmdline
for ((i = 1; i < ${#args[@]}; i++)); do
    a=${args[i]} v=${args[i + 1]:-}
    case $a in
        -f|--config) conf=$v ;;          --config=*) conf=${a#*=} ;;
        -H|--health-port) hport=$v ;;    --health-port=*) hport=${a#*=} ;;
        -p|--port) lport=$v ;;           --port=*) lport=${a#*=} ;;
    esac
done
# ini SECTION KEY: the value of KEY in [SECTION] of $conf (the last one)
ini() {
    awk -v s="$1" -v k="$2" '
        { sub(/[ \t]+[#;].*/, "") }
        /^[ \t]*\[/ { sec = $0; gsub(/[][ \t]/, "", sec); next }
        sec == s && index($0, "=") {
            key = substr($0, 1, index($0, "=") - 1); gsub(/[ \t]/, "", key)
            if (key == k) { v = substr($0, index($0, "=") + 1); gsub(/^[ \t]+|[ \t]+$/, "", v) }
        }
        END { print v }' "$conf" 2>/dev/null
}
hport=${hport:-$(ini health port)}
if [ -n "$hport" ] && [ "$hport" != 0 ]; then
    exec 3<>"/dev/tcp/127.0.0.1/$hport" || exit 1
    printf 'GET /health HTTP/1.0\r\n\r\n' >&3
    read -r _ code _ <&3
    [ "$code" = 200 ]
else
    lport=${lport:-$(ini listen port)}
    exec 3<>"/dev/tcp/127.0.0.1/${lport:-8443}"
fi
