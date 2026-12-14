#!/bin/sh
# Container entrypoint. The dashboard saves its changes (the first-run setup
# included) to the configuration file, which must therefore be writable,
# while the image's /etc stays read-only. Without --config / -f on the
# command line the server runs with $PQ_STATE_DIR/pq-tls-server.conf, which
# is copied from /etc/pq-tls-server/pq-tls-server.conf (the image default, or
# a file mounted over it) on the first start. A --config given explicitly is
# used as it is.
set -eu
bin=/app/bin/pq-tls-server
src=/etc/pq-tls-server/pq-tls-server.conf
state=${PQ_STATE_DIR:-/var/lib/pq-tls-server}
conf=$state/pq-tls-server.conf

case "${1:-}" in benchmark|agility) exec "$bin" "$@" ;; esac
for a in "$@"; do
    case "$a" in -f|-f?*|--config|--config=*) exec "$bin" "$@" ;; esac
done

if [ ! -e "$conf" ] && [ -e "$src" ]; then
    if (umask 077 && cp "$src" "$conf.new" && mv "$conf.new" "$conf") 2>/dev/null; then
        echo "entrypoint: copied $src to $conf; dashboard changes are saved there" >&2
    else
        rm -f "$conf.new" 2>/dev/null || true
        echo "entrypoint: cannot write to $state (mount a writable volume there);" \
             "using $src, dashboard changes cannot be saved" >&2
        exec "$bin" "$@"
    fi
fi
[ -e "$conf" ] || exec "$bin" "$@"
exec "$bin" --config "$conf" "$@"
