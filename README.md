# PQ-TLS Server

[![CI](https://github.com/vamshikrishnaDoddikadi/pq-tls-server/actions/workflows/ci.yml/badge.svg)](https://github.com/vamshikrishnaDoddikadi/pq-tls-server/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![CLA Assistant](https://github.com/vamshikrishnaDoddikadi/pq-tls-server/actions/workflows/cla.yml/badge.svg)](.github/workflows/cla.yml)
[![TLS 1.3](https://img.shields.io/badge/TLS-1.3-green.svg)](https://www.rfc-editor.org/rfc/rfc8446)
[![Post-Quantum](https://img.shields.io/badge/Post--Quantum-ML--KEM--768-purple.svg)](https://csrc.nist.gov/pubs/fips/203/final)
[![C](https://img.shields.io/badge/language-C-blue.svg)](#building)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)
[![Code of Conduct](https://img.shields.io/badge/Contributor%20Covenant-2.1-4baaaa.svg)](CODE_OF_CONDUCT.md)

**Post-Quantum TLS Termination Reverse Proxy**

A server that terminates TLS 1.3 connections using hybrid post-quantum key exchange (X25519 or P-256 combined with ML-KEM-768, FIPS 203) and proxies the traffic to your existing backend services. Put it in front of an HTTP server to protect traffic against "harvest now, decrypt later" attacks without changing the application.

## How it works

```
Clients                    PQ-TLS Server                    Your Backend
  │                              │                               │
  │──── TLS 1.3 Handshake ─────>│                               │
  │   (X25519 + ML-KEM-768)     │                               │
  │<──── Encrypted tunnel ──────>│──── Plain HTTP/TCP ──────────>│
  │                              │                               │
```

Clients connect with TLS 1.3 using hybrid post-quantum key exchange (X25519MLKEM768 or SecP256r1MLKEM768). OpenSSL performs the key exchange: natively on OpenSSL 3.5 and later, through oqs-provider on OpenSSL 3.0–3.4. The server decrypts the traffic and forwards it to your backend over plain HTTP or TCP (or re-encrypted, for `tls://` backends). By default, clients that don't support post-quantum groups fall back to classical X25519/P-256; with `--require-pq` they are refused instead.

In `http` mode (the default) every request forwarded to the backend carries `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto` and `X-PQ-KEM` / `X-PQ-Group` / `X-PQ-Cipher` headers set by the proxy; any client-supplied copies are removed, so the backend can trust them as long as it is reachable only through the proxy.

## Features

- **Post-Quantum Key Exchange** — ML-KEM-768 (FIPS 203) hybrids with X25519 / P-256, using OpenSSL 3.5's native implementation or oqs-provider on OpenSSL 3.0–3.4. The default list puts the hybrids in their own preference tuple, so a PQ-capable client that first sends a classical key share is asked to retry with the PQ group (OpenSSL 3.5+)
- **Enforceable PQ Policy** — `--require-pq` offers only PQ groups, forces TLS 1.3 and re-checks every connection; refused classical-only clients are counted in `pqtls_pq_rejected_total` and recorded in the negotiation audit log. Unsupported groups are detected at startup and reported with the reason
- **Safe Header Forwarding** — Streaming HTTP/1.1 rewriter strips spoofed forwarding headers on every keep-alive request and answers ambiguous or non-HTTP input with `400` (CL+TE, obs-fold, bad chunking, framing headers spelled with another separator such as `Content_Length` or `Content.Length`, transfer codings with parameters, h2c prior knowledge) and CONNECT with `405`
- **Resilient Connection Handling** — Per-connection threads bounded by `max_connections`; a deadline for the whole TLS handshake (`handshake_timeout`), per-request head, request-body rate and idle timeouts (idle = no byte moved in either direction; a slow but steady reader is not idle); `502`/`504` when the backend closes or never answers; graceful drain on `SIGTERM`; IPv6
- **Crypto-Agility** — configurable TLS groups (any group the loaded OpenSSL providers offer), an algorithm registry that backs `/api/algorithms` and the benchmarks, and a negotiation audit log of the most recent 1024 TLS handshakes (`GET /api/algorithms/negotiations`, authenticated). See [Crypto-agility](#crypto-agility) for what this does and does not cover
- **Management UI** — Browser dashboard for listen address, workers, logging, rate limiting, ACLs, TLS groups and certificate paths, backends and certificates. Some settings (`require_pq`, trusted proxies, OCSP, backend TLS, handshake and drain timeouts, management bind/allow/origin) are set only in the config file or on the command line
- **HUD Dashboard** — 3-column dashboard with live charts (Chart.js 4.4.1, embedded) fed by a server-sent event stream
- **Certificate Management** — Upload PEM certificates (validated before they are stored), generate self-signed ones (ECDSA P-256, RSA-2048 or ML-DSA-65), and apply them with validation, `.bak` backups and automatic rollback
- **Runtime Config Changes** — Rate limiting, ACL, TLS and backend changes made in the dashboard apply without a restart
- **Prometheus Metrics** — `/metrics` endpoint for Grafana/Prometheus integration
- **Built-in Benchmarking** — `benchmark` times what TLS uses (key exchange per TLS group, certificate signatures, full TLS 1.3 handshakes), each row labelled with the implementation measured; `agility` and `bench_runner` (built by CMake as `build/bin/bench_runner`) benchmark the registry providers
- **Hot Reload** — `SIGHUP` (or `systemctl reload`) re-reads the `[tls]` section of the config file and the certificate, key, CA and OCSP files without dropping connections (the files also when the config file has an error); the dashboard has a reload button
- **Per-IP Rate Limiting** — Token bucket per IPv4 address or IPv6 /64; refused connections are closed before the TLS handshake and take no connection slot
- **IP Access Control** — CIDR allowlist/blocklist for the TLS port; `[mgmt] allow` for the management port
- **TLS Session Resumption** — Server-side session cache and TLS 1.3 session tickets that survive reloads (they end when client authentication or the trusted client CAs change)
- **OCSP Stapling** — Staples a pre-fetched OCSP response after checking it is for this certificate and signed by its issuer; stale responses are withdrawn automatically
- **Load-Balancer Aware** — Trusted upstream proxies keep their `X-Forwarded-For` chain and the real client IP is resolved safely
- **Unix Socket Backends** — Proxy to local Unix domain sockets
- **TLS to Backends** — `tls://` upstreams with certificate verification, SNI override, mutual TLS and post-quantum key exchange
- **Weighted Load Balancing** — Weighted round-robin with active health checks every 10 s
- **Structured JSON Logging** — One JSON object per line, ISO 8601 timestamps with UTC offset
- **Real-time Log Viewer** — Stream logs in the browser with level filters and search
- **PQ Negotiation Stats** — PQ and classical handshake counters, the negotiated group in every handshake log line and in the negotiation audit log
- **One Binary** — The dashboard is embedded in the server binary; at run time it needs OpenSSL (3.0+), the shared liboqs library and, on OpenSSL 3.0–3.4, oqs-provider
- **Tested End to End** — Unit suites (also under ASan/UBSan) and nine end-to-end suites with real PQ handshakes; CI runs all of them on OpenSSL 3.0 + oqs-provider and OpenSSL 3.5 native (see [Tests](#tests)). [docs/PROMISES.md](docs/PROMISES.md) maps each promise in this README and INSTALL.md to the test that checks it

## Quick Start

```bash
# 1. Build the pinned PQ dependencies (liboqs, oqs-provider) and the server
scripts/build-deps.sh            # add --no-provider on OpenSSL >= 3.5
cmake -S . -B build -GNinja -DCMAKE_BUILD_TYPE=Release && ninja -C build

# 2. Generate test certificates and start a backend
scripts/gen-certs.sh
python3 -m http.server 8080 &

# 3. Run PQ-TLS Server (dashboard on 127.0.0.1:9090)
./build/bin/pq-tls-server -c certs/server.crt -k certs/server.key \
    -b 127.0.0.1:8080 -H 9090

# 4. Verify the key exchange — the server logs "group=X25519MLKEM768 pq=yes"
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 </dev/null
# OpenSSL < 3.5: export OPENSSL_MODULES=$PWD/vendor/oqs-provider/build/lib and add
#   -provider default -provider oqsprovider to the openssl command
```

The TLS port listens on all interfaces (`[listen] address`, default `0.0.0.0`).
The dashboard/metrics port binds 127.0.0.1 by default; to reach it from another
host add `--mgmt-bind 0.0.0.0` (or `[mgmt] bind`) together with `[mgmt] allow`
or a firewall. The first visit asks for the one-time setup token from the
server log (see [Management Dashboard](#management-dashboard)).

Without `--config` (and without a default configuration file) the setup wizard
works, but the admin account and dashboard changes live in memory only: the
answers say `saved:false` with a warning, and they are gone after a restart.
To keep them, create a config file (`touch pq-tls-server.conf`, or copy
`etc/pq-tls-server.conf`) and add `--config pq-tls-server.conf`; settings and
the account are then saved into it. A backend list given with `-b` is never
saved.

Or run everything (deps, build, tests, demo certificates, backend, server) with
`scripts/build-and-run.sh` (it uses ports 8080, 8443 and 9090 on 127.0.0.1).

> **Which OpenSSL?** OpenSSL 3.5+ implements the hybrid ML-KEM groups natively and
> needs nothing else. On OpenSSL 3.0–3.4 the server loads `oqsprovider.so` when a
> configured group is not native: from `OPENSSL_MODULES`, from `vendor/` next to
> the build directory, or from the usual `ossl-modules` directories. At startup it
> logs the groups it actually offers and warns loudly if none of them is
> post-quantum.

## Building

### Prerequisites

- Linux (Debian 12+/Ubuntu 22.04+, RHEL 9+)
- OpenSSL 3.0+ with development headers (3.5+ recommended: native ML-KEM)
- CMake 3.16+, Ninja (`scripts/build-deps.sh` builds liboqs with it), GCC or
  Clang, git, bash, `od` and `awk` (the build checks the embedded dashboard)
- liboqs 0.15.0 and — for OpenSSL < 3.5 — oqs-provider 0.11.0. Both are built
  by `scripts/build-deps.sh` from the versions and commit hashes pinned in
  `scripts/deps.env`.
- For the end-to-end tests: the `openssl` CLI, curl and python3

### Build from source

```bash
scripts/build-deps.sh            # --no-provider on OpenSSL >= 3.5
cmake -S . -B build -GNinja -DCMAKE_BUILD_TYPE=Release
ninja -C build
```

The binaries are in `build/bin/`: `pq-tls-server`, `bench_runner` and the test
runners. `-DCMAKE_BUILD_TYPE=Debug` enables AddressSanitizer and
UndefinedBehaviorSanitizer.

The dashboard (Chart.js 4.4.1 included, system fonts, no CDN) is embedded in
every build from the committed `src/mgmt/static_assets.c`. After editing files
under `src/mgmt/static`, run `bash tools/embed_assets.sh` and commit the
regenerated `src/mgmt/static_assets.c`; the build stops with
"static_assets.c is out of date" until you do.

### Tests

```bash
ctest --test-dir build                              # unit + registry tests (CMake < 3.20: cd build && ctest)
tests/e2e/e2e.sh build/bin/pq-tls-server            # real PQ handshakes, header rewriting, timeouts, reload, OCSP
tests/e2e/tls.sh build/bin/pq-tls-server            # handshake deadline, require_pq, SIGHUP, OCSP, daemon mode, CLI
tests/e2e/proxy.sh build/bin/pq-tls-server          # header trust, smuggling, timeouts, half-close, drain, 502/504, backend health
tests/e2e/security.sh build/bin/pq-tls-server       # ACL, rate limiter, refusal logs, metrics, live max_connections
tests/e2e/mgmt-server.sh build/bin/pq-tls-server    # management server: availability, auth, CSRF, streams, logging
tests/e2e/mgmt-api.sh build/bin/pq-tls-server       # certificates, config saves, API validation
tests/e2e/frontend.sh build/bin/pq-tls-server       # dashboard: embedded assets, setup, every page, 2FA login
tests/e2e/crypto-bench.sh build/bin/pq-tls-server   # /api/algorithms, negotiation log, benchmarks, plugin loader
tests/e2e/packaging.sh build/bin/pq-tls-server      # scripts, install, systemd, Docker, compose, Helm
```

Each suite starts its own servers on 127.0.0.1, on the port range given in
its header (`E2E_PORT`, `E2E_BACKEND_PORT` move it). The PQ checks need an `openssl` CLI
that can negotiate X25519MLKEM768 (OpenSSL 3.5+, or oqs-provider through
`OPENSSL_MODULES`); without one they are skipped (with `E2E_REQUIRE_PQ=1`
`tls.sh`, `mgmt-api.sh` and `packaging.sh` fail instead). The browser checks of
`frontend.sh` need headless Chrome or Chromium (on PATH, or named by
`CHROME=/opt/google/chrome/chrome`); with
`E2E_REQUIRE_BROWSER=1` a missing browser is a failure. `packaging.sh` needs
docker and helm for its container sections (`PKG_SECTIONS` selects).
[CONTRIBUTING.md](CONTRIBUTING.md#testing) explains how to run all of them.

CI runs `ctest` and every `tests/e2e/*.sh` suite with `E2E_REQUIRE_PQ=1` and
`E2E_REQUIRE_BROWSER=1`, so a missing PQ handshake or headless browser fails
the job. It does this on OpenSSL 3.0 + oqs-provider (Debug and Release) and
OpenSSL 3.5 (Debian 13, Debug), plus the Docker image, compose and Helm
sections of `packaging.sh`. `scripts/install.sh` (`PKG_SECTIONS=install`) runs
on release tags and manual runs.

### Install system-wide

```bash
sudo scripts/install.sh                        # prefix /usr/local
sudo scripts/install.sh --prefix /opt/pq-tls   # or another prefix
```

This builds the pinned dependencies and the server as your user (in `vendor/`
and `build-install/`), then installs `/usr/local/bin/pq-tls-server`,
`/usr/local/lib/liboqs.so*` and, on OpenSSL < 3.5,
`/usr/local/lib/ossl-modules/oqsprovider.so` (the unit sets `OPENSSL_MODULES`);
with `--prefix` the same paths under that directory.
It also installs `/etc/pq-tls-server/pq-tls-server.conf` (an existing one is
kept) and the systemd unit, and creates the user `pq-tls`. Then run
`sudo scripts/gen-certs.sh --group pq-tls /etc/pq-tls-server/certs` (or install
your own `server.crt`/`server.key`, key group `pq-tls`, mode 0640), set
`backend` in the config, and run `sudo systemctl enable --now pq-tls-server`.

### Docker

The image is based on Debian 13 (OpenSSL 3.5, native ML-KEM, no oqs-provider)
and runs the unit tests and `tests/e2e/e2e.sh` during the build. It is not
published to a registry yet; build it yourself.

```bash
scripts/gen-certs.sh
docker build -t pq-tls-server .
docker run --user "$(id -u):$(id -g)" --add-host=host.docker.internal:host-gateway \
    -p 8443:8443 -p 127.0.0.1:9090:9090 \
    -v ./certs:/etc/pq-tls-server/certs:ro \
    pq-tls-server --backend host.docker.internal:8080
```

- The image runs as UID 10001 and cannot read the 0600 key that
  `gen-certs.sh` writes; `--user` lets it.
- The image config (`deploy/docker/pq-tls-server.conf`) has no backend, so
  `--backend` is required. It enables the dashboard/health port 9090 and binds
  it to 0.0.0.0 inside the container. Publish 9090 to 127.0.0.1 unless you mean
  to expose the dashboard.
- On Linux, `host.docker.internal` needs `--add-host`.
- The `HEALTHCHECK` sends `GET /health` to the `[health] port` of the
  configuration the server runs with (9090 in the image config; a mounted
  file's own port otherwise). Without a `[health] port` it only tests that the
  TLS port accepts connections, and the server logs those probes as failed
  handshakes.

Or with docker compose (an nginx example backend that is reachable only
through the proxy; the dashboard is published on 127.0.0.1:9090; variables in
`.env.example`):

```bash
scripts/gen-certs.sh && PQ_UID=$(id -u) PQ_GID=$(id -g) docker compose up -d --build
```

In Docker the server runs with a writable copy of the configuration,
`/var/lib/pq-tls-server/pq-tls-server.conf`, made on the first start from the
image config (or from a file mounted over `/etc/pq-tls-server/pq-tls-server.conf`)
by the entrypoint (`deploy/docker/entrypoint.sh`). The setup wizard's admin
account and dashboard settings are saved there. `/var/lib/pq-tls-server` is a
volume: mount a named one (`-v pq-tls-state:/var/lib/pq-tls-server`) to keep
them across new containers. `docker-compose.yml` uses the volume `state`;
`docker compose down -v` deletes it. `--config FILE` runs the server with your
own file instead, without a copy. For Kubernetes see
[deploy/helm/README.md](deploy/helm/README.md).

## Configuration

PQ-TLS Server is configured with an INI file and/or CLI arguments. CLI
arguments override config file values. The first `-b`/`--backend` and the
first `-T`/`--trusted-proxy` replace the file's backend and trusted-proxy
lists; repeating the option adds more. A boolean switched on in the file
(`json`, `require_pq`, `daemonize`) cannot be switched off from the command
line.

### Config file

```bash
pq-tls-server --config /etc/pq-tls-server/pq-tls-server.conf
```

See `etc/pq-tls-server.conf` for a fully commented example. Without `--config`
the server loads `/etc/pq-tls-server/pq-tls-server.conf`, or else
`/etc/pq-tls-server.conf`, if it exists. Parsing is strict: an invalid value,
an unknown section (section names are lower-case), an unknown key or a key
above the first `[section]` stops the server with a `file:line` message. A `#`
after whitespace starts a comment, so a value cannot contain ` #`.

### CLI Options

| Flag | Description | Default |
|------|-------------|---------|
| `-f, --config FILE` | INI config file (`-fFILE` and `--config=FILE` work too) | `/etc/pq-tls-server/pq-tls-server.conf` or `/etc/pq-tls-server.conf` if present |
| `-c, --cert FILE` | TLS certificate (PEM; chain after the leaf) | *required* |
| `-k, --key FILE` | TLS private key (PEM, unencrypted) | *required* |
| `-a, --ca FILE` | CA certificate(s) for client certificates; enable client auth with `[tls] client_auth = true` | none |
| `-b, --backend ADDR` | Upstream backend (repeatable; the first replaces the file's list; a backend list changed in the dashboard is then live until the next restart and not saved) | *required* |
| `-p, --port PORT` | TLS listen port (the address is `[listen] address`) | 8443 |
| `-g, --groups LIST` | TLS key exchange groups, in preference order; `/` starts a new preference tuple (OpenSSL >= 3.5) | `X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256` |
| `-Q, --require-pq` | Refuse clients that cannot negotiate PQ key exchange (TLS 1.3 only) | off |
| `-m, --mode MODE` | `http` (rewrite forwarding headers) or `tcp` (opaque relay) | http |
| `-T, --trusted-proxy LIST` | Comma-separated IPs/CIDRs of upstream proxies whose `X-Forwarded-*` headers are kept (repeatable; the first replaces the file's list) | none |
| `-O, --ocsp-response FILE` | DER OCSP response to staple | none |
| `--backend-ca FILE` | CA bundle for `tls://` backends | system store |
| `--backend-cert FILE`, `--backend-key FILE` | Client certificate for `tls://` backends | none |
| `--backend-no-verify` | Don't verify `tls://` backend certificates (insecure) | off |
| `-w, --workers N` | Acceptor threads (0 = one per CPU core, at most 4); each connection gets its own thread | 0 |
| `-l, --log FILE` | Log file | stderr |
| `-j, --json-log` | Structured JSON logging | off |
| `-v, --verbose` | Debug logging; prints the effective configuration at startup | off |
| `-d, --daemon` | Run as daemon. Exits 0 once the server listens, 1 if startup fails (errors are printed); relative paths are resolved against the start directory | off |
| `-P, --pid-file FILE` | Write the process id to FILE (written whenever set; locked while the server runs). In the foreground a pid file that cannot be written or is held by another instance only warns; in daemon mode it stops startup | `/run/pq-tls-server.pid` with `-d`, else none |
| `-H, --health-port N` | Dashboard/metrics/health port (plain HTTP; 0 = off) | off |
| `--mgmt-bind ADDR` | Address of the dashboard/metrics port | 127.0.0.1 |
| `-R, --rate-limit N` | Max new connections/sec per IPv4 address or IPv6 /64 (burst 2×N unless `[rate_limit] burst` is set) | off |
| `-S, --session-cache N` | TLS session cache size (0 = off) | 20000 |
| `-V, --version` | Print the version, OpenSSL and liboqs, then exit | |
| `-h, --help` | Show the help | |

Subcommands: `pq-tls-server benchmark` and `pq-tls-server agility`
(see [Benchmarking](#benchmarking)).

### Backend formats

```bash
# Plain TCP
--backend 127.0.0.1:8080

# IPv6
--backend '[::1]:8080'

# Multiple weighted backends (quote ';' in a shell)
--backend '10.0.0.1:8080;weight=3'
--backend '10.0.0.2:8080;weight=1'

# Unix domain socket (;weight=N works here too)
--backend unix:/var/run/app.sock

# TLS to the backend (re-encrypted, certificate verified)
--backend tls://app.internal:8443
--backend "tls://10.0.0.5:8443;sni=app.internal"   # connect by IP, verify the name
```

`tls://` backends are verified against the system CA store, or against
`[upstream] tls_ca` / `--backend-ca`. The certificate must match the
backend's host name, or its address (IP SAN) when given as an IP; `;sni=NAME`
sends and verifies a different name. A client certificate for mutual TLS is
set with `[upstream] tls_cert` / `tls_key`. The backend connection offers the
same key exchange groups as the frontend, post-quantum first, so a
PQ-capable backend gets post-quantum protection end to end (the negotiated
group is logged as `upstream_group=`). `[upstream] tls_verify = false` turns
verification off — encrypted but unauthenticated, for testing only. Failed
backend handshakes are answered with `502` and counted in
`pqtls_backend_tls_failures_total`.

### Post-quantum policy

| Setting | Behaviour |
|---------|-----------|
| default | Offers `X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256`. The hybrid PQ groups are their own preference tuple, so a PQ-capable client that sends only an X25519 or P-256 key share gets a HelloRetryRequest and ends on the PQ group (OpenSSL >= 3.5; OpenSSL 3.0-3.4 gets the same list without tuples). Other clients fall back to a classical group. An empty `groups =` means this default. |
| `--require-pq` / `[tls] require_pq = true` | Offers only PQ groups and TLS 1.3; classical-only clients fail the handshake (logged as `Rejected 1.2.3.4:5678: no post-quantum key exchange offered (--require-pq)`, counted in `pqtls_pq_rejected_total`, and recorded in the negotiation audit log with `accepted: false`, group `none` and the groups the client offered), and every connection is re-checked after the handshake. A client that offers post-quantum groups, but none of the configured ones, is refused without being counted (logged as `TLS handshake failed from 1.2.3.4:5678: none of the post-quantum groups it offers is enabled here (--require-pq)`). `groups = DEFAULT` with `--require-pq` offers DEFAULT's post-quantum group (X25519MLKEM768, OpenSSL >= 3.5); `-name` entries remove a group. Refuses to start if no PQ group is left. |

Groups the loaded OpenSSL providers do not support, and groups listed twice,
are skipped with a warning that names the reason; under `--require-pq` the
classical groups are left out with an INFO line. The groups actually offered are logged at startup and exposed
as `tls.effective_groups` in `/api/config`, `tls_groups` in `/api/stats`, the
`tls` object of `/api/algorithms`, and the `pqtls_pq_available` /
`pqtls_pq_required` metrics.

### Headers sent to your backend

In `http` mode (the default) every request — including each request on a
keep-alive connection — is forwarded with:

| Header | Value |
|--------|-------|
| `X-Forwarded-For`, `X-Real-IP` | client IP address |
| `X-Forwarded-Proto` | `https` |
| `X-PQ-KEM` | negotiated group if post-quantum, otherwise `none` |
| `X-PQ-Group`, `X-PQ-Cipher` | negotiated group and cipher suite |

Client-supplied `X-Forwarded-*`, `X-Real-IP`, `Forwarded` and `X-PQ-*` headers
are removed, also when spelled with another separator (`X_Forwarded_For`,
`X.Forwarded.For`). Requests with ambiguous framing are answered with `400`:
`Content-Length` together with `Transfer-Encoding`, `Content-Length` /
`Transfer-Encoding` spelled with another separator (`Content_Length`,
`Content.Length`), transfer codings with parameters such as `chunked;x=1`.
Oversized heads get `431`. `CONNECT` gets `405` (with `Allow`) and is never
forwarded. A request head, counting any empty lines before it, must arrive
within `handshake_timeout` (measured per request, from when no answer is
owed; empty lines sent while an answer is still awaited are ignored), else
`408`. After its first `handshake_timeout`, a request body must average at
least 500 bytes/s, else `408` (a plain close instead if the backend already
answered it or still owes an earlier response). A request refused with `400`/`405`/`431` behind pipelined requests
is answered after their responses, and the requests before it are still
forwarded. Anything that is not an HTTP/1.x request is answered with `400` and
never relayed: leading whitespace, binary data, the h2c prior-knowledge
preface `PRI * HTTP/2.0`. `Upgrade: h2c` and `HTTP2-Settings` are removed. A
connection becomes an opaque tunnel only when the backend answers an Upgrade
request with `101`. If the backend closes before answering the first request
on a connection the client gets `502`; if an answer is still owed after
`[upstream] timeout` it gets `504`. The idle timeout counts only time in which
no byte moves in either direction, so a slow but steady reader or backend is
not cut. Use `--mode tcp` for non-HTTP protocols.

**Behind a load balancer.** If another proxy sits in front of this server,
list it as trusted so the real client address survives:

```bash
pq-tls-server -c certs/server.crt -k certs/server.key -b 127.0.0.1:8080 \
    --trusted-proxy 10.0.0.0/8      # or [listen] trusted_proxy = 10.0.0.0/8
```

For connections from a trusted address, the incoming `X-Forwarded-For` chain
is kept and the proxy's address appended, `X-Real-IP` is the right-most
address in the chain that is not itself a trusted proxy (so a client cannot
spoof it by prepending addresses), and `X-Forwarded-Proto`/`-Host`/`-Port`
and `Forwarded` are passed through. Only the exact header names are kept from
trusted proxies; spellings with another separator, such as `X_Forwarded_For`
or `X.Forwarded.For`, are always dropped, because a load balancer passes them
through from its client. `X-PQ-*` always
describes this server's own handshake. Connections from any other address are
treated as above. The ACL and rate limiter still see the TCP peer (the load
balancer).

### Management Dashboard

```bash
pq-tls-server -c certs/server.crt -k certs/server.key -b 127.0.0.1:8080 \
    --health-port 9090
```

Open `http://localhost:9090` for the management UI. On first visit, a setup
wizard creates the admin account; it asks for the one-time **setup token**
that the server writes to its log at startup (a WARN line that begins
"First-run setup: open the management dashboard" and ends with the token, 32
hex characters, in the configured log: stderr, the
`-l` / `[logging] file`, JSON logs and daemon mode included, whatever the log
level), so nobody else who can reach the port can claim the account first. The
wizard only creates the admin account; TLS and backend settings stay as
configured. With `[mgmt] totp_secret` set (a base32 secret you generate, for
example with `head -c 20 /dev/urandom | base32`, and add to an authenticator
app; there is no enrollment screen), the login form also asks for the 6-digit
code.

> The dashboard speaks plain HTTP and binds 127.0.0.1 by default. To expose it
> set `[mgmt] bind = 0.0.0.0` (or `--mgmt-bind`), restrict clients with
> `[mgmt] allow = 10.0.0.0/8` (an address or CIDR range, repeatable; it
> covers every path on that port, `/health` and `/metrics` included; `[acl]` covers only the TLS port), or put
> it behind an authenticating TLS reverse proxy. If the proxy rewrites Host and
> sends no X-Forwarded-Host, or the dashboard is reached by a host name (not
> an IP address or `localhost`), list that origin with
> `[mgmt] origin = https://admin.example.com` (repeatable, max 8): logins and
> API requests without a session are answered only for an IP address,
> `localhost` or those hosts (`421` otherwise, against DNS rebinding).
> `[mgmt] localhost_only` is deprecated: true = bind 127.0.0.1, false = bind
> 0.0.0.0. Earlier versions wrote `localhost_only = false` into every saved
> configuration; such a line still decides the address, and startup logs a
> warning naming it and the line to replace it with (`bind = 127.0.0.1`, or
> `bind = 0.0.0.0` to keep listening on all interfaces).
> `[mgmt] enabled = false` leaves only `/health` and `/metrics` on the port.
> The login limiter counts failures per TCP peer address (IPv6: per /64; a
> source that has not failed is never refused): behind a reverse proxy all
> users share the proxy's address.

**Dashboard pages:**
- **Dashboard** — 3-column grid with 9 panels: TLS config, PQ adoption ring, system info, connection/throughput charts, live handshake log, PQ vs classical doughnut, data transfer, upstream health; the status bar shows `PQ: AVAILABLE/REQUIRED/UNAVAILABLE`
- **TLS / SSL** — View cert details, configure groups (applied live; supports OpenSSL `/` preference tuples), reload certificates
- **Upstreams** — Add/edit/remove backend servers (applied live), view health status
- **Security** — Rate limiting + ACL management (changes apply instantly)
- **Settings** — Listen address, workers, max connections, logging configuration (these need a restart, except log level, access log and a lowered max_connections)
- **Certificates** — Upload PEM certificates (checked before they are stored; request up to 64 KB), generate self-signed (ECDSA P-256, RSA-2048 or ML-DSA-65; the page offers the key types the server reports), apply: the pair is validated, the previous files are kept as `.bak` and restored if the TLS reload fails. A certificate PEM that contains a private key is refused (give the key separately); names may not end in `-key`; with symlinked `[tls] cert`/`key` (certbot `live/`) apply and rollback replace the link targets and keep the symlinks
- **Logs** — Real-time log viewer with level filters, search and download

Settings changed in the dashboard are saved to the configuration file the
server loaded: the `--config` file, or the default file found at startup.
Only the changed settings are written; comments (also the inline comment of a
changed line) and command-line options are left alone. If the file cannot be
written, the dashboard says so (and warns on every page before a change when
`config_writable` is false); first-run setup then creates no account. Without
any configuration file nothing is written: the account and changes last until
the next restart, and the answers say so (`saved:false` with a warning).

**API routes:**

| Path | Auth | Description |
|------|------|-------------|
| `/` and the SPA files | No | Management SPA (embedded) |
| `GET /health` | No | `{"status":"ok"}` for load balancers |
| `GET /metrics` | No | Prometheus exposition format |
| `GET /api/stats` | No | JSON metrics snapshot |
| `GET /api/stream` | Optional | SSE real-time metrics |
| `GET /api/algorithms` | No | Registry catalogue plus what TLS offers: offered groups with PQ flags, `require_pq`, key-exchange implementation, `self_test_failures` (registry providers whose start-up self test failed; also logged at ERROR, not fatal) (JSON); the configured group list (and configured groups that are not offered) only with a session, so anonymously it shows nothing `/metrics` does not |
| `GET /api/auth/status` | No | `authenticated`, `needs_setup`, `totp_required` |
| `POST /api/auth/setup` | Setup token | First-run admin account; returns a session token |
| `POST /api/auth/login`, `/api/auth/logout` | No | Login returns a session token |
| `GET /api/algorithms/negotiations` | Yes | Recent TLS negotiations: time, client, group, pq/hybrid, cipher, protocol, client groups (by name, e.g. X25519MLKEM768), accepted (false for clients refused by `--require-pq`); `?limit=N` (1-1024, default 100) |
| `GET /api/config` | Yes | Full config as JSON, plus `config_file` and `config_writable` |
| `PUT /api/config/{listen,tls,upstreams,server,logging,rate_limit,acl}`, `POST /api/config/tls/reload` | Yes | Change a section / reload certificates |
| `/api/certs`, `/api/certs/{upload,generate}`, `/api/certs/NAME/{apply,details}` | Yes | Certificate management |
| `GET /api/mgmt/status`, `POST /api/mgmt/restart` | Yes | Version, `pq_available`, `pq_source` (`native`, `oqs-provider`, `native+oqs-provider` or `none`), OpenSSL version; restart |
| `GET /api/logs/stream`, `GET /api/logs/recent?lines=N` | Yes | Log streaming and history |

API requests authenticate only with an `Authorization: Bearer` header that
carries the `token` returned by `/api/auth/login` or setup; no cookie is set
or accepted. From a shell (it asks for the dashboard user and password; with
2FA add `"totp_code"` to the JSON; write a `"` or `\` in the password as `\"`
or `\\`):

```bash
read -rp 'Dashboard user: ' U; read -rsp 'Password: ' P; echo
TOKEN=$(printf '{"username":"%s","password":"%s"}' "$U" "$P" |
    curl -s --data @- http://localhost:9090/api/auth/login |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
curl -s -H "Authorization: Bearer $TOKEN" http://localhost:9090/api/config
```

Login and setup requests whose browser `Origin` matches neither `Host`,
`X-Forwarded-Host` nor an `[mgmt] origin` entry get `403`; other requests
need the Bearer token, which another origin cannot send. Logins, setup and
API requests without a valid session whose `Host` is not an IP address,
`localhost` or an `[mgmt] origin` host get `421`; `/health`, `/metrics` and
the dashboard files do not depend on Host. Unknown `/api/` paths return a JSON
`404`. `/api/stream` accepts an optional Bearer token: 8 stream slots are
reserved for logged-in clients; anonymous streams share 8 (4 per client
address, IPv6 per /64) and end after 10 minutes (EventSource reconnects). A
closed stream frees its slot within about half a second. With 2FA, every
failed login answers `{"error":"Invalid credentials","totp_required":true}`.
`/api/mgmt/status` still carries `oqs_available` as a deprecated alias of
`pq_available`. HEAD is answered for `/health`, `/metrics`, `/api/stats` and
the dashboard files.

Saves answer
`{"status":"applied","restart_required":false,"saved":true,"config_file":"/etc/pq-tls-server/pq-tls-server.conf"}`
(`"status":"saved"` and `"restart_required":true` for a setting that takes
effect after a restart), or `500` with `saved:false` and the reason
(for an edited file that would not load, the loader's message) when the file
could not be written. They answer `200` with `saved:false` and a `warning`
when the server runs without a configuration file (setup too: the account is
kept in memory) or when a backend list is changed while `--backend` is given
(it is live until the next restart; the file keeps its own list). A
restart-only change without a configuration file answers `409` and is not
applied. Values the INI file cannot hold (a `#` or `;` at the start or after a
space, leading or trailing spaces, control characters, more than 1000
characters) and an unknown `[logging]` level answer `400`. Requests that
change state are handled one at a time.

The management server reads requests in one `poll()` loop with a 10 s deadline
per request (lines may end in CRLF or a bare LF; a malformed header line gets
`400`) and answers `/health`, `/metrics`, `/api/stats` and static files
itself, so slow or silent clients do not block probes; API requests run on 4
worker threads (GETs in parallel, changes one at a time). Five login attempts
from one source (an IPv4 address or an IPv6 /64) within 60 s without a
success lock it out for 300 s (the fifth attempt is refused with `429`); a
further lockout within 900 s of the previous one lasts 900 s. The limiter
tracks 256 sources; when the table is full it replaces the least recently
failed source, so failures from many addresses cannot lock the admin out of a
new one. Authentication
events (`LOGIN_SUCCESS`, `LOGIN_FAIL`, `LOGIN_BLOCKED`, `TOTP_FAIL`,
`SETUP_TOKEN_FAIL`, `SETUP_COMPLETE`, `SETUP_COMPLETE_NOT_SAVED`,
`SETUP_SAVE_FAILED`) are logged as
`AUDIT event=LOGIN_FAIL ip=1.2.3.4 user="admin"` (WARN for failures, INFO for
successes, at any log level; control characters and quotes in the user name
are escaped).

### Rate Limiting

```bash
# Allow 50 new connections/sec per client, burst of 100
pq-tls-server -c certs/server.crt -k certs/server.key -b 127.0.0.1:8080 \
    --rate-limit 50
```

Or in the config file:

```ini
[rate_limit]
per_ip = 50
burst = 100
```

IPv4 clients are limited per address (an IPv4-mapped IPv6 address counts as
the IPv4 address), IPv6 clients per /64, because one IPv6 host usually controls
a whole /64. Refused connections are closed right after `accept()`, before the
TLS handshake, and take no connection slot (the client sees the connection
closed; there is no TLS alert or HTTP 429). They are counted in
`pqtls_rate_limited_total` and logged at most once a second with a count. The
limiter tracks up to 65536 clients; when the table is full it forgets the least
recently seen one (`pqtls_rate_limiter_evictions_total`), so a flood of new
addresses never locks new clients out.

### Access Control Lists

```ini
[acl]
mode = allowlist
entry = 10.0.0.0/8
entry = 192.168.1.0/24
```

Entries are IPv4 or IPv6 addresses or CIDR ranges; a malformed entry stops the
server with a `file:line` message. Denied connections are closed at once,
counted in `pqtls_acl_denied_total`, and logged at info level at most once a
second with a count. The ACL applies to the TLS port; the management port has
`[mgmt] allow`.

### Hot Reload

```bash
# Re-read the [tls] section of the config file and the certificate, key, CA
# and OCSP files without downtime
sudo systemctl reload pq-tls-server        # systemd unit (sends SIGHUP)
kill -HUP $(cat /run/pq-tls-server.pid)    # daemon mode (or the --pid-file you set)
pkill -HUP -x pq-tls-server                # otherwise (every pq-tls-server process)
```

Existing connections continue with the old certificate. New connections use
the reloaded settings. Settings outside `[tls]` (`[mgmt]` and `[server]
daemonize` included) need a restart; the log names the section. An invalid
file is logged with `file:line`; its `[tls]` changes are not applied, but the
certificate, key, CA and OCSP files are still re-read with the running
settings, so a renewal is applied (the same holds when the file parses but its
`[tls]` settings cannot be loaded, e.g. a key that does not match). TLS 1.3
session tickets stay valid across reloads; the ticket keys are renewed when
`client_auth`, the CA file path or the CA file contents change, and at the
first reload after 12 hours, so replacing the trusted client-CA bundle in
place and reloading ends existing client sessions. A pid file is written only
with `-d`, `--pid-file` or `[server] pid_file`; `/run` is writable only by
root, so a non-root daemon needs `--pid-file` (in the foreground a pid file
that cannot be written only warns; under the systemd unit, which needs none,
use `/run/pq-tls-server/pq-tls-server.pid` if you want one).

### OCSP Stapling

The server staples an OCSP response that you fetch out of band, so clients
don't have to contact the CA themselves:

```bash
# certificate file must contain the leaf followed by its issuing CA
openssl ocsp -issuer issuer.pem -cert server.pem -no_nonce \
    -url "$(openssl x509 -in server.pem -noout -ocsp_uri)" -respout /etc/pq-tls-server/server.ocsp
```

```ini
[tls]
ocsp_response = /etc/pq-tls-server/server.ocsp
```

Refresh the file before its `nextUpdate` (for example from cron every few
hours); write it to a temporary name and `mv` it into place. The server
notices the new file within about 10 seconds and reloads (`SIGHUP` works too).
At load time the file must hold a successful DER OCSP response, and the
certificate file must contain the issuing CA; otherwise the server refuses to
start (or keeps the previous configuration on reload). A response that is for
another certificate (for example the previous one, right after a renewal), is
not signed by the issuer or a delegated responder, has expired, or says the
certificate is revoked is not stapled and a warning is logged; the server
starts and serves the new certificate. On renewal: deploy the new certificate
and key, reload, then fetch the new OCSP response. A stapled response is
withdrawn as soon as its `nextUpdate` passes. A good alert:
`pqtls_ocsp_stapling == 0 or pqtls_ocsp_next_update_timestamp_seconds - time() < 3600`
(the gauge is 0 when no response is loaded and +Inf when the response has no
nextUpdate).

### Graceful Shutdown

On `SIGTERM`/`SIGINT` the server stops accepting and lets in-flight
connections finish for up to `[server] drain_timeout` (default 10 s), then
closes the rest. In http mode a connection is closed as soon as no request on
it is in progress or unanswered, so idle keep-alive connections close within
about a second, and a request already sent to a slow backend still completes
if it finishes within `drain_timeout`. tcp-mode connections and WebSocket
tunnels are closed after one idle second. A request still waiting for the
backend when `drain_timeout` ends is closed and logged as `drain timeout` (not
as a backend failure).

### Logging

Log lines look like `[2026-12-14T09:00:00+01:00] [INFO] Handshake OK
1.2.3.4:5678  proto=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 group=X25519MLKEM768
pq=yes  3.8ms` (ISO 8601 with UTC offset). With `-j` the same line is
`{"ts":"2026-12-14T09:00:00+01:00","level":"INFO","msg":"Handshake OK 1.2.3.4:5678  proto=TLSv1.3 cipher=TLS_AES_256_GCM_SHA384 group=X25519MLKEM768 pq=yes  3.8ms"}`. With
`access_log = true` (the default) every connection that completes the TLS
handshake also gets a `CLOSE` line with the backend, request count and bytes. Backend connect details are logged
at debug level.

### Benchmarking

```bash
# What TLS uses here: key exchange per group, signatures, TLS 1.3 handshakes
pq-tls-server benchmark --iterations 5000 --format table

# One JSON object on stdout (the banner and progress go to stderr)
pq-tls-server benchmark --format json > benchmark.json

# CSV with the header on line 1
pq-tls-server benchmark --format csv > benchmark.csv

# The crypto-agility registry providers (liboqs ML-KEM/ML-DSA)
pq-tls-server agility -n 1000 -r 3 -j agility.json
```

`benchmark` times key exchange for X25519, P-256, ML-KEM-512/768/1024,
X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024; signatures for
ML-DSA-44/65/87, Ed25519 and ECDSA P-256; and full TLS 1.3 handshakes per group
(client + server CPU, in memory). `--impl auto` (default) measures the
implementation TLS uses on the host: OpenSSL's native ML-KEM on 3.5+; on
OpenSSL 3.0–3.4 the benchmark loads oqs-provider the way the server does
(`OPENSSL_MODULES`, or next to the binary) and its rows are labelled
`oqs-provider` (handshakes `openssl+oqs-provider`); without oqs-provider the
PQ rows come from the registry (`registry:liboqs`) and the PQ handshakes are
skipped. `--impl liboqs|openssl|all` selects others. Invalid arguments exit 2,
failures exit 1. Options: `--iterations`, `--warmup`, `--handshakes`, `--format`,
`--impl` (`benchmark --help`).

Measured on an AMD Ryzen 7 3700X with OpenSSL 3.6.3 (powersave governor, not
pinned): a full TLS 1.3 handshake costs about 0.42 ms of CPU with X25519 and
0.57–0.59 ms with X25519MLKEM768 (client and server together), so the hybrid
adds about 0.16 ms. More numbers and the method are in
[RESEARCH-FINDINGS.md](RESEARCH-FINDINGS.md#7-performance-measured); expect
other numbers on other hardware and measure your own.

## Load Testing

`scripts/mesh-load-test.sh` drives load through a running server with curl.

```bash
# Full 5-phase test (server must be running)
scripts/mesh-load-test.sh

# Single phase
scripts/mesh-load-test.sh --phase burst

# Custom parameters (-p TLS port, -m management port)
scripts/mesh-load-test.sh -c 40 -d 60 --nodes 8 -r 400

# Verbose (see every request)
scripts/mesh-load-test.sh -v --phase burst --burst 10

# Custom target
scripts/mesh-load-test.sh -t 192.168.1.100
```

**Test phases:**

| Phase | Description |
|-------|-------------|
| Recon | Connectivity check (5x retry), TLS protocol/cipher/group probe, mgmt API check, baseline snapshot |
| Burst | N simultaneous connections (default 50) |
| Sustained | Continuous load at fixed concurrency for N seconds (default 20 conc x 30s) |
| Ramp-Up | Staircase 5→40 concurrency, prints ok/fail/latency per level |
| Mesh | N simulated nodes (default 4), each with different traffic pattern |

The final report includes success rate, PQ vs classical negotiation counts
(from the server's `/api/stats`), and latency percentiles
(min/avg/p50/p95/p99/max).

**Cross-distro testing (WSL2):** All WSL2 distros share the same Linux VM, so the server is reachable at `127.0.0.1` from any distro. Run the server in one distro and the load test from another to simulate multi-node traffic.

## Architecture

```
┌──────────────────────────────────────────────────────────────────────┐
│                            PQ-TLS Server                             │
│                                                                      │
│  ┌────────────────────────────┐   ┌───────────────────────────────┐  │
│  │ Acceptor threads           │   │ One thread per connection     │  │
│  │ (workers; 0 = one per CPU  │   │ (at most max_connections)     │  │
│  │  core, at most 4)          │   │                               │  │
│  │                            │   │ TLS handshake (OpenSSL)       │  │
│  │ accept()                   │──>│ PQ policy + negotiation count │  │
│  │ ACL check                  │   │ + negotiation audit log       │  │   ┌─────────┐
│  │ rate limiter               │   │ Weighted LB + proxy relay     │──┼──>│ Backend │
│  │ max_connections slot       │   │ (HTTP rewriter or tcp relay)  │  │   │ Servers │
│  └────────────────────────────┘   └───────────────────────────────┘  │   └─────────┘
│                                                                      │
│  ┌──────────────────┐  ┌────────────────┐  ┌──────────────────────┐  │
│  │ Management :9090 │  │ Health checks  │  │ SIGHUP reload        │  │
│  │ (poll loop +     │  │ (10 s interval)│  │ ([tls] + cert files) │  │
│  │  4 API workers)  │  └────────────────┘  └──────────────────────┘  │
│  └──────────────────┘                                                │
└──────────────────────────────────────────────────────────────────────┘
```

- **Multi-threaded**: a few acceptor threads (`workers`, 0 = one per CPU core, at most 4) share one listening socket. They refuse clients that the ACL or the rate limiter turns away before anything is allocated, and hand every other connection to its own thread, at most `max_connections` at a time.
- **PQ Key Exchange**: OpenSSL negotiates X25519MLKEM768 or SecP256r1MLKEM768 (hybrid classical + post-quantum), with a classical fallback unless `--require-pq` is set
- **Bidirectional proxy**: Uses `poll()` to move data between the TLS frontend and the backend; in http mode a streaming rewriter tracks every request and response
- **No application changes**: Your backend sees normal HTTP — all PQ-TLS happens at the proxy layer

## Supported PQ Algorithms

| Algorithm | Type | Security Level | Where it is used |
|-----------|------|---------------|------------------|
| X25519MLKEM768 | Hybrid KEM (X25519 + ML-KEM-768) | NIST Level 3 (ML-KEM part) | TLS group, **default** (first preference) |
| SecP256r1MLKEM768 | Hybrid KEM (P-256 + ML-KEM-768) | NIST Level 3 (ML-KEM part) | TLS group, **default** |
| SecP384r1MLKEM1024 | Hybrid KEM (P-384 + ML-KEM-1024) | NIST Level 5 (ML-KEM part) | TLS group on OpenSSL 3.5+ (not in the default list; add it with `-g`); registry provider |
| ML-KEM-512 / 768 / 1024 | KEM | NIST Level 1 / 3 / 5 | Registry providers and benchmarks; in TLS only inside the hybrid groups |
| ML-DSA-44 / 65 / 87 | Signature | NIST Level 2 / 3 / 5 | Registry providers and benchmarks; certificates when the loaded OpenSSL supports them (the dashboard can generate ML-DSA-65) |
| X25519 | Classical ECDH | ~128-bit | TLS group (classical fallback); registry provider |
| P-256 | Classical ECDH | ~128-bit | TLS group (classical fallback); registry provider |
| P-384 | Classical ECDH | ~192-bit | Registry provider (component of SecP384r1MLKEM1024) |
| Ed25519, ECDSA P-256 | Classical signatures | ~128-bit | Benchmark baselines; ECDSA P-256 is the dashboard's default self-signed key |
| HQC-128 / 192 / 256 | KEM (code-based) | NIST Level 1 / 3 / 5 | Benchmark only (`bench_runner`, needs a liboqs build with HQC; the pinned liboqs 0.15 has none, see H-2 in [SECURITY-ASSESSMENT.md](SECURITY-ASSESSMENT.md)); not registered by the server |

The hybrid TLS groups (draft-ietf-tls-ecdhe-mlkem) combine ML-KEM (FIPS 203, formerly Kyber) with X25519 or an NIST curve. An attacker must break both the classical and the post-quantum component to recover the session keys.

## Crypto-agility

TLS key exchange and certificate signatures are performed by OpenSSL (natively
on 3.5+, through oqs-provider on 3.0–3.4); `[tls] groups` / `-g` selects the
groups and `[tls] require_pq` / `-Q` sets the policy. Changing the group list
needs no rebuild, only a reload, and works for any group the loaded OpenSSL
providers implement.

The crypto-agility registry (`src/common/crypto_registry.c`) is a catalogue
and benchmark library. In the server it describes the algorithms and the TLS
groups in `/api/algorithms` and holds the negotiation audit log (the last 1024
handshakes in memory, lost at restart; the per-handshake log line is the
durable record). Its providers are never called during a handshake. The
`agility` subcommand and `bench_runner` benchmark them. If a built-in
provider fails its start-up self test, the server logs it at ERROR and lists
it in `self_test_failures` of `/api/algorithms`; this is not fatal, because
TLS does not use the registry. Shared-library plugins are loaded only by
`bench_runner -p FILE.so` (one `-p` per plugin file, repeatable; directories
are not scanned); the server does not load plugins, and a plugin cannot add a
TLS group. The path must be absolute; every directory entry on it, symbolic
links included, must be owned by root or the current user and sit in a
directory no other user can write (world-writable only with the sticky bit,
as `/tmp`); the plugin file and its directory must not be group- or
world-writable.

## Project Structure

```
pq-tls-server/
├── CMakeLists.txt            # Build system (documented build)
├── Makefile                  # Alternative GNU Make build (make, make test, make test-registry;
│                             #   reads its source lists from CMakeLists.txt)
├── Dockerfile                # Docker image (Debian 13, OpenSSL 3.5)
├── docker-compose.yml        # Docker Compose example (nginx backend, volume "state")
├── deploy/
│   ├── docker/pq-tls-server.conf   # Configuration baked into the Docker image
│   ├── docker/entrypoint.sh  # Runs the server with a writable config copy
│   ├── docker/healthcheck.sh # HEALTHCHECK: GET /health on the configured port
│   └── helm/                 # Helm chart
├── docs/
│   └── PROMISES.md           # Each documented promise and the test that checks it
├── etc/
│   ├── pq-tls-server.conf   # Default configuration (every key documented)
│   └── systemd/
│       └── pq-tls-server.service
├── scripts/
│   ├── build-deps.sh         # Pinned liboqs / oqs-provider build (deps.env)
│   ├── install.sh            # System installer
│   ├── gen-certs.sh          # Certificate generator
│   ├── build-and-run.sh      # All-in-one build + local demo
│   ├── benchmark-suite.sh    # Benchmark suite (bench_runner + per-group TLS runs)
│   └── mesh-load-test.sh     # 5-phase load testing tool
├── tools/
│   └── embed_assets.sh       # Regenerate src/mgmt/static_assets.c
├── tests/
│   ├── test_*.c              # Unit tests (ctest)
│   └── e2e/                  # End-to-end suites: e2e.sh, tls.sh, proxy.sh, security.sh,
│                             #   mgmt-server.sh, mgmt-api.sh, frontend.sh, crypto-bench.sh,
│                             #   packaging.sh (Docker, compose, Helm, install.sh, systemd)
└── src/
    ├── common/               # PQ crypto library + crypto-agility registry
    │   ├── pq_kem.*          # ML-KEM key encapsulation
    │   ├── pq_sig.*          # ML-DSA signatures
    │   ├── hpke.*            # Hybrid Public Key Encryption (RFC 9180)
    │   ├── hybrid_kex.*      # Hybrid key exchange
    │   ├── crypto_registry.* # Algorithm registry, plugin loader, negotiation log
    │   ├── crypto_builtins.c # Built-in provider registration
    │   ├── kem_mlkem.*       # ML-KEM-512/768/1024 providers
    │   ├── kem_classical.*   # X25519, P-256, P-384 providers
    │   ├── kem_hqc.*         # HQC providers (only with an HQC-enabled liboqs)
    │   ├── sig_providers.*   # ML-DSA, Ed25519 providers
    │   └── hybrid_combiner.* # TLS concatenation, KDF-Concat, XOR combiners
    ├── core/
    │   ├── server_config.*   # Configuration parsing (INI + CLI)
    │   ├── connection_manager.*  # Acceptors, connection threads, reload, logging
    │   ├── tls_policy.*      # TLS group resolution and PQ policy
    │   └── ocsp_staple.*     # OCSP stapling
    ├── proxy/
    │   ├── http_proxy.*      # Bidirectional TCP/HTTP relay
    │   └── http_rewriter.*   # Streaming HTTP/1.1 rewriter
    ├── http/                 # Library modules with unit tests, not built into the server (see below)
    ├── mgmt/                 # Management dashboard
    │   ├── mgmt_server.*     # HTTP listener (poll loop), router, static serving
    │   ├── mgmt_api.*        # REST API endpoints
    │   ├── mgmt_auth.*       # PBKDF2 auth, sessions, TOTP, login limiter
    │   ├── config_writer.*   # Line-preserving INI editor with atomic save
    │   ├── json_helpers.*    # JSON parser/builder
    │   ├── cert_manager.*    # X.509 operations
    │   ├── log_streamer.*    # Ring buffer + SSE log streaming
    │   ├── static_assets.*   # Embedded frontend assets (generated, committed)
    │   └── static/           # Frontend SPA (HTML/CSS/JS, Chart.js)
    ├── metrics/
    │   └── prometheus.*      # Prometheus metrics exporter
    ├── security/
    │   ├── rate_limiter.*    # Per-client token bucket rate limiter (IPv4 address, IPv6 /64)
    │   ├── acl.*             # IP/CIDR access control lists
    │   └── cidr.*            # IPv4/IPv6 CIDR parsing
    ├── benchmark/
    │   ├── bench.*           # `benchmark` subcommand
    │   ├── bench_agility.*   # Registry benchmarks (`agility`, bench_runner)
    │   └── bench_runner.c    # Standalone registry benchmark runner
    └── server/
        └── main.c            # Entry point
```

`src/http/` (`http_parser`, `conn_pool`, `h2_frame`, `hpack`) and
`src/core/master_worker.*`, `graceful_drain.*` and `epoll_reactor.*` are
library modules with unit tests. They are built only into the unit tests
(CMake list `LIBRARY_MODULE_SOURCES`), not into `pq-tls-server`: the server
uses its own acceptor and thread-per-connection code, its own drain in
`connection_manager.c`, the rewriter in `src/proxy/`, and no backend
connection pooling or HTTP/2.

## systemd

```bash
# Enable and start
sudo systemctl enable --now pq-tls-server

# Re-read [tls] and the certificate files without restart
sudo systemctl reload pq-tls-server

# Check status
sudo systemctl status pq-tls-server

# View logs
sudo journalctl -u pq-tls-server -f
```

The unit runs the server in the foreground as user `pq-tls` (do not set
`daemonize` under it), with `/etc/pq-tls-server`, `/var/log/pq-tls-server` and
`/run/pq-tls-server` (`RuntimeDirectory`) writable and the rest of the file
system read-only. `systemctl reload` sends `SIGHUP` (see [Hot Reload](#hot-reload)).

## Prometheus / Grafana

Scrape the `/metrics` endpoint in your `prometheus.yml`:

```yaml
scrape_configs:
  - job_name: 'pq-tls-server'
    static_configs:
      - targets: ['localhost:9090']
    metrics_path: '/metrics'
```

Available metrics: `pqtls_connections_total`, `pqtls_connections_active`, `pqtls_handshake_failures_total`, `pqtls_bytes_received_total`, `pqtls_bytes_sent_total`, `pqtls_pq_negotiations_total`, `pqtls_classical_negotiations_total`, `pqtls_pq_rejected_total`, `pqtls_acl_denied_total`, `pqtls_rate_limited_total`, `pqtls_rate_limiter_tracked_ips`, `pqtls_rate_limiter_evictions_total`, `pqtls_overload_rejected_total`, `pqtls_bad_requests_total`, `pqtls_backend_tls_failures_total`, `pqtls_pq_available`, `pqtls_pq_required`, `pqtls_ocsp_stapling`, `pqtls_ocsp_next_update_timestamp_seconds`, `pqtls_max_connections`, `pqtls_workers`, `pqtls_uptime_seconds`, `pqtls_build_info`, `pqtls_upstream_up{backend="host:port"}` (1 while the backend is in rotation, 0 while a failed connect or the health check has it marked down). [INSTALL.md](INSTALL.md#prometheus-metrics) describes each one.

Useful alerts: `pqtls_pq_available == 0` (the server is running without post-quantum key exchange) and `pqtls_upstream_up == 0`.

## Why Post-Quantum?

A large enough quantum computer would break RSA and elliptic-curve key exchange; estimates of when one may exist vary widely. The "harvest now, decrypt later" threat means adversaries can record today's encrypted traffic and decrypt it once such computers arrive. PQ-TLS Server addresses this by using ML-KEM-768 (standardized as FIPS 203), a lattice-based key encapsulation mechanism designed to resist both classical and quantum attacks.

The hybrid approach (X25519 + ML-KEM-768) means that even if ML-KEM were broken, the classical X25519 component would still protect the session as it does today.

## Community & Governance

| Resource | Link |
|----------|------|
| **Contributing** | [CONTRIBUTING.md](CONTRIBUTING.md) — how to get started |
| **Code of Conduct** | [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — community standards |
| **Security Policy** | [SECURITY.md](SECURITY.md) — vulnerability disclosure |
| **Contributor License** | [CLA.md](CLA.md) — required for code contributions |
| **Issues** | [GitHub Issues](https://github.com/vamshikrishnaDoddikadi/pq-tls-server/issues) — bugs, feature requests & questions |
| **Changelog** | [CHANGELOG.md](CHANGELOG.md) — release history |

### Governance Model

PQ-TLS Server uses a **benevolent-dictator-for-life (BDFL)** governance model with maintainers for each subsystem. The project is maintained by:

- **Vamshi Krishna Doddikadi** — Project lead, architecture, core crypto

### Versioning

This project follows [Semantic Versioning 2.0.0](https://semver.org/). Breaking changes to public API increment the major version. The version in this tree is **2.3.0**, which is not released yet (see [CHANGELOG.md](CHANGELOG.md)).

### Roadmap

See [CHANGELOG.md](CHANGELOG.md) for what has shipped. Planned work is tracked in [GitHub Issues](https://github.com/vamshikrishnaDoddikadi/pq-tls-server/issues).

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

## Author

**Vamshi Krishna Doddikadi**

[![LinkedIn](https://img.shields.io/badge/LinkedIn-vamshivivaan-0a66c2?style=flat-square&logo=linkedin)](https://www.linkedin.com/in/vamshivivaan)
[![GitHub](https://img.shields.io/badge/GitHub-vamshikrishnaDoddikadi-181717?style=flat-square&logo=github)](https://github.com/vamshikrishnaDoddikadi)

Security Engineer & Systems Programmer — Berlin, Germany.
Post-quantum cryptography, AI-integrated infrastructure, mobile security.

## Acknowledgments

Built with:

- [Open Quantum Safe (OQS)](https://openquantumsafe.org/) — liboqs + OpenSSL provider
- [OpenSSL](https://www.openssl.org/) — TLS 1.3 foundation
- NIST — post-quantum cryptography standards (FIPS 203, 204)
- AI-assisted development using Claude (Anthropic), Hermes Agent (Nous Research), and DeepSeek

### AI-Assisted Development

This project was built with the assistance of AI systems:

- **Claude** (Anthropic) — code generation, security auditing, architecture design
- **Hermes Agent** (Nous Research) — autonomous multi-agent orchestration, C/C++ vulnerability auditing, systematic debugging
- **DeepSeek** — reasoning and planning for complex cryptographic implementations

All AI-generated code was reviewed, tested, and validated by the author. The 37-finding security audit of v2.2 was performed by an automated C/C++ vulnerability auditing agent running on Hermes; the audit of the 2.3.0 changes, the independent review of its fixes and the second round of fixes are summarised in [SECURITY-ASSESSMENT.md](SECURITY-ASSESSMENT.md).
