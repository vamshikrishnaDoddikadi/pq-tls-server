# PQ-TLS Server — Installation & Usage Guide

[![Version](https://img.shields.io/badge/version-2.3.0-blue.svg)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Post-Quantum](https://img.shields.io/badge/Post--Quantum-ML--KEM--768-purple.svg)]()

> Guide to installing, configuring, and deploying the Post-Quantum TLS Termination Reverse Proxy.

---

## Table of Contents

- [System Requirements](#system-requirements)
- [Quick Start](#quick-start)
- [Installation Methods](#installation-methods)
  - [Build from Source](#build-from-source)
  - [Docker](#docker)
  - [Docker Compose](#docker-compose)
  - [System-wide Install (systemd)](#system-wide-install-systemd)
  - [WSL (Kali / Ubuntu)](#wsl-kali--ubuntu)
- [Configuration Reference](#configuration-reference)
- [CLI Reference](#cli-reference)
- [Use Cases & Deployment Patterns](#use-cases--deployment-patterns)
- [Management Dashboard](#management-dashboard)
- [Load Testing](#load-testing)
- [Monitoring & Observability](#monitoring--observability)
- [Troubleshooting](#troubleshooting)
- [Benchmarking](#benchmarking)
- [Upgrading](#upgrading)
- [Uninstalling](#uninstalling)

---

## System Requirements

### Operating Systems

The server needs OpenSSL 3.0 or later, so older distributions are not supported.

| OS | Version | Status |
|----|---------|--------|
| Ubuntu | 22.04+ | Supported (OpenSSL 3.0: oqs-provider is built; CI runs Ubuntu 24.04) |
| Debian | 12+ | Supported (Debian 13 has OpenSSL 3.5: native ML-KEM; CI and the Docker image use it) |
| RHEL / Rocky / Alma | 9+ | Supported (OpenSSL 3.x; not tested in CI) |
| WSL2 (Ubuntu/Kali) | Any of the above | Supported |
| Docker | 20.10+ | Supported |

### Dependencies

| Dependency | Version | Purpose |
|------------|---------|---------|
| OpenSSL | 3.0+ (3.5+ recommended) | TLS 1.3; 3.5+ implements the ML-KEM hybrid groups natively |
| liboqs | 0.15.0 (pinned, built by `scripts/build-deps.sh`) | Post-quantum algorithms for the registry and benchmarks, and for oqs-provider |
| oqs-provider | 0.11.0 (pinned; OpenSSL < 3.5 only) | ML-KEM hybrid TLS groups for OpenSSL 3.0–3.4 |
| CMake | 3.16+ | Build system |
| GCC or Clang | C11 | Compiler (CI uses GCC 13 and 14) |
| Ninja | any | `scripts/build-deps.sh` builds liboqs with it |
| git | any | `scripts/build-deps.sh` clones the pinned tags |
| bash, `od`, `awk` | any | The build checks the embedded dashboard (`tools/embed_assets.sh --check`) |
| Python 3, curl, `openssl` CLI | any | Demo backend, end-to-end tests, examples |

---

## Quick Start

The fastest way to get a post-quantum TLS proxy running from a fresh clone:

```bash
# 1. Build the pinned dependencies (liboqs; oqs-provider for OpenSSL < 3.5)
scripts/build-deps.sh            # add --no-provider on OpenSSL >= 3.5

# 2. Build the server
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j

# 3. Generate test certificates
scripts/gen-certs.sh

# 4. Run (proxies to a local backend on port 8080)
python3 -m http.server 8080 &
./build/bin/pq-tls-server \
    --cert certs/server.crt --key certs/server.key \
    --backend 127.0.0.1:8080 --health-port 9090
```

Open **http://localhost:9090** for the management dashboard (it binds
127.0.0.1; the setup token is in the server log). Test with:

```bash
curl --cacert certs/ca.crt https://localhost:8443/
```

With curl built against OpenSSL 3.5+ the server logs
`Handshake OK ... group=X25519MLKEM768 pq=yes`.

---

## Installation Methods

### Build from Source

This is the recommended method for development and custom deployments.

#### Step 1: Install system packages

**Ubuntu / Debian:**

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build git \
    libssl-dev pkg-config python3 curl openssl
```

**RHEL / Rocky:**

```bash
sudo dnf install -y gcc make cmake git openssl-devel pkgconfig python3 curl openssl
# ninja-build is in the CRB repository (RHEL: CodeReady Linux Builder)
sudo dnf install -y --enablerepo=crb ninja-build
```

#### Step 2: Build the pinned PQ dependencies

```bash
scripts/build-deps.sh              # liboqs 0.15.0 + oqs-provider 0.11.0
# On OpenSSL >= 3.5 (native ML-KEM) the provider is not needed:
scripts/build-deps.sh --no-provider
```

The script clones the exact tags pinned in `scripts/deps.env`, verifies their
commit hashes, and installs into `vendor/` (`VENDOR_DIR` changes this). liboqs
is built with only the algorithms this project uses (ML-KEM-512/768/1024,
ML-DSA-44/65/87). Re-running it skips components that are already built, and
rebuilds liboqs when the pinned commit or the algorithm list changes.

Verify: `ls vendor/liboqs/include/oqs/oqs.h vendor/oqs-provider/build/lib/oqsprovider.so`
(the second file only without `--no-provider`).

> **Why liboqs 0.15.0 and not the newest release?** oqs-provider 0.11.0 is
> certified against liboqs 0.15.0 and does not compile against 0.16.0 (which
> removed SPHINCS+). The minimal build excludes the algorithms affected by
> later liboqs advisories (XMSS, HQC).

The dashboard's Chart.js 4.4.1 is committed at
`src/mgmt/static/vendor/chart.min.js` (sha256 `CHARTJS_SHA256` in
`scripts/deps.env`) and embedded in `src/mgmt/static_assets.c`; nothing is
downloaded for it.

#### Step 3: Build the server

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
# or with Ninja: cmake -S . -B build -GNinja -DCMAKE_BUILD_TYPE=Release && ninja -C build
```

CMake finds liboqs in `vendor/liboqs` (else on the system; `-DOQS_LIBRARY=...
-DOQS_INCLUDE_DIR=...` point it elsewhere). The binaries are in `build/bin/`:
`pq-tls-server`, `bench_runner`, `pq-tls-tests` and `pq-tls-registry-tests`.
They find `vendor/liboqs` through their RUNPATH, so no `LD_LIBRARY_PATH` is
needed. `-DCMAKE_BUILD_TYPE=Debug` enables ASan and UBSan.

Run the tests with `ctest --test-dir build` and, for real handshakes,
`tests/e2e/e2e.sh build/bin/pq-tls-server` (the other suites are listed in
[README.md](README.md#tests)).

#### Runtime OQS configuration (OpenSSL 3.0–3.4 only)

On OpenSSL 3.5+ nothing is needed. On older OpenSSL the server loads
oqs-provider only when a configured group is not native. It looks in
`OPENSSL_MODULES`, then in `vendor/oqs-provider/build/lib` next to the build
directory (so `./build/bin/pq-tls-server` finds it), then in the usual
`ossl-modules` directories. The `openssl` CLI needs `OPENSSL_MODULES` to offer
the PQ groups:

```bash
export OPENSSL_MODULES=$PWD/vendor/oqs-provider/build/lib   # for the openssl CLI
./build/bin/pq-tls-server -c certs/server.crt -k certs/server.key -b 127.0.0.1:8080 -H 9090
openssl s_client -connect localhost:8443 -groups X25519MLKEM768 \
    -provider default -provider oqsprovider </dev/null
```

**Verification:**

```bash
# The startup log names the groups offered, e.g.
#   [INFO] TLS key exchange groups: X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256
# and each handshake: [INFO] Handshake OK ... group=X25519MLKEM768 pq=yes

curl -s http://localhost:9090/api/stats    # "pq_available":true, "pq_negotiations":N
```

> **No PQ group offered:** the log then says `POST-QUANTUM KEY EXCHANGE IS NOT
> AVAILABLE`. Check that oqsprovider.so exists and that
> `ldd .../oqsprovider.so` shows no missing libraries.

#### Step 4: Generate certificates

```bash
scripts/gen-certs.sh
```

This creates `certs/ca.crt`, `certs/ca.key`, `certs/server.crt` and
`certs/server.key` (keys mode 0600). For production, use certificates from a
real CA (Let's Encrypt, etc.).

You can also specify an output directory, and a group that may read the key:

```bash
sudo scripts/gen-certs.sh --group pq-tls /etc/pq-tls-server/certs
```

#### Step 5: Run

```bash
./build/bin/pq-tls-server \
    --cert certs/server.crt \
    --key certs/server.key \
    --backend 127.0.0.1:8080 \
    --health-port 9090
```

---

### Docker

The Dockerfile builds liboqs (pinned, `scripts/build-deps.sh --no-provider`)
and the server on Debian 13, whose OpenSSL 3.5 negotiates the ML-KEM hybrids
natively (no oqs-provider in the image). The build runs the unit tests and
`tests/e2e/e2e.sh`. The image is not published to a registry yet; build it
yourself.

```bash
# Generate certs on the host (if you don't have them)
scripts/gen-certs.sh

# Build the image
docker build -t pq-tls-server .

# Run
docker run -d --user "$(id -u):$(id -g)" \
    --add-host=host.docker.internal:host-gateway \
    -p 8443:8443 -p 127.0.0.1:9090:9090 \
    -v ./certs:/etc/pq-tls-server/certs:ro \
    pq-tls-server --backend host.docker.internal:8080
```

The container runs as UID 10001 by default; `--user` lets it read the 0600 key
that `gen-certs.sh` writes. The image configuration
(`deploy/docker/pq-tls-server.conf`) has no backend, so `--backend` is
required (without one the container exits with "at least one upstream backend
is required"). It enables the dashboard/health port 9090 and binds it to
0.0.0.0 inside the container; publish it to 127.0.0.1 unless you mean to
expose the dashboard. On Linux, `host.docker.internal` needs `--add-host`. The
`HEALTHCHECK` sends `GET /health` to port 9090. Exposed ports: **8443** (TLS
proxy), **9090** (dashboard/metrics).

**Custom config file:**

```bash
docker run -d --user "$(id -u):$(id -g)" \
    -p 8443:8443 -p 127.0.0.1:9090:9090 \
    -v ./certs:/etc/pq-tls-server/certs:ro \
    -v ./my-pq-tls-server.conf:/etc/pq-tls-server/pq-tls-server.conf:ro \
    pq-tls-server
```

A mounted config replaces the image config: it must contain a `backend` line
(or pass `--backend`, which then replaces the file's backends), and for a
published dashboard port it must set `[health] port = 9090` and
`[mgmt] bind = 0.0.0.0`. The config is read-only in the container, so an admin
account created in the setup wizard and settings saved in the dashboard last
only until the container restarts; put `admin_user` / `admin_pass_hash` into
the mounted config to keep an account.

---

### Docker Compose

The included `docker-compose.yml` runs the PQ-TLS proxy in front of an example
nginx backend:

```bash
scripts/gen-certs.sh
PQ_UID=$(id -u) PQ_GID=$(id -g) docker compose up -d --build

# View logs
docker compose logs -f pq-tls-server

# Stop
docker compose down
```

What the shipped file does:

- runs the server as `${PQ_UID}:${PQ_GID}` (default 1000:1000), so it can read
  `./certs/server.key`;
- uses the image config plus `--backend backend:80` (the nginx service);
- publishes TLS on `${PQ_TLS_BIND:-0.0.0.0}:${PQ_TLS_PORT:-8443}` and the
  dashboard only on `127.0.0.1:${PQ_MGMT_PORT:-9090}`;
- does not publish the nginx backend: it is reachable only through the proxy.

The variables can go in a `.env` file (see `.env.example`). To proxy to your
own backend instead of nginx, replace the `backend` service or change the
`--backend` in `command:`.

---

### System-wide Install (systemd)

For production Linux deployments with automatic startup and service management:

```bash
sudo scripts/install.sh
```

This script:

1. Builds the pinned dependencies (with oqs-provider on OpenSSL < 3.5) and the
   server as the calling user, in `vendor/` and `build-install/` (it always
   builds; the checkout gets no root-owned files)
2. Installs `<prefix>/bin/pq-tls-server` and `<prefix>/lib/liboqs.so*` (the
   binary finds liboqs through RUNPATH `$ORIGIN/../lib`)
3. On OpenSSL < 3.5, installs `<prefix>/lib/ossl-modules/oqsprovider.so` and
   sets `Environment=OPENSSL_MODULES` in the unit
4. Creates the system user `pq-tls`
5. Creates `/etc/pq-tls-server` and `certs/` (root:pq-tls 0770: first-run setup
   and dashboard settings rewrite the config) and `/var/log/pq-tls-server`
6. Installs the config, mode 0640 (an existing one is kept)
7. Writes the unit with `ExecStart` from `--prefix`

**Custom prefix:**

```bash
sudo scripts/install.sh --prefix /opt/pq-tls    # the unit follows
```

**Post-install steps:**

```bash
# 1. Place your certificates
sudo install -m 0644 server.crt /etc/pq-tls-server/certs/server.crt
sudo install -m 0640 -g pq-tls server.key /etc/pq-tls-server/certs/server.key
#    or a test certificate: sudo scripts/gen-certs.sh --group pq-tls /etc/pq-tls-server/certs

# 2. Edit the config (set backend)
sudo vim /etc/pq-tls-server/pq-tls-server.conf

# 3. Enable and start
sudo systemctl enable --now pq-tls-server

# 4. Check status
sudo systemctl status pq-tls-server
```

**Manage the service:**

```bash
# Re-read [tls] and the certificate files without restart (sends SIGHUP)
sudo systemctl reload pq-tls-server

# View live logs
sudo journalctl -u pq-tls-server -f

# Restart
sudo systemctl restart pq-tls-server
```

The unit runs the server in the foreground (`Type=simple`; do not set
`daemonize`) as `pq-tls` with `WorkingDirectory=/etc/pq-tls-server`. Security
hardening: `NoNewPrivileges`, `ProtectSystem=strict` with
`ReadWritePaths=/etc/pq-tls-server /var/log/pq-tls-server`, `ProtectHome`,
`PrivateTmp`, `PrivateDevices`, restricted capabilities (only
`CAP_NET_BIND_SERVICE`), and a file descriptor limit of 65536. For a log file
use `/var/log/pq-tls-server/pq-tls-server.log`; for a pid file
`/run/pq-tls-server/pq-tls-server.pid` (`RuntimeDirectory`).

---

### WSL (Kali / Ubuntu)

For development on Windows using Windows Subsystem for Linux:

```bash
# From within WSL (in your checkout), run the all-in-one script:
scripts/build-and-run.sh
```

This script:

1. Builds liboqs 0.15.0 and (on OpenSSL < 3.5) oqs-provider 0.11.0 into `vendor/`
2. Compiles the server and runs the unit tests (the dashboard, Chart.js
   included, is already embedded in the source tree; nothing is downloaded
   for it)
3. Generates a demo CA and server certificate in `build/demo/certs/`
4. Starts the Python demo backend on port 8080
5. Launches the PQ-TLS server on 127.0.0.1:8443 (TLS) and 127.0.0.1:9090 (dashboard)

Install the system packages first (`build-essential cmake ninja-build git libssl-dev pkg-config python3`).
`START-SERVER.bat` / `START-PQ-SERVER.bat` run the same script from Windows
through `wsl`.

After launch, access from your Windows browser:

- **TLS Proxy:** https://localhost:8443
- **Dashboard:** http://localhost:9090
- **Prometheus:** http://localhost:9090/metrics
- **Health:** http://localhost:9090/health

Press `Ctrl+C` to stop all processes.

---

## Configuration Reference

PQ-TLS Server can be configured via an INI config file and/or CLI flags. CLI
flags override config file values; the first `-b` and `-T` replace the file's
lists; booleans set in the file (`json`, `require_pq`, `daemonize`) cannot be
switched off from the CLI.

```bash
pq-tls-server --config /etc/pq-tls-server/pq-tls-server.conf
```

Without `--config`, `/etc/pq-tls-server/pq-tls-server.conf` (or else
`/etc/pq-tls-server.conf`) is loaded if it exists. The parser is strict: an
invalid value, an unknown section (names are lower-case) or an unknown key
stops the server with a `file:line` message. Lines starting with `#` or `;`
are comments, and a `#` after whitespace starts an inline comment. `SIGHUP`
re-reads the `[tls]` section; changes in other sections need a restart (the
log says which section changed).

### Every key

`etc/pq-tls-server.conf` is the commented sample. Defaults are shown; keys
marked *(example)* have no default.

```ini
[listen]
address = 0.0.0.0              # IPv4 or IPv6 address to bind (no CLI flag)
port = 8443                    # -p
# trusted_proxy = 10.0.0.0/8   # repeatable; -T. Upstream proxies whose X-Forwarded-* are kept

[tls]
cert = /etc/pq-tls-server/certs/server.crt   # (example) required; -c
key  = /etc/pq-tls-server/certs/server.key   # (example) required; -k, unencrypted PEM
# ca = /etc/pq-tls-server/certs/ca.crt       # -a; CA for client certificates
client_auth = false            # require client certificates (needs ca)
# ocsp_response = /etc/pq-tls-server/certs/server.ocsp   # -O; DER OCSP response
groups = X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256   # -g; empty = this default
require_pq = false             # -Q; refuse classical-only clients (TLS 1.3 only)
min_version = 1.3              # 1.2 or 1.3
session_cache_size = 20000     # -S; 0 = no session cache and no tickets
handshake_timeout = 10000      # ms: deadline for the whole TLS handshake and
                               # for each HTTP request head

[upstream]
backend = 127.0.0.1:8080       # (example) required, repeatable (max 16); -b
                               # host:port, [ipv6]:port, unix:/path, tls://host:port,
                               # with ;weight=N (1-100) and, for tls://, ;sni=NAME
# tls_ca = /etc/pq-tls-server/certs/backend-ca.pem   # --backend-ca (default: system store)
# tls_cert = /etc/pq-tls-server/certs/proxy-client.pem   # --backend-cert
# tls_key  = /etc/pq-tls-server/certs/proxy-client.key   # --backend-key
tls_verify = true              # --backend-no-verify turns it off (testing only)
connect_timeout = 5000         # ms
timeout = 30000                # ms idle timeout; also when a 504 is sent
mode = http                    # -m; http (rewrite headers) or tcp (opaque relay)

[server]
workers = 0                    # -w; acceptor threads (0 = auto: one per CPU core,
                               # at most 4). Each connection is served by its own
                               # thread, at most max_connections.
max_connections = 1024         # lowering it from the dashboard applies at once;
                               # raising it above the startup value needs a restart
drain_timeout = 10000          # ms to let in-flight requests finish on SIGTERM
daemonize = false              # -d; keep it off under systemd
# pid_file = /run/pq-tls-server.pid   # -P; written whenever set
                               # (default /run/pq-tls-server.pid with -d)

[logging]
# file = /var/log/pq-tls-server/pq-tls-server.log   # -l (default: stderr)
level = info                   # debug, info, warn, error (-v = debug)
access_log = true              # one CLOSE line per connection
json = false                   # -j

[health]
port = 0                       # -H; dashboard / metrics / health port (0 = off)

[rate_limit]
per_ip = 0                     # -R; new connections/sec per IPv4 address or IPv6 /64
burst = 0                      # token bucket size (0 = 2 x per_ip)

[acl]
mode = disabled                # disabled, allowlist, blocklist (TLS port only)
# entry = 10.0.0.0/8           # repeatable (max 256); IPv4/IPv6 address or CIDR

[mgmt]
enabled = true                 # false = the port serves only /health and /metrics
bind = 127.0.0.1               # --mgmt-bind; address of the [health] port
# allow = 10.0.0.0/8           # repeatable (max 32); clients allowed on that port,
                               # every path; none = any client
# localhost_only = true        # deprecated: true = bind 127.0.0.1, false = 0.0.0.0
# admin_user = admin           # written by first-run setup
# admin_pass_hash = ...        # PBKDF2-SHA256 (600000 iterations), written by setup
# totp_secret = ...            # base32; enables 2FA for the dashboard login
cert_store = certs             # directory for certificates managed from the
                               # dashboard; relative to the working directory
                               # (/etc/pq-tls-server under the shipped unit),
                               # created 0700 on first use
```

Applying a certificate from the dashboard needs write access to the directory
of `[tls] cert`/`key` (it writes `<file>.bak` and temporary files there).

---

## CLI Reference

| Flag | Description | Default |
|------|-------------|---------|
| `-f, --config FILE` | Load INI config file (`-fFILE`, `--config=FILE` work too) | `/etc/pq-tls-server/pq-tls-server.conf` or `/etc/pq-tls-server.conf` if present |
| `-c, --cert FILE` | TLS certificate (PEM format) | *required* |
| `-k, --key FILE` | TLS private key (PEM format, unencrypted) | *required* |
| `-a, --ca FILE` | CA for client certificates (enable with `[tls] client_auth = true`) | none |
| `-O, --ocsp-response FILE` | DER OCSP response to staple | none |
| `-b, --backend ADDR` | Upstream backend address (repeatable; the first replaces the file's list) | *required* |
| `--backend-ca FILE` | CA bundle for `tls://` backends | system store |
| `--backend-cert FILE`, `--backend-key FILE` | Client certificate for `tls://` backends | none |
| `--backend-no-verify` | Do not verify backend certificates (insecure) | off |
| `-m, --mode MODE` | `http` or `tcp` | `http` |
| `-T, --trusted-proxy LIST` | Comma-separated IPs/CIDRs of upstream proxies (repeatable; the first replaces the file's list) | none |
| `-p, --port PORT` | TLS listen port | `8443` |
| `-g, --groups LIST` | TLS key exchange groups; `/` starts a new preference tuple (OpenSSL >= 3.5) | `X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256` |
| `-Q, --require-pq` | Refuse clients that cannot do post-quantum key exchange | off |
| `-w, --workers N` | Acceptor threads (0 = one per CPU core, at most 4); each connection gets its own thread | `0` |
| `-l, --log FILE` | Log to file instead of stderr | stderr |
| `-j, --json-log` | Enable structured JSON logging | off |
| `-v, --verbose` | Enable debug-level logging and print the configuration | off |
| `-d, --daemon` | Run as background daemon. Exits 0 once the server listens, 1 if startup fails (errors are printed); relative paths are resolved against the start directory | off |
| `-P, --pid-file FILE` | Write the process id to FILE (written whenever set; locked while running) | `/run/pq-tls-server.pid` with `-d`, else none |
| `-H, --health-port N` | Dashboard + metrics + health port (0 = off) | off |
| `--mgmt-bind ADDR` | Address of the dashboard/metrics port | `127.0.0.1` |
| `-R, --rate-limit N` | Max new connections/sec per IPv4 address or IPv6 /64 | off |
| `-S, --session-cache N` | TLS session cache size | `20000` |
| `-V, --version` | Print version, OpenSSL and liboqs, then exit | |
| `-h, --help` | Show the help | |

Option values that are too long, out of range or not numbers are rejected with
a message (exit 1).

### Subcommands

```bash
# Benchmark what TLS uses (key exchange per group, signatures, TLS 1.3 handshakes)
pq-tls-server benchmark [--iterations N] [--warmup N] [--handshakes N] [--format table|json|csv] [--impl auto|openssl|liboqs|all]

# Benchmark the crypto-agility registry providers
pq-tls-server agility [-n N] [-w N] [-r N] [-c CPU] [-o file.csv] [-j file.json] [-v]
```

### Backend address formats

```bash
# Plain TCP
--backend 127.0.0.1:8080

# Multiple weighted backends (weighted round-robin; quote ';' in a shell)
--backend '10.0.0.1:8080;weight=3'
--backend '10.0.0.2:8080;weight=1'

# Unix domain socket
--backend unix:/var/run/app.sock

# TLS backend (re-encrypts to upstream; certificate verified)
--backend tls://app.internal:443 --backend-ca /etc/ssl/internal-ca.pem
```

---

## Use Cases & Deployment Patterns

### Drop-in Reverse Proxy for Any Application

Add post-quantum TLS to any existing HTTP server without code changes:

```bash
# Your app runs on port 3000
node app.js &

# PQ-TLS proxy in front of it
pq-tls-server --cert server.crt --key server.key --backend 127.0.0.1:3000
```

Works with any HTTP/1.x server (Node.js, Python, Go, Ruby, Java, ...). Use
`--mode tcp` for other protocols.

### Microservices Load Balancer

Distribute traffic across multiple backend instances with weighted round-robin and health checks:

```bash
pq-tls-server \
    --cert server.crt --key server.key \
    --backend '10.0.0.1:8080;weight=3' \
    --backend '10.0.0.2:8080;weight=2' \
    --backend '10.0.0.3:8080;weight=1' \
    --health-port 9090
```

Backends are health-checked every 10 seconds, and a failed connect takes a
backend out of rotation at once (logged as `Backend host:port is DOWN`, and
`pqtls_upstream_up` goes to 0); it returns when a health check succeeds.

### Docker / Kubernetes Sidecar

Run PQ-TLS Server as a sidecar container alongside your application (image
built from this repository, certificates from `scripts/gen-certs.sh`):

```yaml
# docker-compose.yml
services:
  pq-proxy:
    image: pq-tls-server
    user: "${PQ_UID:-1000}:${PQ_GID:-1000}"
    ports:
      - "8443:8443"
    volumes:
      - ./certs:/etc/pq-tls-server/certs:ro
    command: ["--config", "/etc/pq-tls-server/pq-tls-server.conf",
              "--backend", "app:3000"]

  app:
    image: your-app:latest
    expose:
      - "3000"
```

In Kubernetes, deploy as a sidecar in the same pod — the proxy connects to
`localhost:<port>` — or use the Helm chart in `deploy/helm`.

### API Gateway with Rate Limiting + ACLs

Protect your API with per-client rate limiting and CIDR-based access control:

```bash
pq-tls-server \
    --cert server.crt --key server.key \
    --backend 127.0.0.1:8080 \
    --rate-limit 50 \
    --health-port 9090
```

Then configure ACLs via the config file:

```ini
[acl]
mode = allowlist
entry = 10.0.0.0/8
entry = 192.168.1.0/24

[rate_limit]
per_ip = 50
burst = 100
```

The ACL and the rate limiter apply to the TLS port only. The management port
(`--health-port`) binds 127.0.0.1 by default; if you expose it with
`[mgmt] bind`, limit it with `[mgmt] allow = <CIDR>`. Rate limits and ACLs can
also be changed at runtime through the management dashboard — changes apply
instantly without restart.

### CI/CD Benchmarking

Track the cost of post-quantum key exchange over time in your CI pipeline:

```bash
# JSON output for parsing (stdout is exactly one JSON object)
pq-tls-server benchmark --iterations 5000 --format json > benchmark-results.json

# CSV for spreadsheets (header on line 1)
pq-tls-server benchmark --format csv > benchmark-results.csv
```

The banner and progress go to stderr. The JSON output is one object
`{tool, version, openssl, liboqs, tls_key_exchange, iterations, warmup,
handshakes, cpu_governor, results: [{operation, algorithm, op, implementation,
median_us, p25_us, p75_us, p95_us, mean_us, stddev_us, min_us, max_us,
iterations}], skipped}`. The CSV keeps the columns
`operation,mean_us,stddev_us,min_us,max_us,iterations` first and appends
`median_us,p95_us,p25_us,p75_us,algorithm,op,implementation`.

---

## Management Dashboard

The management dashboard is a browser-based UI served on the health port. Enable it with:

```bash
pq-tls-server --health-port 9090 ...
```

The port speaks plain HTTP and binds 127.0.0.1 unless `[mgmt] bind` /
`--mgmt-bind` says otherwise. If you expose it, restrict it with
`[mgmt] allow` or a firewall, or put it behind an authenticating TLS reverse
proxy that keeps the Host header. `[mgmt] enabled = false` leaves only
`/health` and `/metrics` on the port.

### First-Run Setup

On your first visit to **http://localhost:9090**, a setup wizard guides you
through creating an admin account. It asks for the one-time setup token from
the server log (a WARN line ending in "admin account: <32 hex characters>",
also in the `-l` file, in JSON logs and in daemon mode, at any log level).
The wizard only creates the admin account; TLS and upstream settings stay as
configured and are changed on the TLS / SSL and Upstreams pages. Credentials
are stored in the config file as a PBKDF2-SHA256 hash (600000 iterations); if
the file cannot be written, setup fails with an error naming the file and no
account is created.

**2FA:** with `[mgmt] totp_secret = <base32 secret>` set, the login form asks
for the 6-digit authenticator code (RFC 6238, SHA-1, 30 s, ±1 step; each code
works once). There is no enrollment screen: generate a base32 secret, put it in
the config, and add it to an authenticator app.

### Dashboard Pages

| Page | Description |
|------|-------------|
| **Dashboard** | 3-column grid with 9 panels: TLS config, PQ adoption ring, system info, connection/throughput charts, live handshake terminal, PQ vs classical doughnut, data transfer, upstream health. The status bar shows `PQ: AVAILABLE/REQUIRED/UNAVAILABLE`. Needs no CDN or web fonts. |
| **TLS / SSL** | View certificate details, configure key exchange groups, reload certificates. Changes apply live; group lists may contain OpenSSL `/` preference tuples (shown as tuple breaks); Restore Default sets `X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256` |
| **Upstreams** | Add/edit/remove backend servers (changes apply live), view health check status |
| **Security** | Rate limiting and ACL management (IPv4 and IPv6) — changes apply instantly, no restart |
| **Settings** | Listen address, worker threads, max connections, logging configuration |
| **Certificates** | Upload PEM certificates, generate self-signed certs (ECDSA P-256 / RSA-2048 / ML-DSA-65), apply with validation, backup and automatic rollback |
| **Logs** | Real-time log viewer with level filters and search (they apply to lines already shown) and log download |

Settings are saved to the `--config` file (without one:
`/etc/pq-tls-server/pq-tls-server.conf`). Only the settings changed in the
dashboard are written; comments and command-line options are kept out of the
file. A failed save is reported as an error.

### Dashboard Layout (v2.1.0)

The dashboard uses a 3-column HUD grid optimized for widescreen monitors:

```
STATUS BAR: connection status, uptime, version, PQ status
STATS ROW:  Active Conn | Total Conn | HS Failures | PQ Negotiated | Classical | Throughput

LEFT (3fr):              CENTER (6fr):             RIGHT (3fr):
┌─────────────────┐     ┌─────────────────────┐    ┌──────────────────┐
│ TLS Config      │     │ Connections Chart    │    │ PQ vs Classical  │
│ (groups, ver,   │     │ (60-point rolling)   │    │ (doughnut chart) │
│  cache, expiry) │     ├─────────────────────┤    ├──────────────────┤
├─────────────────┤     │ Throughput Chart     │    │ Data Transfer    │
│ PQ Adoption     │     │ (live KB/s)          │    │ (bytes in/out)   │
│ (gradient ring) │     ├─────────────────────┤    ├──────────────────┤
├─────────────────┤     │ Handshake Log        │    │ Upstream Health  │
│ System Info     │     │ (terminal-style)     │    │ (health bars)    │
└─────────────────┘     └─────────────────────┘    └──────────────────┘
```

Responsive breakpoints: full 3-column at >1200px, stacked at <900px, sidebar collapses at <768px.

### Embedding the Frontend

The management UI is always embedded in the binary: `src/mgmt/static_assets.c`
is generated from `src/mgmt/static` by `tools/embed_assets.sh` and committed.
After editing a file under `src/mgmt/static`, run:

```bash
bash tools/embed_assets.sh
cmake --build build
```

The build stops with "static_assets.c is out of date" until you do.

### API Routes

Public endpoints (no authentication):

| Path | Description |
|------|-------------|
| `/` | Management SPA |
| `/health` | `{"status":"ok"}` for load balancers |
| `/metrics` | Prometheus exposition format |
| `/api/stats` | JSON metrics snapshot |
| `/api/stream` | SSE real-time metrics stream (an optional Bearer token uses reserved slots) |
| `/api/algorithms` | Registry catalogue and the TLS groups offered |
| `/api/auth/status`, `/api/auth/login`, `/api/auth/logout`, `/api/auth/setup` | Login status, login, logout, first-run setup (needs the setup token) |

Authenticated management endpoints (`Authorization: Bearer <token>`):

| Path | Description |
|------|-------------|
| `/api/config` | Full config as JSON (`config_file`, `config_writable` included) |
| `/api/config/*` | Change a config section |
| `/api/certs/*` | Certificate management |
| `/api/mgmt/*` | Server management (restart, status) |
| `/api/logs/*` | Log streaming and history |
| `/api/algorithms/negotiations` | Recent TLS negotiations (`?limit=1..1024`) |

Authenticated endpoints take only `Authorization: Bearer <token>` (no cookie);
cross-origin writes get 403; unknown `/api/` paths get a JSON 404. See
[README.md](README.md#management-dashboard) for the full route list.

---

## Load Testing

PQ-TLS Server ships with a 5-phase mesh load test script that needs only
`curl`, `awk` and `flock` (the `openssl` CLI is used for the TLS probe when
present; no `bc` or `python3`).

### Running the Load Test

```bash
# Ensure the server is running first, then:
scripts/mesh-load-test.sh
```

### Phases

| Phase | What It Does | Default |
|-------|-------------|---------|
| **Recon** | Connectivity check (5x retry), TLS protocol/cipher/group probe, mgmt API check, baseline snapshot | — |
| **Burst** | N simultaneous connections | 50 connections |
| **Sustained** | Continuous load at fixed concurrency for N seconds | 20 conc x 30s |
| **Ramp-Up** | Staircase concurrency increase, prints ok/fail/latency per level | 5→40 |
| **Mesh** | Simulated multi-node traffic with different patterns per node | 4 nodes |

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t HOST` | Target host | `127.0.0.1` |
| `-p PORT` | TLS port | `8443` |
| `-m PORT` | Management API port | `9090` |
| `-c N` | Concurrency (sustained phase) | `20` |
| `-d N` | Duration in seconds (sustained phase) | `30` |
| `--burst N` | Burst connections | `50` |
| `--ramp-step N`, `--ramp-max N` | Ramp-up step and maximum concurrency | `5`, `40` |
| `--nodes N` | Mesh simulation nodes | `4` |
| `-r N` | Total requests per phase | `200` |
| `--phase NAME` | Run single phase: `recon`, `burst`, `sustained`, `ramp`, `mesh` | all |
| `-v` | Verbose — show every request | off |

### Cross-Distro Testing (WSL2)

All WSL2 distros share the same Linux VM, so the server is reachable at `127.0.0.1` from any distro:

1. Start the server in your primary WSL distro (e.g., Ubuntu/Kali):
   ```bash
   scripts/build-and-run.sh
   ```

2. Open a second WSL distro (e.g., Arch) and run the load test:
   ```bash
   bash /mnt/c/Users/<you>/Desktop/pq-tls-server/scripts/mesh-load-test.sh
   ```

3. Watch the dashboard at `http://localhost:9090` — you'll see real-time metric updates from the load test traffic.

### Final Report

The script prints a summary with:
- Total requests and success rate
- PQ vs classical negotiation counts (server-side, from `/api/stats`)
- Latency percentiles: min, avg, p50, p95, p99, max
- Server-side metric delta (connections, handshakes, bytes transferred)

---

## Monitoring & Observability

### Health Check

```bash
curl http://localhost:9090/health
# {"status":"ok"}
```

Use this endpoint for load balancer health probes (AWS ALB, Kubernetes
liveness/readiness, etc.). It is answered by the management server's event
loop, so slow API clients do not delay it. Remember that the port binds
127.0.0.1 unless `[mgmt] bind` is set.

### Prometheus Metrics

PQ-TLS Server exposes a `/metrics` endpoint in Prometheus exposition format.

**prometheus.yml:**

```yaml
scrape_configs:
  - job_name: 'pq-tls-server'
    static_configs:
      - targets: ['localhost:9090']
    metrics_path: '/metrics'
```

**Available metrics:**

| Metric | Type | Description |
|--------|------|-------------|
| `pqtls_connections_total` | counter | Total connections accepted |
| `pqtls_connections_active` | gauge | Currently active connections |
| `pqtls_handshake_failures_total` | counter | TLS handshake failures |
| `pqtls_bytes_received_total` | counter | Bytes received from clients |
| `pqtls_bytes_sent_total` | counter | Bytes sent to clients |
| `pqtls_pq_negotiations_total` | counter | Post-quantum key exchanges negotiated |
| `pqtls_classical_negotiations_total` | counter | Classical key exchanges negotiated (any non-PQ group: X25519, P-256, ...) |
| `pqtls_pq_rejected_total` | counter | Connections refused because they could not negotiate PQ (`--require-pq`) |
| `pqtls_acl_denied_total` | counter | Connections refused by the `[acl]` allowlist or blocklist |
| `pqtls_rate_limited_total` | counter | Connections refused by the per-client rate limiter |
| `pqtls_rate_limiter_tracked_ips` | gauge | Clients the rate limiter tracks (IPv4 addresses, IPv6 /64s; at most 65536) |
| `pqtls_rate_limiter_evictions_total` | counter | Tracked clients forgotten early because the rate limiter table was full |
| `pqtls_overload_rejected_total` | counter | Connections refused because `max_connections` was reached |
| `pqtls_bad_requests_total` | counter | Requests rejected by the proxy (400/408/431) |
| `pqtls_backend_tls_failures_total` | counter | Failed TLS handshakes to `tls://` backends |
| `pqtls_pq_available` | gauge | 1 if a post-quantum key exchange group is offered |
| `pqtls_pq_required` | gauge | 1 if clients must negotiate post-quantum key exchange |
| `pqtls_ocsp_stapling` | gauge | 1 while a valid OCSP response is stapled |
| `pqtls_ocsp_next_update_timestamp_seconds` | gauge | nextUpdate of the loaded OCSP response (0 = none, +Inf = it has no nextUpdate) |
| `pqtls_max_connections` | gauge | Connection limit in force (a value lowered from the dashboard applies at once) |
| `pqtls_workers` | gauge | Number of acceptor threads (each connection has its own thread) |
| `pqtls_uptime_seconds` | gauge | Seconds since the server started |
| `pqtls_build_info` | gauge | Build information (labels `version`, `openssl`, `liboqs`) |
| `pqtls_upstream_up{backend="host:port"}` | gauge | 1 if the backend is in rotation, 0 if marked down (failed connect or health check) |

### Grafana

Import the Prometheus metrics above into Grafana. Useful dashboard panels:

- **Connection rate:** `rate(pqtls_connections_total[5m])`
- **Active connections:** `pqtls_connections_active`
- **PQ adoption ratio:** `pqtls_pq_negotiations_total / (pqtls_pq_negotiations_total + pqtls_classical_negotiations_total)`
- **Handshake failure rate:** `rate(pqtls_handshake_failures_total[5m])`
- **Throughput:** `rate(pqtls_bytes_sent_total[5m]) + rate(pqtls_bytes_received_total[5m])`
- **Refusals:** `rate(pqtls_rate_limited_total[5m])`, `rate(pqtls_acl_denied_total[5m])`, `rate(pqtls_pq_rejected_total[5m])`

### JSON Stats

```bash
curl http://localhost:9090/api/stats
```

Returns a JSON snapshot of the counters (including `tls_groups`,
`pq_available`, `pq_required`, `acl_denied`) — useful for custom monitoring
scripts.

### SSE Stream

```bash
curl http://localhost:9090/api/stream
```

Streams real-time metrics via Server-Sent Events. The management dashboard
uses this for live chart updates. Anonymous streams end after 10 minutes (at
most 4 per client address); with `-H "Authorization: Bearer <token>"` a stream
uses one of 8 slots reserved for logged-in clients.

### Logs

Log lines carry ISO 8601 timestamps with the UTC offset
(`[2026-12-14T09:00:00+01:00] [WARN] ...`; with `-j`:
`{"ts":"2026-12-14T09:00:00+01:00","level":"WARN","msg":"..."}`). Every
handshake is logged (`Handshake OK ... group=... pq=yes|no`), every connection
with `access_log` (`CLOSE ...`). Authentication events are
`AUDIT event=LOGIN_FAIL ip=1.2.3.4 user="name"` (WARN for failures, INFO for
successes, at any log level). Rate-limit and ACL refusals are logged at most
once a second with a count. Backend connect details are in the server log at
debug level.

---

## Troubleshooting

### "certificate unknown" or TLS handshake failure

**Cause:** Client doesn't trust the server certificate.

```bash
# Use --cacert to specify the CA certificate
curl --cacert certs/ca.crt https://localhost:8443/

# Or skip verification for testing only
curl -k https://localhost:8443/
```

For production, use certificates signed by a CA your clients trust (Let's Encrypt, corporate CA, etc.).

### "connection refused" on backend

**Cause:** The backend server isn't running or is on the wrong port.

```bash
# Verify your backend is listening
ss -tlnp | grep 8080

# Check the PQ-TLS server logs ("Backend host:port is DOWN", 502 answers)
journalctl -u pq-tls-server -f
# or
pq-tls-server --verbose ...
```

### Port already in use

**Cause:** Another process is using port 8443 or 9090. The server exits with
an error (for the management port: "Cannot listen on management port
ADDR:PORT").

```bash
# Find what's using the port
sudo ss -tlnp | grep 8443

# Kill the process or choose a different port
pq-tls-server --port 8444 --health-port 9091 ...
```

### Dashboard or /metrics not reachable from another machine

**Cause:** the management port binds 127.0.0.1 by default. Set
`[mgmt] bind = 0.0.0.0` (or `--mgmt-bind 0.0.0.0`) and check `[mgmt] allow`.
"Cannot listen on management port ADDR:PORT" at startup means another process
uses the `[health]` port, or `[mgmt] bind` is not a local address.

### "oqsprovider.so: cannot open shared object" / no PQ group on OpenSSL 3.0–3.4

**Cause:** OpenSSL can't find the OQS provider library.

```bash
# Set the OPENSSL_MODULES environment variable
export OPENSSL_MODULES=/path/to/vendor/oqs-provider/build/lib
```

`scripts/install.sh` installs the provider in `<prefix>/lib/ossl-modules` and
sets `Environment=OPENSSL_MODULES=...` in the unit. For a hand-written unit,
add the same line to its `[Service]` section.

### "liboqs.so: cannot open shared object file"

**Cause:** The dynamic linker can't find liboqs. Binaries built in `build/`
find `vendor/liboqs/lib` through RUNPATH, and installed binaries find
`<prefix>/lib` (`$ORIGIN/../lib`), so this happens when the binary or liboqs
was copied elsewhere.

```bash
# Option 1: Set LD_LIBRARY_PATH
export LD_LIBRARY_PATH=/path/to/vendor/liboqs/lib

# Option 2: Install with scripts/install.sh, or add the directory to the system path
echo "/path/to/vendor/liboqs/lib" | sudo tee /etc/ld.so.conf.d/liboqs.conf
sudo ldconfig
```

### PQ negotiation not happening (all connections show classical)

**Cause:** The client doesn't offer ML-KEM / X25519MLKEM768, or the server
offers no PQ group.

```bash
# Verify with curl verbose output — look for the group
curl -k -v https://localhost:8443/ 2>&1 | grep -i 'SSL connection'

# Check the server's offered groups in the startup log:
#   [INFO] TLS key exchange groups: X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256
# or: curl -s http://localhost:9090/api/stats   ("tls_groups", "pq_available")
```

curl and the `openssl` CLI offer X25519MLKEM768 only when they use OpenSSL 3.5+
(or oqs-provider). Current Chrome, Edge and Firefox releases and Go 1.24+
offer it by default.

### Dashboard shows "Setup wizard" repeatedly

**Cause:** the server cannot write its config file (the `--config` file, or
`/etc/pq-tls-server/pq-tls-server.conf` without `--config`). Setup then fails
with an error that names the file.

**Fix:** make the file and its directory writable by the service user (the
server writes a temporary file next to it and renames it) and keep the file
private (it holds the admin password hash):

```bash
sudo chown root:pq-tls /etc/pq-tls-server && sudo chmod 0770 /etc/pq-tls-server
sudo chown pq-tls:pq-tls /etc/pq-tls-server/pq-tls-server.conf
sudo chmod 0600 /etc/pq-tls-server/pq-tls-server.conf
```

`scripts/install.sh` makes the directory root:pq-tls 0770 (and the config
root:pq-tls 0640, which is enough for saving but makes the dashboard report the
file as not writable until the first save), and the shipped unit has
`ReadWritePaths=/etc/pq-tls-server` (a unit with `ProtectSystem=strict` needs
the directory in `ReadWritePaths=`). In Docker and Kubernetes the config is
read-only (image file / ConfigMap), so an account created in the wizard lasts
only until the container restarts: provide `admin_user` / `admin_pass_hash` in
the mounted config.

### Server won't start in Docker

**Cause:** Missing certificates, a key the container user cannot read, or no
backend.

```bash
# Ensure certs exist and are readable by the user you run the container as
ls -la certs/
docker run --user "$(id -u):$(id -g)" ...

# Check container logs ("key file not readable", "at least one upstream backend is required")
docker logs <container_id>

# Verify volume mounts
docker inspect <container_id> | grep -A5 Mounts
```

---

## Benchmarking

PQ-TLS Server includes a built-in benchmark of the cryptography TLS uses.

### Running Benchmarks

```bash
# Table output (default)
pq-tls-server benchmark

# Custom iteration count, TLS handshakes per group
pq-tls-server benchmark --iterations 5000 --handshakes 500

# JSON output (for CI/CD)
pq-tls-server benchmark --format json

# CSV output (for spreadsheets)
pq-tls-server benchmark --format csv

# Compare implementations (OpenSSL and liboqs)
pq-tls-server benchmark --impl all
```

### Algorithms Benchmarked

| Algorithm | Type | Operations |
|-----------|------|------------|
| X25519, P-256 | Classical key exchange | keygen = client share, encaps = server side incl. decoding the client share, decaps = client side |
| ML-KEM-512 / 768 / 1024 | KEM (NIST Level 1 / 3 / 5) | keygen, encaps, decaps |
| X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 | Hybrid TLS groups | keygen, encaps, decaps (as TLS computes them) |
| ML-DSA-44 / 65 / 87 | Signature (NIST Level 2 / 3 / 5) | keygen, sign, verify |
| Ed25519, ECDSA P-256 | Classical signatures | keygen, sign, verify |
| TLS 1.3 handshake | per group (X25519, P-256, the three hybrids) | full handshake, client + server CPU in one process, in-memory transport, ECDSA P-256 certificate |

`pq-tls-server agility` and `build/bin/bench_runner` benchmark the registry
providers instead (liboqs ML-KEM/ML-DSA, OpenSSL X25519/P-256/P-384/Ed25519;
`agility -r N` reports the spread of the per-run medians).

### Interpreting Results

- The handshake rows give the CPU cost per handshake of each group (both sides
  together); compare X25519MLKEM768 with X25519 and SecP256r1MLKEM768 with P-256
- On OpenSSL >= 3.5 TLS uses OpenSSL's ML-KEM; the liboqs numbers
  (`--impl all`, `agility`) are faster and are not what TLS runs
- Timings vary with CPU frequency scaling and load: compare medians of
  repeated runs; `agility -r N` reports the spread of the per-run medians
- Higher NIST levels provide stronger security but increase computation time
- Run benchmarks on your target deployment hardware for accurate numbers

---

## Upgrading

### From v2.2.x to v2.3.0

**What's New:**

- **Post-quantum key exchange actually negotiates.** In v2.2.x the crypto
  registry replaced the configured groups with a list OpenSSL rejected, so the
  server silently fell back to classical key exchange. Check your logs after
  upgrading: handshakes from modern browsers should show `pq=yes`.
- **`--require-pq` is enforced** (PQ-only groups, TLS 1.3, per-connection check)
  and can be set as `[tls] require_pq = true`; refusals are counted in
  `pqtls_pq_rejected_total`.
- **OpenSSL 3.5 native ML-KEM** is used when available; oqs-provider is only
  loaded when needed. The Docker image is now based on Debian 13.
- **Header rewriting on every request**, request-smuggling protection, a
  deadline for the whole handshake, per-request head timeouts,
  per-connection threads bounded by `max_connections`, graceful drain on
  shutdown, `502`/`504` answers, IPv6 listen addresses.
- **Management server** rewritten as an event loop with API worker threads;
  it binds 127.0.0.1 by default, authenticates with Bearer tokens only, and
  logs the setup token and audit events through the server log.
- **SIGHUP re-reads the `[tls]` section** of the config file, not only the
  certificate files.
- New settings: `[tls] handshake_timeout`, `[upstream] mode = http|tcp`,
  `[server] drain_timeout`, `[mgmt] bind`, `[mgmt] allow`; new options
  `--mgmt-bind`, `-P/--pid-file`, `-V/--version`; new metrics
  (`pqtls_pq_available`, `pqtls_pq_rejected_total`, `pqtls_acl_denied_total`,
  `pqtls_upstream_up`, ...); the negotiation audit log at
  `/api/algorithms/negotiations`.

**Breaking Changes:**

1. `tls://` backends were never encrypted before — traffic was sent in
   plaintext. They now really use TLS and the backend certificate is
   verified (system CA store, or `[upstream] tls_ca`), so a backend with a
   self-signed or mismatched certificate now gets `502` until you configure
   its CA or `;sni=` name.
2. Configuration files are validated strictly: an invalid value (e.g.
   `port = abc`, a malformed ACL entry), an unknown section (`[TLS]`) or an
   unknown key (`require-pq`) now stops the server with a `file:line` message
   instead of being ignored. A `#` preceded by whitespace starts an inline
   comment, so a value can no longer contain ` #`.
3. Client-supplied `X-Forwarded-For`, `X-Real-IP`, `X-Forwarded-Proto`,
   `Forwarded` and `X-PQ-*` headers are removed. If this proxy sits behind
   a load balancer or another proxy, list it with `[listen] trusted_proxy`
   (or `--trusted-proxy`) so its forwarding headers are kept; otherwise they
   carry the address of that proxy. `_` spellings (`X_Forwarded_For`) are
   dropped even from trusted proxies. In http mode, input that is not HTTP/1.x
   (including h2c prior knowledge) is answered with `400`; use `--mode tcp`
   for other protocols.
4. `workers` now sets the number of acceptor threads (0 = one per CPU core, at
   most 4); concurrency is bounded by `max_connections` instead of by the
   worker count.
5. The default config path is `/etc/pq-tls-server/pq-tls-server.conf`
   (`/etc/pq-tls-server.conf` is still read if the former does not exist).
6. The management port binds **127.0.0.1** by default (before: 0.0.0.0). Set
   `[mgmt] bind = 0.0.0.0` or `--mgmt-bind 0.0.0.0` to reach it from other
   hosts, and restrict it with `[mgmt] allow`. `[mgmt] localhost_only` is a
   deprecated alias (true = 127.0.0.1, false = 0.0.0.0) and is no longer
   written by the dashboard. A management port that cannot be bound now stops
   startup. `[mgmt] enabled` defaults to true and `enabled = false` now really
   leaves only `/health` and `/metrics`.
7. The management API authenticates only with `Authorization: Bearer
   <token>`; the `mgmt_token` cookie is no longer set or accepted. Requests
   other than GET from another browser origin get `403`, unknown `/api/` paths
   a JSON `404`. Scripts that used the cookie must send the header.
   `/api/mgmt/status` reports the real version and `pq_available` /
   `pq_source` (`oqs_available` is a deprecated alias). Failed saves answer
   `500` with `saved:false`.
8. `-b`/`--backend` and `-T`/`--trusted-proxy` on the command line replace the
   config file's lists (before: they were added to them). Repeat the option to
   give several. Booleans set in the file still cannot be switched off from
   the command line.
9. The default TLS groups are `X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256`:
   the `/` makes the PQ hybrids a preference tuple of their own (OpenSSL 3.5+).
   An empty `groups =` now means this default (before: a list generated by the
   registry, without SecP256r1MLKEM768).
10. `SIGHUP` / `systemctl reload` re-reads the `[tls]` section of the config
    file (before: only the certificate, key, CA and OCSP files). `[tls]`
    edits that used to be ignored until a restart now take effect on reload;
    an invalid file is logged with `file:line` and the running configuration
    stays. Other sections still need a restart.
11. Daemon mode (`-d`) exits 1 when startup fails (before: 0), resolves
    relative paths against the start directory, and writes a pid file
    (`/run/pq-tls-server.pid` unless `--pid-file` / `[server] pid_file` names
    one) once the port is bound. A configured pid file is now also written in
    the foreground and held locked; a second instance with the same pid file
    refuses to start.
12. Certificates generated in the dashboard are written unencrypted with mode
    0600 (the server cannot load encrypted keys); `PQ_KEY_PASSPHRASE` is no
    longer read. `[mgmt] cert_store` (default `certs`) is relative to the
    working directory and may be outside `/etc/pq-tls-server`.
13. Dashboard saves write only the settings changed in the dashboard. Earlier
    versions also wrote command-line values into the file, so a config saved
    by 2.2.x may hold duplicated `backend` or `trusted_proxy` lines; check it
    once.
14. Log timestamps are ISO 8601 with UTC offset
    (`[2026-12-14T09:00:00+01:00] [INFO] ...`, JSON `"ts"` the same); adjust
    log parsers. The setup token and `AUDIT` lines now go to the configured log
    (`-l`, JSON, daemon mode) instead of stderr.
15. Benchmark output: `benchmark --format json` prints one JSON object and
    the banner goes to stderr; the CSV columns of `agility` / `bench_runner`
    replace `ci95_*` with `median`, `p25`, `p75` and `run_spread_pct`.
16. Library and plugin users (`pq_common`): plugin API version 2 (plugins must
    export `pq_plugin_api_version`, absolute paths only, trust checks before
    `dlopen`); the KDF-Concat combiner label is v3 with a length-prefixed
    context (derived keys change); registry X25519/P-256/P-384/Ed25519 secret
    keys include the public key; `pq_crypto_policy_t.prefer_hybrid` is gone.
17. Docker: the image has its own config with no backend (pass `--backend`),
    runs as UID 10001 (use `--user` for keys made by `gen-certs.sh`) and checks
    `GET /health` on port 9090. `docker-compose.yml` no longer mounts
    `etc/pq-tls-server.conf` and needs `PQ_UID`/`PQ_GID`. Helm: `backends` is
    required, the image tag defaults to the chart's appVersion, an ingress
    needs `ingress.tls` (or `ingress.allowInsecureHttp=true`).
18. Removed: the legacy read-only dashboard (`src/dashboard`), and the unused
    `src/server/tls_server_pq.c` and `src/common/pq_config.c`.

**Migration Steps:**

1. Rebuild dependencies with `scripts/build-deps.sh` (liboqs 0.11.0 → 0.15.0,
   oqs-provider 0.7.0 → 0.11.0), rebuild the server, and start it once in the
   foreground to see any configuration errors.
2. For a system install, run `sudo scripts/install.sh` again: it installs
   liboqs next to the binary and the new unit (writable config directory).
3. If you reach the dashboard or `/metrics` from another host, set
   `[mgmt] bind` and `[mgmt] allow`.
4. Replace `kill -HUP $(cat /var/run/...)` with `systemctl reload` or a pid
   file you set with `--pid-file`.
5. Check configs saved by the 2.2.x dashboard for duplicated `backend` /
   `trusted_proxy` lines.

---

### From v2.1.0 to v2.2.0

**What's New:**

- **Crypto-Agility Layer** — algorithm registry (catalogue for `/api/algorithms` and the benchmarks), plugin loading for `bench_runner`, registry policy for the generated group list; the negotiation audit log is fed by the handshake path since 2.3.0
- **ML-KEM Hybrid Benchmark Suite** — `bench_agility.c`, `bench_runner.c`, `benchmark-suite.sh`, `benchmark-analyze.py`
- **New Providers** — HQC-128/192/256 (code-based KEM, only with an HQC-enabled liboqs), ML-DSA-87, P-256, plus hybrid combiners (KDF-Concat, XOR)
- **New API Endpoint** — `/api/algorithms` returns the crypto-agility registry as JSON
- **TLS Groups Fix** — Only validated group names (X25519MLKEM768, X25519, prime256v1) are sent to OpenSSL (2.2.x still lost PQ key exchange this way; fixed in 2.3.0)

**Migration Steps:**

1. **Rebuild the binary** — New source files in `src/common/` and `src/benchmark/`. A rebuild is enough (the committed `static_assets.c` is current):
    ```bash
    cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
    ```

2. **No config changes required** — v2.2.0 is backward-compatible. The crypto-agility registry auto-initializes with built-in providers.

3. **Plugins** — the server does not load plugins. `bench_runner -p /absolute/dir` loads registry plugins for benchmarking. Plugin API version 2: export `const int pq_plugin_api_version = PQ_PLUGIN_API_VERSION;` and `pq_plugin_init()`. Directory and files must be owned by root or the current user and not group- or world-writable. Plugins resolve liboqs/OpenSSL symbols from the host process.

4. **CMakeLists.txt users** — If you use CMake directly, note that `pq_common` now links `-ldl`. Ensure your system has `libdl` available (standard on Linux).

**Breaking Changes:** None. v2.2.0 is fully backward-compatible.

---

### From v2.0.0 to v2.1.0

**What's New:**

- **HUD Dashboard Redesign** — Cyberpunk command-center aesthetic with 3-column grid layout, 9 real-data panels, cyan/fuchsia/emerald palette, glow effects (system fonts since 2.3.0)
- **Mesh Load Test Script** — 5-phase load testing tool (`scripts/mesh-load-test.sh`) with burst, sustained, ramp-up, and mesh simulation
- **New Dashboard Panels** — TLS Configuration, PQ Adoption ring, Data Transfer, Upstream Health, Live Handshake Log (terminal-style)
- **Responsive Layout** — 3 breakpoints for widescreen, tablet, and mobile

**Migration Steps:**

1. **Rebuild the binary** — Frontend assets have changed. A rebuild is enough (the committed `static_assets.c` is current):
    ```bash
    cmake --build build -j
    ```

2. **No config changes required** — v2.1.0 is a frontend-only update. Your existing config file and backend work unchanged.

3. **Clear browser cache** — The dashboard CSS/JS files have changed significantly. Hard-refresh (`Ctrl+Shift+R`) or clear cache to see the new HUD aesthetic.

**Breaking Changes:** None. v2.1.0 is fully backward-compatible.

---

### From v1.0.0 to v2.0.0

**What's New:**

- **Management Dashboard** — Full browser-based UI on the health port (replaces the read-only dashboard)
- **Certificate Management API** — Generate, upload, and hot-reload certs from the browser
- **Runtime-reloadable settings** — Rate limiter and ACL changes apply instantly, no restart
- **Config write-back** — Changes made in the UI are persisted to the INI config file
- **REST API** — Full config CRUD with token-based authentication
- **Real-time log viewer** — Stream logs in the browser with level filters and search
- **Log streaming** — Ring buffer log collector with SSE streaming
- **Embedded frontend** — Frontend assets compiled into the binary via `tools/embed_assets.sh`

**Migration Steps:**

1. **Rebuild the binary** — v2.0.0 has new source files in `src/mgmt/`. Rebuild from source.

2. **Config file is backward-compatible** — Your existing v1.0.0 config file works unchanged. Two new optional sections were added:

    ```ini
    [mgmt]
    # Auto-configured on first dashboard visit
    # enabled = true

    [health]
    # Previously just metrics, now serves the full management UI
    # port = 9090
    ```

3. **Health port behavior changed** — The health port now serves the full management UI instead of a read-only dashboard. Public monitoring endpoints (`/health`, `/metrics`, `/api/stats`, `/api/stream`) remain unauthenticated. Management endpoints require login (since 2.3.0 only with `Authorization: Bearer`, and the port binds 127.0.0.1 by default; `[mgmt] bind` changes it, and `[mgmt] enabled = false` leaves only `/health` and `/metrics`).

4. **Re-run the install script** (for system-wide installs):

    ```bash
    sudo scripts/install.sh
    ```

    This updates the binary and systemd service file. Your existing config file in `/etc/pq-tls-server/` will not be overwritten.

5. **Frontend** — The frontend is always embedded; regenerate `src/mgmt/static_assets.c` with `bash tools/embed_assets.sh` only after changing `src/mgmt/static` (the build refuses a stale one).

**Breaking Changes:** None. v2.0.0 is fully backward-compatible with v1.0.0 configurations and CLI flags.

---

## Uninstalling

### Binary / source install

```bash
# Remove the systemd service
sudo systemctl disable --now pq-tls-server
sudo rm /etc/systemd/system/pq-tls-server.service
sudo systemctl daemon-reload

# Remove the binary and the bundled libraries (use your --prefix)
sudo rm /usr/local/bin/pq-tls-server
sudo rm -f /usr/local/lib/liboqs.so* /usr/local/lib/ossl-modules/oqsprovider.so

# Remove config and logs
sudo rm -rf /etc/pq-tls-server
sudo rm -rf /var/log/pq-tls-server

# Remove the service user
sudo userdel pq-tls
```

### Docker

```bash
# Stop and remove containers
docker compose down

# Remove the image
docker rmi pq-tls-server
```

### Source / build directory

```bash
# Remove vendor dependencies and build artifacts
rm -rf vendor/liboqs vendor/oqs-provider build/ build-install/ certs/
```

---

## Author

**Vamshi Krishna Doddikadi** — [LinkedIn](https://www.linkedin.com/in/vamshivivaan)

## License

MIT — see [LICENSE](LICENSE).
