# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- The CLA check on pull requests failed at startup on every pull request:
  GitHub blocks the `pull_request_target` trigger on public repositories by
  default, and the CLA Assistant action needs it. `.github/workflows/cla.yml`
  now runs on `pull_request` with a read-only token and looks for the
  signature in `CLA_SIGNED.txt` that CLA.md asks for
  (`.github/scripts/cla_check.py`). Signatures are appended to that file,
  one block per contributor; the README badge links to CLA.md.

## [2.3.0] - 2026-12-29

This entry covers the 2.3.0 changes, the fixes from the audit of the 2.3.0
pull request and the fixes from the independent review of those fixes (both
December 2026; see SECURITY-ASSESSMENT.md). Upgrade notes: INSTALL.md →
"Upgrading" → "From v2.2.x to v2.3.0". docs/PROMISES.md lists each
documented promise and the test that checks it.

### Breaking changes
- The management (dashboard/metrics) port binds **127.0.0.1** by default:
  `[mgmt] bind` / `--mgmt-bind` to change it, `[mgmt] localhost_only` is a
  deprecated alias. A management port that cannot be bound stops startup.
- The management API authenticates only with an `Authorization: Bearer`
  header that carries the `token` returned by `POST /api/auth/login` (or
  `/api/auth/setup`); the `mgmt_token` cookie is no longer set or accepted.
  Login and setup from a browser Origin that matches neither Host, X-Forwarded-Host nor an
  `[mgmt] origin` entry (new, repeatable) get `403`; logins and requests
  without a session for a Host that is not an IP address, localhost or an
  `[mgmt] origin` host get `421` (DNS rebinding), so a dashboard reached by a
  host name needs `[mgmt] origin`; unknown `/api/` paths get a JSON `404`.
- Unknown config sections and keys, and keys above the first section, are
  errors (`file:line`), like invalid values; a `#` after whitespace starts an
  inline comment.
- `-b`/`--backend` and `-T`/`--trusted-proxy` on the command line replace the
  config file's lists instead of adding to them.
- Default TLS groups `X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256`: the
  hybrids form their own `/` preference tuple (OpenSSL 3.5+). An empty
  `groups =` means this default (before: a registry-generated list).
- `SIGHUP` / `systemctl reload` re-reads the `[tls]` section of the config
  file, not only the certificate files.
- Daemon mode exits 1 when startup fails and resolves relative paths against
  the start directory; it writes `/run/pq-tls-server.pid` unless a pid file
  is configured. A configured pid file is also written in the foreground and
  locked; in the foreground a failure only warns.
- `tls://` backends now really use TLS with certificate verification (they
  were plaintext).
- Client-supplied forwarding headers are removed (spellings with another
  separator, such as `X_Forwarded_For` or `X.Forwarded.For`, even from
  trusted proxies); in http mode, input that is not HTTP/1.x gets `400` and
  `CONNECT` gets `405` (never forwarded); a request body must average at
  least 500 bytes/s after `handshake_timeout`.
- `workers` sets the number of acceptor threads (0 = one per CPU core, at
  most 4); concurrency is bounded by `max_connections`.
- Default config path `/etc/pq-tls-server/pq-tls-server.conf`.
- Dashboard-generated private keys are unencrypted, mode 0600;
  `PQ_KEY_PASSPHRASE` is no longer read.
- Log timestamps are ISO 8601 with UTC offset, in text and JSON logs.
- `benchmark --format json` prints one JSON object; `agility`/`bench_runner`
  CSV/JSON replace `ci95_*` with `median`, `p25`, `p75`, `run_spread_pct`.
- Library and plugins: plugin API version 2 (`pq_plugin_api_version`,
  absolute paths, trust checks before `dlopen`); KDF-Concat label v3 with a
  length-prefixed context (derived keys change); registry
  X25519/P-256/P-384/Ed25519 secret keys include the public key (64/97/145/64
  bytes); `pq_crypto_policy_t.prefer_hybrid` removed;
  `pq_rate_limiter_capacity_denials()` replaced by
  `pq_rate_limiter_evictions()`; `pq_registry_load_plugins()` (directory
  scan) removed, `bench_runner -p` takes plugin files.
- Docker image: own config without a backend (`--backend` required), UID
  10001, an entrypoint (no CMD) that runs the server with a writable config
  copy in the volume `/var/lib/pq-tls-server`, `HEALTHCHECK` on `GET /health`
  of the configured `[health] port`; `docker-compose.yml` runs as
  `PQ_UID`/`PQ_GID` with the volume `state`. Helm chart 0.3.0: `backends`
  required, image tag = appVersion, an ingress needs `ingress.tls`,
  `service.type` no longer applies to the management Service
  (`service.mgmtType`, default `ClusterIP`).
- Management API: a backend list changed while `-b` is given is live but not
  saved (`saved:false`, warning); without a configuration file nothing is
  saved (`saved:false`, warning; `409` for restart-only changes); values the
  INI file cannot hold and unknown logging levels get `400`; anonymous
  `GET /api/algorithms` no longer lists the configured groups, and
  `policy.min_nist_level` is gone.

### Security
- **Post-quantum key exchange was silently disabled.** The crypto registry
  replaced the configured groups with a list OpenSSL rejects as a whole
  (`prime256v1` and `P-256` are the same group), so the server fell back to
  OpenSSL's classical defaults: PQ-capable clients negotiated plain X25519.
  Configured groups are now authoritative and each one is probed; unsupported
  groups are skipped with a warning naming the reason, and a loud error is
  logged if no PQ group remains.
- A PQ-capable client that sent only an X25519 or P-256 key share ended on a
  classical group; the default list now makes it retry with the PQ group.
- **`--require-pq` is enforced**: PQ-only groups, TLS 1.3 only, and every
  connection is re-checked after the handshake. Hot reloads can no longer
  drop the policy. Refused clients are counted in `pqtls_pq_rejected_total`
  (it stayed 0 before) and logged with the reason.
- **First-run setup takeover**: `/api/auth/setup` was unauthenticated on a
  dashboard listening on all interfaces; it now requires a one-time token
  written to the server log (also to the `-l` file, JSON logs and daemon
  mode; it went only to stderr).
- **Forwarded-header spoofing / request smuggling**: headers were injected
  only into the first read of a connection and client-supplied
  `X-Forwarded-For` / `X-PQ-*` were passed through. Every request is now
  rewritten by a framing-aware HTTP/1.1 parser that strips spoofed headers and
  rejects ambiguous requests (CL+TE, obs-fold, invalid chunking).
- Header-trust bypasses in http mode closed: a leading space/tab or other
  non-token first byte and the h2c prior-knowledge preface switched the
  connection to an unrewritten relay (now `400`); `Upgrade: h2c` is
  stripped; CL.0/TE.0 smuggling through `Content_Length` /
  `Transfer_Encoding` (now `400`); a client `X_Forwarded_For` /
  `X_Forwarded_Proto` behind a trusted load balancer could set `X-Real-IP`
  (now dropped); transfer codings with parameters (now `400`); the `200` to a
  request pipelined before a CONNECT opened the tunnel (responses are now
  matched to requests), and CONNECT is now answered `405` by the proxy and
  never forwarded (a backend that answered 200 to CONNECT and kept parsing
  HTTP, such as a Go catch-all handler, got every later byte unrewritten);
  managed headers spelled with `.` or another non-alphanumeric separator
  (`X.Forwarded.For`, read as `X_FORWARDED_FOR` by CGI-style gateways) passed
  through (now dropped, and such `Content-Length` / `Transfer-Encoding`
  look-alikes get `400`).
- **`tls://` backends were plaintext** (the flag was parsed but ignored);
  they now use TLS with certificate verification (see Added).
- Slowloris: `handshake_timeout` bounded each read only, so a ClientHello
  sent one byte at a time held a connection slot indefinitely; it is now a
  deadline for the whole handshake. TLS records and empty lines trickled after
  the handshake are cut by the idle and request-head timeouts, and a request
  body trickled after its head must average 500 bytes/s after
  `handshake_timeout` (one byte per idle timeout held a connection before).
- Management server: it handled one client at a time, so one silent or
  trickling client blocked `/health`, `/metrics` and the API indefinitely
  (the first fix, per-recv timeouts, did not hold). It now reads requests in
  a `poll()` loop with a 10 s deadline per request, answers probes, metrics
  and static files without blocking and runs API requests on 4 workers.
  Unauthenticated `OPTIONS /api/logs/stream` leaked a descriptor per request.
  Anonymous streams could take every stream slot (8 are now reserved for
  logged-in clients; anonymous ones are limited to 4 per address and 10
  minutes).
- The management port bound 0.0.0.0 by default and the TLS port's ACL and
  rate limiter did not cover it: it now binds 127.0.0.1, and `[mgmt] allow`
  restricts clients on every path of that port.
- Login limiter failed open when its table was full, also past 64 rotating
  addresses, and its 900 s escalation never triggered (now 256 sources, IPv6
  per /64; a source without failures is never refused and a full table
  replaces the least recently failed source; 300 s then 900 s lockouts). The
  first fix shared one bucket when the table was full, so failed logins from
  about 260 addresses locked the admin out of every address not yet tracked.
- TOTP replay window was shorter than the code validity (now the last
  accepted time step is kept, RFC 6238 5.2); with 2FA on, the login answer
  revealed a right password; codes must be exactly six digits.
- Audit lines could be forged with a newline in the user name and went only
  to stderr (now escaped and written to the server log).
- Same-site CSRF through the ambient session cookie (cookie removed, Bearer
  only; login and setup refuse foreign origins). `[mgmt] enabled = false` was
  ignored. The first Origin check refused every write behind a reverse proxy
  that rewrites Host (login included); it now accepts X-Forwarded-Host and
  `[mgmt] origin`. No Host validation: DNS rebinding reached the anonymous
  endpoints and could lock out 127.0.0.1 logins (now `421`).
- ACL-denied and rate-limited connections are refused by the acceptor before
  they take a `max_connections` slot or a thread; before, a flood from one
  blocked or limited address used up slots and threads meant for other
  clients.
- Rate-limit and ACL refusals are logged at most once a second, with the
  count, plus a summary about every 10 s. Before, every rate-limited
  connection wrote its own WARN line (about 2.2 MB/s of log from one flooding
  address), and ACL denials were logged only at debug level.
- The per-IP rate limiter limits IPv6 clients per /64, so one host can no
  longer get a fresh burst from every address in its /64. When its
  65536-entry table is full, it forgets the least recently seen client instead
  of refusing all new clients.
- Certificates from the dashboard: Apply overwrote the live certificate and
  key without a check or rollback and reported success; it now validates the
  pair and chain, keeps `.bak` copies and restores them if the TLS reload
  fails. Generate never produced a usable key; upload refused every store
  outside `/etc/pq-tls-server` and truncated PEMs over 8 KB.
- The upstreams API accepted backend hosts the config loader rejects, so a
  saved config could fail to load; hosts are now validated and read back.
- Dashboard: `escHtml` did not escape quotes and certificate file names were
  not escaped in the Apply dialog (script injection); Google Fonts were loaded
  from a CDN (the CSP now allows no other origin).
- JSON tokenizer read one byte past a string ending in a backslash.
- Plugin loader (`bench_runner -p`): absolute paths only; `-p` names plugin
  files (repeatable; the directory scan `pq_registry_load_plugins()` is
  removed); every directory entry on the path, symbolic links included, is
  trust-checked before `dlopen` (a symlink in an untrusted directory was
  followed before); ABI version checked before the entry point, complete
  providers only.
- Ed25519 registry provider signed with the stored public half without
  checking it against the seed (two signatures under different public keys
  reveal the private scalar); it now refuses a mismatch.
- TLS session tickets survived a change of the trusted client-CA file, so a
  client whose CA was removed from the bundle still resumed; the ticket keys
  are now renewed when the CA file contents change.
- Management API on 4 worker threads (second-round finding): concurrent saves
  failed, were written after a "not saved" answer, or installed an ACL that
  nobody sent (shared temp file names, a static ACL buffer, a shared undo
  snapshot). Changes now run one at a time, temp files are made with
  `mkstemp`, and the ACL is parsed per request.
- Certificate upload accepted a private key inside `cert_pem` (stored 0644
  and copied into the live certificate file); it is refused. A store name
  ending in `-key` overwrote another entry's private key; refused.
- KDF-Concat combiner gave the same key for an empty context and the
  context `pq-tls-hybrid-v1` (label v3, length-prefixed context).
- Library modules: HPACK out-of-bounds read and decoder desync; HTTP/1.1
  parser smuggling gaps; heap overflow in the HQC provider; hybrid HPKE
  ignored the ML-KEM secret. (HPACK, `src/http/http_parser.c` and the HQC
  provider are not used by the server.)
- ACL updates opened an allow-all window; config writer allowed line
  injection and dropped `require_pq` on save.
- Admin API: wildcard CORS removed; CSP, X-Frame-Options, nosniff added.

### Added
- OpenSSL 3.5+ native ML-KEM support (oqs-provider loaded only when needed);
  default groups `X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256`.
- Per-connection threads bounded by `max_connections`; handshake deadline,
  per-request head and idle timeouts; graceful drain on SIGTERM
  (`[server] drain_timeout`); IPv6 listen and backend addresses; `502` when the
  backend closes before answering the first request, `504` when an answer is
  still owed after `[upstream] timeout`.
- `[tls] require_pq`, `[tls] handshake_timeout`, `[upstream] mode = http|tcp`,
  `--mode`, `X-Forwarded-Proto` / `X-Real-IP` headers, ALPN `http/1.1`.
- `[mgmt] bind`, `--mgmt-bind`, `[mgmt] allow`, `[mgmt] origin` (repeatable,
  for the Origin and Host checks of the management port); `-P`/`--pid-file`;
  `-V`/`--version`.
- OCSP stapling from a pre-fetched response (`[tls] ocsp_response`,
  `--ocsp-response`), validated against the certificate and its issuer,
  withdrawn once stale; `pqtls_ocsp_stapling` and
  `pqtls_ocsp_next_update_timestamp_seconds` metrics.
- TLS to backends: `tls://host:port`, optionally `;sni=NAME`; verified
  against the system store or `[upstream] tls_ca`, client certificates via
  `tls_cert`/`tls_key`, `tls_verify = false` for testing. The backend
  connection offers the frontend's groups (post-quantum first) and the
  negotiated group is logged; `pqtls_backend_tls_failures_total` metric.
- Trusted upstream proxies (`[listen] trusted_proxy`, `--trusted-proxy`):
  for connections from a load balancer, its `X-Forwarded-For` chain is kept
  and extended and `X-Real-IP` is resolved from it.
- Prometheus metrics: `pqtls_pq_available`, `pqtls_pq_required`,
  `pqtls_pq_rejected_total`, `pqtls_acl_denied_total`,
  `pqtls_rate_limited_total`, `pqtls_rate_limiter_tracked_ips`,
  `pqtls_rate_limiter_evictions_total`, `pqtls_overload_rejected_total`,
  `pqtls_bad_requests_total`, `pqtls_max_connections`,
  `pqtls_uptime_seconds`, `pqtls_build_info`,
  `pqtls_upstream_up{backend="host:port"}`; `/api/stats` field `acl_denied`.
- Negotiation audit log fed by the handshake path (last 1024 handshakes, in
  memory; clients refused by `--require-pq` recorded with `accepted:false`)
  and `GET /api/algorithms/negotiations` (authenticated); `/api/algorithms`
  gains `tls`, `policy`, `negotiation_log` and `self_test_failures`
  sections (start-up self-test failures of registry providers are logged at
  ERROR, not fatal).
- `/api/mgmt/status`: real version, `pq_available`, `pq_source`,
  `oqs_provider_loaded`, `openssl_version` (`oqs_available` kept as a
  deprecated alias); `/api/auth/status` and failed 2FA logins report
  `totp_required`; `/api/stream` accepts an optional Bearer token;
  `GET /api/config` reports `config_file` and `config_writable`.
- Dashboard: 2FA code field on the login form; IPv6 ACL entries; ML-DSA-65
  and RSA-2048 self-signed certificates; `PQ: AVAILABLE/REQUIRED/UNAVAILABLE`
  status.
- `benchmark` rewrite: `--impl auto|openssl|liboqs|all`, `--warmup`,
  `--handshakes`, TLS 1.3 handshake timing per group, implementation labels,
  median/p95; on OpenSSL 3.0–3.4 it loads oqs-provider and times the PQ
  groups and handshakes TLS uses (rows name the provider); `agility -r/-c`
  and signature benchmarks; `bench_runner` built by CMake; registry entries
  SecP256r1MLKEM768 and SecP384r1MLKEM1024 and a P-384 provider.
- RFC 9180-compliant HPKE (test vectors), X-Wing-style hybrid combiner;
  cross-implementation tests against OpenSSL (HPKE, ML-KEM, ML-DSA, the TLS
  hybrids).
- End-to-end suites `tests/e2e/e2e.sh`, `tls.sh`, `proxy.sh`, `security.sh`,
  `mgmt-server.sh`, `mgmt-api.sh`, `frontend.sh`, `crypto-bench.sh` and
  `packaging.sh`; unit suites for the HTTP rewriter, TLS policy, OCSP,
  management auth/JSON, config writer, certificate manager and crypto (plus
  HPACK, graceful drain and master/worker, which test library modules the
  server does not use). CI matrix on OpenSSL 3.0 + oqs-provider and OpenSSL
  3.5 native, cppcheck, CodeQL, Dependabot; CI runs every `tests/e2e/*.sh`
  suite on every leg with `E2E_REQUIRE_PQ=1` and `E2E_REQUIRE_BROWSER=1`,
  tests the image, compose and Helm chart, and runs `scripts/install.sh` on
  release tags and manual runs.
- `scripts/build-deps.sh` + `scripts/deps.env`: pinned, checksum-verified
  dependencies; `scripts/gen-certs.sh --group GROUP`; `.env.example`; Helm:
  self-signed default certificate, `ingress.tls`, seccomp `RuntimeDefault`,
  config checksum annotation.
- Docker: entrypoint with a writable config copy in the volume
  `/var/lib/pq-tls-server` (dashboard setup persists; certificates made in
  the dashboard go to `/var/lib/pq-tls-server/certs`); HEALTHCHECK reads the
  configured `[health] port`. compose: named volume `state`. Helm chart
  0.3.0: init container + emptyDir / `persistence.existingClaim`,
  `service.mgmtType` (default `ClusterIP`), `mgmtAllow`, the ingress hosts as
  `[mgmt] origin`, integer rendering, `serviceAccount.automount` false.
- `.gitattributes` (LF scripts, byte-exact dashboard assets); `make`,
  `make test` and `make test-registry` build again (the Makefile reads its
  source lists from CMakeLists.txt, and `make test-registry` builds the
  plugin-loader test plugins).

### Changed
- liboqs 0.11.0 → 0.15.0 (minimal ML-KEM/ML-DSA build), oqs-provider
  0.7.0 → 0.11.0; Docker image on Debian 13 (OpenSSL 3.5), UID 10001,
  digest-pinned base, `WORKDIR /etc/pq-tls-server`.
- Strict configuration parsing with `file:line` errors (values, sections,
  keys, `[acl]` entries); default config path
  `/etc/pq-tls-server/pq-tls-server.conf`.
- TLS changes from the management API apply live and roll back on failure.
- One logger for every runtime message (setup token, `AUDIT` lines, backend
  connect errors at debug level instead of syslog); ISO 8601 timestamps.
- Dashboard saves write only the settings changed in the dashboard and keep
  the rest of the file (comments included, also the inline comment of a
  changed line); command-line options are no longer written into the config
  file. A failed save answers `500` with `saved:false` and the reason;
  first-run setup creates no account when it cannot save. Without a
  configuration file the account and changes are kept in memory with a
  warning (the `/etc/pq-tls-server/pq-tls-server.conf` fallback for saves is
  gone). Management API changes run one at a time; GETs in parallel.
- `[mgmt] enabled` defaults to true and is honoured.
- Reloads are serialized; TLS session ticket keys survive reloads (renewed
  when `client_auth`, the CA file path or its contents change, and after
  12 h). `PUT /api/config/tls` and `SIGHUP` are ordered against each other.
  `SIGHUP` warns that `[mgmt]` and `daemonize` changes need a restart.
- An OCSP response for another certificate is no longer fatal (warned, not
  stapled); an already expired response is not reported as good;
  `pqtls_ocsp_next_update_timestamp_seconds` is +Inf without nextUpdate.
- `pqtls_max_connections` and `/api/stats` report the limit in force.
- Chart.js 4.4.1 is committed and embedded; the build checks that
  `static_assets.c` is current; `build-deps.sh` downloads no Chart.js.
- `install.sh` builds the pinned deps as the calling user, installs liboqs
  (RUNPATH `$ORIGIN/../lib`) and, on OpenSSL < 3.5, oqs-provider, and honours
  `--prefix`; the systemd unit has a writable config directory,
  `WorkingDirectory`, and `StartLimit*` in `[Unit]`.
- Registry: classical algorithms report NIST level 0; TLS concatenation
  combiners describe the TLS groups exactly; `pq_negotiation_log_entry_t`
  holds copied strings.
- Scripts are executable; demo certificates are valid to 2036; the Windows
  launchers no longer contain the author's path; CI pins actions by SHA.
- The library modules `epoll_reactor`, `graceful_drain`, `master_worker`,
  `http_parser`, `conn_pool`, `h2_frame` and `hpack` are no longer linked
  into `pq-tls-server` (only into the unit tests); `cmake --install` bundles
  only `liboqs.so*`; CI and the Docker image build from the committed
  `static_assets.c` (CI checks it with `embed_assets.sh --check`).
- The dashboard CSP allows no inline script (`script-src 'self'`); the
  session token is kept in `sessionStorage` instead of `localStorage`.

### Fixed
- Large responses truncated when the backend closed; lost responses after a
  client half-close with close_notify, and (now also) with a bare TCP FIN in
  http and tcp mode, where the lost bytes were counted as sent; tcp-mode
  backend half-close lost later client data; live log viewer never received
  data; log stream URL auth broken; benchmarks timed failing Ed25519
  signatures; ~5% of RSA-2048 key generations failed; version string
  mismatch (`--help` and `/metrics` said 2.3.0, `/api/mgmt/status` and the
  dashboard 2.0.0 until this round).
- Drain dropped in-flight requests whose backend took more than about 1 s;
  the head timer was not reset between pipelined requests (`408` for active
  clients); backend DOWN was not logged on failed connects;
  `unix:/path;weight=N` made `;weight=N` part of the socket path;
  `http_parser` rejected a head followed by more than 8 KiB in one call.
- `-fFILE`, `--conf FILE` and `-vf FILE` silently did not load the config;
  overlong CLI strings were cut short; a malformed `[acl]` entry had no
  `file:line`.
- Group reporting: aliases reported as unsupported, `DEFAULT` as classical,
  `?bogus` as offered; the require_pq message named the wrong cause.
- `PUT /api/config/acl` with only a mode deleted the entries;
  `/api/logs/recent` was empty for a full ring; ML-DSA keys listed as
  `Unknown(-1)`; header names were case-sensitive and query strings broke API
  routing; the legacy dashboard fallback reintroduced fixed issues.
- Dashboard: broken in source builds (Chart.js not embedded); rejected or
  rolled-back saves shown as success; a wrong password showed no error; no
  2FA code field (TOTP admins locked out of the UI); setup wizard step 3
  values silently dropped (step removed); Logs filters applied only to new
  lines; TLS page mislabelled groups, could not re-add the default PQ groups,
  did not understand `/` tuples and showed wrong "Requires Restart" badges;
  "OQS: INACTIVE" and hard-coded ML-KEM-768/X25519 labels; a missing asset
  returned `index.html` instead of `404`.
- `benchmark` JSON/CSV stdout was not parseable and junk arguments were
  accepted; it timed liboqs while TLS on OpenSSL 3.5+ uses OpenSSL's ML-KEM;
  classical baselines were inflated by key re-imports; no warm-up; export
  failures were silent; HPKE tests missed AES-256-GCM and ML-KEM bugs.
- Packaging: the Helm chart could not render (`gt` type error), had an empty
  self-signed placeholder and an ingress without TLS; `docker run` and
  `docker compose up` failed with the `gen-certs.sh` key and compose never
  reached its backend; the installed binary could not load liboqs and had no
  PQ on OpenSSL 3.0; `install.sh` ignored `--prefix` in the unit; scripts
  were not executable; `benchmark-suite.sh` and `mesh-load-test.sh` did not
  run; the Docker `HEALTHCHECK` counted as a failed TLS handshake.
- The graceful drain / GOAWAY / connection-pool fixes and the master process
  restarting fast-crashing workers (listed here before) are in library
  modules the server does not use; the server's drain is the one in
  `connection_manager.c` (fixed above).
- Found by the independent review of the fixes above (December 2026):
  - TLS: `SIGHUP` with an unusable config file (or `[tls]` settings that
    cannot be loaded) no longer skips the certificate files: they are
    re-read with the running settings; `groups = DEFAULT` and `-name`
    entries work with `require_pq`; `pqtls_pq_rejected_total` no longer
    counts PQ-capable clients without a common group; the TLS handshake with
    a `tls://` backend is bounded by `connect_timeout` as a whole (it was per
    read); in daemon mode the default certificate store resolves against the
    start directory (it resolved against `/`); log level, `require_pq` and
    the config path are no longer read without the config lock.
  - Proxy: the idle timeout cut slow but steady readers and backends (in tcp
    mode the data was truncated silently); a bad request in the same read as
    a valid head, or pipelined behind valid requests, gets its `400` after
    the earlier responses instead of an empty reply; an empty line after a
    request triggered a false `408` while the backend was still answering; a
    drain-timeout close was logged as a backend `502`; tracking one-byte
    chunked responses costs a quarter of the CPU it did.
  - Management API: a value set back after a `SIGHUP` was answered
    `saved:true` but not saved; `PUT /api/config/tls` could lose to a
    concurrent `SIGHUP`; `-b` backend lists were written over the file's own
    list; setup without a config file failed with `500`; values with ` #` or
    trailing spaces were applied but saved differently, and a changed line
    lost its inline comment (now `400` and kept); an unknown logging level
    was ignored (now `400`); `config_writable` reported file writability, not
    whether the directory allows a save; symlinked `[tls] cert`/`key`
    (certbot `live/`) were replaced by regular files on apply or rollback
    (the symlinks are kept now); save errors now carry the loader's reason;
    anonymous `/api/algorithms` showed the configured groups.
  - Management server: a closed log stream kept its slot until log lines
    arrived (8 Logs visits on a quiet server broke the live views); a full
    connection table evicted requests still arriving; bare-LF requests
    waited 10 s for a `408`, whitespace before `:` was accepted, `HEAD
    /health` was `404`; a leftover `localhost_only` line is reported at
    startup.
  - Dashboard: undefined CSS variables (upstream health, expiry and log
    colours, toggles); `/favicon.ico` `404`; the Certificates page offers
    the server's key types (ML-DSA-65) and disables Apply without a key; the
    UI warns when settings cannot be saved (`config_writable`, `saved:false`)
    instead of showing success.
  - Crypto and benchmarks: the negotiation audit log showed PQ groups in
    `client_groups` as hex (`0x11ec`) and never recorded clients refused by
    `--require-pq`; `benchmark` on OpenSSL 3.0–3.4 never timed the PQ groups
    TLS uses; start-up self-test failures were silent.
  - Packaging: a pid file that could not be written stopped a foreground
    server (and the sample config suggested one the systemd unit cannot
    write); `make` / `make test` no longer linked; the Docker HEALTHCHECK was
    unhealthy for a mounted config without `[health] port = 9090`; no
    shipped container deployment could save the dashboard setup; Helm
    rendered numbers >= 1e6 in scientific notation (crash loop),
    `serviceAccount.create=false` rendered a ServiceAccount named `default`,
    and `service.type` also published the management Service; the liboqs
    install copied the whole library directory tree; no `.gitattributes`
    (CRLF checkouts broke the scripts and the asset check); the OpenSSL 3.0
    `-Werror` CI leg did not compile (unused `g_aeads`).

### Removed
- `src/tls/oqs_tls_integration.*` (never built; used APIs removed from liboqs).
- The legacy read-only dashboard (`src/dashboard`) and its fallback.
- The unused `src/server/tls_server_pq.c` and `src/common/pq_config.c`.
- The `mgmt_token` session cookie, the `PQ_KEY_PASSPHRASE` variable, the
  compile-time `/etc/pq-tls-server` certificate-store restriction, the
  Chart.js download and the Google Fonts links.
- The CONNECT tunnel of http mode (CONNECT gets `405`); the dashboard's inline
  event handlers; `pq_registry_load_plugins()`; `/api/algorithms`
  `policy.min_nist_level` and the unused mapping of `require_pq` onto the
  registry policy; the Docker image's `CMD`; `xxd` and the asset regeneration
  in CI and the Dockerfile.

### Known issues
- The CI workflow that runs every end-to-end suite has not run on GitHub yet.
  The `/` group tuples need OpenSSL 3.5+; OpenSSL 3.2–3.4 was not built.
- A container emulation of the CI legs (the workflow's steps run in
  `ubuntu:24.04` with OpenSSL 3.0.13 + oqs-provider, Debug and Release
  `-Werror`, and in `debian:trixie` with OpenSSL 3.5.10 and Chromium, Debug)
  passed every step: 867 checks passed, 0 failed, 25 skipped on Ubuntu; 491
  passed, 0 failed, 7 skipped on Debian. Skipped there: the Docker, compose,
  Helm and `systemd-analyze` sections (no Docker or systemd inside the
  containers; the Docker sections passed in a separate run on the host),
  the browser checks on Ubuntu (no Chrome in that image), checks that need
  OpenSSL 3.5 features on 3.0 (preference tuples, ML-DSA in the CLI,
  `DEFAULT` with PQ), git file modes (an exported tree), and on the Debug
  Ubuntu leg the check "...while the throttled address stays throttled",
  because 300 logins with the deliberately slow password hash took 338 s,
  longer than the 300 s lockout. Three checks that failed in the first
  emulation were test problems and are fixed (an OpenSSL 3.0 client offering
  no PQ group to a `require_pq` server, a log pattern, the lockout timing).
- A request body slower than 500 bytes/s on average (after
  `handshake_timeout`) is cut; the rate is not configurable.
- Open items from the audit and the review are listed in
  SECURITY-ASSESSMENT.md.

## [2.2.1] - 2026-06-18

### Security
- **Comprehensive security hardening** — 37 findings resolved (2 Critical, 11 High, 13 Medium, 11 Low)
  - Per-IP rate limiter with escalating lockout (5 failures -> 5s, 10 failures -> 900s) on management login *(correction: the code locked out for 300 s after 5 failures and the 900 s escalation did not trigger until 2.3.0)*
  - --require-pq (-Q) flag for fail-closed enforcement — server exits if OQS provider cannot load *(correction: it was not enforced per connection, and reloads could drop it, until 2.3.0)*
  - Removed hardcoded key passphrase — now requires PQ_KEY_PASSPHRASE environment variable *(since 2.3.0 dashboard-generated keys are unencrypted with mode 0600, because the server cannot load encrypted keys, and PQ_KEY_PASSPHRASE is not used)*
  - All 24 atoi() calls replaced with validated strtol() across the codebase
  - TOTP replay protection with 8-slot buffer, OPENSSL_cleanse() on secret memory *(correction: it covered only 60 of the 90 s a code is valid; fixed in 2.3.0)*
  - Session cookie Secure flag, HttpOnly enforced *(the cookie was removed in 2.3.0; the API takes only Bearer tokens)*
  - Atomic open()+fdopen() for all file writes (cert_manager, config_writer) — eliminates TOCTOU races
  - Path traversal validation + length limits on certificate names
  - Audit logging: LOGIN_SUCCESS, LOGIN_FAIL, LOGIN_BLOCKED, TOTP_FAIL to stderr *(through the server log, with the user name escaped, since 2.3.0)*
  - Full vulnerability assessment report available in VULNERABILITY-REPORT.md

### Fixed
- **OQS Provider loading** — server now auto-detects and loads oqsprovider.so when OPENSSL_MODULES is set
  - Removed stale oqs_tls_integration.c dead path — provider now loaded via OpenSSL 3 provider API
  - Hybrid key exchange groups (X25519MLKEM768, X25519MLKEM512, X25519MLKEM1024) validated against loaded provider capabilities
  - oqs_available status correctly reported in dashboard /api/mgmt/status and HUD status bar

### Changed
- OQS Provider compatibility: tested with liboqs 0.11.0 + oqsprovider 0.11.0
- Dashboard static asset embedding rebuilt for SPA fallback routing
- VPS deployment validated with full PQ-TLS traffic test (7/7 connections = 100% PQ negotiations) *(correction: this cannot be reproduced from the repository; with its default configuration 2.2.x fell back to classical key exchange, see 2.3.0 Security)*


## [2.2.0] - 2026-03-29

### Added
- **Crypto-Agility Layer** — Pluggable provider interface for runtime algorithm management
  - Algorithm registry (`crypto_registry.c`) with dynamic provider registration, lookup, and enumeration
  - Plugin loading via `dlopen()` — drop `.so` files into a plugin directory for automatic registration *(correction: only `bench_runner -p` loads plugins; the server has no plugin directory and never loaded them)*
  - Policy engine with configurable minimum NIST level, hybrid preference, and classical-only fallback *(correction: the server had no setting for it and it never affected TLS; `prefer_hybrid` was unused and is removed in 2.3.0)*
  - Negotiation audit log — ring buffer recording every TLS algorithm negotiation with timestamps *(not fed by the server until 2.3.0)*
  - Dynamic TLS groups string generation from registry with deduplication *(the generated list lacked SecP256r1MLKEM768; since 2.3.0 the server no longer uses it)*
  - JSON capability reporting endpoint (`/api/algorithms`) for runtime algorithm enumeration
- **ML-KEM Hybrid Benchmark Suite** — Comprehensive crypto-agility benchmarking
  - `bench_agility.c` / `bench_agility.h` — benchmarks for registry operations, provider lookups, hybrid KEM flows *(correction: benchmarks of the registry's KEM and hybrid providers; no lookup benchmarks; signatures since 2.3.0)*
  - `bench_runner.c` — standalone benchmark runner (excluded from server binary; Makefile `bench`, built by CMake since 2.3.0)
  - `scripts/benchmark-suite.sh` — automated benchmark execution with multiple output formats *(it could not find bench_runner and did not run until 2.3.0)*
  - `tools/benchmark-analyze.py` — Python analysis tool for benchmark result comparison *(the file is `scripts/benchmark-analyze.py`)*
- **New KEM Providers** — Built-in providers registered via `crypto_builtins.c`
  - ML-KEM-512, ML-KEM-768, ML-KEM-1024 (lattice-based, FIPS 203)
  - X25519, P-256 (classical ECDH)
  - HQC-128, HQC-192, HQC-256 (code-based, NIST round 4 candidate) *(registered only by `bench_runner`, and only with an HQC-enabled liboqs; the server never registered them, and the pinned liboqs 0.15 since 2.3.0 has no HQC)*
- **New Signature Providers** — ML-DSA-44, ML-DSA-65, ML-DSA-87 (FIPS 204), Ed25519
- **Hybrid Combiners** — KDF-Concat and XOR key combination methods
- **Hybrid KEM Pairs** — Pre-defined combinations (X25519+ML-KEM-768, X25519+ML-KEM-512, X25519+ML-KEM-1024, P-256+ML-KEM-768) with per-pair TLS group validation

### Fixed
- TLS groups string included names not recognized by oqs-provider 0.7.0 (`X25519MLKEM512`, `X25519MLKEM1024`, `P256MLKEM768`) causing `SSL_CTX_set1_groups_list()` to fail — unvalidated hybrids now excluded from groups string
- Classical P-256 TLS group name changed from `P-256` to `prime256v1` (OpenSSL's accepted group name)
- Groups string generation now skips empty `tls_group` entries and deduplicates names

### Changed
- CMakeLists.txt version bumped to 2.2.0
- `pq_common` library now links `-ldl` for `dlopen()` plugin support
- COMMON_SOURCES expanded with 7 new crypto-agility source files
- BENCHMARK_SOURCES expanded with `bench_agility.c`

## [2.1.0] - 2026-03-29

### Added
- **HUD Dashboard Redesign** — Complete cyberpunk/command-center aesthetic overhaul
  - Pure black background with cyan grid overlay, glow effects, and scanline animations
  - JetBrains Mono monospace typography with uppercase tracking labels *(loaded from Google Fonts; replaced by system fonts in 2.3.0)*
  - 3-column HUD grid layout (3fr / 6fr / 3fr) optimized for widescreen monitors
  - Cyan (#06b6d4), fuchsia (#d946ef), emerald (#10b981) accent palette with glow shadows
  - Corner bracket decorations on cards, shimmer bars, and dot-pulse status indicators
  - Sidebar restyled with bracket navigation icons `[>]` and gradient logo `[ PQ-TLS ]`
- **New Dashboard Panels** — 9 real-data panels replacing the basic metric cards + 2 charts layout
  - TLS Configuration panel — key exchange groups, TLS version, session cache, client auth, cert expiry (from `API.getConfig()` + `API.listCerts()`)
  - PQ Adoption ring — conic-gradient ring showing post-quantum vs classical percentage
  - System Info panel — PID, workers, rate limited count
  - Connections chart — 60-point rolling line chart (cyan)
  - Throughput chart — live KB/s line chart (emerald)
  - Live Handshake Log — terminal-style log with colored `[OK]`/`[WARN]`/`[INFO]` tags from SSE stream
  - PQ vs Classical doughnut chart — fuchsia vs amber, 70% cutout
  - Data Transfer panel — live bytes in/out/total from SSE stream
  - Upstream Health panel — per-backend health bars with dot status indicators
- **Mesh Load Test Script** (`scripts/mesh-load-test.sh`) — 5-phase load testing tool
  - Phase 1: Recon — connectivity check with 5x retry, TLS cipher probe, mgmt API check, baseline snapshot
  - Phase 2: Burst — N simultaneous connections (default 50)
  - Phase 3: Sustained — continuous load at fixed concurrency for N seconds (default 20 conc x 30s)
  - Phase 4: Ramp-Up — staircase 5→40 concurrency with ok/fail/latency per level
  - Phase 5: Mesh — N simulated nodes (default 4) with different traffic patterns (steady/burst/trickle/mixed)
  - Final report with success rate, PQ vs classical counts, latency percentiles (min/avg/p50/p95/p99/max)
  - Zero dependencies beyond curl, awk, and flock — works on minimal Linux distros (Arch, Alpine)
  - Supports `--phase`, `-c`, `-d`, `--nodes`, `-r`, `-t`, `-v` flags for granular control
- **Responsive Dashboard** — 3 breakpoints for different screen sizes
  - `>1200px`: full 3-column HUD grid
  - `901–1200px`: center full-width, left+right side-by-side below
  - `<900px`: single column stack
  - `<768px`: sidebar collapses to 60px icons-only mode

### Changed
- Dashboard subtitle changed from "Command Center" to "Management"
- Chart.js colors updated: connections=#06b6d4 (cyan), throughput=#10b981 (emerald), PQ doughnut=#d946ef (fuchsia)
- Chart.js config: tension 0.4, borderWidth 1.5, pointRadius 0, doughnut cutout 70%
- Login/setup wizard overlay restyled with black background and cyan→fuchsia gradient
- All CSS custom properties renamed to cyberpunk palette (--bg-primary: #000, --accent-blue: #06b6d4, etc.)

### Removed
- Quantum Core animated SVG panel (decorative, no real data) — replaced with TLS Configuration panel
- Security Radar CSS spinner (fake blocked counter) — replaced with Data Transfer panel
- "Command Center" subtitle — replaced with "Management"
- `renderQuantumCore()`, `updateQuantumCoreState()`, `formatBytesShort()` dead code
- `.quantum-core-container`, `.radar-container`, `.radar-sweep`, `.radar-threat-count` dead CSS

### Fixed
- OQS status showed "INACTIVE" on dashboard — was reading `oqs_enabled` instead of `oqs_available` from backend API
- Load test script: curl `-w` + `|| echo` produced double output ("000000") — removed `|| fallback`
- Load test script: `bc` dependency not available on Arch Linux — replaced with `awk` for float math
- Load test script: `python3` dependency for JSON parsing — replaced with `grep`-based `json_int()`
- Load test script: `set -e` + background jobs caused premature script exit — switched to `set -uo pipefail`
- Load test script: division by zero in `progress_bar()` when total=0 — added guard
- Load test script: `seq 1 0` produced broken progress bar — replaced with for-loop char building
- Load test script: `date +%s%N` not portable — switched to `date +%s` with curl's `time_total`
- Load test script: tmpfile per request caused I/O contention — replaced with `-o /dev/null`
- Load test script: `hostname` command missing on Arch — added fallback chain (`/etc/hostname` → `$HOSTNAME` → `uname -n`)
- Load test script: stale progress in sustained phase — recalculate elapsed from wall clock after each wave

## [2.0.0] - 2026-03-25

### Added
- **Management Dashboard** — Full browser-based management UI on the health port (:9090)
  - SPA frontend with hash-based routing, dark theme, vanilla JavaScript
  - First-run setup wizard with admin account creation
  - Login with PBKDF2-SHA256 password hashing, in-memory session tokens
  - Dashboard page with live metrics, charts (Chart.js 4.4.1), SSE streaming
  - TLS/SSL configuration page — view cert details, set groups, reload certs
  - Upstream backend management — add/edit/remove backends, view health
  - Security page — runtime-reloadable rate limiting and ACL management
  - Server settings page — listen address, workers, logging configuration
  - Certificate store — upload PEM certs, generate self-signed, apply + reload
  - Real-time log viewer with level filtering, search, and download
  - Restart server from the UI with graceful shutdown via `execve()`
- **Config write-back** — Atomic INI file save (tmp + rename) from management UI
- **Runtime-reloadable settings** — Rate limiter and ACL changes apply instantly without restart
- **Certificate management API** — Generate self-signed certs, upload PEM, apply + hot-reload
- **Log streaming** — Ring buffer log collector with SSE streaming to browser
- **REST API** — Full config CRUD, cert ops, management ops with token-based auth
- **Embedded assets** — Frontend compiled into the binary via `tools/embed_assets.sh`
- Self-restart capability via `execve("/proc/self/exe", ...)`
- Backward-compatible monitoring endpoints (no auth): `/api/stats`, `/metrics`, `/health`, `/api/stream`

### Security
- Path traversal protection on all certificate file operations
- Constant-time username and password comparison (CRYPTO_memcmp)
- JSON builder with proper string escaping (control chars, RFC 8259)
- Input validation on all API endpoints
- HttpOnly + SameSite=Strict session cookies *(removed in 2.3.0: Bearer tokens only)*
- PBKDF2-SHA256 with 100,000 iterations for password storage *(600,000 since 2.2.1)*

### Fixed
- Dashboard uptime resets on tab switch — now uses server-side `uptime_seconds` from SSE stream instead of client-side timer
- Dashboard empty on first load — fetches `/api/stats` immediately on init instead of waiting for first SSE event
- Demo backend BrokenPipeError spam — suppress broken pipe and connection reset errors from proxy disconnect
- Session eviction now correctly evicts the oldest session (was always slot 0)
- HTTP request parsing now loops on `recv()` until full body is received
- Thread-safe `strtok_r` used instead of `strtok` in cert generation
- Certificate serial numbers now use random values per RFC 5280
- Write errors checked before atomic rename in config save
- Certificate apply uses temp files + rename for safer operation
- ACL mode read inside mutex to prevent race condition
- Management thread is joinable (not detached) to prevent use-after-free on shutdown
- Proper cleanup ordering for mutexes and atomic flags

### Changed
- Health port now serves the full management UI instead of read-only dashboard
- `connection_manager.h` — added `restart_pending`, `start_time` fields
- `server_config.h` — added management fields (admin credentials, cert store path)
- Build system updated with management module sources and includes

## [1.0.0] - 2026-03-21

### Added
- Post-quantum TLS 1.3 termination proxy with X25519MLKEM768 hybrid key exchange
- Multi-threaded connection handling with SO_REUSEPORT *(correction: SO_REUSEPORT was never used; the listening socket uses SO_REUSEADDR)*
- Bidirectional HTTP/TCP proxy relay using poll()
- INI-based configuration with CLI override support
- Round-robin load balancing across multiple upstream backends
- Health/metrics HTTP endpoint (JSON)
- Systemd service with security hardening
- Docker and docker-compose support
- Certificate generation helper script
- System-wide install script
- Post-quantum crypto library: ML-KEM (FIPS 203), ML-DSA (FIPS 204), HPKE (RFC 9180), hybrid key exchange
