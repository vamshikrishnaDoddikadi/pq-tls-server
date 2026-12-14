# PQ-TLS Server — Comprehensive Security Assessment Report

> **Date:** 2026-06-18  
> **Methodology:** SAST (cppcheck 2.17.1) + pattern grep scans + manual code review + dependency CVE scan  
> **Assessor:** Automated expert review via C/C++ vulnerability auditing framework  
> **Scope:** 51 source files (43 src/, 8 tests/), 3 dependency trees  
> **Updated:** Post-remediation from prior VULNERABILITY-REPORT.md (all 16 prior findings fixed); remediation status refreshed in December 2026 after the audit of the 2.3.0 pull request and the independent review of its fixes (see the next sections)

---

## Remediation Status (2.3.0, unreleased; December 2026)

"Test" names the regression test or end-to-end check that covers the fix
(unit tests run with `ctest`; `tests/e2e/*.sh` start real servers).

| ID | Status | Resolution | Test |
|----|--------|------------|------|
| C-1 | Fixed (2.2.1, 2.3.0) | Login rate limiting. The 2.2.1 limiter (and the first 2.3.0 version) failed open past 64 rotating addresses and its 900 s escalation never triggered; the next version failed closed for everyone once its table was full (MS-2 below). It now tracks 256 sources (an IPv4 address or an IPv6 /64); a source with no recorded failures is never refused, and a full table replaces the least recently failed source (unblocked ones first), so a few hundred failing addresses cannot lock the admin out; lockouts are 300 s, then 900 s | `tests/test_mgmt_auth.c` test_login_limiter_escalates, test_login_limiter_rotation, test_login_limiter_full_table, test_login_limiter_ipv6_prefix; `tests/e2e/mgmt-server.sh` "repeated failures from one address are throttled (401 401 401 401 429 429 )", "failed logins from 300 addresses (401=300) do not lock out the admin at a new address" |
| C-2 | Fixed (2.3.0) | Dead `oqs_tls_integration` removed; PQ policy implemented in `src/core/tls_policy.c` and used for startup and reload | `tests/test_tls_policy.c`; `tests/e2e/e2e.sh`, `tests/e2e/tls.sh` |
| H-1 | Operational | Build on a distribution OpenSSL that receives security updates; the Docker image uses Debian 13 (OpenSSL 3.5). The version-number check was removed because distributions backport fixes | — |
| H-2 | Fixed (2.3.0) | liboqs 0.15.0 (the release oqs-provider 0.11.0 is certified against) built with only ML-KEM/ML-DSA (`LIBOQS_ALGS` in `scripts/deps.env`), so the HQC and XMSS code named in the three advisories below is not compiled; pinned by commit. The server never registers HQC; `bench_runner` registers it only when the linked liboqs has it — do not use the HQC-enabled liboqs 0.11 (CVE-2024-54137, CVE-2025-52473) | `tests/test_crypto_registry.c` registry_register_builtins (no HQC in the server's set) |
| H-3 | Fixed (2.3.0) | `--require-pq` / `[tls] require_pq`: PQ-only groups, TLS 1.3, per-connection check, refusals counted; the default config negotiates PQ again, also for clients that send a classical key share first | `tests/e2e/e2e.sh`; `tests/e2e/tls.sh` "classical clients refused under require_pq counted in pqtls_pq_rejected_total (2)", "PQ-capable client sending an X25519 key share ends on PQ (X25519MLKEM768)"; `tests/e2e/packaging.sh` (`E2E_REQUIRE_PQ=1`) |
| H-4 | Fixed (2.2.1, changed in 2.3.0) | No passphrase compiled in; dashboard-generated keys are written unencrypted with mode 0600 in a 0700 store (the server loads keys without a passphrase); `PQ_KEY_PASSPHRASE` is no longer used; uploads with an encrypted key are refused | `tests/e2e/mgmt-api.sh` "generate without PQ_KEY_PASSPHRASE succeeds", "generated key is unencrypted and mode 0600", "upload of an encrypted key -> 400 saying so"; `tests/test_cert_manager.c` test_generate |
| H-5 | Fixed (2.2.1, 2.3.0) | `strtol` everywhere; strict config parsing with `file:line` errors for invalid values, unknown sections, unknown keys and `[acl]` entries; overlong CLI values rejected | `tests/test_server_config.c` test_ini_and_validate, test_cli_config_file_and_lists; `tests/e2e/tls.sh` "[TLS] (wrong case) refused with file:line", "mistyped key require-pq refused with file:line", "key before the first [section] refused with file:line" |
| H-6 | Fixed (2.3.0) | TOTP replay protection. 2.2.1 forgot codes after 60 s while they stay valid 90 s; now the last accepted time step is kept (RFC 6238 5.2) | `tests/test_mgmt_auth.c` test_totp_replay_whole_window; `tests/e2e/mgmt-server.sh` "the same code cannot be used twice" |
| H-7 | Fixed (2.3.0) | Table-based hex encoding | — |
| H-8 | Fixed (2.2.1) | TOTP secret cleansed | — |
| M-1 | Removed (2.3.0) | No session cookie at all; the API takes only Bearer tokens, which another origin cannot send; login and setup (the only state-changing requests without a token) refuse a browser Origin that matches neither Host, X-Forwarded-Host nor an `[mgmt] origin` entry. The dashboard speaks plain HTTP and binds 127.0.0.1 by default | `tests/e2e/mgmt-server.sh` CSRF checks ("a session cookie does not authenticate", "login from another origin is refused (403), naming Origin, Host and the fix", "a Bearer request is not refused for its Origin (no foreign page can send the header)") |
| M-2 – M-5 | Fixed (2.2.1, 2.3.0) | `open(O_CREAT, 0600)` + `fdopen`, checked writes; since 2.3.0 store files are created `O_EXCL\|O_NOFOLLOW` under a temporary name and renamed | `tests/test_cert_manager.c` test_upload_and_store |
| M-6 | Fixed (2.3.0) | Request buffer NUL-terminated after every `recv()`. The 5 s per-call timeouts added first did not stop one slow client from blocking the server; it is now a `poll()` loop with a 10 s deadline per request. The JSON tokenizer no longer reads past a trailing backslash | `tests/e2e/mgmt-server.sh` availability checks; `tests/test_mgmt_auth.c` test_json_lone_backslash |
| M-7 | Fixed (2.3.0) | Benchmark allocations checked | — |
| M-8 | Accepted | 16 sessions, oldest evicted; login attempts are rate-limited | — |
| M-9 | Accepted | TOTP secret stored in the config file (the server writes it 0600; `install.sh` installs it root:pq-tls 0640) | — |
| M-10 | Fixed (2.2.1, 2.3.0) | Certificate rename rollback; Apply validates the pair first, keeps `.bak` copies and restores them if the TLS reload fails | `tests/test_cert_manager.c` test_apply_backup_restore; `tests/e2e/mgmt-api.sh` certificate apply checks |
| M-11 | Fixed (2.3.0) | Code removed with `oqs_tls_integration`; key buffers elsewhere are cleansed | — |
| M-12 | Fixed (2.3.0) | `cert_save_upload()` validates the name itself: certificate names limited to `[A-Za-z0-9._-]`, no leading `.`, no `..` | `tests/e2e/mgmt-api.sh` "upload with a traversal name -> 400" |
| M-13 | Fixed (2.2.1, 2.3.0) | Auth audit log (plus `SETUP_TOKEN_FAIL` / `SETUP_COMPLETE` / `SETUP_SAVE_FAILED`); since 2.3.0 the lines go through the server log with client-supplied fields escaped | `tests/test_mgmt_auth.c` test_audit_log_escaped; `tests/e2e/mgmt-server.sh` "a newline in the username cannot forge an audit line", "failed login is audited in the log file" |
| L-1 | Fixed (2.2.1) | `mkdir()` checked | — |
| L-2 | Fixed (2.3.0) | `fchmod(0600)` before writing key files; `O_NOFOLLOW` | — |
| L-3 | Fixed (2.3.0) | Code removed | — |
| L-4 | Fixed (2.3.0) | Groups are probed individually; unsupported ones are reported with the reason (unsupported, duplicate, classical under require_pq) and skipped | `tests/test_tls_policy.c` test_resolve_drops_unknown_and_aliases; `tests/e2e/tls.sh` group reporting checks |
| L-5 | Fixed | `OPENSSL_MODULES` is honoured; oqs-provider is loaded only when needed | `tests/e2e/packaging.sh` install section (OpenSSL 3.0 + oqs-provider) |
| L-6, L-7 | Fixed (2.3.0) | Strict parsing of `benchmark` / `agility` / `bench_runner` options (digits only, ranges; unknown options and formats exit 2); benchmark structs initialised. The earlier "strict CLI parsing" entry was not true until this round | `tests/e2e/crypto-bench.sh` argument validation checks |

### Additional findings fixed in 2.3.0

Found by a follow-up review in September 2026. The regression tests and
end-to-end checks named below were added with the December 2026 fixes (see
the next section); before them, several of these items were only partly
fixed.

- **Critical** — PQ key exchange never negotiated with the default configuration (registry group list rejected by OpenSSL → classical fallback). Tests: `tests/e2e/e2e.sh`, `tests/e2e/tls.sh`, `tests/e2e/packaging.sh` with `E2E_REQUIRE_PQ=1`.
- **Critical** — Unauthenticated first-run setup on a dashboard bound to all interfaces (admin account takeover); now requires a one-time token from the server log, and the port binds 127.0.0.1 by default. Tests: `tests/e2e/mgmt-server.sh` setup-token checks, `tests/e2e/frontend.sh` wizard checks.
- **Critical** — No handshake/IO timeouts and concurrency capped at the CPU count: a handful of idle connections stalled the proxy. The September fix still allowed slowloris through a ClientHello trickled one byte at a time (`handshake_timeout` bounded each read only), TLS records trickled after the handshake and empty lines before a request head; since December `handshake_timeout` is an absolute deadline for the whole TLS handshake and the relay checks the head and idle timers on every pass. Since the second round a request body trickled after its head is also bounded: after `handshake_timeout` it must average 500 bytes/s. A slow but steady reader is no longer cut by the idle timeout (a write stall counts as idle only if the peer takes no queued byte for the whole timeout). Tests: `tests/e2e/tls.sh` section "handshake deadline", `tests/e2e/proxy.sh` "TLS record trickled byte by byte: closed by the idle timeout (closed=4.0 first=)", "empty lines trickled: cut by the head timeout with 408 (closed=2.5 first=HTTP/1.1 408 Request Timeout)", "request body trickled (1 byte per 0.5 s): 408 once it falls below 500 bytes/s (closed=2.5 first=HTTP/1.1 408 Request Timeout)", "http: client reading 40 KB/s for 4x the idle timeout gets the whole body (got=16777216)".
- **High** — `X-Forwarded-For` / `X-PQ-*` spoofing and request-smuggling gaps in header injection; `tls://` backends silently plaintext; `--require-pq` not enforced per connection; hot reload dropped the PQ policy. The September rewriter still had bypasses (non-HTTP / h2c passthrough, CL.0/TE.0 through `_` header names, pipelined CONNECT (since the second round CONNECT is answered `405` by the proxy and never forwarded: a backend that answers 200 to CONNECT and keeps parsing HTTP, such as a Go catch-all handler, used to get every later byte unrewritten), `_` headers behind trusted load balancers (any separator, e.g. `X.Forwarded.For`, since the second round)), fixed in December. Tests: `tests/test_http_rewriter.c`, `tests/e2e/proxy.sh`, `tests/e2e/e2e.sh`.
- **High** — HPACK out-of-bounds read and decoder desync; heap overflow in the HQC provider; hybrid HPKE ignored the ML-KEM secret. (HPACK and the HQC provider are library code the server does not use.) Tests: `tests/test_hpack.c`, `tests/test_crypto_hpke.c`, `tests/test_crypto_xcheck.c`.
- **Medium** — ACL runtime updates destroyed a mutex in use and opened allow-all windows; management server blockable by one stalled client or an open log viewer; unbounded unauthenticated stream threads; config writer line injection and loss of `require_pq`; wildcard CORS on the admin API; response truncation and use-after-free on shutdown. The September fix for the management server (per-recv timeouts) did not hold; the final fix is the `poll()` loop with a per-request deadline plus reserved stream slots. Tests: `tests/test_acl.c`, `tests/e2e/mgmt-server.sh`, `tests/test_config_writer.c`.

---

## Audit of the 2.3.0 pull request (December 2026)

The 2.3.0 pull request was audited in ten areas (TLS core, crypto library,
connection handling and proxy, HTTP parsing, management auth, configuration
and docs, security features, packaging, frontend, benchmarks and
crypto-agility) by reading the code and running the binaries: fuzzing (config
parser, JSON parser, HTTP rewriter), sanitizer builds, ThreadSanitizer, and
live checks of every documented promise. Each fix was then made on its own
branch with a regression test that fails on the old code, and the branches
were merged and re-tested together (Release and ASan/UBSan Debug: all unit
suites and all nine end-to-end suites pass).

**Findings: 163** — 26 high, 54 medium, 74 low, 9 informational (some
problems were found in more than one area and are counted in each, for
example the blocked management server as MGMT-02, SEC-01 and FE-03). In
addition, 143 documented promises were found not delivered (50), only partly
delivered (86) or untested (7); the documentation now describes what the code
does.

| Area | High | Medium | Low | Info |
|------|------|--------|-----|------|
| TLS core, PQ policy, OCSP | 1 | 5 | 6 | 1 |
| Crypto library | 1 | 1 | 5 | 3 |
| Connections and proxy relay | 3 | 2 | 6 | 1 |
| HTTP parsing | 2 | 3 | 6 | 0 |
| Management server and auth | 6 | 10 | 8 | 1 |
| Configuration and docs | 1 | 10 | 10 | 1 |
| ACL, rate limiter, metrics | 1 | 4 | 7 | 0 |
| Packaging (Docker, Helm, install, CI) | 5 | 8 | 9 | 1 |
| Frontend | 4 | 6 | 7 | 1 |
| Benchmarks and crypto-agility | 2 | 5 | 10 | 0 |

**Outcome:**

| Status | Count | High | Medium | Low | Info |
|--------|-------|------|--------|-----|------|
| Fixed in code, with a regression test | 146 | 25 | 49 | 66 | 6 |
| Documentation corrected (no code bug) | 8 | 0 | 1 | 7 | 0 |
| Partly fixed (rest listed below) | 6 | 0 | 4 | 0 | 2 |
| Documented only, code unchanged (CONN-10) | 1 | 0 | 0 | 1 | 0 |
| Not fixed by design (AGI-01) / not a project bug (CONN-12) | 2 | 1 | 0 | 0 | 1 |

This table is the outcome of the first fix round. In the second round (see
[Independent review of the fixes](#independent-review-of-the-fixes-december-2026))
FE-07, PKG-08 and CONN-10 were fixed as well.

The high findings that were fixed include: slowloris on the TLS handshake and
the relay (TLS-01, CONN-02); request smuggling and header-trust bypasses in
http mode (HTTP-01, HTTP-02, CONN-01); in-flight requests dropped by the drain
(CONN-03); the management server blocked by one slow client and a descriptor
leak through `OPTIONS /api/logs/stream` (MGMT-01, MGMT-02); certificate
generate/upload/apply that failed or reported false success (MGMT-03..05);
a dashboard without Chart.js in source builds (MGMT-06, FE-01); the setup
token missing from the log in daemon mode (CFG-01); a crypto-agility layer and
negotiation audit log the server never used (CL-01, AGI-02); and the packaging
failures (Helm chart not rendering, Docker/compose not starting with the
documented certificates, installed binary unable to load liboqs, no PQ on
OpenSSL 3.0 installs: PKG-01..05). AGI-01 (the server does not load algorithm
plugins) is a design decision: OpenSSL performs the TLS key exchange, so a
registry plugin could not add a TLS group; the documentation no longer claims
it.

### Open items

Partly fixed or not fixed:

- **FE-07 / PKG-08 (medium)** — fixed in the second round: the image
  entrypoint, `docker-compose.yml` (volume `state`) and the Helm chart (init
  container plus emptyDir or `persistence.existingClaim`) run the server with
  a writable copy of the config at `/var/lib/pq-tls-server`, so first-run
  setup and dashboard settings are saved, and the dashboard warns on every
  page when `config_writable` is false. What remains: with the chart's default
  emptyDir they last as long as the pod, they still differ per replica, and
  there is no provisioning path for an admin hash from a Secret.
- **MGMT-13 (medium)** — TOTP has no enrollment endpoint or screen; the admin
  must put a base32 `totp_secret` into the config file by hand.
- **PKG-10 (medium)** — The Docker image is not published; the Helm default
  `vamshikrishna/pq-tls-server:2.3.0` exists only after the owner pushes a
  `v2.3.0` tag with the registry secrets set.
- **CL-10 (info)** — liboqs built with `OQS_USE_OPENSSL` calls `exit()` if an
  OpenSSL allocation fails inside its SHA-3 code. The registry runs its self
  tests at start-up, so an API request cannot trigger this; on OpenSSL >= 3.5
  the TLS path uses OpenSSL's ML-KEM.
- **PKG-23 (info)** — The June report counted four liboqs advisories but named
  three; the fourth could not be identified, so H-2 below lists the three.
- **CONN-10 (low)** — fixed in the second round: `src/core/master_worker.c`,
  `graceful_drain.c`, `epoll_reactor.c` and `src/http/` (`conn_pool`,
  `h2_frame`, `hpack`, `http_parser`) are no longer compiled into the server,
  only into the unit tests; earlier changelog entries for them changed
  nothing users run.

Known limitations reported by the fixers (not filed as findings, or residual):

- The `/` preference-tuple group code needs OpenSSL 3.5+. Since the second
  round CI runs all nine end-to-end suites on OpenSSL 3.0 + oqs-provider and
  OpenSSL 3.5; that workflow was emulated in containers, not run on GitHub.
- The reload race (TLS-10) has no deterministic test; it is covered by code
  review and an ASan stress run.
- TLS session ticket keys rotate only at a reload more than 12 hours after
  they were made (or when `client_auth`, the CA file path or the CA file
  contents change); without reloads they are never rotated. TLS 1.2
  session-ID cache entries are lost on a reload.
- `SIGHUP` applies only the `[tls]` section; other sections need a restart.
  Booleans set in the config file cannot be switched off on the command line.
- A TLS record that never completes before any request byte is bounded by the
  idle timeout (`[upstream] timeout`), not by `handshake_timeout`. A client that
  stalls mid-upload gets `408` once its body averages less than 500 bytes/s
  after `handshake_timeout`, or `504` at the idle timeout if that comes first;
  the 500 bytes/s minimum is fixed, so streaming uploads slower than that on
  average are cut. A rejected request part of which already reached the
  backend (a bad chunk after earlier chunks were forwarded) gets no answer;
  the connection is closed. `502` is sent only for
  the first request on a connection. The response tracker follows at most 256
  unanswered pipelined requests; beyond that drain falls back to closing when
  idle. Draining connections that keep sending requests stay open until
  `drain_timeout`.
- Refused clients (rate limit, ACL, overload) get a plain TCP close: no TLS
  alert or HTTP 429. The IPv6 rate-limit prefix is fixed at /64 and covered by
  unit tests only.
- The login limiter keys on the TCP peer address (IPv6: its /64): behind a
  reverse proxy or ingress all users share that address, so one client can
  lock everyone out. Behind a reverse proxy that rewrites Host and sends no
  X-Forwarded-Host (nginx `proxy_pass` and Apache defaults), login needs
  an `[mgmt] origin` entry with the public name, for example
  `origin = https://admin.example.com`. Logins and API requests without a
  valid session are answered only for a Host that is an IP address,
  `localhost` or the host of an `[mgmt] origin` entry (`421` otherwise,
  against DNS rebinding).
- A client that does not read a large API response can hold one of the 4 API
  workers for up to 5 s per send.
- The dashboard CSP allows inline style attributes (`style-src
  'unsafe-inline'`); scripts load only from the origin and inline script is
  refused (`script-src 'self'`). The session token is kept in
  `sessionStorage` (it ends with the tab).
- A setting that applies live and cannot be saved stays active until the next
  restart (reported as `500` with `saved:false, applied:true`).
- The negotiation audit log is in memory only (1024 entries).
- Plugins loaded by `bench_runner -p` are trust-checked (only files named
  with `-p`; every path entry including symbolic links must be owned by root
  or the user and not writable by others) but not isolated: their
  ELF constructors run inside `dlopen()` before the ABI check, and they bind to
  the host's liboqs and OpenSSL.
- Kubernetes certificate rotation needs `kubectl rollout restart` (the server
  re-reads certificates only on `SIGHUP`). The real systemd service and the
  netem phase of `benchmark-suite.sh` were not run (both need root); the unit
  passes `systemd-analyze verify` and was emulated in containers.
- In the first round ThreadSanitizer reported one race, inside uninstrumented
  libcrypto (CONN-12), and none in project code; the review below then found
  races in project code (MS-1 / CM-1, CM-8, CM-9), fixed in the second round.

---

## Independent review of the fixes (December 2026)

After the first round was merged, eight reviewers who had not written the
fixes checked the merged tree, one area each: TLS core, proxy, management
server, management API, frontend, crypto and benchmarks, packaging, and
concurrency across the merge. They ran the merged Release and ASan/UBSan
binaries, mutation runs against the new tests, ThreadSanitizer, the CI legs in
containers (Ubuntu 24.04 with OpenSSL 3.0 + oqs-provider, Debian 13 with
OpenSSL 3.5), headless Chrome, and real backends (Go `net/http`, Python
`http.server`).

**Findings: 93** — 5 high, 22 medium, 53 low, 13 informational. The fixers
marked 14 of them as the same problem as another finding reported from a
different area (for example MS-1, MA-01 and CM-1; the Makefile as TLS-R5,
CB-08, PKG-R6 and CM-3), which leaves 79 distinct problems. By kind: 20 new
bugs in the fixes, 17 incomplete fixes, 16 tests that could not fail, 14
regressions, 13 pre-existing bugs, 10 errors from merging the branches, 3
OpenSSL 3.0 compatibility problems.

| Area | High | Medium | Low | Info |
|------|------|--------|-----|------|
| TLS core (TLS-R*) | 1 | 2 | 8 | 2 |
| Proxy (PRX-R*) | 0 | 2 | 7 | 1 |
| Management server (MS-*) | 1 | 4 | 4 | 0 |
| Management API (MA-*) | 1 | 6 | 7 | 1 |
| Frontend (FE-R*) | 0 | 3 | 5 | 1 |
| Crypto and benchmarks (CB-*) | 0 | 1 | 9 | 1 |
| Packaging and CI (PKG-R*) | 1 | 3 | 8 | 3 |
| Concurrency and merge (CM-*) | 1 | 1 | 5 | 4 |

**Outcome:** 90 fixed in a second round (one branch per area; a behaviour fix
comes with a check that fails on the old code; the branches were merged and
every suite was run again), 1 not fixed by decision (TLS-R6), 1 not
reproduced (TLS-D1), 1 documentation only (MA-14, done with this update). The
first-round open items FE-07, PKG-08 and CONN-10 were fixed in the same round.

The high findings: the management API ran on 4 worker threads with state
written for one (MS-1, MA-01, CM-1: concurrent saves failed, landed on disk
after a "not saved" answer, or installed an ACL nobody sent); TLS session
tickets survived a change of the trusted client-CA file (TLS-R1); and the
OpenSSL 3.0 `-Werror` CI leg did not compile, so the container job never ran
(PKG-R1).

### High and medium findings and their tests

Check names are quoted as the suites print them (`tests/e2e/*.sh`); unit
tests are named by file and function.

| ID | Problem | Test |
|----|---------|------|
| TLS-R1 (high) | Session tickets survived a change of the client-CA file; a client whose CA was removed still resumed | `tls.sh` "CA file contents replaced + SIGHUP: alice's session is not resumed, nor her new handshake", "client_auth turned on + SIGHUP: a session from before is not resumed" |
| MS-1, MA-01, CM-1 (high), MA-02 (medium) | Concurrent API changes on 4 workers: shared temp file names, undo snapshot and ACL buffer | `mgmt-api.sh` "every concurrent change answered 200 (60)", "running configuration holds each thread's last change", "file holds each thread's last change, the ACL exactly one request's list", "no temporary file left next to the configuration", "concurrent unsaved changes: restart-only undone, live one kept (20 rounds)"; `tests/test_config_writer.c` test_concurrent_saves; `tests/test_cert_manager.c` test_concurrent_writes |
| PKG-R1 (high) | OpenSSL 3.0 `-Werror` CI leg did not compile (`g_aeads` unused) | Build only: the fixer built the tree with `-Werror` in an ubuntu:24.04 container (OpenSSL 3.0.13, GCC 13); not part of the suites |
| TLS-R2 | A value set back after a `SIGHUP` was answered `saved:true` but not saved | `mgmt-api.sh` "setting the startup value (2000) again is saved to the file", "... so the next reload keeps it" |
| TLS-R3 | `SIGHUP` with any error in the config file skipped the certificate renewal | `tls.sh` "a renewed certificate is loaded on SIGHUP although the file cannot be used" |
| PRX-R1 | Slow but steady readers and backends were cut mid-transfer (tcp mode: silently) | `proxy.sh` "http: client reading 40 KB/s for 4x the idle timeout gets the whole body (got=16777216)", "tcp: client reading 40 KB/s for 4x the idle timeout gets the whole stream (got=16777216)" |
| PRX-R2 | CONNECT answered 2xx opened an unrewritten tunnel | `proxy.sh` "CONNECT: 405 with Allow from the proxy, nothing reaches the backend", "CONNECT pipelined behind a GET: 200, then 405; only the GET reaches the backend"; `tests/test_http_rewriter.c` test_connect_refused |
| MS-2 | Login limiter locked the admin out once about 260 addresses had failed | `tests/test_mgmt_auth.c` test_login_limiter_full_table, test_login_limiter_ipv6_prefix; `mgmt-server.sh` "failed logins from 300 addresses (401=300) do not lock out the admin at a new address" |
| MS-3, FE-R1 | Closed log streams kept their slots on a quiet server | `mgmt-server.sh` "10 log streams opened and closed on a quiet server: each served (200,200,200,200,200,200,200,200,200,200)", "...and the reserved slots are all back" |
| MS-4, FE-R5 | The Origin check refused every login behind a reverse proxy that rewrites Host | `mgmt-server.sh` "behind a proxy that rewrites Host: an X-Forwarded-Host that matches Origin is accepted", "...and so is an [mgmt] origin entry (nginx default: no X-Forwarded-Host)" |
| MS-5 | `mgmt-server.sh` passed on a server that leaked descriptors and stream slots | `mgmt-server.sh` "refused GET /api/logs/stream (no token, a bad token) leaks no descriptors (6 -> 6)" and the stream checks above |
| MA-03 | The config writer's read-back comparison was untested | `tests/test_config_writer.c` test_refuses_unloadable_or_unsafe; `mgmt-api.sh` "cert path with ' #' (an inline comment in the file) -> 400 saying why" |
| MA-04, CM-2 | With `-b`, a backend list saved from the dashboard was reported saved but lost | `mgmt-api.sh` "with -b: backend list applied, answered saved:false with a warning naming --backend", "... the file keeps its own backend; the timeout of the same request was saved" |
| MA-05 | README Quick Start (no `--config`): setup failed with `500` | `mgmt-api.sh` "setup without a configuration file -> 200, saved:false, warning names --config" |
| MA-06 | A private key inside `cert_pem` was stored 0644 and copied into the live certificate | `tests/test_cert_manager.c` test_check_pem; `mgmt-api.sh` "certificate PEM with a private key inside -> 400, nothing stored" |
| MA-07 | Apply and rollback replaced symlinked cert/key (certbot `live/`) with regular files | `tests/test_cert_manager.c` test_apply_keeps_symlinks; `mgmt-api.sh` "the symlinked cert and key are still symlinks (certbot live/ layout)", "... restored through the symlinks, which stay symlinks" |
| FE-R2 (with PKG-R13) | CI and the Dockerfile regenerated `static_assets.c`, so the stale-asset check could not fail | CI step `bash tools/embed_assets.sh --check` (not run here); `frontend.sh` "src/mgmt/static_assets.c is in sync with src/mgmt/static" checks the tree |
| FE-R3, PKG-R3 | CI ran only `e2e.sh` and `packaging.sh`; `frontend.sh` passed without a browser | `.github/workflows/ci.yml` runs every suite with `E2E_REQUIRE_PQ=1` and `E2E_REQUIRE_BROWSER=1`; emulated in containers, not run on GitHub |
| CB-01 | The Ed25519 registry provider signed with an unchecked public half (key recovery) | `tests/test_crypto_providers.c` test_sig_providers ("signature providers (Ed25519 sign with sig_len=0 input, mismatched public half refused)") |
| PKG-R2 | No shipped container deployment could save the dashboard setup | `packaging.sh` "writable config: an init container copies it to an emptyDir, the server runs --config there", "persistence.existingClaim: that PersistentVolumeClaim instead of the emptyDir"; the `docker`, `compose` and `helm-pod` sections ("dashboard first-run setup creates the admin account (HTTP 200)", "the admin account survives a container restart (login HTTP 200)", ...) need Docker and passed in a Docker run of the final code on 2026-12-14 (53 checks) |
| PKG-R4 | `tls.sh` and `mgmt-api.sh` skipped every PQ check on OpenSSL 3.0 | With `E2E_REQUIRE_PQ=1` the skips are failures; run on OpenSSL 3.0 + oqs-provider by the fixer in a container (`tls.sh` 45 passed, 2 skipped); the final run is on OpenSSL 3.6 |

### Low and informational findings

All fixed except TLS-R6, TLS-D1 and MA-14 (below). The test for each, as
printed:

- **TLS core:** TLS-R4 pid file in the foreground ("foreground with an
  unwritable pid_file: starts, with a warning"); TLS-R7 ("key before the
  first [section] refused with file:line"); TLS-R8 / CM-4 ("a changed [mgmt]
  setting is reported as needing a restart", "a changed [server] daemonize is
  reported as needing a restart"); TLS-R9 ("groups = DEFAULT + require_pq:
  DEFAULT's PQ group offered, classical refused", "require_pq: PQ client
  without a PQ group in common refused, not counted as non-PQ (0)"; unit
  test_resolve_removals_and_default); TLS-R10 (unit test_absolute_paths);
  TLS-W1 ("'require_pq = true' with an unusable key + SIGHUP: refused as a
  whole, classical client still served"); TLS-P1 ("trickling tls:// backend:
  502 at connect_timeout 1 s (HTTP 502 after 1011 ms)"); CM-8 (a
  ThreadSanitizer stress run outside the suites); CM-11 (unit
  test_cli_config_file_and_lists).
- **Proxy:** PRX-R3 ("empty line after a POST body, backend slower than the
  head timeout: answered (HTTP/1.1 200 OK)"); PRX-R4 ("drain timeout closes a
  request still waiting for the backend: logged as such, no 502 claimed");
  PRX-R5 ("backend hangs mid-response: no 504 inside the partial body
  (HTTP/1.1 200)", "300 pipelined requests (over the 256 followed) + /hang:
  all answered, no 504 guessed"; unit test_inflight_bound,
  test_retract_rejected); PRX-R6 ("keep-alive across HEAD (no body) and
  chunked responses: still tracked, pipelined /hang gets 504"); PRX-R7
  ("X.Forwarded.For, X~Real~IP, X.PQ.KEM dropped (CGI gateways read them as
  X_FORWARDED_FOR ...)"; unit test_strips_spoofed_headers); PRX-R8 ("request
  body trickled (1 byte per 0.5 s): 408 once it falls below 500 bytes/s
  (closed=2.5 first=HTTP/1.1 408 Request Timeout)"; unit test_body_received);
  PRX-R9 ("bad request pipelined in one TLS record behind a valid one: 200,
  then 400 (HTTP/1.1 200 OK HTTP/1.1 400 Bad Request)"); PRX-R10 (unit
  test_tiny_chunk_responses; the CPU cost was measured by the fixer).
- **Management server:** MS-6 ("a flood of idle connections from 20
  addresses does not cut off a slow upload (401,401,401)"); MS-7 ("a leftover
  localhost_only line is reported at startup with how to replace it"); MS-8
  ("a foreign Host is refused (421) for status, stats, streams and login",
  "an invalid token does not lift the Host check"); MS-9 ("a request with
  bare LF line ends is answered at once (200 15 0.0)", "HEAD /health: 200 with
  the length and no body"); CM-9 (the stream checks under ASan; no
  ThreadSanitizer run).
- **Management API:** MA-08 ("read-only file in a writable directory:
  config_writable true", "writable file in a read-only directory:
  config_writable false"); MA-09 ("upload named like another entry's key file
  (up1-key) -> 400, that key unchanged"); MA-10 / CB-02 (`crypto-bench.sh`
  "handshake with X25519MLKEM768 recorded (client, group, pq flag, cipher,
  protocol, time, offered group names)"); MA-11 / CB-03 / CM-7
  (`crypto-bench.sh` "--require-pq refusal recorded (accepted false, group
  none, client offered x25519) (E9)"); MA-12 ("a backend the file cannot hold
  as entered (too long to read back) -> 400, not applied", "generate over the
  certificate in use -> 409, its files unchanged"); MA-13 ("a replaced line
  keeps its inline comment", "log file with a trailing space -> 400"; unit
  test_inline_comments_kept); MA-15 ("without a session: no configured group
  list (no more than /metrics shows)"); CM-5 ("[tls] changes during SIGHUP
  reloads: live = file = the change (1576 changes)"); CM-6 and CM-10 (unit
  test_refuses_unloadable_or_unsafe).
- **Frontend:** FE-R4 ("ui: a save that could not be written (500, saved:
  false) is shown as an error", "ui: ACL: IPv6 entries accepted, invalid ones
  refused"); FE-R6 ("ui: Generate offers the server's key types, ECDSA first",
  "ui: Apply is disabled for a certificate without its private key"); FE-R7
  ("every CSS variable the dashboard uses is defined"); FE-R8 ("CSP allows no
  inline script (script-src 'self';)", "ui: the CSP blocks inline event
  handlers", "ui: the session token is kept in sessionStorage, not
  localStorage"); FE-R9 ("ui: no request for /favicon.ico (the page names an
  inline icon)").
- **Crypto and benchmarks:** CB-04 / CB-05 ("symbolic link in a
  group-writable directory refused", "plugin below a group-writable ancestor
  refused", "a directory is refused (only named plugin files load)"; registry
  test plugin_loader); CB-06 ("warm-up discards a cold start (max 44.76 us;
  without warm-up 30134.08 us)"); CB-07 (RESEARCH-FINDINGS.md rewritten);
  CB-09 / PKG-R5 ("PQ groups available to TLS: ML-KEM-768 / X25519MLKEM768
  timed through OpenSSL EVP, provider named"; on OpenSSL 3.0 only in the
  fixer's container run); CB-10 (registry test negotiation_log_concurrent;
  "combiners (KDF-Concat known answers + transcript binding, X-Wing-style, XOR
  flagged)"); CB-11 ("failed provider self tests logged at ERROR"; registry
  test registry_unavailable).
- **Packaging:** TLS-R5 / CB-08 / PKG-R6 / CM-3 ("Makefile: make (server +
  unit tests) and make bench link (rc=0)", "Makefile: make test and make
  test-registry pass, the plugin loader tests run (rc=0)"); PKG-R7 (sample
  config comment, and the `tls.sh` pid file check); PKG-R8 (`packaging.sh`
  docker "HEALTHCHECK with the mounted sample config (no [health] port): healthy",
  in the Docker run of the final code); PKG-R9 ("bundles only the liboqs files, not the
  directory tree around them"); PKG-R10 ("numbers from a values file render
  as integers (max_connections = 1000000, no 1e+06)"); PKG-R11
  ("serviceAccount.create=false: no ServiceAccount rendered (the pod uses
  default)"); PKG-R12 ("core.autocrlf=true checkout: scripts keep LF (no
  CRLF)", "core.autocrlf=true checkout: static_assets.c matches
  src/mgmt/static (--check)"); PKG-R13 (see FE-R2); PKG-R14 (chart version
  0.3.0; "helm lint (with a backend): 0 failed"); PKG-R15 (`tls.sh` finds
  daemon pids through `/proc` without `ss`; "pid file names the running
  daemon").

Not fixed:

- **TLS-R6 (low), by decision:** the parser keeps its inline-comment rule (a
  `#` after whitespace starts a comment, `;` there does not), so a value
  cannot contain ` #`. Instead the management API refuses values the file
  cannot hold (MA-13).
- **TLS-D1 (info), not reproduced:** the project trees already listed no
  `src/dashboard`.
- **MA-14 (low), documentation only:** `PQ_KEY_PASSPHRASE` is not read; the
  H-4 entry of the June report below now says so.

### Still open after the second round

From the fixers' notes; none of these is covered by a test that would fail:

- There is no ThreadSanitizer job in CI. The management API's change lock
  is guarded only by a TSan run: without the lock the Release suites still
  pass (the visible symptoms had other causes, fixed separately). On the
  management API branch the race scenarios gave 0 reports. A two-minute TSan
  stress run of the final tree (PQ and classical TLS clients, SIGHUP every
  0.3 s, concurrent saves of every API section, TLS reloads from the API,
  metrics and stream clients) gave 7 reports, all of one kind: the reload's
  `SSL_CTX_free()` of the previous context against earlier reads, by
  connection threads that had already ended, of strings owned by that
  context. Every connection holds its own reference to the context
  (`SSL_new()` takes one); OpenSSL counts it with atomics inside the
  uninstrumented library, which TSan cannot see. No report had both accesses
  in project code, and the server answered TLS, `/metrics` and the API at the
  end of the run and exited cleanly on SIGTERM.
- Logins (PBKDF2, 600000 iterations, about 0.3 s) run under the same lock as
  configuration changes, so a login flood from many addresses against an
  exposed management port can slow saves. The port binds 127.0.0.1 by
  default.
- The minimum request-body rate is a fixed 500 bytes/s (not configurable);
  slower streaming uploads are cut.
- The check that a slow reader is still reading uses `TIOCOUTQ` (Linux);
  without it the old per-stall timeout applies.
- A rejected request part of which already reached the backend gets no
  answer. If the bytes held during an Upgrade exceed 32 KiB (`431`) and the
  backend then answers `101`, the relay passes backend bytes until idle
  without an answer. If response tracking is lost while a rejection is held
  back, the rejection is never sent (logged as "not sent").
- `--require-pq` counting recognises only post-quantum groups the server's
  providers know by name; a client that offers only unknown PQ code points is
  counted as non-PQ.
- The daemon-mode default pid file stays `/run/pq-tls-server.pid`, outside the
  systemd unit's `RuntimeDirectory` (the unit runs in the foreground and uses
  none).
- The login limiter has no per-account budget, log streams have no
  per-session cap, and a save does not remove a leftover `localhost_only`
  line (startup only warns about it).
- Plugin ELF constructors run inside `dlopen()` before the ABI check. The
  plugin owner-check unit test needs a process of another user; without one it
  prints that the owner check is untested.
- Not built or run: OpenSSL 3.2–3.4; the GitHub Actions workflow itself
  (Google Chrome's sandbox on the real runner and the Debian leg's container
  options are untested).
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
- Helm with `persistence.existingClaim`: the chart's configuration seeds the
  volume only on the first start; later value changes need the file on the
  volume deleted.

Final test run of the merged tree (Release build, OpenSSL 3.6.3): both unit
test programs pass (19 suites in `pq-tls-tests`, and `pq-tls-registry-tests`),
and the nine end-to-end suites report 526 checks passed, 0 failed, 0 skipped
(`crypto-bench.sh` 78, `e2e.sh` 32, `frontend.sh` 70, `mgmt-api.sh` 79,
`mgmt-server.sh` 87, `packaging.sh` 48, `proxy.sh` 53, `security.sh` 16,
`tls.sh` 63). The ASan/UBSan Debug build gave the same counts with no
sanitizer report. The `docker`, `compose`, `helm-pod` and `install` sections
of `packaging.sh` need Docker and were not part of that run; a separate run of
them on the same tree passed every container check. [docs/PROMISES.md](docs/PROMISES.md)
maps each documented promise to these checks.

---

> The rest of this file is the June 2026 report on v2.2.x as written: file and
> line references are to that revision, and the risk rating is the one before
> remediation. Later corrections are marked in italics.

## Executive Summary

**Overall Risk: CRITICAL** — 37 findings (2 Critical, 11 High, 13 Medium, 11 Low).

### Top 5 Critical/High Issues

| # | Severity | Issue |
|---|----------|-------|
| 1 | **CRITICAL** | No brute-force/rate limiting on management login endpoint |
| 2 | **CRITICAL** | Entire `oqs_tls_integration` module is dead code — zero callers |
| 3 | **HIGH** | OpenSSL 3.6.2 — 17 CVEs including 1 HIGH RCE (CVE-2026-45447) |
| 4 | **HIGH** | liboqs 0.11.0 — 3 CVEs including 1 HIGH (CVE-2024-54137) |
| 5 | **HIGH** | Silent classical TLS fallback — no `--require-pq` enforcement exists |

---

## 🔴 CRITICAL Severity

### C-1: No Brute-Force Protection on Management Login

| Field | Detail |
|-------|--------|
| **File** | `src/mgmt/mgmt_server.c:392` → `src/mgmt/mgmt_api.c:105-146` |
| **CWE** | CWE-307 (Improper Restriction of Excessive Authentication Attempts) |
| **Impact** | Unlimited password guessing on `/api/auth/login`. TOTP brute-force trivial (1M codes / 90s window = 11,111 req/s needed). No lockout, delay, or audit logging. |
| **Rate limiter** | Exists in `src/security/rate_limiter.c` but only called from `connection_manager.c:505` (TLS proxy), NOT the management server. |
| **Mitigation** | Apply rate limiter to `handle_request()` before API dispatch. Add progressive delay (exponential backoff). Add audit log for failed attempts. |

### C-2: oqs_tls_integration Module is Completely Unused

| Field | Detail |
|-------|--------|
| **File** | `src/tls/oqs_tls_integration.c` (598 lines), `src/tls/oqs_tls_integration.h` (269 lines) |
| **Impact** | All downgrade protection, `require_pq` enforcement, provider-aware group config, and fallback logging are dead code. Zero callers. |
| **Actual TLS path** | `connection_manager.c:143-266` (`create_ssl_ctx`) — completely bypasses oqs_tls_integration |
| **Mitigation** | Either remove the dead module (reduces attack surface by 867 lines) or wire it into `create_ssl_ctx()` |

---

## 🔴 HIGH Severity

### H-1: OpenSSL 3.6.2 — 17 Known CVEs (1 HIGH-RCE)

| Field | Detail |
|-------|--------|
| **Installed** | OpenSSL 3.6.2 (7 Apr 2026) |
| **Required** | OpenSSL 3.6.3 (9 Jun 2026) |
| **CVE-2026-45447** | 🔴 HIGH — Heap UAF in PKCS7_verify(), potential RCE |
| **16 Moderate/Low CVEs** | CMS, QUIC, OCSP, AES-OCB, ASN.1 parsing issues |
| **Mitigation** | Upgrade VPS: `apt upgrade openssl` (if Ubuntu backports available) or rebuild from source |

### H-2: liboqs 0.11.0 — 3 Known CVEs (1 HIGH)

*(Correction: this report first said 4 CVEs but named three; the fourth could not be identified. All three are in HQC or XMSS code, which the pinned liboqs 0.15.0 minimal build does not compile.)*

| Field | Detail |
|-------|--------|
| **Installed** | liboqs 0.11.0 |
| **Latest safe** | 0.16.0 |
| **CVE-2024-54137** | 🔴 HIGH (CVSS 7.4) — HQC decapsulation correctness error (wrong shared secrets) |
| **CVE-2025-52473** | 🟠 MEDIUM (5.9) — Secret-dependent branching in HQC (Clang 17-20) |
| **CVE-2026-46344** | 🟠 MEDIUM (5.3) — Heap-buffer-overflow in XMSS verification |
| **Mitigation** | Rebuild liboqs from source at v0.16.0 and reinstall to `/tmp/liboqs-install/` |

### H-3: Silent Classical TLS Fallback — No Enforcement

| Field | Detail |
|-------|--------|
| **File** | `src/core/server_config.c:100`, `src/core/connection_manager.c:157-161` |
| **CWE** | CWE-757 (Algorithm Downgrade) |
| **Default groups** | `"X25519MLKEM768:X25519"` — classical `X25519` appended as fallback |
| **OQS unavailable** | Server prints warning and continues with classical-only. No fail-closed option. |
| **`--require-pq` flag** | Does not exist in CLI parser despite being documented |
| **Mitigation** | Add `--require-pq` CLI/config option. When set, refuse connections if PQ negotiation fails. |

### H-4: Hardcoded Default Key Encryption Passphrase

| Field | Detail |
|-------|--------|
| **File** | `src/mgmt/cert_manager.c:38` (.h) |
| **Value** | `"pq-tls-default-key-encryption"` — compiled into binary, identical across all deployments |
| **Discovery** | Trivial: `strings pq-tls-server \| grep pq-tls-default` |
| **Impact** | Private keys encrypted with this passphrase are effectively cleartext for any attacker with binary access |
| **Mitigation** | Hardcoded passphrase removed. `PQ_KEY_PASSPHRASE` (required in 2.2.1) is not read since 2.3.0: generated keys are stored unencrypted with mode 0600 (store directory 0700), like the server's own key, because the server cannot load encrypted keys; uploads with an encrypted key are refused with a clear error. *(The June report recommended requiring `PQ_KEY_PASSPHRASE` and refusing to write keys without it; that was done in 2.2.1 and dropped in 2.3.0.)* |

### H-5: 24 `atoi()` Calls — No Error Detection

| Field | Detail |
|-------|--------|
| **Files** | `server_config.c` (16 calls), `bench_runner.c` (3), `http_parser.c` (2), `main.c` (3) |
| **CWE** | CWE-190 (Integer Overflow) |
| **Impact** | `atoi()` returns 0 on error — indistinguishable from legitimate zero. Config values silently corrupted. |
| **Mitigation** | Replace all with `strtol()` + errno/endptr validation. Priority: config parsing > CLI parsing > HTTP parsing. |

### H-6: TOTP No Replay Protection

| Field | Detail |
|-------|--------|
| **File** | `src/mgmt/mgmt_auth.c:313-355` |
| **Impact** | Same TOTP code reusable within 90s window (±1 step). Combined with no rate limiting (C-1), an intercepted code enables replay login. |
| **Mitigation** | Track last-used counter per session/user. Reject replayed codes within the same window. |

### H-7: 24 `sprintf` Hex Encoding Loops

| File | Line | Context |
|------|------|---------|
| `src/common/pq_utils.c` | 223 | `sprintf(hex_str + i * 2, "%02x", bytes[i])` |
| `src/mgmt/mgmt_auth.c` | 38 | `sprintf(out + i * 2, "%02x", in[i])` |

Low risk (2-char bounded writes) but `snprintf` is strictly safer. Used in hex encoding for password hashes and PQ key material — security-critical paths.

### H-8: TOTP Secret Not Cleansed After Use

| Field | Detail |
|-------|--------|
| **File** | `src/mgmt/mgmt_auth.c:301` |
| **Impact** | 20-byte decoded TOTP key on stack never zeroed. Persists in memory until stack frame overwritten. |
| **Mitigation** | Add `OPENSSL_cleanse(key, sizeof(key))` before function return. |

---

## 🟡 MEDIUM Severity

### M-1: Session Cookie Missing `Secure` Flag

| File | Line | Detail |
|------|------|--------|
| `src/mgmt/mgmt_api.c` | 74 | `"Set-Cookie: mgmt_token=%s; Path=/; HttpOnly; SameSite=Strict"` — no `Secure` |

If management API exposed over non-TLS HTTP, token transmitted cleartext.

### M-2: Certificate PEM Written with Umask Permissions

| File | Line | Detail |
|------|------|--------|
| `cert_manager.c` | 288 | `fopen(cert_out_path, "w")` — cert file permissions umask-dependent |
| `cert_manager.c` | 441 | Same in `cert_save_upload` path |

Contrast: key file uses `open(O_CREAT\|O_TRUNC, 0600)` at line 296. Inconsistent.

### M-3: TOCTOU on Key File Permissions in Upload

| File | Line | Detail |
|------|------|--------|
| `cert_manager.c` | 450-452 | `fopen() → fwrite() → fclose() → chmod(0600)` — race window between close and chmod |

Use `open(O_CREAT, 0600) + fdopen()` pattern (consistent with line 296).

### M-4: Temp Key Files Inherit Umask in `cert_apply()`

| File | Line | Detail |
|------|------|--------|
| `cert_manager.c` | 330, 347 | `tmp_cert` and `tmp_key` via `fopen(..., "w")` — umask-dependent before rename |

### M-5: Unchecked `fwrite()` Return Values in `cert_save_upload()`

| File | Line | Detail |
|------|------|--------|
| `cert_manager.c` | 443, 450 | Return values of `fwrite(cert_pem, ...)` and `fwrite(key_pem, ...)` ignored. Silent partial writes. |

### M-6: `req` Buffer Size Not Validated Before `strstr` Header Parsing

| File | Line | Detail |
|------|------|--------|
| `mgmt_server.c` | ~190-220 | `strstr(req, "Bearer ")` and `strstr(req, "Content-Length:")` on raw request buffer with no prior length validation beyond `recv()` return. If `recv()` fills the buffer exactly without null terminator, `strstr` could read past the buffer. |

### M-7: cppcheck — Missing `malloc()` NULL Checks in `bench.c`

| File | Lines | Detail |
|------|-------|--------|
| `bench.c` | 66-72 | 7 `malloc()` allocations for timing arrays — no NULL checks. DoS on OOM. |

### M-8: Hardcoded Admin Session Limit (16)

| File | Line | Detail |
|------|------|--------|
| `mgmt_auth.h` | 11 | `MGMT_MAX_SESSIONS = 16` — when full, evicts oldest. No warning. Infinite login loop could evict admin sessions. |

### M-9: TOTP Secret Stored as Plaintext in Config

| File | Line | Detail |
|------|------|--------|
| `config_writer.c` | 147-148 | `totp_secret` written as plaintext base32. Acceptable for local config with 0600 perms, but worth encrypting at rest. |

### M-10: Inconsistent State on Partial Certificate Rename

| File | Line | Detail |
|------|------|--------|
| `cert_manager.c` | 359-366 | If cert rename succeeds but key rename fails, cert is live but key is missing. No rollback. |

### M-11: Key Material Buffers Not Zeroed Before `free()` in Benchmark Code

| File | Lines | Detail |
|------|-------|--------|
| `oqs_tls_integration.c` | 325-329, 362-366, 430-432, 464-466 | `malloc()`'d key buffers freed without `OPENSSL_cleanse()`. Key material persists on heap. |

### M-12: `name` Parameter in `cert_save_upload()` Has No Internal Validation

| File | Line | Detail |
|------|------|--------|
| `cert_manager.c` | 439 | Defense-in-depth gap — caller validates, but `cert_save_upload` trusts all inputs. |

### M-13: No Failed-Login Audit Logging

| File | Line | Detail |
|------|------|--------|
| `mgmt_api.c` | 105-146 | Login failures produce no log entries. Impossible to detect brute-force attacks post hoc. |

---

## 🟢 LOW Severity

| # | File | Line | Finding |
|---|------|------|---------|
| L-1 | `cert_manager.c` | 436 | Unchecked `mkdir()` return value |
| L-2 | `cert_manager.c` | 296 | Existing key file permissions not corrected on overwrite (O_TRUNC doesn't change mode) |
| L-3 | `oqs_tls_integration.c` | 585 | Logic bug: `require_pq` in unreachable `else if` branch |
| L-4 | `server_config.c` | 169-170 | No validation/warning on user-supplied TLS group strings (silent OpenSSL errors) |
| L-5 | `connection_manager.c` | 81-137 | OQS provider path auto-detection has no user-configurable override |
| L-6 | `main.c` | 284 | `atoi()` for benchmark iterations CLI parsing |
| L-7 | `bench_agility.c` | — | cppcheck: struct arrays used without initialization |
| L-8 | `mgmt_auth.c` | 112 | `strtol` bug (fixed in-session) — `*endptr` vs `endptr == p1` |
| L-9 | `mgmt_server.c` | 175-176 | Query-string token support removed (security comment) — positive finding |
| L-10 | `kem_hqc.c` | 22 | Preprocessor `__has_include` misinterpreted as division by cppcheck |
| L-11 | `hpke.c` | — | 27× `OPENSSL_cleanse()` calls — excellent key hygiene (positive finding) |

---

## 📦 Dependency CVE Summary

| Component | Installed | Latest Safe | CVEs | Highest |
|-----------|-----------|-------------|------|---------|
| **OpenSSL** | 3.6.2 | 3.6.3 | 17 | 🔴 HIGH (RCE potential) |
| **liboqs** | 0.11.0 | 0.16.0 | 3 | 🔴 HIGH (CVSS 7.4) |
| **oqs-provider** | 0.7.0 | — | 0 | ✅ Clean |
| **Chart.js** | 4.4.1, committed at `src/mgmt/static/vendor/chart.min.js` and embedded (no CDN) | — | 0 | ✅ Clean |

---

## 🔧 Top 10 Fixes by Impact

| Priority | Finding | Effort | Risk Reduction |
|----------|---------|--------|----------------|
| 1 | C-1: Rate-limit management login | Medium | Eliminates brute-force |
| 2 | H-1: Upgrade OpenSSL → 3.6.3 | Low | Closes 17 CVEs |
| 3 | H-2: Upgrade liboqs → 0.16.0 | Medium | Closes 3 CVEs |
| 4 | C-2: Wire oqs_tls_integration into create_ssl_ctx | High | Enables ALL downgrade protections |
| 5 | H-3: Add `--require-pq` CLI flag | Medium | Enforce PQ requirement |
| 6 | H-4: Remove hardcoded key passphrase | Low | Real private key encryption |
| 7 | H-5: Replace 24 atoi() with strtol() | Medium | Eliminates silent corruption |
| 8 | H-6: Add TOTP replay protection | Low | Prevents code reuse attacks |
| 9 | M-1: Add `Secure` flag to session cookie | Trivial | Prevents cleartext token exposure |
| 10 | M-5: Check fwrite() return values | Trivial | Catches disk-full errors |

---

## ✅ Positive Findings

- **Strong password hashing:** PBKDF2-SHA256 at 600,000 iterations (OWASP compliant)
- **No third-party origins in the admin UI** (2.3.0): Google Fonts removed; the CSP allows no other origin; the SPA sends only the Bearer token (`fetch` with `credentials: 'omit'`)
- **Constant-time comparisons:** `CRYPTO_memcmp()` for username + password verification
- **Session tokens:** 256-bit via `RAND_bytes()` CSPRNG
- **Key hygiene:** 40+ `OPENSSL_cleanse()` calls across crypto layer
- **EC point validation:** `EC_POINT_is_on_curve()` in hybrid_kex.c
- **No `system()`/`popen()` calls anywhere**
- **Path traversal checks:** `strstr(..., "..")` + `realpath()` in cert_manager.c *(2.3.0: certificate names limited to [A-Za-z0-9._-] (no '/', no leading '.', no '..'); store files created with O_EXCL\|O_NOFOLLOW under a temporary name and renamed; the store directory comes only from the config file)*
- **No `strcpy`/`strcat`/`strncpy`/`strncat`** in source (all replaced with `snprintf` in prior audit)

---

*Report generated by Hermes Agent C/C++ Vulnerability Auditing framework.*
