# PQ-TLS Server — Comprehensive Security Assessment Report

> **Date:** 2026-06-18  
> **Methodology:** SAST (cppcheck 2.17.1) + pattern grep scans + manual code review + dependency CVE scan  
> **Assessor:** Automated expert review via C/C++ vulnerability auditing framework  
> **Scope:** 51 source files (43 src/, 8 tests/), 3 dependency trees  
> **Updated:** Post-remediation from prior VULNERABILITY-REPORT.md (all 16 prior findings fixed); remediation status refreshed in December 2026 after the audit of the 2.3.0 pull request (see the second section)

---

## Remediation Status (2.3.0, unreleased; December 2026)

"Test" names the regression test or end-to-end check that covers the fix
(unit tests run with `ctest`; `tests/e2e/*.sh` start real servers).

| ID | Status | Resolution | Test |
|----|--------|------------|------|
| C-1 | Fixed (2.2.1, 2.3.0) | Login rate limiting. The 2.2.1 limiter (and the first 2.3.0 version) failed open past 64 rotating addresses and its 900 s escalation never triggered; it now tracks 256 addresses, shares one bucket when the table is full (fails closed) and locks out for 300 s, then 900 s | `tests/test_mgmt_auth.c` test_login_limiter_escalates, test_login_limiter_rotation; `tests/e2e/mgmt-server.sh` "repeated failures from one address are throttled" |
| C-2 | Fixed (2.3.0) | Dead `oqs_tls_integration` removed; PQ policy implemented in `src/core/tls_policy.c` and used for startup and reload | `tests/test_tls_policy.c`; `tests/e2e/e2e.sh`, `tests/e2e/tls.sh` |
| H-1 | Operational | Build on a distribution OpenSSL that receives security updates; the Docker image uses Debian 13 (OpenSSL 3.5). The version-number check was removed because distributions backport fixes | — |
| H-2 | Fixed (2.3.0) | liboqs 0.15.0 (the release oqs-provider 0.11.0 is certified against) built with only ML-KEM/ML-DSA (`LIBOQS_ALGS` in `scripts/deps.env`), so the HQC and XMSS code named in the three advisories below is not compiled; pinned by commit. The server never registers HQC; `bench_runner` registers it only when the linked liboqs has it — do not use the HQC-enabled liboqs 0.11 (CVE-2024-54137, CVE-2025-52473) | `tests/test_crypto_registry.c` registry_register_builtins (no HQC in the server's set) |
| H-3 | Fixed (2.3.0) | `--require-pq` / `[tls] require_pq`: PQ-only groups, TLS 1.3, per-connection check, refusals counted; the default config negotiates PQ again, also for clients that send a classical key share first | `tests/e2e/e2e.sh`; `tests/e2e/tls.sh` "classical clients refused under require_pq counted in pqtls_pq_rejected_total", "PQ-capable client sending an X25519 key share ends on PQ"; `tests/e2e/packaging.sh` (`E2E_REQUIRE_PQ=1`) |
| H-4 | Fixed (2.2.1, changed in 2.3.0) | No passphrase compiled in; dashboard-generated keys are written unencrypted with mode 0600 in a 0700 store (the server loads keys without a passphrase); `PQ_KEY_PASSPHRASE` is no longer used; uploads with an encrypted key are refused | `tests/e2e/mgmt-api.sh` "generated key is unencrypted and mode 0600"; `tests/test_cert_manager.c` test_generate |
| H-5 | Fixed (2.2.1, 2.3.0) | `strtol` everywhere; strict config parsing with `file:line` errors for invalid values, unknown sections, unknown keys and `[acl]` entries; overlong CLI values rejected | `tests/test_server_config.c` test_ini_and_validate, test_cli_config_file_and_lists; `tests/e2e/tls.sh` "[TLS] (wrong case) refused", "mistyped key require-pq refused" |
| H-6 | Fixed (2.3.0) | TOTP replay protection. 2.2.1 forgot codes after 60 s while they stay valid 90 s; now the last accepted time step is kept (RFC 6238 5.2) | `tests/test_mgmt_auth.c` test_totp_replay_whole_window; `tests/e2e/mgmt-server.sh` "the same code cannot be used twice" |
| H-7 | Fixed (2.3.0) | Table-based hex encoding | — |
| H-8 | Fixed (2.2.1) | TOTP secret cleansed | — |
| M-1 | Removed (2.3.0) | No session cookie at all; the API takes only Bearer tokens and refuses cross-origin writes. The dashboard speaks plain HTTP and binds 127.0.0.1 by default | `tests/e2e/mgmt-server.sh` CSRF checks ("a session cookie does not authenticate", "Bearer request from another origin is refused (403)") |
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
- **Critical** — No handshake/IO timeouts and concurrency capped at the CPU count: a handful of idle connections stalled the proxy. The September fix still allowed slowloris through a ClientHello trickled one byte at a time (`handshake_timeout` bounded each read only), TLS records trickled after the handshake and empty lines before a request head; since December `handshake_timeout` is an absolute deadline for the whole TLS handshake and the relay checks the head and idle timers on every pass. Tests: `tests/e2e/tls.sh` "handshake deadline", `tests/e2e/proxy.sh` "TLS record trickled byte by byte", "empty lines trickled".
- **High** — `X-Forwarded-For` / `X-PQ-*` spoofing and request-smuggling gaps in header injection; `tls://` backends silently plaintext; `--require-pq` not enforced per connection; hot reload dropped the PQ policy. The September rewriter still had bypasses (non-HTTP / h2c passthrough, CL.0/TE.0 through `_` header names, pipelined CONNECT, `_` headers behind trusted load balancers), fixed in December. Tests: `tests/test_http_rewriter.c`, `tests/e2e/proxy.sh`, `tests/e2e/e2e.sh`.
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

- **FE-07 / PKG-08 (medium)** — In Docker and Kubernetes the configuration is
  read-only (image file / ConfigMap), so an admin account created in the setup
  wizard and settings saved in the dashboard do not survive a restart, and
  differ per replica. The server now reports the failed save (setup fails with
  an error, saves answer `500`), but there is no provisioning path (admin hash
  from a Secret, or a writable state directory), and the dashboard does not
  warn before a save that `config_writable` is false.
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
- **CONN-10 (low)** — `src/core/master_worker.c`, `graceful_drain.c`,
  `epoll_reactor.c` and `src/http/` (`conn_pool`, `h2_frame`, `hpack`,
  `http_parser`) have no caller in the server but are compiled into it and
  unit-tested; earlier changelog entries for them changed nothing users run.
  Remove them or wire them in.

Known limitations reported by the fixers (not filed as findings, or residual):

- The `/` preference-tuple group code and the proxy fixes were tested only
  with OpenSSL 3.6. An OpenSSL 3.0 + oqs-provider leg was emulated for
  `e2e.sh` and `packaging.sh`, not for `tls.sh` or `proxy.sh`; CI runs only
  `e2e.sh` and `packaging.sh` of the nine end-to-end suites.
- The reload race (TLS-10) has no deterministic test; it is covered by code
  review and an ASan stress run.
- TLS session ticket keys rotate only at a reload more than 12 hours after
  they were made (or when `client_auth` / the CA file changes); without
  reloads they are never rotated. TLS 1.2 session-ID cache entries are lost on
  a reload.
- `SIGHUP` applies only the `[tls]` section; other sections need a restart.
  Booleans set in the config file cannot be switched off on the command line.
  A `key = value` line before the first `[section]` is silently ignored.
- A TLS record that never completes before any request byte is bounded by the
  idle timeout (`[upstream] timeout`), not by `handshake_timeout`. A client that
  stalls mid-upload until the idle timeout gets `504`. `502` is sent only for
  the first request on a connection. The response tracker follows at most 256
  unanswered pipelined requests; beyond that drain falls back to closing when
  idle. Draining connections that keep sending requests stay open until
  `drain_timeout`.
- Refused clients (rate limit, ACL, overload) get a plain TCP close: no TLS
  alert or HTTP 429. The IPv6 rate-limit prefix is fixed at /64 and covered by
  unit tests only.
- The login limiter keys on the TCP peer address: behind a reverse proxy or
  ingress all users share that address, so one client can lock everyone out.
  The Origin check compares Origin with Host, so a reverse proxy that rewrites
  Host makes every dashboard write fail with `403`.
- A client that does not read a large API response can hold one of the 4 API
  workers for up to 5 s per send.
- The dashboard CSP still allows `'unsafe-inline'` scripts (inline event
  handlers); the session token is kept in `localStorage`.
- A setting that applies live and cannot be saved stays active until the next
  restart (reported as `500` with `saved:false, applied:true`).
- The negotiation audit log is in memory only (1024 entries).
- Plugins loaded by `bench_runner -p` are trust-checked but not isolated: their
  ELF constructors run inside `dlopen()` before the ABI check, and they bind to
  the host's liboqs and OpenSSL.
- Kubernetes certificate rotation needs `kubectl rollout restart` (the server
  re-reads certificates only on `SIGHUP`). The real systemd service and the
  netem phase of `benchmark-suite.sh` were not run (both need root); the unit
  passes `systemd-analyze verify` and was emulated in containers.
- ThreadSanitizer reports one race inside uninstrumented libcrypto (CONN-12);
  no races were found in project code.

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
| **Discovery** | Trivial: `strings pq-tls-server | grep pq-tls-default` |
| **Impact** | Private keys encrypted with this passphrase are effectively cleartext for any attacker with binary access |
| **Mitigation** | Require `PQ_KEY_PASSPHRASE` environment variable. Refuse to write keys if not set. *(Final fix in 2.3.0: hardcoded passphrase removed. Generated keys are stored unencrypted with mode 0600 (store directory 0700), like the server's own key, because the server cannot load encrypted keys; uploads with an encrypted key are refused with a clear error.)* |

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
