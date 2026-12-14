# PQ-TLS Server — Research Findings

> First written for v2.2.0 (June 2026); corrected and refreshed for v2.3.0
> (December 2026) after a code audit.  Statements about the code describe this
> revision; re-check them against the source before quoting them.

---

## 1. Codebase Audit Summary

Size of this revision: 64 tracked `.c` files, about 44K lines of C
(`.c` + `.h`); 17 unit-test source files run by `ctest` (`pq-tls-tests` and
`pq-tls-registry-tests`), plus the end-to-end scripts `tests/e2e/e2e.sh` and
`tests/e2e/crypto-bench.sh`.

| Dimension | Notes |
|-----------|-------|
| **Code organization** | Modular: common (crypto library) / core / proxy / http / mgmt / security / metrics / benchmark |
| **Build system** | CMake (documented) and a GNU Makefile; hardening flags; CTest; Debug = ASan + UBSan |
| **Tests** | Unit tests incl. RFC 9180 HPKE vectors, cross-checks against OpenSSL's own HPKE / ML-KEM / ML-DSA / TLS hybrid KEMs, a dlopen() test of the plugin loader; end-to-end TLS tests |
| **CI** | Build/test matrix, cppcheck, CodeQL (security-extended) |
| **Helm chart** | 8 templates plus helpers; no NetworkPolicy or PodDisruptionBudget template |

### Gaps still open in this revision
- **Helm:** no NetworkPolicy or PodDisruptionBudget template.
- **Negotiation audit log:** kept in memory (the most recent 1024
  handshakes); it is lost at restart and is not exported to a file or SIEM.
  The per-handshake log line (`Handshake OK ... group=... pq=yes|no`) is the
  durable record.

---

## 2. What the crypto-agility layer is (and is not)

- **TLS key exchange and certificate signatures are done by OpenSSL**:
  natively on OpenSSL >= 3.5 (ML-KEM hybrid groups X25519MLKEM768,
  SecP256r1MLKEM768, SecP384r1MLKEM1024), or through oqs-provider (liboqs) on
  OpenSSL 3.0 - 3.4.  The server chooses groups from `[tls] groups`.
- **The crypto-agility registry** (`src/common/crypto_registry.c`) is a
  catalogue and benchmark library.  The server uses it for `/api/algorithms`,
  for the group list when `[tls] groups` is empty, and for the negotiation
  audit log.  Its providers are never called during a handshake.
- **Plugins** (`pq_registry_load_plugins`) are loaded only by `bench_runner -p`.
  The server has no plugin directory, and a plugin could not add a TLS group
  anyway.  The loader accepts only absolute paths to files owned by root or
  the current user that are not group- or world-writable, in a directory with
  the same properties, and checks the plugin's ABI version before calling it.
- **Policy:** `--require-pq` / `[tls] require_pq` is the policy that matters
  for TLS.  The registry policy (`allow_classical_only`, `min_nist_level`) only
  shapes the registry-generated group list; the server maps `require_pq` onto
  it.
- **HQC** is not registered by the server; only `bench_runner` registers it,
  and only when the linked liboqs has it (the pinned minimal liboqs 0.15 does
  not, see H-2 in SECURITY-ASSESSMENT.md).

---

## 3. Competitive Landscape

| Solution | Type | Dashboard | Helm | Single Binary |
|----------|------|-----------|------|---------------|
| **PQ-TLS Server** | C TLS-terminating proxy (OpenSSL / oqs-provider) | ✅ | ✅ | ✅ |
| **oqs-nginx** (OQS demos) | nginx + oqs-provider | ❌ | ❌ | ❌ |
| **wolfSSL** | Embedded TLS library | ❌ | ❌ | ❌ (library) |
| **HAProxy / nginx + OpenSSL 3.5** | General proxies with native ML-KEM groups | ❌ | varies | ✅ |
| **QuSecure QuProtect** | Agent-based orchestration | ✅ | ❌ | ❌ |
| **SandboxAQ AQ Platform** | Enterprise PQC suite | ✅ | ✅ | ❌ |

Since OpenSSL 3.5 any OpenSSL-based proxy can offer the same hybrid groups
with a configuration change, so the key exchange itself is not a
differentiator.  What this project adds is the packaging around it: PQ policy
enforcement (`--require-pq`), PQ-aware forwarding headers, metrics, a
negotiation audit log, the management UI and the deployment artefacts.

---

## 4. Regulatory Timeline

NSA's CNSA 2.0 schedule as published in "Announcing the Commercial National
Security Algorithm Suite 2.0" (NSA, September 2022) and its FAQ; not
re-checked online for this revision, verify before quoting:

| Category | Support and prefer CNSA 2.0 by | Use exclusively by |
|----------|-------------------------------|--------------------|
| Software / firmware signing | 2025 | 2030 |
| Web browsers, servers, cloud services | 2025 | 2033 |
| Traditional networking equipment (VPNs, routers) | 2026 | 2030 |
| Operating systems | 2027 | 2033 |
| Niche equipment | 2030 | 2033 |
| Custom applications, legacy equipment | update or replace by 2033 | |

NSM-10 sets 2035 as the goal for completing the migration of US National
Security Systems.  NIST published FIPS 203 (ML-KEM), FIPS 204 (ML-DSA) and
FIPS 205 (SLH-DSA) on 2024-08-13.

---

## 5. Market Opportunity

The market-size, growth and funding figures in the first version of this
document had no sources and have been removed.  Cite a named report before
using any such number.

---

## 6. CISO Buying Criteria — PQ-TLS Server Fit

| Criterion | PQ-TLS Server, this revision |
|-----------|------------------------------|
| Crypto agility | ⚠️ Groups are configurable (`[tls] groups`, any group the loaded OpenSSL providers offer). The registry is a catalogue/benchmark library; plugins do not reach TLS (section 2) |
| Hybrid + fallback | ✅ X25519MLKEM768 and SecP256r1MLKEM768 by default, classical fallback unless `--require-pq` |
| Audit logging | ✅ Per-handshake log lines (JSON optional), PQ / classical counters, in-memory negotiation audit log at `GET /api/algorithms/negotiations` (authenticated). ⚠️ Not persisted |
| Deployment | ✅ Docker, Helm, systemd |
| Dashboard / visibility | ✅ Management SPA with live metrics |
| Performance | ✅ Measured, see section 7 (reproduce with `pq-tls-server benchmark`) |
| Vendor support | ❌ Community only (MIT open source) |

---

## 7. Performance (measured)

Machine: AMD Ryzen 7 3700X (8 cores), Arch Linux, CPU governor `powersave`,
not pinned, other load present; OpenSSL 3.6.3, liboqs 0.15.0; Release build.
Command: `pq-tls-server benchmark -n 1000 --handshakes 300 --impl all
--format csv`.  Medians in microseconds.  Expect differences of 10-25 %
between runs on a machine like this; use `agility -r N` or repeated runs to
see the spread before comparing small differences.

**Full TLS 1.3 handshake** (client + server CPU in one process, in-memory
transport, ECDSA P-256 certificate, no session tickets):

| Group | Median (us) | vs. X25519 |
|-------|-------------|------------|
| X25519 | 427 | — |
| P-256 | 451 | — |
| X25519MLKEM768 | 586 | +159 us (+37 %) |
| SecP256r1MLKEM768 | 613 | +162 us vs P-256 |
| SecP384r1MLKEM1024 | 1841 | P-384 dominates |

**Key exchange** (keygen = client key share, encaps = server side incl.
decoding the client share, decaps = client side):

| Algorithm | Implementation | keygen | encaps | decaps |
|-----------|----------------|--------|--------|--------|
| X25519 | OpenSSL | 40 | 77 | 37 |
| ML-KEM-768 | OpenSSL 3.6 (what TLS uses here) | 43 | 45 | 43 |
| ML-KEM-768 | liboqs 0.15 (registry, oqs-provider path) | 14 | 14 | 17 |
| X25519MLKEM768 | OpenSSL 3.6 (what TLS uses here) | 77 | 110 | 73 |
| X25519MLKEM768 | liboqs + OpenSSL X25519 (registry) | 47 | 77 | 48 |

**Signatures** (certificate types):

| Algorithm | Implementation | sign | verify |
|-----------|----------------|------|--------|
| ECDSA P-256 | OpenSSL | 20 | 55 |
| Ed25519 | OpenSSL | 34 | 95 |
| ML-DSA-44 | OpenSSL 3.6 | 440 | 112 |
| ML-DSA-44 | liboqs 0.15 | 54 | 26 |
| ML-DSA-65 | OpenSSL 3.6 | 753 | 174 |
| ML-DSA-65 | liboqs 0.15 | 96 | 44 |

Observations:
- The hybrid group adds about 0.16 ms of CPU per handshake (both sides
  together) on this machine; network round trips usually dominate.
- On OpenSSL >= 3.5 TLS uses OpenSSL's ML-KEM, which here is about 3x slower
  than liboqs's AVX2 code.  Benchmarks of the liboqs registry providers
  therefore understate the cost per handshake; `pq-tls-server benchmark`
  labels the implementation of every row.
- OpenSSL 3.6's ML-DSA signing is several times slower than liboqs's; with
  ML-DSA certificates the server's signature cost per handshake rises from
  about 0.02 ms (ECDSA) to 0.4-0.9 ms.
