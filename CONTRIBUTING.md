# Contributing to PQ-TLS Server

Thanks for your interest! PQ-TLS Server is building the foundation for post-quantum TLS infrastructure, and every contribution counts.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Quick Start](#quick-start)
- [CLA Requirement](#cla-requirement)
- [Development Setup](#development-setup)
- [Project Architecture](#project-architecture)
- [Code Style](#code-style)
- [Commit Conventions](#commit-conventions)
- [Pull Request Workflow](#pull-request-workflow)
- [Testing](#testing)
- [What to Contribute](#what-to-contribute)
- [Reporting Issues](#reporting-issues)
- [Security Issues](#security-issues)
- [Getting Help](#getting-help)

## Code of Conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). Be excellent to each other.

## Quick Start

```bash
# Fork → Clone → Branch
git clone https://github.com/YOUR_USERNAME/pq-tls-server.git
cd pq-tls-server
git checkout -b feature/your-feature

# Install deps
sudo apt-get install -y build-essential cmake ninja-build git libssl-dev pkg-config python3 curl

# Build dependencies + server and start a local demo
scripts/build-and-run.sh        # All-in-one (builds liboqs, server, tests)

# Or step by step:
scripts/build-deps.sh           # --no-provider on OpenSSL >= 3.5
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
```

Read the full [Installation Guide](INSTALL.md) for distro-specific steps.

## CLA Requirement

**All contributions over 10 lines require a signed Contributor License Agreement.**

The CLA grants the project the right to distribute your contribution under both the MIT open-source license and any future commercial licenses. You retain ownership of your contribution.

Two ways to sign:

1. **GitHub App (recommended):** When you open a PR, the CLA Assistant bot will prompt you to sign automatically.
2. **Manual:** Add `CLA_SIGNED.txt` to your PR root with:
   ```
   I, [YOUR FULL NAME], agree to the terms of the PQ-TLS Server CLA.
   GitHub Username: [YOUR USERNAME]
   Date: YYYY-MM-DD
   ```

See [CLA.md](CLA.md) for the full text. Trivial changes (typos, docs under 10 lines) don't require signing.

## Development Setup

### Prerequisites

| Tool | Version | Purpose |
|------|---------|---------|
| GCC / Clang | C11 (CI: GCC 13 and 14) | C compiler |
| CMake | 3.16+ | Build system |
| OpenSSL | 3.0+ with dev headers | TLS foundation |
| liboqs | 0.15.0 (pinned in `scripts/deps.env`) | Post-quantum algorithms |
| oqs-provider | 0.11.0 (OpenSSL < 3.5 only) | OpenSSL ↔ liboqs bridge |
| Ninja, git | Any | `scripts/build-deps.sh` clones the pinned tags and builds liboqs with Ninja |
| python3, curl, `openssl` CLI | Any | End-to-end tests |

### Debug Build

```bash
scripts/build-deps.sh           # once; --no-provider on OpenSSL >= 3.5
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
```

Debug builds enable AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan).

### Frontend Development

The management dashboard is a vanilla JavaScript SPA at `src/mgmt/static/`:

- **CSS:** `css/main.css` (global palette), `css/charts.css` (HUD grid)
- **JS:** `js/pages/*.js`, `js/api.js` (REST client), `js/components/*.js`
- **Embedding:** After frontend changes run `bash tools/embed_assets.sh` and commit `src/mgmt/static_assets.c` with them; the CMake build fails with "static_assets.c is out of date" otherwise.
- **Testing:** `tests/e2e/frontend.sh build/bin/pq-tls-server` (headless Chrome or Chromium runs the browser checks; set `CHROME=...` if it is not on PATH).

### Adding a New PQ Algorithm Provider

Registry providers are used by `/api/algorithms`, the `agility` subcommand and
`bench_runner`; they do not take part in TLS. A new TLS key exchange group
comes from an OpenSSL provider and is selected with `[tls] groups`.

1. Implement the provider interface in `src/common/` (see `kem_mlkem.c` as a template)
2. Register the provider in `src/common/crypto_builtins.c` (or ship it as a `bench_runner -p` plugin, plugin API version 2)
3. Add benchmark support in `src/benchmark/`
4. Add the algorithm to the supported algorithms table in [README.md](README.md)

## Project Architecture

```
src/
├── common/        — PQ crypto library + crypto-agility registry
│   ├── pq_kem.*, pq_sig.*     — ML-KEM/ML-DSA operations
│   ├── crypto_registry.*      — Pluggable algorithm registry
│   ├── hybrid_kex.*           — Hybrid key exchange (X25519+MLKEM)
│   └── hpke.*                 — Hybrid Public Key Encryption
├── core/          — Server config, connection manager, TLS policy, OCSP
├── proxy/         — Bidirectional TCP/HTTP relay + HTTP/1.1 rewriter
├── http/          — Library modules (parser, conn pool, HTTP/2 frames, HPACK) not used by the server
├── mgmt/          — Management dashboard (HTTP API + SPA)
├── metrics/       — Prometheus exporter
├── security/      — Rate limiter + ACL
├── benchmark/     — PQ algorithm benchmarking suite
└── server/        — Entry point (main.c)
```

## Code Style

- **Language:** C11 (`-std=c11`)
- **Indentation:** 4 spaces (no tabs)
- **Naming:** `snake_case` for functions and variables
- **Prefixes:** `PQ_` or `pq_` for public symbols
- **Comments:** Every function gets a doc comment describing purpose, params, and return
- **Security:** Use `OPENSSL_cleanse()` for sensitive data, never `memset()`
- **Headers:** Always include guard with `#ifndef PQ_<MODULE>_H`

### Example

```c
/**
 * Perform hybrid key exchange (X25519 + ML-KEM-768).
 *
 * @param peer_pub   [in]  Peer's public key (combined hybrid format)
 * @param shared_sec [out] Derived shared secret (64 bytes)
 * @param kex_info   [out] Negotiation metadata
 * @return PQ_OK on success, PQ_ERR_CRYPTO on failure
 */
int pq_hybrid_exchange(const uint8_t *peer_pub, uint8_t *shared_sec,
                       struct pq_kex_info *kex_info);
```

## Commit Conventions

We use [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <short description>

<body (optional)>
<footer (optional)>
```

**Types:**
- `feat` — New feature
- `fix` — Bug fix
- `perf` — Performance improvement
- `docs` — Documentation only
- `style` — Code style (formatting, naming)
- `refactor` — Code restructure (no behavior change)
- `test` — Adding or fixing tests
- `ci` — CI/CD changes
- `chore` — Build process, tooling
- `security` — Security fix (adds CVE reference)

**Scopes:**
- `proxy` — Reverse proxy / load balancing
- `tls` — TLS handshake, cert management
- `pq` — Post-quantum algorithm integration
- `registry` — Crypto-agility registry
- `mgmt` — Management dashboard / API
- `security` — Rate limiting, ACL
- `metrics` — Prometheus / monitoring
- `cli` — CLI flags, config file parsing
- `build` — CMake, Docker, CI/CD
- `docs` — README, CONTRIBUTING, etc.

**Examples:**
```
feat(proxy): add Unix socket backend support
fix(tls): handle session cache eviction race condition
docs(pq): add ML-KEM-1024 benchmark results
perf(proxy): reduce allocator pressure in relay loop
security(mgmt): add CSRF protection to config API
```

## Pull Request Workflow

1. **Fork & Branch** — Create a feature branch from `master`
2. **Build** — `cmake -S . -B build && cmake --build build -j`
3. **Test** — `ctest --test-dir build` and the end-to-end suites your change touches (`tests/e2e/*.sh build/bin/pq-tls-server`)
4. **Sign CLA** — The CLA Assistant will prompt you if you haven't signed
5. **Open PR** — Against `master`. Use the PR template below
6. **Review** — At least one maintainer review required
7. **Merge** — Squash-merge with a conventional commit message

### PR Template

```markdown
## Description
_What does this PR do? Why is it needed?_

## Related Issue
_Closes #XYZ_

## Type of Change
- [ ] Bug fix
- [ ] New feature
- [ ] Performance improvement
- [ ] Documentation

## Testing
- [ ] Build passes (Debug + Release)
- [ ] Tests pass
- [ ] Manual testing with mesh-load-test.sh

## Checklist
- [ ] CLA signed
- [ ] Code follows style guide
- [ ] Commits follow conventional commits
- [ ] Updated docs (if needed)
```

### PR Size Guidelines

- **Small is better.** Aim for < 400 lines changed per PR.
- **One concern per PR.** Don't mix refactors with features.
- If your change touches both C code and the frontend, consider splitting into two PRs.

## Testing

### Unit Tests

```bash
# Build and run (Debug = ASan + UBSan)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug && cmake --build build -j
./build/bin/pq-tls-tests            # or: ctest --test-dir build
```

### End-to-End Tests

```bash
tests/e2e/e2e.sh build/bin/pq-tls-server         # real PQ handshakes
tests/e2e/tls.sh build/bin/pq-tls-server         # TLS core, reload, daemon, CLI
tests/e2e/proxy.sh build/bin/pq-tls-server       # proxy data path
tests/e2e/security.sh build/bin/pq-tls-server    # ACL, rate limiter, metrics
tests/e2e/mgmt-server.sh build/bin/pq-tls-server # management server and auth
tests/e2e/mgmt-api.sh build/bin/pq-tls-server    # certificates, config saves
tests/e2e/frontend.sh build/bin/pq-tls-server    # dashboard (headless Chrome)
tests/e2e/crypto-bench.sh build/bin/pq-tls-server  # crypto-agility, benchmarks
tests/e2e/packaging.sh build/bin/pq-tls-server   # scripts, install, Docker, Helm
```

Each suite uses its own 127.0.0.1 port range (`E2E_PORT`, `E2E_BACKEND_PORT`).
`packaging.sh` needs docker and helm for its container sections
(`PKG_SECTIONS` selects sections).

### Load Testing

```bash
# Requires server running, then run from a separate terminal:
bash scripts/mesh-load-test.sh    # 5-phase test
bash scripts/mesh-load-test.sh --phase burst   # Quick burst
```

The load test runs 5 phases: Recon → Burst → Sustained → Ramp-Up → Mesh. The final report includes success rate, PQ vs classical negotiation counts, and latency percentiles.

### CI

Every PR triggers GitHub Actions CI:
1. Build against the pinned liboqs on OpenSSL 3.0 + oqs-provider (Debug with ASan/UBSan, Release with `-Werror`) and OpenSSL 3.5 (Debian 13, Debug)
2. Run the unit tests (`ctest`), `tests/e2e/e2e.sh` and `tests/e2e/packaging.sh` with `E2E_REQUIRE_PQ=1` (a missing PQ handshake fails the job), and a benchmark smoke test
3. cppcheck and CodeQL
4. Build the Docker image (its build runs the unit tests and `e2e.sh`) and test it, `docker-compose.yml` and the Helm chart

The other end-to-end suites are not run by CI yet; run the ones your change touches.

## What to Contribute

| Priority | Area | Examples |
|----------|------|----------|
| P0 | Bug fixes | Crash in session cache, TLS handshake edge cases |
| P0 | Security hardening | Timing side channels, memory safety improvements |
| P1 | Performance | Faster relay loop, reduced allocations |
| P1 | Platform support | macOS, FreeBSD, ARM64 builds |
| P2 | Dashboard | New panels, improved HUD layout, dark theme enhancements |
| P2 | Algorithm support | Additional KEM/signature providers |
| P3 | Docs | Tutorials, deployment guides, benchmark reports |
| P3 | Tests | Coverage for edge cases, integration tests |

### Good First Issues

Look for issues tagged `good-first-issue` — these are smaller, well-scoped tasks ideal for first-time contributors.

## Reporting Issues

Include:

- OS and version (`uname -a`)
- OpenSSL version (`openssl version`)
- liboqs version
- pq-tls-server version or commit hash
- Steps to reproduce (minimal, if possible)
- Expected vs actual behavior
- Logs or terminal output

## Security Issues

**Do not file public issues for security vulnerabilities.** See [SECURITY.md](SECURITY.md) for the disclosure process.

## Getting Help

- **GitHub Issues** — Bug reports and feature requests
- **GitHub Discussions** — Questions, ideas, community discussion
- **Documentation** — [INSTALL.md](INSTALL.md), [README.md](README.md)

---

*Happy contributing! Every line you write brings post-quantum TLS closer to mainstream adoption.*
