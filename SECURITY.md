# Security Policy

PQ-TLS Server provides cryptographic security for TLS connections using post-quantum algorithms. We take security vulnerabilities seriously.

## Reporting a Vulnerability

**Do not file a public GitHub issue for security vulnerabilities.**

Please report vulnerabilities through **GitHub Private Vulnerability
Reporting**: use the "Report a vulnerability" button on the repository's
Security tab. (There is no security e-mail address or PGP key yet.)

You should receive a response within 48 hours. If you don't, follow up.

## What to Include

- Description of the vulnerability
- Steps to reproduce (PoC, test case, or exploit code)
- Affected versions and configurations
- Impact assessment (what an attacker could achieve)
- Any suggested fix, if known

## Scope

In-scope:
- PQ-TLS server binary and runtime
- Management dashboard and REST API
- Build system and CI/CD pipeline
- Crypto-agility provider registry
- All supported post-quantum algorithm integrations (ML-KEM, ML-DSA; HQC only in `bench_runner` with an HQC-enabled liboqs)

Out-of-scope:
- Third-party dependencies (OpenSSL, liboqs, oqs-provider) — report those to their respective projects
- Infrastructure running pq-tls-server (network, host OS, firewalls)

## Our Commitment

- **Acknowledgment** — within 48 hours
- **Initial assessment** — within 5 business days
- **Fix timeline** — critical issues: 7 days, high: 14 days, medium: 30 days
- **Disclosure** — coordinated disclosure with reporter's preferred timeline

## Cryptographic Considerations

This is a cryptographic project. If you discover:
- Timing side channels in PQ algorithm implementations
- Weaknesses in the hybrid combiner (X25519MLKEM768)
- Issues in session management or key material handling
- Flaws in the TLS group policy (`require_pq`, `[tls] groups`) or the crypto-agility registry

Please report them immediately.

## Recognition

Reporters are credited in the CHANGELOG entry of the release that fixes the
issue, unless they prefer to remain anonymous.

## Past assessments

[SECURITY-ASSESSMENT.md](SECURITY-ASSESSMENT.md) lists the findings of the
June 2026 and December 2026 audits, how each was fixed and tested, and what
is still open.
