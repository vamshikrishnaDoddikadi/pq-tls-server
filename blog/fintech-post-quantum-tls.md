# Post-Quantum TLS for Fintech: Why Your Bank Needs ML-KEM Yesterday

**TL;DR:** NIST standardized ML-KEM (FIPS 203) in 2024. NSA's CNSA 2.0 sets 2030–2033 deadlines for US national security systems. "Harvest now, decrypt later" means traffic recorded today is at risk later. Here's how to set up post-quantum TLS for your fintech infrastructure — without touching your application code.

---

## A Long-Lived Problem

Almost every TLS connection in finance today uses RSA or elliptic-curve (ECDH) key exchange. Both are broken by Shor's algorithm running on a sufficiently large quantum computer.

The threat isn't theoretical:

- **"Harvest now, decrypt later"** — Adversaries record encrypted traffic today, store it, and decrypt it once quantum computers arrive. Financial data has a shelf life of decades (think M&A records, trade secrets, patent filings).
- **Regulatory pressure** — NSA's CNSA 2.0 asks web servers and cloud services in US national security systems to prefer quantum-resistant algorithms from 2025 and to use them exclusively by 2033 (see RESEARCH-FINDINGS.md in the repository for the schedule). Banks are not national security systems, but their regulators and auditors increasingly ask for a migration plan.
- **NIST has spoken** — FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) were finalized in August 2024. The global standard is set.

## The Problem: Cloud-Only PQ

If you're using Cloudflare, AWS CloudFront, or Azure Front Door, you already have post-quantum TLS — but only for traffic that goes through those CDNs.

What about:

- **On-prem data centers** for core banking systems?
- **Private clouds** in regulated environments?
- **Inter-service communication** inside your VPC?
- **Legacy systems** that can't touch the public internet?

For these you terminate TLS yourself. Since OpenSSL 3.5 any OpenSSL-based proxy can offer the hybrid ML-KEM groups with a configuration change; what you still need is the policy, monitoring and deployment around it.

## The Solution: PQ-TLS Server

[PQ-TLS Server](https://github.com/vamshikrishnaDoddikadi/pq-tls-server) is an open-source, single-binary reverse proxy that terminates TLS 1.3 with post-quantum key exchange (ML-KEM-768 in hybrid mode with X25519) and forwards traffic to your existing backends.

**No application changes required.** You drop it in front of any HTTP server, and suddenly all your TLS connections use post-quantum key exchange.

### Architecture

```text
Clients                     PQ-TLS Server                    Your Backend
  │                              │                               │
  │──── TLS 1.3 Handshake ─────>│                               │
  │   (X25519 + ML-KEM-768)     │                               │
  │<──── Encrypted tunnel ──────>│──── Plain HTTP/TCP ──────────>│
  │                              │                               │
```

### Fintech-Ready Features

- **Access controls and logging** — Per-client rate limiting, CIDR-based ACLs, structured JSON logging for SIEM ingestion (this is not a PCI DSS certification)
- **PQ policy** — `--require-pq` refuses clients that cannot negotiate a post-quantum group; every handshake is logged with its group
- **Hot cert reload** — Update TLS certificates via SIGHUP without dropping connections
- **Prometheus metrics** — `/metrics` endpoint for Grafana dashboards, including PQ vs classical handshake counters
- **Management UI** — Real-time dashboard with PQ vs classical adoption tracking
- **One binary** — Needs OpenSSL 3 and liboqs at run time (plus oqs-provider on OpenSSL 3.0–3.4)
- **Docker & systemd** — A Docker image you build from the repository, a Helm chart and a hardened systemd unit

### Benchmark: PQ vs Classical

Measured with `pq-tls-server benchmark` on an AMD Ryzen 7 3700X (OpenSSL 3.6.3, Release build, CPU governor `powersave`, not pinned). A full TLS 1.3 handshake, client and server CPU together, in memory (no network):

| Key exchange group | Median handshake CPU |
|--------------------|----------------------|
| X25519 (classical) | 0.43 ms |
| X25519MLKEM768 (hybrid) | 0.59 ms |

So the hybrid adds about 0.16 ms of CPU per handshake on this machine, and the handshake carries about 2.3 KB more data (the ML-KEM-768 key share in the ClientHello, 1184 bytes, and the ciphertext in the ServerHello, 1088 bytes). Network round trips usually cost more than that. These numbers come from one desktop machine (details in RESEARCH-FINDINGS.md in the repository); run `pq-tls-server benchmark` on your own hardware before you plan capacity.

## Getting Started

```bash
# Build the image and make a test certificate (the image is not on a registry yet)
git clone https://github.com/vamshikrishnaDoddikadi/pq-tls-server.git && cd pq-tls-server
docker build -t pq-tls-server . && scripts/gen-certs.sh

# Run it in front of your backend on port 8080 of this host
# (dashboard on 127.0.0.1:9090 only)
docker run -d --user "$(id -u):$(id -g)" \
  --add-host=host.docker.internal:host-gateway \
  -p 8443:8443 -p 127.0.0.1:9090:9090 \
  -v ./certs:/etc/pq-tls-server/certs:ro \
  pq-tls-server --backend host.docker.internal:8080

# Verify (curl built with OpenSSL 3.5+ negotiates X25519MLKEM768)
curl --cacert certs/ca.crt https://localhost:8443/
```

## What's Next?

Fintech is the canary in the quantum coal mine. The data is valuable, the timelines are shortening, and the clock is ticking. Post-quantum TLS isn't a "future" problem — it's a *today* problem for anyone with 5+ year data retention requirements.

**PQ-TLS Server is free and open-source (MIT); version 2.3.0 is not released yet.** Start with one non-critical service, benchmark it, and build your migration roadmap from there.

---

*Vamshi Krishna — building post-quantum infrastructure at [pq-tls-server on GitHub](https://github.com/vamshikrishnaDoddikadi/pq-tls-server)*
