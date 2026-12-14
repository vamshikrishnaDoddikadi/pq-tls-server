# CNSA 2.0 Migration: A Practical Guide to Post-Quantum TLS for Defense Contractors

**TL;DR:** NSA's CNSA 2.0 sets 2030–2033 deadlines for quantum-resistant algorithms in US national security systems, with 2035 as the overall goal. Most on-prem defense systems still run classical TLS. Here's a plan to start piloting post-quantum TLS today — and what this project does not give you.

---

## What CNSA 2.0 Actually Requires

The National Security Agency's Commercial National Security Algorithm Suite 2.0 (CNSA 2.0, announced September 2022) sets dates per product category (as summarised in this project's RESEARCH-FINDINGS.md; check NSA's current documents before quoting them):

| Category | Support and prefer CNSA 2.0 by | Use exclusively by |
|----------|-------------------------------|--------------------|
| Software / firmware signing | 2025 | 2030 |
| Web browsers, servers, cloud services | 2025 | 2033 |
| Traditional networking equipment (VPNs, routers) | 2026 | 2030 |
| Operating systems | 2027 | 2033 |
| Niche equipment | 2030 | 2033 |
| Custom applications, legacy equipment | update or replace by 2033 | |

NSM-10 sets 2035 as the goal for the whole migration. For key establishment CNSA 2.0 specifies **ML-KEM-1024**; ML-KEM-768 and the X25519 curve are not CNSA 2.0 algorithms. If you're a defense contractor, you should already have a PQ migration plan.

## The Air-Gap Problem

Most defense infrastructure runs on-prem or in air-gapped environments. Cloud-managed solutions (Cloudflare, AWS, Azure) provide post-quantum TLS, but **only for traffic that goes through their cloud.**

For a classified data center in a SCIF:

- No Cloudflare CDN to terminate TLS
- No Azure Front Door for edge termination
- No managed PQ TLS at all

You need a **self-hosted post-quantum TLS termination proxy.**

## Introducing PQ-TLS Server

[PQ-TLS Server](https://github.com/vamshikrishnaDoddikadi/pq-tls-server) is an open-source, MIT-licensed reverse proxy that terminates TLS 1.3 with post-quantum key exchange (ML-KEM-768, FIPS 203) and proxies to your existing backend services.

### Key Features for Defense Contractors

- **ML-KEM (FIPS 203)** — Hybrid groups X25519MLKEM768 and SecP256r1MLKEM768 by default; SecP384r1MLKEM1024 (ML-KEM-1024 with P-384) on OpenSSL 3.5+ with `-g SecP384r1MLKEM1024 --require-pq`. Neither this project nor its OpenSSL build is a FIPS 140-3 validated module
- **Air-gap friendly** — No network access at run time besides clients and backends; OCSP responses are fetched out of band; the dashboard loads nothing from other origins
- **No application changes** — Put it in front of any HTTP/1.x service
- **Hot certificate reload** — Update certs via SIGHUP without dropping connections
- **Crypto-agility** — Any TLS group the loaded OpenSSL providers implement, selected with `[tls] groups` and applied with a reload
- **PQ enforcement** — `--require-pq` refuses classical-only clients and counts them in `pqtls_pq_rejected_total`
- **Prometheus metrics** — Monitor PQ vs classical adoption across your infrastructure
- **Structured JSON logging** — Feed into Splunk/Elastic; every handshake is logged with its group
- **systemd + Docker** — Hardened systemd unit, Docker image built from the repository, Helm chart
- **Hardened** — Non-root user, no privilege escalation; read-only file system under the systemd unit (`ProtectSystem=strict`) and the Helm chart

### Architecture in Your Environment

```text
[External Clients]
       │
       │ TLS 1.3, hybrid ML-KEM (SecP384r1MLKEM1024 for the CNSA 2.0 level)
       ▼
┌─────────────────┐
│  PQ-TLS Server   │  ← One binary + OpenSSL 3 + liboqs, RHEL 9+
│  :8443           │
│  :9090 (mgmt)   │  ← Binds 127.0.0.1 by default; [mgmt] bind + allow for an admin network
└────────┬────────┘
         │
         │ Plain HTTP (or TLS re-encrypt)
         ▼
┌─────────────────┐
│  Backend Service │  ← Existing application, zero changes needed
└─────────────────┘
```

### What PQ-TLS Server Does NOT Do (And Why That's Good)

- It does NOT manage your PKI — use your existing CA or DoD PKI infrastructure
- It does NOT connect to external services (only to its backends) — it works in air-gapped environments
- It does NOT store secrets in a database — config is a simple INI file
- It does NOT require internet access at run time

## Migration Plan: 90 Days

### Week 1: Pilot

```bash
# On a RHEL 9+ test system (packages: see INSTALL.md):
git clone https://github.com/vamshikrishnaDoddikadi/pq-tls-server.git
cd pq-tls-server

# Build the pinned liboqs (and oqs-provider for OpenSSL < 3.5), then the server
scripts/build-deps.sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j

# Generate test certs
scripts/gen-certs.sh

# Run in front of a test service
./build/bin/pq-tls-server \
  --cert certs/server.crt --key certs/server.key \
  --backend 127.0.0.1:8080 --health-port 9090
```

### Week 2-3: Validate

- Run `pq-tls-server benchmark` for the CPU cost per handshake of each group, and `scripts/mesh-load-test.sh` for load through the proxy
- Verify compatibility with existing CA certificates
- Test hot certificate reload
- Measure impact on latency on your hardware (on one desktop CPU the X25519MLKEM768 handshake cost about 0.16 ms more CPU than X25519; SecP384r1MLKEM1024 is several times more expensive)

### Week 4: Deploy to Staging

- Set up systemd service
- Configure structured JSON logging for Splunk/Elastic
- Point Prometheus at `/metrics` endpoint
- Deploy behind existing load balancer

### Week 5-8: Security Review

- Code audit (the repo is MIT — review the C source)
- Penetration test the PQ-TLS layer
- Verify no outbound connections
- Validate hybrid handshake with both PQ-capable and classical clients

### Week 9-12: Production Pilot

- Deploy behind one non-critical service
- Monitor for 30 days
- Document procedures for cert rotation, restart, and failover

## Why MIT License Matters for Defense

The MIT license is **key for defense adoption**:

- Using and modifying the code needs no agreement (contributing more than 10 lines back needs the project's CLA, see CLA.md)
- Legal review is straightforward — MIT is government-friendly
- Can be built into hardened, custom builds (RHEL, SELinux, custom kernel)
- No vendor lock-in — if the project disappears, the code lives on

## The Bottom Line

CNSA 2.0 is not optional for national security systems, and its deadlines are set. PQ-TLS Server gives you a free, auditable, self-hosted way to pilot hybrid post-quantum TLS today. It does not make a system CNSA 2.0 compliant on its own: that needs ML-KEM-1024 key establishment, CNSA 2.0 signatures (ML-DSA-87) on your certificates, validated cryptographic modules and your accreditor's approval.

**Start your pilot deployment this week.** The first CNSA 2.0 deadlines are in 2030, but traffic recorded today can be decrypted later.

---

*PQ-TLS Server — MIT-licensed, open-source post-quantum TLS proxy. GitHub: [vamshikrishnaDoddikadi/pq-tls-server](https://github.com/vamshikrishnaDoddikadi/pq-tls-server)*
