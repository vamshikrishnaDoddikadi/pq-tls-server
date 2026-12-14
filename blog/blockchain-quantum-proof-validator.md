# Post-Quantum TLS for Your Validator: Hybrid ML-KEM for Blockchain Infrastructure

**TL;DR:** Every validator, RPC node, and bridge endpoint uses ECDSA/ECDH for TLS — both broken by Shor's algorithm. Here's how to add post-quantum TLS to your blockchain infrastructure without changing the nodes themselves.

---

## The Bitcoin Blind Spot

Bitcoin's security model depends on ECDSA (secp256k1) for signing. Ethereum uses ECDSA on secp256k1 too. Solana uses Ed25519. *All of these are broken by sufficiently large quantum computers.*

The blockchain community knows this. We talk about quantum-resistant signature schemes (ML-DSA, SLH-DSA, XMSS) for on-chain transactions. But there's a much more immediate blind spot:

**The TLS connections protecting your validator APIs, RPC nodes, and bridge infrastructure also use classical key exchange.**

If an adversary records your traffic today, they can decrypt it in 10 years — including validator configuration, private API calls, and bridge protocol messages that were supposed to be confidential.

## Blockchain Infrastructure Is a Prime Target

| Component | Classical TLS | Quantum Risk | 
|-----------|---------------|--------------|
| Validator API | X25519/ECDH | Session keys decryptable after PQC |
| RPC endpoints | TLS 1.3 (ECDHE) | Historical queries compromised |
| Cross-chain bridges | TLS or mTLS | Bridge key material exposed |
| MEV relays | HTTPS/TLS | Bundle data decrypted retroactively |
| Staking interfaces | TLS | Custodian communications exposed |

## Enter PQ-TLS Server

[PQ-TLS Server](https://github.com/vamshikrishnaDoddikadi/pq-tls-server) is an open-source TLS termination proxy that uses hybrid post-quantum key exchange (X25519 + ML-KEM-768 / Kyber). Put it in front of a validator or RPC endpoint, and clients that support the hybrid groups (current browsers, curl with OpenSSL 3.5+, Go 1.24+) get quantum-resistant key exchange; others fall back to classical X25519 unless you set `--require-pq`.

### Why Hybrid?

The hybrid mode (X25519MLKEM768) is the conservative choice:

1. **If ML-KEM is broken** → X25519 still provides classical security
2. **If ECDH is broken by quantum** → ML-KEM still provides PQ security
3. **You get both** — the best of both worlds

This is the same approach Google, Cloudflare, and AWS use in their production deployments.

### Deployment for Validators

```bash
# Run PQ-TLS Server in front of your validator's HTTP API (listening on
# the host's port 8080). Build the image and a test certificate first:
# docker build -t pq-tls-server . && scripts/gen-certs.sh
docker run -d \
  --name pq-tls-validator \
  --user "$(id -u):$(id -g)" \
  --add-host=host.docker.internal:host-gateway \
  -p 8443:8443 \
  -p 127.0.0.1:9090:9090 \
  -v ./certs:/etc/pq-tls-server/certs:ro \
  pq-tls-server \
  --cert /etc/pq-tls-server/certs/server.crt \
  --key /etc/pq-tls-server/certs/server.key \
  --backend host.docker.internal:8080
```

Now your validator's HTTP API is accessible over post-quantum TLS at port 8443. (Inside the container `127.0.0.1` is the container itself, hence `host.docker.internal`; the key must be readable by the user given with `--user`.)

### TLS to the Backend (optionally mutual TLS)

```bash
# Re-encrypt to the backend; the backend certificate is verified against
# --backend-ca, and the proxy presents a client certificate (mutual TLS)
pq-tls-server \
  --backend tls://validator-internal:443 \
  --backend-ca /etc/pq-tls-server/certs/validator-ca.pem \
  --backend-cert /etc/pq-tls-server/certs/proxy-client.pem \
  --backend-key /etc/pq-tls-server/certs/proxy-client.key \
  --cert /etc/pq-tls-server/certs/server.crt \
  --key /etc/pq-tls-server/certs/server.key
```

## Crypto-Agility: Changing Groups

OpenSSL performs the key exchange, and `[tls] groups` (or `-g`) selects the groups; a change needs a reload (`SIGHUP`), not a rebuild:

| TLS group / certificate | Type | Security Level | When to Use |
|-------------------------|------|---------------|-------------|
| X25519MLKEM768 (default) | Hybrid KEM | NIST Level 3 | General use |
| SecP256r1MLKEM768 (default) | Hybrid KEM | NIST Level 3 | Clients that prefer NIST curves |
| SecP384r1MLKEM1024 | Hybrid KEM | NIST Level 5 | Higher security level (OpenSSL 3.5+, add it with `-g`) |
| ML-DSA-65 certificate | Signature | NIST Level 3 | PQ server authentication, where clients support it |

Code-based HQC is not available in TLS (it is only a benchmark option in the project).

## Cost: Free (MIT License)

PQ-TLS Server is MIT-licensed. No per-validator fees, no licensing costs, no vendor lock-in. It protects the TLS layer; on-chain signatures (ECDSA, Ed25519) are a separate migration.

## Valuable for Crypto Companies

For blockchain projects, post-quantum readiness is a genuine brand differentiator:

- **Validators** — Offer quantum-resistant TLS on your API endpoints (not a "quantum-secure" chain: the on-chain signatures are unchanged)
- **Bridges** — Critical infrastructure that should already be upgrading
- **RPC providers** — Offer PQ TLS as a feature for privacy-conscious clients
- **CEX/DeFi** — Show that a post-quantum migration of the transport layer has started

## Getting Started

```bash
git clone https://github.com/vamshikrishnaDoddikadi/pq-tls-server.git
cd pq-tls-server
docker build -t pq-tls-server . && scripts/gen-certs.sh
docker run --user "$(id -u):$(id -g)" --add-host=host.docker.internal:host-gateway \
  -p 8443:8443 -p 127.0.0.1:9090:9090 \
  -v ./certs:/etc/pq-tls-server/certs:ro \
  pq-tls-server --backend host.docker.internal:8080
```

---

*Ready to add post-quantum TLS to your infrastructure? [pq-tls-server on GitHub](https://github.com/vamshikrishnaDoddikadi/pq-tls-server) — open-source, MIT.*
