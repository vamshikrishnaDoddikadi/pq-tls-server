/**
 * @file bench.c
 * @brief `pq-tls-server benchmark`: the cryptography TLS really runs
 * @author Vamshi Krishna Doddikadi
 *
 * See bench.h for what is measured.  Two implementations:
 *   - "openssl" / "oqs-provider": EVP directly (the row names the provider
 *     that implemented it), with key objects held the way the TLS stack
 *     holds them (no raw-key re-import inside the timed operations);
 *   - "registry:*": the crypto-agility registry providers (liboqs for the
 *     PQ algorithms), timed by bench_agility.c.
 */

#include "bench.h"
#include "bench_agility.h"
#include "../common/crypto_registry.h"
#include "../common/pq_errors.h"

#include <oqs/oqs.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

/* ======================================================================== */
/* Result collection                                                        */
/* ======================================================================== */

typedef struct {
    char algorithm[40];
    char op[16];
    const char *impl;
    pq_bench_stats_t st;
} row_t;

typedef struct {
    const pq_bench_options_t *o;
    row_t  rows[160];
    size_t n;
    char   skipped[2048];
    int    failures;
    pq_registry_t *reg;
} suite_t;

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec / 1e3;
}

static void add_row(suite_t *s, const char *alg, const char *op, const char *impl,
                    const pq_bench_stats_t *st) {
    if (s->n >= sizeof(s->rows) / sizeof(s->rows[0])) return;
    row_t *r = &s->rows[s->n++];
    snprintf(r->algorithm, sizeof(r->algorithm), "%s", alg);
    snprintf(r->op, sizeof(r->op), "%s", op);
    r->impl = impl;
    r->st = *st;
}

static void add_samples(suite_t *s, const char *alg, const char *op, const char *impl,
                        double *samples, int n) {
    pq_bench_stats_t st;
    pq_bench_compute_stats(samples, (size_t)n, 1, &st);
    add_row(s, alg, op, impl, &st);
}

static void skip(suite_t *s, const char *what, const char *why) {
    size_t len = strlen(s->skipped);
    snprintf(s->skipped + len, sizeof(s->skipped) - len, "%s%s (%s)",
             len ? "; " : "", what, why);
    fprintf(stderr, "  skipped %s: %s\n", what, why);
}

static void failed(suite_t *s, const char *what, const char *op, int iteration) {
    unsigned long e = ERR_get_error();
    char buf[256] = "";
    if (e) ERR_error_string_n(e, buf, sizeof(buf));
    ERR_clear_error();
    fprintf(stderr, "Benchmark aborted: %s %s failed at iteration %d %s\n",
            what, op, iteration, buf);
    s->failures++;
}

/* ======================================================================== */
/* Key exchange through OpenSSL EVP (what libssl does per handshake)        */
/* ======================================================================== */

typedef enum { KX_ECX, KX_EC, KX_KEM } kx_kind_t;

typedef struct {
    const char *name;       /* TLS group / row label */
    const char *alg;        /* EVP algorithm name */
    kx_kind_t   kind;
    const char *curve;      /* KX_EC only */
    const char *oqs;        /* oqs-provider's name, if it differs */
} kx_t;

static const kx_t KX_SUITE[] = {
    { "X25519",             "X25519",             KX_ECX, NULL,    NULL          },
    { "P-256",              "EC",                 KX_EC,  "P-256", NULL          },
    { "ML-KEM-512",         "ML-KEM-512",         KX_KEM, NULL,    "mlkem512"    },
    { "ML-KEM-768",         "ML-KEM-768",         KX_KEM, NULL,    "mlkem768"    },
    { "ML-KEM-1024",        "ML-KEM-1024",        KX_KEM, NULL,    "mlkem1024"   },
    { "X25519MLKEM768",     "X25519MLKEM768",     KX_KEM, NULL,    NULL          },
    { "SecP256r1MLKEM768",  "SecP256r1MLKEM768",  KX_KEM, NULL,    NULL          },
    { "SecP384r1MLKEM1024", "SecP384r1MLKEM1024", KX_KEM, NULL,    NULL          },
};

/* Key generation by algorithm name (OpenSSL 3.0's EVP_PKEY_Q_keygen knows
 * only built-in types, not provider ones such as oqs-provider's) */
static EVP_PKEY *gen_named(const char *alg) {
    EVP_PKEY *k = NULL;
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!c || EVP_PKEY_keygen_init(c) != 1 || EVP_PKEY_generate(c, &k) != 1) k = NULL;
    EVP_PKEY_CTX_free(c);
    return k;
}

static EVP_PKEY *kx_gen(const kx_t *k) {
    return k->kind == KX_EC ? EVP_PKEY_Q_keygen(NULL, NULL, "EC", k->curve) : gen_named(k->alg);
}

/* Decode a peer's key share as libssl does on receipt: a key with the
 * group's parameters, then the encoded share.  (Raw public key import does
 * not accept oqs-provider's hybrid encoding.) */
static EVP_PKEY *kx_decode(const kx_t *k, const uint8_t *pub, size_t len) {
    EVP_PKEY *key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, k->alg, NULL);
    if (!ctx || EVP_PKEY_paramgen_init(ctx) <= 0 ||
        (k->curve && EVP_PKEY_CTX_set_group_name(ctx, k->curve) <= 0) ||
        EVP_PKEY_paramgen(ctx, &key) <= 0 || EVP_PKEY_set1_encoded_public_key(key, pub, len) != 1) {
        EVP_PKEY_free(key);
        key = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static int derive(EVP_PKEY *self, EVP_PKEY *peer, uint8_t *ss, size_t *ss_len) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, self, NULL);
    int ok = c && EVP_PKEY_derive_init(c) == 1 && EVP_PKEY_derive_set_peer(c, peer) == 1 &&
             EVP_PKEY_derive(c, ss, ss_len) == 1;
    EVP_PKEY_CTX_free(c);
    return ok;
}

/* Row label for a key EVP made: the provider that implements it */
static const char *impl_of(const EVP_PKEY *p) {
    const OSSL_PROVIDER *pr = EVP_PKEY_get0_provider(p);
    return pr && strcmp(OSSL_PROVIDER_get0_name(pr), "oqsprovider") == 0 ? "oqs-provider"
                                                                         : "openssl";
}

/* Implementation EVP offers for @p k, or NULL.  oqs-provider names ML-KEM
 * differently: k->alg is switched to the name that works. */
static const char *kx_impl(kx_t *k) {
    EVP_PKEY *p = kx_gen(k);
    if (!p && k->oqs) {
        k->alg = k->oqs;
        p = kx_gen(k);
    }
    ERR_clear_error();
    const char *impl = p ? impl_of(p) : NULL;
    EVP_PKEY_free(p);
    return impl;
}

/* One iteration: client keygen | server encaps (decode + encapsulate or
 * keygen + derive) | client decaps.  Returns 0 or the failing step (1..4). */
static int kx_once(const kx_t *k, double t[3]) {
    uint8_t ct[4096], ss1[128], ss2[128], *cpub = NULL, *spub = NULL;
    size_t ctl = sizeof(ct), sl1 = sizeof(ss1), sl2 = sizeof(ss2);
    EVP_PKEY *ck = NULL, *peer = NULL, *sk = NULL, *peer2 = NULL;
    EVP_PKEY_CTX *c = NULL;
    int step = 1;

    double a = now_us();
    ck = kx_gen(k);
    size_t cpl = ck ? EVP_PKEY_get1_encoded_public_key(ck, &cpub) : 0;
    double b = now_us();
    if (!cpl) goto done;

    step = 2;
    double c0 = now_us();
    peer = kx_decode(k, cpub, cpl);
    if (!peer) goto done;
    if (k->kind == KX_KEM) {
        c = EVP_PKEY_CTX_new_from_pkey(NULL, peer, NULL);
        if (!c || EVP_PKEY_encapsulate_init(c, NULL) != 1 ||
            EVP_PKEY_encapsulate(c, ct, &ctl, ss1, &sl1) != 1)
            goto done;
    } else {
        sk = kx_gen(k);
        size_t spl = sk ? EVP_PKEY_get1_encoded_public_key(sk, &spub) : 0;
        if (!spl || spl > sizeof(ct) || !derive(sk, peer, ss1, &sl1)) goto done;
        memcpy(ct, spub, spl);
        ctl = spl;
    }
    double c1 = now_us();

    step = 3;
    double d0 = now_us();
    if (k->kind == KX_KEM) {
        EVP_PKEY_CTX_free(c);
        c = EVP_PKEY_CTX_new_from_pkey(NULL, ck, NULL);
        if (!c || EVP_PKEY_decapsulate_init(c, NULL) != 1 ||
            EVP_PKEY_decapsulate(c, ss2, &sl2, ct, ctl) != 1)
            goto done;
    } else {
        peer2 = kx_decode(k, ct, ctl);
        if (!peer2 || !derive(ck, peer2, ss2, &sl2)) goto done;
    }
    double d1 = now_us();

    step = 4;
    if (sl1 != sl2 || CRYPTO_memcmp(ss1, ss2, sl1) != 0) goto done;
    t[0] = b - a; t[1] = c1 - c0; t[2] = d1 - d0;
    step = 0;

done:
    OPENSSL_cleanse(ss1, sizeof(ss1));
    OPENSSL_cleanse(ss2, sizeof(ss2));
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(ck); EVP_PKEY_free(peer); EVP_PKEY_free(sk); EVP_PKEY_free(peer2);
    OPENSSL_free(cpub); OPENSSL_free(spub);
    return step;
}

static void bench_kx_openssl(suite_t *s, const kx_t *k, const char *impl, double *buf[3]) {
    const pq_bench_options_t *o = s->o;
    static const char *ops[] = { "keygen", "encaps", "decaps", "check" };
    fprintf(stderr, "  %s [%s]...\n", k->name, impl);
    for (int i = 0; i < o->warmup + o->iterations; i++) {
        double t[3];
        int st = kx_once(k, t);
        if (st) { failed(s, k->name, ops[st - 1], i); return; }
        if (i >= o->warmup)
            for (int j = 0; j < 3; j++) buf[j][i - o->warmup] = t[j];
    }
    for (int j = 0; j < 3; j++) add_samples(s, k->name, ops[j], impl, buf[j], o->iterations);
}

/* ======================================================================== */
/* Signatures through OpenSSL EVP                                           */
/* ======================================================================== */

typedef struct {
    const char *name, *alg, *curve, *md;
    const char *registry;        /* registry provider name, or NULL */
    const char *oqs;             /* oqs-provider's name, if it differs */
} sg_t;

static const sg_t SIG_SUITE[] = {
    { "ML-DSA-44",  "ML-DSA-44", NULL,    NULL,     "ML-DSA-44", "mldsa44" },
    { "ML-DSA-65",  "ML-DSA-65", NULL,    NULL,     "ML-DSA-65", "mldsa65" },
    { "ML-DSA-87",  "ML-DSA-87", NULL,    NULL,     "ML-DSA-87", "mldsa87" },
    { "Ed25519",    "ED25519",   NULL,    NULL,     "Ed25519",   NULL      },
    { "ECDSA-P256", "EC",        "P-256", "SHA256", NULL,        NULL      },
};

static EVP_PKEY *sg_gen(const sg_t *g) {
    return g->curve ? EVP_PKEY_Q_keygen(NULL, NULL, "EC", g->curve) : gen_named(g->alg);
}

/* as kx_impl() */
static const char *sg_impl(sg_t *g) {
    EVP_PKEY *p = sg_gen(g);
    if (!p && g->oqs) {
        g->alg = g->oqs;
        p = sg_gen(g);
    }
    ERR_clear_error();
    const char *impl = p ? impl_of(p) : NULL;
    EVP_PKEY_free(p);
    return impl;
}

static void bench_sig_openssl(suite_t *s, const sg_t *g, const char *impl, double *buf[3]) {
    const pq_bench_options_t *o = s->o;
    /* TLS 1.3 CertificateVerify input: 64 spaces, context string, 0, hash */
    uint8_t msg[130], sig[8192];
    memset(msg, 0x20, sizeof(msg));
    fprintf(stderr, "  %s [%s]...\n", g->name, impl);
    for (int i = 0; i < o->warmup + o->iterations; i++) {
        EVP_MD_CTX *md = NULL;
        size_t sl = sizeof(sig);
        double a = now_us();
        EVP_PKEY *k = sg_gen(g);
        double b = now_us();
        if (!k) { failed(s, g->name, "keygen", i); return; }
        double c0 = now_us();
        md = EVP_MD_CTX_new();
        int ok = md && EVP_DigestSignInit_ex(md, NULL, g->md, NULL, NULL, k, NULL) == 1 &&
                 EVP_DigestSign(md, sig, &sl, msg, sizeof(msg)) == 1;
        double c1 = now_us();
        EVP_MD_CTX_free(md);
        if (!ok) { EVP_PKEY_free(k); failed(s, g->name, "sign", i); return; }
        double d0 = now_us();
        md = EVP_MD_CTX_new();
        ok = md && EVP_DigestVerifyInit_ex(md, NULL, g->md, NULL, NULL, k, NULL) == 1 &&
             EVP_DigestVerify(md, sig, sl, msg, sizeof(msg)) == 1;
        double d1 = now_us();
        EVP_MD_CTX_free(md);
        EVP_PKEY_free(k);
        if (!ok) { failed(s, g->name, "verify", i); return; }
        if (i >= o->warmup) {
            buf[0][i - o->warmup] = b - a;
            buf[1][i - o->warmup] = c1 - c0;
            buf[2][i - o->warmup] = d1 - d0;
        }
    }
    add_samples(s, g->name, "keygen", impl, buf[0], o->iterations);
    add_samples(s, g->name, "sign", impl, buf[1], o->iterations);
    add_samples(s, g->name, "verify", impl, buf[2], o->iterations);
}

/* ======================================================================== */
/* Registry providers (liboqs for the PQ algorithms)                        */
/* ======================================================================== */

static void registry_cfg(const suite_t *s, pq_bench_config_t *cfg) {
    pq_bench_config_default(cfg);
    cfg->iterations = s->o->iterations;
    cfg->warmup_iterations = s->o->warmup;
    cfg->repeats = 1;
}

static void bench_kx_registry(suite_t *s, const kx_t *k) {
    pq_bench_config_t cfg;
    registry_cfg(s, &cfg);
    const pq_hybrid_kem_t *h = pq_registry_find_hybrid(s->reg, k->name);
    if (h && h->pq) {
        pq_hybrid_bench_result_t r;
        fprintf(stderr, "  %s [registry:liboqs+openssl]...\n", k->name);
        int rc = pq_bench_hybrid(h, &cfg, &r);
        if (rc == PQ_ERR_ALGORITHM_NOT_AVAILABLE) { skip(s, k->name, "registry: not available"); return; }
        if (rc != PQ_SUCCESS) { s->failures++; fprintf(stderr, "Benchmark aborted: %s\n", k->name); return; }
        add_row(s, k->name, "keygen", "registry:liboqs+openssl", &r.hybrid_keygen);
        add_row(s, k->name, "encaps", "registry:liboqs+openssl", &r.hybrid_encapsulate);
        add_row(s, k->name, "decaps", "registry:liboqs+openssl", &r.hybrid_decapsulate);
        return;
    }
    const pq_kem_provider_t *p = pq_registry_find_kem(s->reg, k->name);
    if (!p) { skip(s, k->name, "not in the registry"); return; }
    const char *impl = p->metadata()->family == PQ_ALG_FAMILY_CLASSICAL ? "registry:openssl"
                                                                        : "registry:liboqs";
    pq_kem_bench_result_t r;
    fprintf(stderr, "  %s [%s]...\n", k->name, impl);
    int rc = pq_bench_kem(p, &cfg, &r);
    if (rc == PQ_ERR_ALGORITHM_NOT_AVAILABLE) { skip(s, k->name, "registry: not available"); return; }
    if (rc != PQ_SUCCESS) { s->failures++; fprintf(stderr, "Benchmark aborted: %s\n", k->name); return; }
    add_row(s, k->name, "keygen", impl, &r.keygen);
    add_row(s, k->name, "encaps", impl, &r.encapsulate);
    add_row(s, k->name, "decaps", impl, &r.decapsulate);
}

static void bench_sig_registry(suite_t *s, const sg_t *g) {
    const pq_sig_provider_t *p = g->registry ? pq_registry_find_sig(s->reg, g->registry) : NULL;
    if (!p) { skip(s, g->name, "not in the registry"); return; }
    const char *impl = p->metadata()->family == PQ_ALG_FAMILY_CLASSICAL ? "registry:openssl"
                                                                        : "registry:liboqs";
    pq_bench_config_t cfg;
    registry_cfg(s, &cfg);
    pq_sig_bench_result_t r;
    fprintf(stderr, "  %s [%s]...\n", g->name, impl);
    int rc = pq_bench_sig(p, &cfg, &r);
    if (rc == PQ_ERR_ALGORITHM_NOT_AVAILABLE) { skip(s, g->name, "registry: not available"); return; }
    if (rc != PQ_SUCCESS) { s->failures++; fprintf(stderr, "Benchmark aborted: %s\n", g->name); return; }
    add_row(s, g->name, "keygen", impl, &r.keygen);
    add_row(s, g->name, "sign", impl, &r.sign);
    add_row(s, g->name, "verify", impl, &r.verify);
}

/* ======================================================================== */
/* Full TLS 1.3 handshakes (client + server, in memory)                     */
/* ======================================================================== */

static const char *HS_GROUPS[] = {
    "X25519", "P-256", "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
};

static int make_cert(EVP_PKEY **key_out, X509 **cert_out) {
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    X509 *x = X509_new();
    int ok = key && x &&
             X509_set_version(x, 2) &&
             ASN1_INTEGER_set(X509_get_serialNumber(x), 1) &&
             X509_gmtime_adj(X509_getm_notBefore(x), 0) &&
             X509_gmtime_adj(X509_getm_notAfter(x), 3600) &&
             X509_set_pubkey(x, key) &&
             X509_NAME_add_entry_by_txt(X509_get_subject_name(x), "CN", MBSTRING_ASC,
                                        (const unsigned char *)"pq-tls-bench", -1, -1, 0) &&
             X509_set_issuer_name(x, X509_get_subject_name(x)) &&
             X509_sign(x, key, EVP_sha256()) > 0;
    if (!ok) { EVP_PKEY_free(key); X509_free(x); return 0; }
    *key_out = key;
    *cert_out = x;
    return 1;
}

/* One handshake; 0 on success.  @p group must be negotiated. */
static int handshake_once(SSL_CTX *sctx, SSL_CTX *cctx, const char *group, double *us) {
    SSL *c = SSL_new(cctx), *s = SSL_new(sctx);
    BIO *bc = NULL, *bs = NULL;
    int rc = 1;
    if (!c || !s || BIO_new_bio_pair(&bc, 0, &bs, 0) != 1) goto done;
    SSL_set_bio(c, bc, bc);
    SSL_set_bio(s, bs, bs);
    SSL_set_connect_state(c);
    SSL_set_accept_state(s);

    double t0 = now_us();
    int done_c = 0, done_s = 0;
    for (int round = 0; round < 32 && !(done_c && done_s); round++) {
        if (!done_c) {
            int r = SSL_do_handshake(c);
            if (r == 1) done_c = 1;
            else if (SSL_get_error(c, r) != SSL_ERROR_WANT_READ &&
                     SSL_get_error(c, r) != SSL_ERROR_WANT_WRITE) goto done;
        }
        if (!done_s) {
            int r = SSL_do_handshake(s);
            if (r == 1) done_s = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ &&
                     SSL_get_error(s, r) != SSL_ERROR_WANT_WRITE) goto done;
        }
    }
    *us = now_us() - t0;
    if (!done_c || !done_s) goto done;
    const char *got = SSL_group_to_name(c, SSL_get_negotiated_group(c));
    static const struct { const char *cfg, *ossl; } alias[] = { { "P-256", "secp256r1" } };
    const char *want = group;
    for (size_t i = 0; i < sizeof(alias) / sizeof(alias[0]); i++)
        if (strcmp(group, alias[i].cfg) == 0) want = alias[i].ossl;
    rc = (got && strcasecmp(got, want) == 0) ? 0 : 1;

done:
    SSL_free(c);       /* frees the BIOs */
    SSL_free(s);
    return rc;
}

static void bench_handshakes(suite_t *s, double *buf) {
    const pq_bench_options_t *o = s->o;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    SSL_CTX *sctx = SSL_CTX_new(TLS_server_method());
    SSL_CTX *cctx = SSL_CTX_new(TLS_client_method());
    if (!sctx || !cctx || !make_cert(&key, &cert) ||
        SSL_CTX_use_certificate(sctx, cert) != 1 || SSL_CTX_use_PrivateKey(sctx, key) != 1) {
        failed(s, "TLS handshake", "setup", 0);
        goto done;
    }
    SSL_CTX_set_min_proto_version(sctx, TLS1_3_VERSION);
    SSL_CTX_set_min_proto_version(cctx, TLS1_3_VERSION);
    SSL_CTX_set_num_tickets(sctx, 0);
    SSL_CTX_set_session_cache_mode(sctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_session_cache_mode(cctx, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_verify(cctx, SSL_VERIFY_NONE, NULL);

    int warm = o->warmup < 10 ? o->warmup : 10;
    for (size_t g = 0; g < sizeof(HS_GROUPS) / sizeof(HS_GROUPS[0]); g++) {
        const char *grp = HS_GROUPS[g];
        if (SSL_CTX_set1_groups_list(sctx, grp) != 1 || SSL_CTX_set1_groups_list(cctx, grp) != 1) {
            ERR_clear_error();
            char what[64];
            snprintf(what, sizeof(what), "TLS handshake %s", grp);
            skip(s, what, "group not offered by the loaded OpenSSL providers");
            continue;
        }
        const char *impl = "openssl";
        for (size_t i = 0; i < sizeof(KX_SUITE) / sizeof(KX_SUITE[0]); i++) {
            kx_t k = KX_SUITE[i];
            const char *ki = strcmp(k.name, grp) == 0 ? kx_impl(&k) : NULL;
            if (ki && strcmp(ki, "oqs-provider") == 0) impl = "openssl+oqs-provider";
        }
        fprintf(stderr, "  TLS 1.3 handshake %s [%s]...\n", grp, impl);
        int ok = 1;
        for (int i = 0; i < warm + o->handshakes; i++) {
            double us = 0;
            if (handshake_once(sctx, cctx, grp, &us) != 0) {
                failed(s, grp, "handshake", i);
                ok = 0;
                break;
            }
            if (i >= warm) buf[i - warm] = us;
        }
        if (ok) add_samples(s, grp, "handshake", impl, buf, o->handshakes);
    }

done:
    SSL_CTX_free(sctx);
    SSL_CTX_free(cctx);
    EVP_PKEY_free(key);
    X509_free(cert);
}

/* ======================================================================== */
/* Output formatters                                                        */
/* ======================================================================== */

/* Same wording as /api/algorithms */
static const char *tls_kex(void) {
    return OpenSSL_version_num() >= 0x30500000L ? "OpenSSL native ML-KEM"
         : OSSL_PROVIDER_available(NULL, "oqsprovider") ? "oqs-provider (liboqs) via OpenSSL"
         : "OpenSSL default provider (no post-quantum groups)";
}

static void print_table(const suite_t *s) {
    printf("\n%-30s %-24s %10s %10s %10s %10s %10s %8s\n",
           "Operation", "Implementation", "Median(us)", "p95(us)", "Mean(us)", "StdDev",
           "Min(us)", "Iters");
    printf("%-30s %-24s %10s %10s %10s %10s %10s %8s\n",
           "------------------------------", "------------------------", "----------",
           "----------", "----------", "----------", "----------", "--------");
    for (size_t i = 0; i < s->n; i++) {
        const row_t *r = &s->rows[i];
        char op[64];
        snprintf(op, sizeof(op), "%s %s", r->algorithm, r->op);
        printf("%-30s %-24s %10.1f %10.1f %10.1f %10.1f %10.1f %8zu\n",
               op, r->impl, r->st.median_us, r->st.p95_us, r->st.mean_us, r->st.stddev_us,
               r->st.min_us, r->st.samples);
    }
    if (s->skipped[0]) printf("\nSkipped: %s\n", s->skipped);
    printf("\nTLS key exchange on this host: %s.  Handshakes: client + server CPU in one\n"
           "process, in-memory transport, ECDSA P-256 certificate, no session tickets.\n\n",
           tls_kex());
}

static void json_str(const char *v) {
    putchar('"');
    for (const char *p = v; *p; p++) {
        if (*p == '"' || *p == '\\') putchar('\\');
        if ((unsigned char)*p >= 0x20) putchar(*p);
    }
    putchar('"');
}

static void print_json(const suite_t *s) {
    char gov[64];
    printf("{\n  \"tool\": \"pq-tls-server benchmark\",\n  \"version\": ");
    json_str(s->o->version ? s->o->version : "");
    printf(",\n  \"openssl\": ");
    json_str(OpenSSL_version(OPENSSL_VERSION_STRING));
    printf(",\n  \"liboqs\": ");
    json_str(OQS_version());
    printf(",\n  \"tls_key_exchange\": ");
    json_str(tls_kex());
    printf(",\n  \"iterations\": %d,\n  \"warmup\": %d,\n  \"handshakes\": %d,\n"
           "  \"cpu_governor\": ", s->o->iterations, s->o->warmup, s->o->handshakes);
    json_str(pq_bench_cpu_governor(gov, sizeof(gov)));
    printf(",\n  \"results\": [\n");
    for (size_t i = 0; i < s->n; i++) {
        const row_t *r = &s->rows[i];
        printf("    {\"operation\":\"%s %s\",\"algorithm\":\"%s\",\"op\":\"%s\","
               "\"implementation\":\"%s\",\"mean_us\":%.2f,\"median_us\":%.2f,"
               "\"stddev_us\":%.2f,\"p25_us\":%.2f,\"p75_us\":%.2f,\"p95_us\":%.2f,"
               "\"min_us\":%.2f,\"max_us\":%.2f,\"iterations\":%zu}%s\n",
               r->algorithm, r->op, r->algorithm, r->op, r->impl, r->st.mean_us,
               r->st.median_us, r->st.stddev_us, r->st.p25_us, r->st.p75_us, r->st.p95_us,
               r->st.min_us, r->st.max_us, r->st.samples, i + 1 < s->n ? "," : "");
    }
    printf("  ],\n  \"skipped\": ");
    json_str(s->skipped);
    printf("\n}\n");
}

static void print_csv(const suite_t *s) {
    printf("operation,mean_us,stddev_us,min_us,max_us,iterations,"
           "median_us,p95_us,p25_us,p75_us,algorithm,op,implementation\n");
    for (size_t i = 0; i < s->n; i++) {
        const row_t *r = &s->rows[i];
        printf("%s %s,%.2f,%.2f,%.2f,%.2f,%zu,%.2f,%.2f,%.2f,%.2f,%s,%s,%s\n",
               r->algorithm, r->op, r->st.mean_us, r->st.stddev_us, r->st.min_us,
               r->st.max_us, r->st.samples, r->st.median_us, r->st.p95_us, r->st.p25_us,
               r->st.p75_us, r->algorithm, r->op, r->impl);
    }
}

/* ======================================================================== */
/* Public API                                                               */
/* ======================================================================== */

int pq_bench_run(const pq_bench_options_t *opts) {
    if (!opts || opts->iterations <= 0 || opts->warmup < 0 || opts->handshakes < 0)
        return 1;

    suite_t *s = calloc(1, sizeof(*s));
    int n_max = opts->iterations > opts->handshakes ? opts->iterations : opts->handshakes;
    double *buf[3] = { malloc(sizeof(double) * (size_t)n_max),
                       malloc(sizeof(double) * (size_t)n_max),
                       malloc(sizeof(double) * (size_t)n_max) };
    if (!s || !buf[0] || !buf[1] || !buf[2]) {
        fprintf(stderr, "benchmark: out of memory\n");
        free(s); free(buf[0]); free(buf[1]); free(buf[2]);
        return 1;
    }
    s->o = opts;

    int want_ossl = opts->impl != PQ_BENCH_IMPL_LIBOQS;
    int want_reg  = opts->impl == PQ_BENCH_IMPL_LIBOQS || opts->impl == PQ_BENCH_IMPL_ALL ||
                    opts->impl == PQ_BENCH_IMPL_AUTO;
    if (want_reg) {
        s->reg = pq_registry_create();
        if (s->reg) pq_registry_register_builtins(s->reg);
    }

    fprintf(stderr, "Key exchange (per TLS group):\n");
    for (size_t i = 0; i < sizeof(KX_SUITE) / sizeof(KX_SUITE[0]); i++) {
        kx_t kx = KX_SUITE[i], *k = &kx;
        const char *impl = kx_impl(k);
        if (opts->impl == PQ_BENCH_IMPL_AUTO) {
            /* what TLS uses here: EVP (OpenSSL or oqs-provider) if it
             * implements the group, otherwise the registry's liboqs code */
            if (impl) bench_kx_openssl(s, k, impl, buf);
            else bench_kx_registry(s, k);
            continue;
        }
        if (want_ossl) {
            if (impl) bench_kx_openssl(s, k, impl, buf);
            else skip(s, k->name, "not implemented by the loaded OpenSSL providers");
        }
        if (opts->impl == PQ_BENCH_IMPL_LIBOQS || opts->impl == PQ_BENCH_IMPL_ALL)
            bench_kx_registry(s, k);
    }

    fprintf(stderr, "Signatures:\n");
    for (size_t i = 0; i < sizeof(SIG_SUITE) / sizeof(SIG_SUITE[0]); i++) {
        sg_t sg = SIG_SUITE[i], *g = &sg;
        const char *impl = sg_impl(g);
        if (opts->impl == PQ_BENCH_IMPL_AUTO) {
            if (impl) bench_sig_openssl(s, g, impl, buf);
            else bench_sig_registry(s, g);
            continue;
        }
        if (want_ossl) {
            if (impl) bench_sig_openssl(s, g, impl, buf);
            else skip(s, g->name, "not implemented by the loaded OpenSSL providers");
        }
        if ((opts->impl == PQ_BENCH_IMPL_LIBOQS || opts->impl == PQ_BENCH_IMPL_ALL) && g->registry)
            bench_sig_registry(s, g);
    }

    if (opts->handshakes > 0 && opts->impl != PQ_BENCH_IMPL_LIBOQS) {
        fprintf(stderr, "TLS 1.3 handshakes:\n");
        bench_handshakes(s, buf[0]);
    }

    int rc = 0;
    if (s->failures || s->n == 0) {
        if (s->n == 0) fprintf(stderr, "benchmark: nothing was measured\n");
        rc = 1;
    } else {
        switch (opts->format) {
        case PQ_BENCH_FORMAT_TABLE: print_table(s); break;
        case PQ_BENCH_FORMAT_JSON:  print_json(s);  break;
        case PQ_BENCH_FORMAT_CSV:   print_csv(s);   break;
        }
        if (fflush(stdout) != 0 || ferror(stdout)) {
            fprintf(stderr, "benchmark: writing the results failed\n");
            rc = 1;
        }
    }

    pq_registry_destroy(s->reg);
    free(buf[0]); free(buf[1]); free(buf[2]);
    free(s);
    return rc;
}
