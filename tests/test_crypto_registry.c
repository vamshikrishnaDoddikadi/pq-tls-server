/**
 * @file test_crypto_registry.c
 * @brief Unit tests for the Crypto-Agility Registry and Provider Interface
 * @author Vamshi Krishna Doddikadi
 * @date 2026
 */

/* These tests use assert(): keep it active in Release (-DNDEBUG) builds,
 * otherwise every check would compile away. */
#undef NDEBUG

#include "../src/common/crypto_registry.h"
#include "../src/common/kem_mlkem.h"
#include "../src/common/kem_classical.h"
#include "../src/common/kem_hqc.h"
#include "../src/common/sig_providers.h"
#include "../src/common/hybrid_combiner.h"
#include "../src/common/pq_errors.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <unistd.h>

#define TEST(name) static void test_##name(void)

/* 1 if @p tok is one of the ':'-separated entries of @p list */
static int has_token(const char *list, const char *tok)
{
    size_t n = strlen(tok);
    for (const char *p = list; p && *p; ) {
        const char *e = strchr(p, ':');
        size_t len = e ? (size_t)(e - p) : strlen(p);
        if (len == n && strncmp(p, tok, n) == 0) return 1;
        p = e ? e + 1 : NULL;
    }
    return 0;
}
#define RUN(name) do { printf("  %-50s", #name "..."); test_##name(); printf("PASS\n"); } while(0)

/* ========================================================================
 * Provider Interface Tests
 * ======================================================================== */

TEST(mlkem_provider_metadata)
{
    const pq_kem_provider_t *p = pq_kem_provider_mlkem768();
    assert(p != NULL);
    assert(strcmp(p->name(), "ML-KEM-768") == 0);

    const pq_algorithm_metadata_t *m = p->metadata();
    assert(m != NULL);
    assert(m->nist_level == 3);
    assert(m->family == PQ_ALG_FAMILY_LATTICE);
    assert(m->status == PQ_ALG_STATUS_STANDARD);
    assert(m->pk_size == 1184);
    assert(m->sk_size == 2400);
    assert(m->ct_size == 1088);
    assert(m->ss_size == 32);
}

TEST(mlkem512_roundtrip)
{
    const pq_kem_provider_t *p = pq_kem_provider_mlkem512();
    if (!p->is_available()) { printf("SKIP (not available) "); return; }

    const pq_algorithm_metadata_t *m = p->metadata();
    uint8_t pk[800], sk[1632], ct[768], ss1[32], ss2[32];

    assert(p->keygen(pk, sk) == PQ_SUCCESS);
    assert(p->encapsulate(pk, ct, ss1) == PQ_SUCCESS);
    assert(p->decapsulate(sk, ct, ss2) == PQ_SUCCESS);
    assert(memcmp(ss1, ss2, m->ss_size) == 0);
}

TEST(mlkem768_roundtrip)
{
    const pq_kem_provider_t *p = pq_kem_provider_mlkem768();
    if (!p->is_available()) { printf("SKIP (not available) "); return; }

    uint8_t pk[1184], sk[2400], ct[1088], ss1[32], ss2[32];
    assert(p->keygen(pk, sk) == PQ_SUCCESS);
    assert(p->encapsulate(pk, ct, ss1) == PQ_SUCCESS);
    assert(p->decapsulate(sk, ct, ss2) == PQ_SUCCESS);
    assert(memcmp(ss1, ss2, 32) == 0);
}

TEST(mlkem1024_roundtrip)
{
    const pq_kem_provider_t *p = pq_kem_provider_mlkem1024();
    if (!p->is_available()) { printf("SKIP (not available) "); return; }

    uint8_t pk[1568], sk[3168], ct[1568], ss1[32], ss2[32];
    assert(p->keygen(pk, sk) == PQ_SUCCESS);
    assert(p->encapsulate(pk, ct, ss1) == PQ_SUCCESS);
    assert(p->decapsulate(sk, ct, ss2) == PQ_SUCCESS);
    assert(memcmp(ss1, ss2, 32) == 0);
}

TEST(x25519_roundtrip)
{
    const pq_kem_provider_t *p = pq_kem_provider_x25519();
    if (!p->is_available()) { printf("SKIP (not available) "); return; }

    assert(strcmp(p->name(), "X25519") == 0);
    const pq_algorithm_metadata_t *m = p->metadata();
    assert(m->family == PQ_ALG_FAMILY_CLASSICAL);

    assert(m->nist_level == 0);          /* classical: no PQ security level */
    assert(m->sk_size == 64);            /* private key || public key */

    uint8_t pk[32], sk[64], ct[32], ss1[32], ss2[32];
    assert(p->keygen(pk, sk) == PQ_SUCCESS);
    assert(memcmp(sk + 32, pk, 32) == 0);
    assert(p->encapsulate(pk, ct, ss1) == PQ_SUCCESS);
    assert(p->decapsulate(sk, ct, ss2) == PQ_SUCCESS);
    assert(memcmp(ss1, ss2, 32) == 0);
}

TEST(classical_levels_are_zero)
{
    /* AGI-11: classical algorithms must not claim a NIST PQ level */
    assert(pq_kem_provider_x25519()->metadata()->nist_level == 0);
    assert(pq_kem_provider_p256()->metadata()->nist_level == 0);
    assert(pq_kem_provider_p384()->metadata()->nist_level == 0);
    assert(pq_sig_provider_ed25519()->metadata()->nist_level == 0);
    assert(pq_kem_provider_mlkem512()->metadata()->nist_level == 1);
}

TEST(p384_roundtrip)
{
    const pq_kem_provider_t *p = pq_kem_provider_p384();
    const pq_algorithm_metadata_t *m = p->metadata();
    assert(strcmp(m->name, "P-384") == 0 && strcmp(m->tls_group, "P-384") == 0);
    assert(m->pk_size == 97 && m->sk_size == 48 + 97 && m->ct_size == 97 && m->ss_size == 48);
    uint8_t pk[97], sk[145], ct[97], ss1[48], ss2[48];
    assert(p->keygen(pk, sk) == PQ_SUCCESS);
    assert(p->encapsulate(pk, ct, ss1) == PQ_SUCCESS);
    assert(p->decapsulate(sk, ct, ss2) == PQ_SUCCESS);
    assert(memcmp(ss1, ss2, 48) == 0);
    ct[50] ^= 1;                                   /* off-curve point refused */
    assert(p->decapsulate(sk, ct, ss2) != PQ_SUCCESS);
}

TEST(hqc128_metadata)
{
    const pq_kem_provider_t *p = pq_kem_provider_hqc128();
    assert(p != NULL);
    assert(strcmp(p->name(), "HQC-128") == 0);

    const pq_algorithm_metadata_t *m = p->metadata();
    assert(m->family == PQ_ALG_FAMILY_CODE);
    assert(m->status == PQ_ALG_STATUS_CANDIDATE);
    assert(m->nist_level == 1);
}

TEST(hqc128_roundtrip)
{
    const pq_kem_provider_t *p = pq_kem_provider_hqc128();
    if (!p->is_available()) { printf("SKIP (HQC not compiled in liboqs) "); return; }

    uint8_t *pk = malloc(p->metadata()->pk_size);
    uint8_t *sk = malloc(p->metadata()->sk_size);
    uint8_t *ct = malloc(p->metadata()->ct_size);
    uint8_t *ss1 = malloc(p->metadata()->ss_size);
    uint8_t *ss2 = malloc(p->metadata()->ss_size);

    assert(p->keygen(pk, sk) == PQ_SUCCESS);
    assert(p->encapsulate(pk, ct, ss1) == PQ_SUCCESS);
    assert(p->decapsulate(sk, ct, ss2) == PQ_SUCCESS);
    assert(memcmp(ss1, ss2, p->metadata()->ss_size) == 0);

    free(pk); free(sk); free(ct); free(ss1); free(ss2);
}

/* ========================================================================
 * Signature Provider Tests
 * ======================================================================== */

TEST(mldsa65_roundtrip)
{
    const pq_sig_provider_t *p = pq_sig_provider_mldsa65();
    if (!p->is_available()) { printf("SKIP (not available) "); return; }

    assert(strcmp(p->name(), "ML-DSA-65") == 0);
    const pq_algorithm_metadata_t *m = p->metadata();
    assert(m->nist_level == 3);

    uint8_t *pk = malloc(m->pk_size);
    uint8_t *sk = malloc(m->sk_size);
    uint8_t *sig = malloc(m->ct_size);
    size_t sig_len = 0;

    const uint8_t msg[] = "Post-quantum TLS is the future";

    assert(p->keygen(pk, sk) == PQ_SUCCESS);
    assert(p->sign(sk, msg, sizeof(msg) - 1, sig, &sig_len) == PQ_SUCCESS);
    assert(sig_len > 0);
    assert(p->verify(pk, msg, sizeof(msg) - 1, sig, sig_len) == PQ_SUCCESS);

    /* Tamper with signature → should fail */
    sig[0] ^= 0xFF;
    assert(p->verify(pk, msg, sizeof(msg) - 1, sig, sig_len) != PQ_SUCCESS);

    free(pk); free(sk); free(sig);
}

TEST(ed25519_roundtrip)
{
    const pq_sig_provider_t *p = pq_sig_provider_ed25519();
    if (!p->is_available()) { printf("SKIP (not available) "); return; }

    assert(strcmp(p->name(), "Ed25519") == 0);
    assert(p->metadata()->family == PQ_ALG_FAMILY_CLASSICAL);

    assert(p->metadata()->sk_size == 64);   /* seed || public key */
    uint8_t pk[32], sk[64], sig[64];
    size_t sig_len = 0;
    const uint8_t msg[] = "test message";

    assert(p->keygen(pk, sk) == PQ_SUCCESS);
    assert(p->sign(sk, msg, sizeof(msg) - 1, sig, &sig_len) == PQ_SUCCESS);
    assert(sig_len == 64);
    assert(p->verify(pk, msg, sizeof(msg) - 1, sig, sig_len) == PQ_SUCCESS);
    sig[5] ^= 1;
    assert(p->verify(pk, msg, sizeof(msg) - 1, sig, sig_len) != PQ_SUCCESS);
}

/* ========================================================================
 * Hybrid Combiner Tests
 * ======================================================================== */

TEST(kdf_concat_combiner)
{
    const pq_hybrid_combiner_t *c = pq_combiner_kdf_concat();
    assert(c != NULL);
    assert(c->method == PQ_COMBINER_KDF_CONCAT);

    uint8_t classical_ss[32] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
                                 17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32};
    uint8_t pq_ss[32] = {32,31,30,29,28,27,26,25,24,23,22,21,20,19,18,17,
                           16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1};
    uint8_t out[32];
    size_t out_len = sizeof(out);

    assert(c->combine(classical_ss, 32, pq_ss, 32, out, &out_len, NULL, 0) == PQ_SUCCESS);
    assert(out_len == 32);

    /* Deterministic: same inputs → same output */
    uint8_t out2[32];
    size_t out2_len = sizeof(out2);
    assert(c->combine(classical_ss, 32, pq_ss, 32, out2, &out2_len, NULL, 0) == PQ_SUCCESS);
    assert(memcmp(out, out2, 32) == 0);

    /* Different context → different output */
    uint8_t out3[32];
    size_t out3_len = sizeof(out3);
    assert(c->combine(classical_ss, 32, pq_ss, 32, out3, &out3_len,
                       (const uint8_t *)"different", 9) == PQ_SUCCESS);
    assert(memcmp(out, out3, 32) != 0);

    /* CL-08: the empty context must not collide with any explicit context
     * (v2 substituted "pq-tls-hybrid-v1" for an empty one). */
    uint8_t out4[32];
    size_t out4_len = sizeof(out4);
    assert(c->combine(classical_ss, 32, pq_ss, 32, out4, &out4_len,
                       (const uint8_t *)"pq-tls-hybrid-v1", 16) == PQ_SUCCESS);
    assert(memcmp(out, out4, 32) != 0);
    /* ... and contexts that differ only by a trailing zero byte differ */
    uint8_t out5[32], out6[32];
    size_t l5 = 32, l6 = 32;
    assert(c->combine(classical_ss, 32, pq_ss, 32, out5, &l5, (const uint8_t *)"ab", 2) == PQ_SUCCESS);
    assert(c->combine(classical_ss, 32, pq_ss, 32, out6, &l6, (const uint8_t *)"ab\0", 3) == PQ_SUCCESS);
    assert(memcmp(out5, out6, 32) != 0);
}

TEST(tls_concat_combiners)
{
    /* CL-09: the TLS groups' shared secret is a plain concatenation */
    uint8_t c_ss[48], p_ss[32], out[128];
    memset(c_ss, 0xC1, sizeof(c_ss));
    memset(p_ss, 0x9E, sizeof(p_ss));
    size_t len = sizeof(out);
    const pq_hybrid_combiner_t *a = pq_combiner_tls_concat_pq_first();
    assert(a->method == PQ_COMBINER_TLS_CONCAT_PQ_FIRST);
    assert(a->combine(c_ss, 32, p_ss, 32, out, &len, NULL, 0) == PQ_SUCCESS);
    assert(len == 64 && memcmp(out, p_ss, 32) == 0 && memcmp(out + 32, c_ss, 32) == 0);

    const pq_hybrid_combiner_t *b = pq_combiner_tls_concat_classical_first();
    len = sizeof(out);
    assert(b->combine(c_ss, 48, p_ss, 32, out, &len, NULL, 0) == PQ_SUCCESS);
    assert(len == 80 && memcmp(out, c_ss, 48) == 0 && memcmp(out + 48, p_ss, 32) == 0);
    assert(b->output_size(48, 32) == 80);

    len = 79;                                      /* too small */
    assert(b->combine(c_ss, 48, p_ss, 32, out, &len, NULL, 0) == PQ_ERR_BUFFER_TOO_SMALL);
}

TEST(xor_combiner)
{
    const pq_hybrid_combiner_t *c = pq_combiner_xor();
    assert(c != NULL);
    assert(c->method == PQ_COMBINER_XOR);

    uint8_t a[32], b[32], out[32];
    memset(a, 0xAA, 32);
    memset(b, 0x55, 32);
    size_t out_len = sizeof(out);

    assert(c->combine(a, 32, b, 32, out, &out_len, NULL, 0) == PQ_SUCCESS);
    assert(out_len == 32);

    /* 0xAA XOR 0x55 = 0xFF */
    for (size_t i = 0; i < 32; i++)
        assert(out[i] == 0xFF);
}

/* ========================================================================
 * Registry Tests
 * ======================================================================== */

TEST(registry_create_destroy)
{
    pq_registry_t *reg = pq_registry_create();
    assert(reg != NULL);
    assert(pq_registry_kem_count(reg) == 0);
    assert(pq_registry_sig_count(reg) == 0);
    pq_registry_destroy(reg);
}

TEST(registry_register_builtins)
{
    pq_registry_t *reg = pq_registry_create();
    assert(pq_registry_register_builtins(reg) == PQ_SUCCESS);

    /* 6 KEM providers: ML-KEM-512/768/1024, X25519, P-256, P-384 */
    assert(pq_registry_kem_count(reg) == 6);

    /* Should have 4 SIG providers: ML-DSA-44/65/87, Ed25519 */
    assert(pq_registry_sig_count(reg) == 4);

    pq_registry_destroy(reg);
}

TEST(registry_find_kem)
{
    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);

    const pq_kem_provider_t *p = pq_registry_find_kem(reg, "ML-KEM-768");
    assert(p != NULL);
    assert(strcmp(p->name(), "ML-KEM-768") == 0);

    assert(pq_registry_find_kem(reg, "NONEXISTENT") == NULL);

    pq_registry_destroy(reg);
}

TEST(registry_find_hybrid)
{
    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);

    const pq_hybrid_kem_t *h = pq_registry_find_hybrid(reg, "X25519MLKEM768");
    assert(h != NULL);
    assert(h->nist_level == 3);
    assert(h->classical != NULL);
    assert(h->pq != NULL);
    assert(h->combiner != NULL);
    /* CL-09: describes what TLS computes, not a KDF construction */
    assert(h->combiner->method == PQ_COMBINER_TLS_CONCAT_PQ_FIRST);

    /* AGI-11 / CL-03: the groups the server offers by default are described */
    h = pq_registry_find_hybrid(reg, "SecP256r1MLKEM768");
    assert(h != NULL && h->nist_level == 3);
    assert(strcmp(h->classical->name(), "P-256") == 0);
    assert(strcmp(h->pq->name(), "ML-KEM-768") == 0);
    assert(h->combiner->method == PQ_COMBINER_TLS_CONCAT_CLASSICAL_FIRST);
    h = pq_registry_find_hybrid(reg, "SecP384r1MLKEM1024");
    assert(h != NULL && h->nist_level == 5);
    assert(strcmp(h->classical->name(), "P-384") == 0);

    /* OpenSSL's names map onto the registry entries */
    assert(pq_registry_describe_group(reg, "x25519") == pq_registry_find_hybrid(reg, "X25519"));
    assert(pq_registry_describe_group(reg, "secp256r1") == pq_registry_find_hybrid(reg, "P-256"));
    assert(pq_registry_describe_group(reg, "x25519mlkem768") ==
           pq_registry_find_hybrid(reg, "X25519MLKEM768"));
    assert(pq_registry_describe_group(reg, "nonexistent") == NULL);

    /* Classical-only entry */
    h = pq_registry_find_hybrid(reg, "X25519");
    assert(h != NULL);
    assert(h->pq == NULL);
    assert(h->combiner == NULL);

    pq_registry_destroy(reg);
}

TEST(registry_filter_by_level)
{
    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);

    const pq_kem_provider_t *results[32] = {0};
    size_t n = pq_registry_filter_kems_by_level(reg, 3, results, 32);
    assert(n >= 2); /* At least ML-KEM-768 and ML-KEM-1024 */

    for (size_t i = 0; i < n; i++)
        assert(results[i]->metadata()->nist_level >= 3);

    /* AGI-03: level 1 means "post-quantum": classical providers are out */
    n = pq_registry_filter_kems_by_level(reg, 1, results, 32);
    assert(n == 3);
    for (size_t i = 0; i < n; i++)
        assert(results[i]->metadata()->family != PQ_ALG_FAMILY_CLASSICAL);

    pq_registry_destroy(reg);
}

TEST(registry_filter_by_family)
{
    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);

    const pq_kem_provider_t *results[32] = {0};
    size_t n = pq_registry_filter_kems_by_family(reg, PQ_ALG_FAMILY_LATTICE, results, 32);
    assert(n == 3); /* ML-KEM-512, 768, 1024 */

    n = pq_registry_filter_kems_by_family(reg, PQ_ALG_FAMILY_CLASSICAL, results, 32);
    assert(n == 3); /* X25519, P-256, P-384 */

    pq_registry_destroy(reg);
}

TEST(registry_generate_groups_string)
{
    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);

    char buf[512];
    int len = pq_registry_generate_groups_string(reg, buf, sizeof(buf));
    assert(len > 0);

    /* PQ groups first, in the default order, then the classical ones.
     * CL-03: SecP256r1MLKEM768 (offered by default) must be in the list. */
    assert(strncmp(buf, "X25519MLKEM768:SecP256r1MLKEM768:", 33) == 0);
    assert(has_token(buf, "SecP384r1MLKEM1024"));
    assert(has_token(buf, "X25519") && has_token(buf, "P-256"));
    /* benchmark-only constructions have no codepoint and never appear */
    assert(!strstr(buf, "ML-KEM-512") && !strstr(buf, "::"));

    pq_registry_destroy(reg);
}

TEST(registry_preference_ordering)
{
    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);

    /* Preference order must be reflected in the generated TLS group list
     * (only entries with a real TLS codepoint appear in it). */
    const char *prefs[] = {
        "X25519",
        "X25519MLKEM768",
        NULL
    };
    assert(pq_registry_set_kem_preference(reg, prefs) == PQ_SUCCESS);

    char buf[512];
    int len = pq_registry_generate_groups_string(reg, buf, sizeof(buf));
    assert(len > 0);
    assert(strncmp(buf, "X25519:", 7) == 0);
    char *pos_classical = strstr(buf, "X25519");
    char *pos_hybrid    = strstr(buf, "X25519MLKEM768");
    assert(pos_classical != NULL && pos_hybrid != NULL);
    assert(pos_classical < pos_hybrid);

    /* Unknown names are rejected */
    const char *bad[] = { "X25519MLKEM1024-does-not-exist", NULL };
    assert(pq_registry_set_kem_preference(reg, bad) != PQ_SUCCESS);

    pq_registry_destroy(reg);
}

TEST(registry_policy)
{
    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);

    pq_crypto_policy_t policy = {
        .allow_classical_only = false,
        .min_nist_level = 3,
        .log_negotiation = true,
    };
    assert(pq_registry_set_policy(reg, &policy) == PQ_SUCCESS);

    const pq_crypto_policy_t *p = pq_registry_get_policy(reg);
    assert(p->allow_classical_only == false);
    assert(p->min_nist_level == 3);

    /* AGI-03: without classical groups and with min level 3, the list holds
     * only the PQ hybrids (the old test checked for a name no list can
     * contain, so it passed whatever the policy did). */
    char buf[512];
    int len = pq_registry_generate_groups_string(reg, buf, sizeof(buf));
    assert(len > 0);
    assert(strcmp(buf, "X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024") == 0);
    assert(!has_token(buf, "X25519") && !has_token(buf, "P-256") && !has_token(buf, "P-384"));

    /* min level 1 still excludes classical groups when they are not allowed */
    policy.min_nist_level = 1;
    pq_registry_set_policy(reg, &policy);
    len = pq_registry_generate_groups_string(reg, buf, sizeof(buf));
    assert(len > 0 && !has_token(buf, "X25519") && !has_token(buf, "P-256"));

    /* min level 5: only the level-5 hybrid */
    policy.min_nist_level = 5;
    pq_registry_set_policy(reg, &policy);
    len = pq_registry_generate_groups_string(reg, buf, sizeof(buf));
    assert(len > 0 && strcmp(buf, "SecP384r1MLKEM1024") == 0);

    /* The policy also filters an explicit preference list */
    policy.min_nist_level = 1;
    pq_registry_set_policy(reg, &policy);
    const char *prefs[] = { "X25519", "X25519MLKEM768", "P-256", NULL };
    assert(pq_registry_set_kem_preference(reg, prefs) == PQ_SUCCESS);
    len = pq_registry_generate_groups_string(reg, buf, sizeof(buf));
    assert(len > 0 && strcmp(buf, "X25519MLKEM768") == 0);

    /* Classical allowed again: they come back */
    policy.allow_classical_only = true;
    pq_registry_set_policy(reg, &policy);
    len = pq_registry_generate_groups_string(reg, buf, sizeof(buf));
    assert(len > 0 && strcmp(buf, "X25519:X25519MLKEM768:P-256") == 0);

    pq_registry_destroy(reg);
}

TEST(registry_negotiation_log)
{
    pq_registry_t *reg = pq_registry_create();

    pq_negotiation_log_entry_t entry = {
        .group = "X25519MLKEM768",
        .nist_level = 3,
        .is_hybrid = true,
        .is_pq = true,
        .accepted = true,
        .client_groups = "X25519MLKEM768:X25519",
    };
    assert(pq_registry_log_negotiation(reg, &entry) == PQ_SUCCESS);

    pq_negotiation_log_entry_t out[10];
    size_t n = pq_registry_get_negotiation_log(reg, out, 10);
    assert(n == 1);
    assert(strcmp(out[0].group, "X25519MLKEM768") == 0);
    assert(out[0].timestamp_us > 0);
    assert(pq_registry_negotiation_total(reg) == 1);

    pq_registry_destroy(reg);
}

TEST(negotiation_log_copies_and_wraps)
{
    /* AGI-02: entries are copies (the server's per-connection buffers go
     * away), the ring keeps the newest entries, oldest first. */
    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);

    const unsigned total = PQ_REGISTRY_NEGOTIATION_LOG_SIZE + 6;
    for (unsigned i = 0; i < total; i++) {
        char addr[32];
        snprintf(addr, sizeof(addr), "10.0.%u.%u", i / 256, i % 256);
        assert(pq_registry_log_tls_handshake(reg, NULL, addr, 40000 + i % 1000,
                                              "X25519MLKEM768", true, true) == PQ_SUCCESS);
        memset(addr, 'X', sizeof(addr));       /* caller's buffer is reused */
    }
    assert(pq_registry_negotiation_total(reg) == total);

    pq_negotiation_log_entry_t *all = calloc(PQ_REGISTRY_NEGOTIATION_LOG_SIZE + 10, sizeof(*all));
    size_t n = pq_registry_get_negotiation_log(reg, all, PQ_REGISTRY_NEGOTIATION_LOG_SIZE + 10);
    assert(n == PQ_REGISTRY_NEGOTIATION_LOG_SIZE);
    assert(strcmp(all[0].client, "10.0.0.6:40006") == 0);           /* oldest kept */
    assert(strcmp(all[n - 1].client, "10.0.4.5:41029") == 0 ||       /* i = 1029 */
           strcmp(all[n - 1].client, "10.0.4.5:40029") == 0);
    assert(strcmp(all[n - 1].group, "X25519MLKEM768") == 0);
    assert(all[n - 1].is_pq && all[n - 1].is_hybrid && all[n - 1].nist_level == 3);
    assert(all[n - 1].accepted);

    /* max smaller than the log: the newest entries, oldest first */
    pq_negotiation_log_entry_t three[3];
    assert(pq_registry_get_negotiation_log(reg, three, 3) == 3);
    assert(strcmp(three[2].client, all[n - 1].client) == 0);
    assert(strcmp(three[0].client, all[n - 3].client) == 0);
    free(all);

    /* IPv6 client, classical group named the OpenSSL way, refused by policy */
    assert(pq_registry_log_tls_handshake(reg, NULL, "::1", 443, "secp256r1", false, false) == 0);
    assert(pq_registry_get_negotiation_log(reg, three, 1) == 1);
    assert(strcmp(three[0].client, "[::1]:443") == 0);
    assert(strcmp(three[0].group, "secp256r1") == 0);
    assert(!three[0].is_pq && !three[0].is_hybrid && three[0].nist_level == 0);
    assert(!three[0].accepted);
    /* wall-clock time (after 2020-01-01) */
    assert(three[0].timestamp_us > 1577836800ULL * 1000000ULL);

    /* An over-long group name is truncated, never overflows */
    char longname[300];
    memset(longname, 'G', sizeof(longname) - 1);
    longname[sizeof(longname) - 1] = '\0';
    assert(pq_registry_log_tls_handshake(reg, NULL, "1.2.3.4", 1, longname, true, true) == 0);
    assert(pq_registry_get_negotiation_log(reg, three, 1) == 1);
    assert(strlen(three[0].group) == PQ_NEG_NAME_LEN - 1);

    /* Logging disabled by policy: nothing recorded */
    pq_crypto_policy_t pol = *pq_registry_get_policy(reg);
    pol.log_negotiation = false;
    pq_registry_set_policy(reg, &pol);
    uint64_t before = pq_registry_negotiation_total(reg);
    assert(pq_registry_log_tls_handshake(reg, NULL, "1.2.3.4", 1, "x25519", false, true) == 0);
    assert(pq_registry_negotiation_total(reg) == before);

    pq_registry_destroy(reg);
}

/* CB-10: handshake threads write the log while API requests read it.
 * Each entry carries its writer and sequence number in three fields; a
 * torn copy (reader not holding the lock) mixes them, and within one
 * snapshot a writer's entries must come oldest first. */
#define RING_WRITERS 16
#define RING_PER_WRITER 20000
static pq_registry_t *g_ring;
static atomic_int g_ring_stop, g_ring_bad;

static void *ring_writer(void *arg)
{
    long id = (long)arg;
    pq_negotiation_log_entry_t e;
    for (int i = 0; i < RING_PER_WRITER; i++) {
        memset(&e, 0, sizeof(e));
        snprintf(e.client, sizeof(e.client), "w%ld:%d", id, i);
        snprintf(e.group, sizeof(e.group), "w%ld:%d", id, i);
        snprintf(e.cipher, sizeof(e.cipher), "w%ld:%d", id, i);
        e.nist_level = (int)(id % 6);
        pq_registry_log_negotiation(g_ring, &e);
    }
    return NULL;
}

static void *ring_reader(void *arg)
{
    (void)arg;
    pq_negotiation_log_entry_t *out = malloc(sizeof(*out) * PQ_REGISTRY_NEGOTIATION_LOG_SIZE);
    assert(out);
    while (!atomic_load(&g_ring_stop)) {
        int last[RING_WRITERS];
        for (int w = 0; w < RING_WRITERS; w++) last[w] = -1;
        size_t n = pq_registry_get_negotiation_log(g_ring, out, PQ_REGISTRY_NEGOTIATION_LOG_SIZE);
        for (size_t i = 0; i < n; i++) {
            long w;
            int seq;
            if (sscanf(out[i].client, "w%ld:%d", &w, &seq) != 2 || w < 0 || w >= RING_WRITERS ||
                strcmp(out[i].client, out[i].group) != 0 || strcmp(out[i].client, out[i].cipher) != 0 ||
                out[i].nist_level != (int)(w % 6) || seq <= last[w]) {
                atomic_fetch_add(&g_ring_bad, 1);
                break;
            }
            last[w] = seq;
        }
    }
    free(out);
    return NULL;
}

TEST(negotiation_log_concurrent)
{
    g_ring = pq_registry_create();
    atomic_store(&g_ring_stop, 0);
    atomic_store(&g_ring_bad, 0);
    pthread_t w[RING_WRITERS], r[4];
    for (long i = 0; i < 4; i++) assert(pthread_create(&r[i], NULL, ring_reader, NULL) == 0);
    for (long i = 0; i < RING_WRITERS; i++) assert(pthread_create(&w[i], NULL, ring_writer, (void *)i) == 0);
    for (int i = 0; i < RING_WRITERS; i++) pthread_join(w[i], NULL);
    atomic_store(&g_ring_stop, 1);
    for (int i = 0; i < 4; i++) pthread_join(r[i], NULL);
    assert(atomic_load(&g_ring_bad) == 0);
    assert(pq_registry_negotiation_total(g_ring) == (uint64_t)RING_WRITERS * RING_PER_WRITER);
    pq_negotiation_log_entry_t one;
    assert(pq_registry_get_negotiation_log(g_ring, &one, 1) == 1);
    pq_registry_destroy(g_ring);
}

TEST(registry_to_json)
{
    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);

    char buf[8192];
    int len = pq_registry_to_json(reg, buf, sizeof(buf));
    assert(len > 0);

    /* Verify JSON structure */
    assert(strstr(buf, "\"kem_providers\"") != NULL);
    assert(strstr(buf, "\"sig_providers\"") != NULL);
    assert(strstr(buf, "\"hybrid_kems\"") != NULL);
    assert(strstr(buf, "\"ML-KEM-768\"") != NULL);
    assert(strstr(buf, "\"ML-DSA-65\"") != NULL);
    /* CL-02 / AGI-11 / CL-09: TLS groups described with what TLS computes */
    assert(strstr(buf, "{\"label\":\"X25519 + ML-KEM-768\",\"tls_group\":\"X25519MLKEM768\","
                       "\"nist_level\":3,\"classical\":\"X25519\",\"pq\":\"ML-KEM-768\","
                       "\"combiner\":\"TLS 1.3 concatenation (ML-KEM ss || ECDH ss)\","
                       "\"construction\":\"tls\"}") != NULL);
    assert(strstr(buf, "\"tls_group\":\"SecP256r1MLKEM768\"") != NULL);
    assert(strstr(buf, "\"construction\":\"benchmark\"") != NULL);
    assert(strstr(buf, "{\"name\":\"X25519\",\"family\":4,\"status\":0,\"nist_level\":0,") != NULL);
    assert(strstr(buf, "prefer_hybrid") == NULL);
    assert(buf[0] == '{' && buf[len - 1] == '}');

    /* catalogue fragment: same content without braces/policy */
    char frag[8192];
    int flen = pq_registry_catalogue_json(reg, frag, sizeof(frag));
    assert(flen > 0 && strncmp(frag, "\"kem_providers\":[", 17) == 0);
    assert(strstr(frag, "policy") == NULL);
    assert(pq_registry_to_json(reg, buf, 64) == PQ_ERR_BUFFER_TOO_SMALL);

    pq_registry_destroy(reg);
}

/* ---- provider validation (CL-04) ---- */
static const char *bad_name(void) { return "BAD\"NAME"; }
static const char *ok_name(void) { return "OK-KEM"; }
static const pq_algorithm_metadata_t ok_meta = {
    .name = "OK-KEM", .pk_size = 1, .sk_size = 1, .ct_size = 1, .ss_size = 1,
};
static const pq_algorithm_metadata_t *ok_md(void) { return &ok_meta; }
static const pq_algorithm_metadata_t *null_md(void) { return NULL; }
static int nop_kg(uint8_t *a, uint8_t *b) { (void)a; (void)b; return 0; }
static int nop_enc(const uint8_t *a, uint8_t *b, uint8_t *c) { (void)a; (void)b; (void)c; return 0; }
static int nop_dec(const uint8_t *a, const uint8_t *b, uint8_t *c) { (void)a; (void)b; (void)c; return 0; }
static bool yes(void) { return true; }

TEST(registry_rejects_invalid_providers)
{
    pq_registry_t *reg = pq_registry_create();
    pq_kem_provider_t p = { ok_name, ok_md, nop_kg, nop_enc, nop_dec, yes, NULL };
    pq_kem_provider_t q;

    q = p; q.decapsulate = NULL;
    assert(pq_registry_register_kem(reg, &q) == PQ_ERR_INVALID_PARAMETER);
    q = p; q.metadata = null_md;
    assert(pq_registry_register_kem(reg, &q) == PQ_ERR_INVALID_PARAMETER);
    q = p; q.name = bad_name;               /* would break the JSON output */
    assert(pq_registry_register_kem(reg, &q) == PQ_ERR_INVALID_PARAMETER);
    assert(pq_registry_kem_count(reg) == 0);
    assert(pq_registry_register_kem(reg, &p) == PQ_SUCCESS);   /* cleanup is optional */

    pq_hybrid_kem_t h = { .label = "lab\"el", .tls_group = "" };
    assert(pq_registry_register_hybrid(reg, &h) == PQ_ERR_INVALID_PARAMETER);
    pq_registry_destroy(reg);
}

static bool no(void) { return false; }

/* CB-11: providers that fail their self test are listed (the server logs
 * them at ERROR and /api/algorithms shows them) */
TEST(registry_unavailable)
{
    pq_registry_t *reg = pq_registry_create();
    assert(pq_registry_register_builtins(reg) == PQ_SUCCESS);
    const char *names[8];
    assert(pq_registry_unavailable(reg, names, 8) == 0);
    pq_kem_provider_t broken = { ok_name, ok_md, nop_kg, nop_enc, nop_dec, no, NULL };
    assert(pq_registry_register_kem(reg, &broken) == PQ_SUCCESS);
    assert(pq_registry_unavailable(reg, names, 8) == 1 && strcmp(names[0], "OK-KEM") == 0);
    assert(pq_registry_unavailable(reg, names, 0) == 0);
    pq_registry_destroy(reg);
}

TEST(registry_duplicate_registration)
{
    pq_registry_t *reg = pq_registry_create();
    assert(pq_registry_register_kem(reg, pq_kem_provider_mlkem768()) == PQ_SUCCESS);
    assert(pq_registry_register_kem(reg, pq_kem_provider_mlkem768()) == PQ_ERR_INVALID_PARAMETER);
    assert(pq_registry_kem_count(reg) == 1);
    pq_registry_destroy(reg);
}

TEST(hqc_plugin_descriptor)
{
    /* Validate the plugin entry point works as expected */
    extern const pq_plugin_descriptor_t *pq_plugin_init(void);
    const pq_plugin_descriptor_t *desc = pq_plugin_init();

    assert(desc != NULL);
    assert(desc->api_version == PQ_PLUGIN_API_VERSION);
    assert(strcmp(desc->plugin_name, "hqc-provider") == 0);
    assert(desc->kem_count == 3);
    assert(desc->sig_count == 0);

    /* Register HQC providers via plugin descriptor */
    pq_registry_t *reg = pq_registry_create();
    for (size_t i = 0; i < desc->kem_count; i++) {
        assert(pq_registry_register_kem(reg, desc->kem_providers[i]) == PQ_SUCCESS);
    }
    assert(pq_registry_kem_count(reg) == 3);

    assert(pq_registry_find_kem(reg, "HQC-128") != NULL);
    assert(pq_registry_find_kem(reg, "HQC-192") != NULL);
    assert(pq_registry_find_kem(reg, "HQC-256") != NULL);

    pq_registry_destroy(reg);
}

/* ========================================================================
 * Plugin loader (CL-04, AGI-17, CL-07): real dlopen() of the plugins built
 * from tests/plugins/test_plugin.c into PQ_TEST_PLUGIN_DIR
 * ======================================================================== */

#ifndef PQ_TEST_PLUGIN_DIR
#  define PQ_TEST_PLUGIN_DIR ""
#endif

static char g_tmp[PATH_MAX];
static char g_marker[PATH_MAX + 32], g_init_marker[PATH_MAX + 32];

static void copy_plugin(const char *variant, const char *dst, mode_t mode)
{
    char src[PATH_MAX];
    snprintf(src, sizeof(src), "%s/%s.so", PQ_TEST_PLUGIN_DIR, variant);
    FILE *in = fopen(src, "rb");
    assert(in != NULL);
    unlink(dst);
    FILE *out = fopen(dst, "wb");
    assert(out != NULL);
    char buf[8192];
    size_t n;
    while ((n = fread(buf, 1, sizeof(buf), in)) > 0) assert(fwrite(buf, 1, n, out) == n);
    fclose(in);
    fclose(out);
    assert(chmod(dst, mode) == 0);
}

static int exists(const char *p) { return access(p, F_OK) == 0; }

static void clear_markers(void) { unlink(g_marker); unlink(g_init_marker); }

/* Load one variant from a fresh trusted copy; returns the loader's result */
static int load_variant(pq_registry_t *reg, const char *variant)
{
    char path[PATH_MAX + 64];
    snprintf(path, sizeof(path), "%s/%s.so", g_tmp, variant);
    copy_plugin(variant, path, 0644);
    clear_markers();
    return pq_registry_load_plugin(reg, path);
}

TEST(plugin_loader)
{
    if (!PQ_TEST_PLUGIN_DIR[0]) { printf("SKIP (no test plugins) "); return; }
    snprintf(g_tmp, sizeof(g_tmp), "/tmp/pq-plugin-test.XXXXXX");
    assert(mkdtemp(g_tmp) != NULL);
    snprintf(g_marker, sizeof(g_marker), "%s/ctor-ran", g_tmp);
    snprintf(g_init_marker, sizeof(g_init_marker), "%s/init-ran", g_tmp);
    setenv("PQ_TEST_PLUGIN_MARKER", g_marker, 1);
    setenv("PQ_TEST_PLUGIN_INIT_MARKER", g_init_marker, 1);

    pq_registry_t *reg = pq_registry_create();
    pq_registry_register_builtins(reg);
    size_t kems0 = pq_registry_kem_count(reg);

    /* 1. Relative paths would go through the dynamic linker's search path */
    assert(pq_registry_load_plugin(reg, "good.so") == PQ_ERR_INVALID_PARAMETER);

    /* 2. A valid plugin from a trusted directory loads and works */
    assert(load_variant(reg, "good") == PQ_SUCCESS);
    assert(exists(g_marker) && exists(g_init_marker));
    assert(pq_registry_plugin_count(reg) == 1);
    assert(pq_registry_kem_count(reg) == kems0 + 1);
    const pq_kem_provider_t *toy = pq_registry_find_kem(reg, "TOY-KEM-1");
    assert(toy != NULL);
    uint8_t pk[32], sk[32], ct[32], s1[32], s2[32];
    assert(toy->keygen(pk, sk) == 0 && toy->encapsulate(pk, ct, s1) == 0 &&
           toy->decapsulate(sk, ct, s2) == 0 && memcmp(s1, s2, 32) == 0);
    char json[16384];
    assert(pq_registry_to_json(reg, json, sizeof(json)) > 0 && strstr(json, "TOY-KEM-1"));

    /* 3. Untrusted files are refused BEFORE dlopen (no constructor runs) */
    char path[PATH_MAX + 64];
    snprintf(path, sizeof(path), "%s/ww.so", g_tmp);
    copy_plugin("good", path, 0666);                   /* world-writable */
    clear_markers();
    assert(pq_registry_load_plugin(reg, path) == PQ_ERR_UNTRUSTED_FILE);
    assert(!exists(g_marker));
    copy_plugin("good", path, 0664);                   /* group-writable */
    assert(pq_registry_load_plugin(reg, path) == PQ_ERR_UNTRUSTED_FILE);
    assert(!exists(g_marker));
    unlink(path);

    char wdir[PATH_MAX + 16];
    snprintf(wdir, sizeof(wdir), "%s/wdir", g_tmp);
    assert(mkdir(wdir, 0700) == 0 && chmod(wdir, 0777) == 0);   /* world-writable dir */
    snprintf(path, sizeof(path), "%s/good.so", wdir);
    copy_plugin("good", path, 0644);
    clear_markers();
    assert(pq_registry_load_plugin(reg, path) == PQ_ERR_UNTRUSTED_FILE);
    assert(chmod(wdir, 01777) == 0);    /* sticky is fine on the way, not for the plugin's dir */
    assert(pq_registry_load_plugin(reg, path) == PQ_ERR_UNTRUSTED_FILE);
    assert(!exists(g_marker));
    unlink(path);
    rmdir(wdir);

    /* 4. CB-04/CB-05: every directory entry the path lookup passes, symbolic
     * links included, must be owned by root/euid in a directory others cannot
     * write (unless sticky).  gw/ is group-writable and not sticky. */
    char gw[PATH_MAX + 16], sub[PATH_MAX + 32], link[PATH_MAX + 64], target[PATH_MAX + 64];
    snprintf(gw, sizeof(gw), "%s/gw", g_tmp);
    assert(mkdir(gw, 0700) == 0 && chmod(gw, 0775) == 0);
    snprintf(sub, sizeof(sub), "%s/plugins", gw);
    assert(mkdir(sub, 0755) == 0);
    snprintf(path, sizeof(path), "%s/good.so", sub);           /* gw/plugins/good.so */
    copy_plugin("good", path, 0644);
    clear_markers();
    assert(pq_registry_load_plugin(reg, path) == PQ_ERR_UNTRUSTED_FILE);   /* ancestor */
    assert(!exists(g_marker));

    snprintf(target, sizeof(target), "%s/target.so", g_tmp);   /* trusted file */
    copy_plugin("good", target, 0644);
    snprintf(link, sizeof(link), "%s/link.so", gw);            /* link in gw/ */
    assert(symlink(target, link) == 0);
    assert(pq_registry_load_plugin(reg, link) == PQ_ERR_UNTRUSTED_FILE);
    unlink(link);
    snprintf(link, sizeof(link), "%s/ldir", gw);               /* gw/ldir -> g_tmp */
    assert(symlink(g_tmp, link) == 0);
    snprintf(path, sizeof(path), "%s/ldir/target.so", gw);
    assert(pq_registry_load_plugin(reg, path) == PQ_ERR_UNTRUSTED_FILE);
    unlink(link);
    assert(!exists(g_marker));

    /* a link in a trusted directory to a file under gw/ is refused too ... */
    snprintf(link, sizeof(link), "%s/via.so", g_tmp);
    snprintf(path, sizeof(path), "%s/good.so", sub);
    assert(symlink(path, link) == 0);
    assert(pq_registry_load_plugin(reg, link) == PQ_ERR_UNTRUSTED_FILE);
    assert(!exists(g_marker));
    unlink(link);
    /* ... while a link to a trusted file loads (relative link, fresh registry) */
    assert(symlink("target.so", link) == 0);
    {
        pq_registry_t *r2 = pq_registry_create();
        assert(pq_registry_load_plugin(r2, link) == PQ_SUCCESS);
        assert(pq_registry_find_kem(r2, "TOY-KEM-1") != NULL);
        pq_registry_destroy(r2);
    }
    unlink(link); unlink(target); unlink(path); rmdir(sub); rmdir(gw);

    /* A directory is not a plugin (only explicitly named files load) */
    assert(pq_registry_load_plugin(reg, g_tmp) == PQ_ERR_INVALID_PARAMETER);

    /* Owner check: /proc/<pid> is owned by the process's uid.  A directory
     * owned by another user is refused before the (missing) file is looked
     * up, which would otherwise fail with "not available". */
    {
        DIR *pd = opendir("/proc");
        struct dirent *de;
        int tested = 0;
        while (pd && !tested && (de = readdir(pd)) != NULL) {
            struct stat ps;
            char pp[300];
            if (de->d_name[0] < '1' || de->d_name[0] > '9') continue;
            snprintf(pp, sizeof(pp), "/proc/%s", de->d_name);
            if (lstat(pp, &ps) != 0 || ps.st_uid == 0 || ps.st_uid == geteuid()) continue;
            snprintf(pp, sizeof(pp), "/proc/%s/none.so", de->d_name);
            assert(pq_registry_load_plugin(reg, pp) == PQ_ERR_UNTRUSTED_FILE);
            tested = 1;
        }
        if (pd) closedir(pd);
        if (!tested) printf("(owner check untested: no directory of another uid) ");
    }

    /* 5. Invalid plugins are refused and leave the registry unchanged */
    size_t kems1 = pq_registry_kem_count(reg);
    assert(load_variant(reg, "noabi") != PQ_SUCCESS);
    assert(!exists(g_init_marker));                    /* entry point never called */
    assert(load_variant(reg, "badabi") != PQ_SUCCESS);
    assert(!exists(g_init_marker));
    assert(load_variant(reg, "noinit") != PQ_SUCCESS);
    assert(load_variant(reg, "badcount") != PQ_SUCCESS);  /* used to read past the array */
    assert(load_variant(reg, "nullfn") != PQ_SUCCESS);
    assert(load_variant(reg, "nullmeta") != PQ_SUCCESS);  /* used to crash to_json */
    assert(load_variant(reg, "badname") != PQ_SUCCESS);
    /* AGI-17: a plugin that registers nothing does not count as loaded */
    assert(load_variant(reg, "dup") == PQ_ERR_INVALID_PARAMETER);
    assert(pq_registry_kem_count(reg) == kems1);
    assert(pq_registry_plugin_count(reg) == 1);
    assert(pq_registry_to_json(reg, json, sizeof(json)) > 0);
    char groups[512];
    assert(pq_registry_generate_groups_string(reg, groups, sizeof(groups)) > 0);
    pq_registry_destroy(reg);

    /* cleanup */
    const char *v[] = { "good", "noabi", "badabi", "noinit", "badcount", "nullfn",
                        "nullmeta", "badname", "dup" };
    for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s.so", g_tmp, v[i]);
        unlink(path);
    }
    clear_markers();
    assert(rmdir(g_tmp) == 0);
    unsetenv("PQ_TEST_PLUGIN_MARKER");
    unsetenv("PQ_TEST_PLUGIN_INIT_MARKER");
}

/* ========================================================================
 * Main
 * ======================================================================== */

int main(void)
{
    printf("\n=== Crypto-Agility Registry Tests ===\n\n");

    printf("[Provider Interface]\n");
    RUN(mlkem_provider_metadata);
    RUN(mlkem512_roundtrip);
    RUN(mlkem768_roundtrip);
    RUN(mlkem1024_roundtrip);
    RUN(x25519_roundtrip);
    RUN(p384_roundtrip);
    RUN(classical_levels_are_zero);
    RUN(hqc128_metadata);
    RUN(hqc128_roundtrip);

    printf("\n[Signature Providers]\n");
    RUN(mldsa65_roundtrip);
    RUN(ed25519_roundtrip);

    printf("\n[Hybrid Combiners]\n");
    RUN(kdf_concat_combiner);
    RUN(xor_combiner);
    RUN(tls_concat_combiners);

    printf("\n[Registry]\n");
    RUN(registry_create_destroy);
    RUN(registry_register_builtins);
    RUN(registry_find_kem);
    RUN(registry_find_hybrid);
    RUN(registry_filter_by_level);
    RUN(registry_filter_by_family);
    RUN(registry_generate_groups_string);
    RUN(registry_preference_ordering);
    RUN(registry_policy);
    RUN(registry_negotiation_log);
    RUN(negotiation_log_copies_and_wraps);
    RUN(negotiation_log_concurrent);
    RUN(registry_to_json);
    RUN(registry_duplicate_registration);
    RUN(registry_rejects_invalid_providers);
    RUN(registry_unavailable);
    RUN(hqc_plugin_descriptor);

    printf("\n[Plugin loader]\n");
    RUN(plugin_loader);

    printf("\n=== All tests passed ===\n\n");
    return 0;
}
