/*
 * test_crypto_xcheck.c - cross-implementation tests of src/common against
 * OpenSSL's own implementations (independent code paths):
 *
 *  - HPKE DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 with AES-128-GCM,
 *    AES-256-GCM and ChaCha20-Poly1305 against OSSL_HPKE (OpenSSL >= 3.2):
 *    identical enc / ciphertexts / exports for the same ephemeral IKM, and
 *    both directions with random keys.  RFC 9180 Appendix A has no X25519 +
 *    AES-256-GCM vector, so this is that suite's known-answer check.
 *  - HPKE ML-KEM-768 (KEM 0x0041) against OpenSSL's ML-KEM plus an
 *    independent RFC 9180 key schedule written here (OpenSSL >= 3.5).
 *  - ML-KEM-512/768/1024 (liboqs) against OpenSSL's native ML-KEM: same
 *    seed -> same keys, same message -> same ciphertext, both directions,
 *    implicit rejection.
 *  - ML-DSA-44/65/87 (liboqs) against OpenSSL's native ML-DSA.
 *  - The registry's TLS hybrid entries (X25519MLKEM768, SecP256r1MLKEM768,
 *    SecP384r1MLKEM1024) against the hybrid KEMs OpenSSL uses in TLS: the
 *    registry's components and combiner must yield OpenSSL's shared secret.
 *
 * Each part is skipped (with a message) when the linked OpenSSL is too old.
 * Uses explicit CHECK()s (not assert) so the tests also run under NDEBUG.
 */

#include "../src/common/hpke.h"
#include "../src/common/pq_errors.h"
#include "../src/common/pq_kem.h"
#include "../src/common/pq_sig.h"
#include "../src/common/crypto_registry.h"

#include <oqs/oqs.h>
#include <openssl/opensslv.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
#include <openssl/hpke.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failures++; \
    } \
} while (0)

#define PASS(name) printf("PASS: %s\n", name)

/* ------------------------------------------------------------------------ */
/* HPKE X25519 vs OSSL_HPKE                                                 */
/* ------------------------------------------------------------------------ */

#if OPENSSL_VERSION_NUMBER >= 0x30200000L
/* Only used under >= 3.2 guards (3.5 implies 3.2): unused on 3.0/3.1, where
 * -Wunused-const-variable with -Werror would fail the build. */
static const int g_aeads[] = { HPKE_AEAD_AES128GCM, HPKE_AEAD_AES256GCM, HPKE_AEAD_CHACHAPOLY };

static void test_hpke_vs_openssl(void) {
    int before = g_failures;
    for (int a = 0; a < 3; a++) {
        OSSL_HPKE_SUITE suite = { OSSL_HPKE_KEM_ID_X25519, OSSL_HPKE_KDF_ID_HKDF_SHA256,
                                  (uint16_t)g_aeads[a] };
        for (int it = 0; it < 6; it++) {
            uint8_t ikmR[32], ikmE[32], info[40], aad[20], pt[77];
            RAND_bytes(ikmR, 32); RAND_bytes(ikmE, 32); RAND_bytes(info, sizeof(info));
            RAND_bytes(aad, sizeof(aad)); RAND_bytes(pt, sizeof(pt));
            size_t info_len = (size_t)(it % 3 == 0 ? 0 : 5 * it);
            size_t pt_len = 1 + (size_t)(it * 13 % 76);

            /* DeriveKeyPair */
            uint8_t pkR[32], skR[32], opub[32];
            size_t opub_len = sizeof(opub);
            EVP_PKEY *opriv = NULL;
            pq_hpke_t *t = pq_hpke_init(HPKE_KEM_X25519, g_aeads[a]);
            CHECK(t && pq_hpke_derive_keypair(t, ikmR, 32, pkR, 32, skR, 32) == PQ_SUCCESS);
            CHECK(OSSL_HPKE_keygen(suite, opub, &opub_len, &opriv, ikmR, 32, NULL, NULL) == 1);
            CHECK(opub_len == 32 && memcmp(opub, pkR, 32) == 0);
            pq_hpke_free(t);

            /* Same ikmE: byte-identical enc, ciphertexts and exports */
            pq_hpke_t *ps = pq_hpke_init(HPKE_KEM_X25519, g_aeads[a]);
            uint8_t enc1[32], enc2[32];
            size_t e1 = 0, e2 = sizeof(enc2);
            CHECK(pq_hpke_setup_base_sender_derand(ps, ikmE, 32, enc1, 32, &e1, pkR, 32,
                                                   info_len ? info : NULL, info_len) == PQ_SUCCESS);
            OSSL_HPKE_CTX *os = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite,
                                                  OSSL_HPKE_ROLE_SENDER, NULL, NULL);
            CHECK(os && OSSL_HPKE_CTX_set1_ikme(os, ikmE, 32) == 1);
            CHECK(OSSL_HPKE_encap(os, enc2, &e2, pkR, 32, info_len ? info : NULL, info_len) == 1);
            CHECK(e1 == 32 && e2 == 32 && memcmp(enc1, enc2, 32) == 0);
            for (int seq = 0; seq < 4; seq++) {
                uint8_t c1[128], c2[128];
                size_t l1 = 0, l2 = sizeof(c2);
                CHECK(pq_hpke_seal(ps, c1, sizeof(c1), &l1, pt, pt_len, aad, sizeof(aad)) == PQ_SUCCESS);
                CHECK(OSSL_HPKE_seal(os, c2, &l2, aad, sizeof(aad), pt, pt_len) == 1);
                CHECK(l1 == l2 && memcmp(c1, c2, l1) == 0);
            }
            uint8_t x1[64], x2[64];
            CHECK(pq_hpke_export(ps, (const uint8_t *)"exp ctx", 7, x1, 64) == PQ_SUCCESS);
            CHECK(OSSL_HPKE_export(os, x2, 64, (const unsigned char *)"exp ctx", 7) == 1);
            CHECK(memcmp(x1, x2, 64) == 0);
            pq_hpke_free(ps);
            OSSL_HPKE_CTX_free(os);

            /* project sender (random) -> OpenSSL recipient */
            ps = pq_hpke_init(HPKE_KEM_X25519, g_aeads[a]);
            CHECK(pq_hpke_setup_base_sender(ps, enc1, 32, &e1, pkR, 32, info, info_len) == PQ_SUCCESS);
            OSSL_HPKE_CTX *orc = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite,
                                                   OSSL_HPKE_ROLE_RECEIVER, NULL, NULL);
            CHECK(orc && OSSL_HPKE_decap(orc, enc1, 32, opriv, info, info_len) == 1);
            for (int seq = 0; seq < 3; seq++) {
                uint8_t c[128], o[128];
                size_t cl = 0, ol = sizeof(o);
                CHECK(pq_hpke_seal(ps, c, sizeof(c), &cl, pt, pt_len, aad, (size_t)seq) == PQ_SUCCESS);
                CHECK(OSSL_HPKE_open(orc, o, &ol, aad, (size_t)seq, c, cl) == 1 &&
                      ol == pt_len && memcmp(o, pt, pt_len) == 0);
            }
            pq_hpke_free(ps);
            OSSL_HPKE_CTX_free(orc);

            /* OpenSSL sender -> project recipient */
            os = OSSL_HPKE_CTX_new(OSSL_HPKE_MODE_BASE, suite, OSSL_HPKE_ROLE_SENDER, NULL, NULL);
            e2 = sizeof(enc2);
            CHECK(os && OSSL_HPKE_encap(os, enc2, &e2, pkR, 32, info, info_len) == 1);
            pq_hpke_t *pr = pq_hpke_init(HPKE_KEM_X25519, g_aeads[a]);
            CHECK(pq_hpke_setup_base_recipient(pr, enc2, 32, skR, 32, info, info_len) == PQ_SUCCESS);
            for (int seq = 0; seq < 3; seq++) {
                uint8_t c[128], o[128];
                size_t cl = sizeof(c), ol = 0;
                CHECK(OSSL_HPKE_seal(os, c, &cl, aad, sizeof(aad), pt, pt_len) == 1);
                CHECK(pq_hpke_open(pr, o, sizeof(o), &ol, c, cl, aad, sizeof(aad)) == PQ_SUCCESS &&
                      ol == pt_len && memcmp(o, pt, pt_len) == 0);
            }
            CHECK(pq_hpke_export(pr, NULL, 0, x1, 33) == PQ_SUCCESS &&
                  OSSL_HPKE_export(os, x2, 33, NULL, 0) == 1 && memcmp(x1, x2, 33) == 0);
            pq_hpke_free(pr);
            OSSL_HPKE_CTX_free(os);
            EVP_PKEY_free(opriv);
        }
    }
    ERR_clear_error();
    if (g_failures == before)
        PASS("HPKE X25519 x {AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305} == OpenSSL OSSL_HPKE");
}
#endif

#if OPENSSL_VERSION_NUMBER >= 0x30500000L

/* ------------------------------------------------------------------------ */
/* Independent RFC 9180 key schedule (HKDF-SHA256 via EVP_KDF)              */
/* ------------------------------------------------------------------------ */

static int hkdf(int mode, const uint8_t *key, size_t key_len, const uint8_t *salt,
                size_t salt_len, const uint8_t *info, size_t info_len,
                uint8_t *out, size_t out_len) {
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_KDF_CTX *c = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
    OSSL_PARAM p[6], *q = p;
    *q++ = OSSL_PARAM_construct_int(OSSL_KDF_PARAM_MODE, &mode);
    *q++ = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)"SHA256", 0);
    *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)key, key_len);
    if (salt_len) *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len);
    if (mode == EVP_KDF_HKDF_MODE_EXPAND_ONLY)
        *q++ = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, info_len);
    *q = OSSL_PARAM_construct_end();
    int ok = c && EVP_KDF_derive(c, out, out_len, p) == 1;
    EVP_KDF_CTX_free(c);
    EVP_KDF_free(kdf);
    return ok;
}

typedef struct { uint8_t sid[10]; } suite_t;

static void make_suite(suite_t *s, int kem, int aead) {
    memcpy(s->sid, "HPKE", 4);
    s->sid[4] = (uint8_t)(kem >> 8); s->sid[5] = (uint8_t)kem;
    s->sid[6] = 0; s->sid[7] = 1;                       /* HKDF-SHA256 */
    s->sid[8] = (uint8_t)(aead >> 8); s->sid[9] = (uint8_t)aead;
}

/* LabeledExtract(salt, label, ikm) */
static int lextract(const suite_t *s, const uint8_t *salt, size_t salt_len, const char *label,
                    const uint8_t *ikm, size_t ikm_len, uint8_t out[32]) {
    uint8_t buf[512];
    size_t n = 0, ll = strlen(label);
    if (7 + 10 + ll + ikm_len > sizeof(buf)) return 0;
    memcpy(buf, "HPKE-v1", 7); n = 7;
    memcpy(buf + n, s->sid, 10); n += 10;
    memcpy(buf + n, label, ll); n += ll;
    if (ikm_len) memcpy(buf + n, ikm, ikm_len);
    n += ikm_len;
    /* HKDF-Extract with an empty key is still a valid HMAC; EVP_KDF needs a
     * non-NULL key pointer. */
    uint8_t zero[32] = { 0 };
    return hkdf(EVP_KDF_HKDF_MODE_EXTRACT_ONLY, buf, n, salt_len ? salt : zero,
                salt_len ? salt_len : 32, NULL, 0, out, 32);
}

/* LabeledExpand(prk, label, info, L) */
static int lexpand(const suite_t *s, const uint8_t prk[32], const char *label,
                   const uint8_t *info, size_t info_len, uint8_t *out, size_t L) {
    uint8_t buf[512];
    size_t n = 0, ll = strlen(label);
    if (2 + 7 + 10 + ll + info_len > sizeof(buf)) return 0;
    buf[n++] = (uint8_t)(L >> 8); buf[n++] = (uint8_t)L;
    memcpy(buf + n, "HPKE-v1", 7); n += 7;
    memcpy(buf + n, s->sid, 10); n += 10;
    memcpy(buf + n, label, ll); n += ll;
    if (info_len) memcpy(buf + n, info, info_len);
    n += info_len;
    return hkdf(EVP_KDF_HKDF_MODE_EXPAND_ONLY, prk, 32, NULL, 0, buf, n, out, L);
}

typedef struct { uint8_t key[32], nonce[12], exp[32]; size_t nk; } ks_t;

/* KeySchedule(mode_base, shared_secret, info, psk = "", psk_id = "") */
static int key_schedule(int kem, int aead, const uint8_t ss[32], const uint8_t *info,
                        size_t info_len, ks_t *ks) {
    suite_t s;
    make_suite(&s, kem, aead);
    uint8_t ctx[65], secret[32];
    ctx[0] = 0x00;
    ks->nk = aead == HPKE_AEAD_AES128GCM ? 16 : 32;
    /* secret = LabeledExtract(salt = shared_secret, "secret", ikm = psk = "") */
    return lextract(&s, NULL, 0, "psk_id_hash", NULL, 0, ctx + 1) &&
           lextract(&s, NULL, 0, "info_hash", info, info_len, ctx + 33) &&
           lextract(&s, ss, 32, "secret", NULL, 0, secret) &&
           lexpand(&s, secret, "key", ctx, sizeof(ctx), ks->key, ks->nk) &&
           lexpand(&s, secret, "base_nonce", ctx, sizeof(ctx), ks->nonce, 12) &&
           lexpand(&s, secret, "exp", ctx, sizeof(ctx), ks->exp, 32);
}

static const EVP_CIPHER *aead_cipher(int aead) {
    return aead == HPKE_AEAD_AES128GCM ? EVP_aes_128_gcm()
         : aead == HPKE_AEAD_AES256GCM ? EVP_aes_256_gcm() : EVP_chacha20_poly1305();
}

/* AEAD with the independently derived key / base_nonce (sequence 0) */
static int aead_crypt(int enc, int aead, const ks_t *ks, const uint8_t *aad, size_t aad_len,
                      const uint8_t *in, size_t in_len, uint8_t *out, size_t *out_len) {
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    int ok = 0, l = 0, l2 = 0;
    size_t body = enc ? in_len : in_len - 16;
    if (!c || (!enc && in_len < 16)) goto done;
    if (EVP_CipherInit_ex(c, aead_cipher(aead), NULL, NULL, NULL, enc) != 1 ||
        EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1 ||
        EVP_CipherInit_ex(c, NULL, NULL, ks->key, ks->nonce, enc) != 1)
        goto done;
    if (!enc && EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, (void *)(in + body)) != 1)
        goto done;
    if (EVP_CipherUpdate(c, NULL, &l, aad, (int)aad_len) != 1 ||
        EVP_CipherUpdate(c, out, &l, in, (int)body) != 1 ||
        EVP_CipherFinal_ex(c, out + l, &l2) != 1)
        goto done;
    *out_len = (size_t)(l + l2);
    if (enc) {
        if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, out + *out_len) != 1) goto done;
        *out_len += 16;
    }
    ok = 1;
done:
    EVP_CIPHER_CTX_free(c);
    return ok;
}

static void test_hpke_mlkem_vs_openssl(void) {
    int before = g_failures;
    for (int a = 0; a < 3; a++) {
        for (int it = 0; it < 3; it++) {
            EVP_PKEY *ok = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
            uint8_t pkR[1184], skR[2400];
            size_t pl = sizeof(pkR), sl = sizeof(skR);
            CHECK(ok && EVP_PKEY_get_raw_public_key(ok, pkR, &pl) == 1 && pl == 1184);
            CHECK(ok && EVP_PKEY_get_raw_private_key(ok, skR, &sl) == 1 && sl == 2400);
            uint8_t info[24], aad[11], pt[50];
            RAND_bytes(info, sizeof(info)); RAND_bytes(aad, sizeof(aad)); RAND_bytes(pt, sizeof(pt));
            size_t info_len = (size_t)it * 8;

            /* project sender -> OpenSSL ML-KEM decapsulation + independent KS */
            pq_hpke_t *ps = pq_hpke_init(HPKE_KEM_MLKEM768, g_aeads[a]);
            uint8_t enc[1088];
            size_t enc_len = 0;
            CHECK(pq_hpke_setup_base_sender(ps, enc, sizeof(enc), &enc_len, pkR, 1184,
                                            info, info_len) == PQ_SUCCESS && enc_len == 1088);
            uint8_t ss[32];
            size_t ssl = sizeof(ss);
            EVP_PKEY_CTX *d = EVP_PKEY_CTX_new_from_pkey(NULL, ok, NULL);
            CHECK(d && EVP_PKEY_decapsulate_init(d, NULL) == 1 &&
                  EVP_PKEY_decapsulate(d, ss, &ssl, enc, enc_len) == 1 && ssl == 32);
            EVP_PKEY_CTX_free(d);
            ks_t ks;
            CHECK(key_schedule(HPKE_KEM_MLKEM768, g_aeads[a], ss, info, info_len, &ks));
            uint8_t ct[128], back[128];
            size_t ctl = 0, bl = 0;
            CHECK(pq_hpke_seal(ps, ct, sizeof(ct), &ctl, pt, sizeof(pt), aad, sizeof(aad)) == PQ_SUCCESS);
            CHECK(aead_crypt(0, g_aeads[a], &ks, aad, sizeof(aad), ct, ctl, back, &bl) &&
                  bl == sizeof(pt) && memcmp(back, pt, sizeof(pt)) == 0);
            uint8_t x1[48], x2[48];
            CHECK(pq_hpke_export(ps, (const uint8_t *)"ctx", 3, x1, sizeof(x1)) == PQ_SUCCESS);
            suite_t s;
            make_suite(&s, HPKE_KEM_MLKEM768, g_aeads[a]);
            CHECK(lexpand(&s, ks.exp, "sec", (const uint8_t *)"ctx", 3, x2, sizeof(x2)) &&
                  memcmp(x1, x2, sizeof(x1)) == 0);
            pq_hpke_free(ps);

            /* OpenSSL encapsulation -> project recipient with OpenSSL's dk */
            uint8_t oct[1088], oss[32];
            size_t octl = sizeof(oct), ossl = sizeof(oss);
            EVP_PKEY_CTX *e = EVP_PKEY_CTX_new_from_pkey(NULL, ok, NULL);
            CHECK(e && EVP_PKEY_encapsulate_init(e, NULL) == 1 &&
                  EVP_PKEY_encapsulate(e, oct, &octl, oss, &ossl) == 1);
            EVP_PKEY_CTX_free(e);
            pq_hpke_t *pr = pq_hpke_init(HPKE_KEM_MLKEM768, g_aeads[a]);
            CHECK(pq_hpke_setup_base_recipient(pr, oct, octl, skR, sl, info, info_len) == PQ_SUCCESS);
            CHECK(key_schedule(HPKE_KEM_MLKEM768, g_aeads[a], oss, info, info_len, &ks));
            CHECK(aead_crypt(1, g_aeads[a], &ks, aad, sizeof(aad), pt, sizeof(pt), ct, &ctl));
            CHECK(pq_hpke_open(pr, back, sizeof(back), &bl, ct, ctl, aad, sizeof(aad)) == PQ_SUCCESS &&
                  bl == sizeof(pt) && memcmp(back, pt, sizeof(pt)) == 0);
            CHECK(pq_hpke_export(pr, NULL, 0, x1, 32) == PQ_SUCCESS &&
                  lexpand(&s, ks.exp, "sec", NULL, 0, x2, 32) && memcmp(x1, x2, 32) == 0);
            pq_hpke_free(pr);
            EVP_PKEY_free(ok);
        }
    }
    ERR_clear_error();
    if (g_failures == before)
        PASS("HPKE ML-KEM-768 (0x0041) == OpenSSL ML-KEM + independent RFC 9180 key schedule");
}

/* ------------------------------------------------------------------------ */
/* ML-KEM vs OpenSSL                                                        */
/* ------------------------------------------------------------------------ */

static int ossl_kem(EVP_PKEY *k, int encap, const uint8_t *m, uint8_t *ct, size_t ctlen,
                    uint8_t *ss, size_t sslen) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    OSSL_PARAM p[] = { OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, (void *)m, 32),
                       OSSL_PARAM_construct_end() };
    size_t cl = ctlen, sl = sslen;
    int ok;
    if (encap)
        ok = c && EVP_PKEY_encapsulate_init(c, m ? p : NULL) == 1 &&
             EVP_PKEY_encapsulate(c, ct, &cl, ss, &sl) == 1 && cl == ctlen && sl == sslen;
    else
        ok = c && EVP_PKEY_decapsulate_init(c, NULL) == 1 &&
             EVP_PKEY_decapsulate(c, ss, &sl, ct, ctlen) == 1 && sl == sslen;
    EVP_PKEY_CTX_free(c);
    return ok;
}

static void test_mlkem_vs_openssl(void) {
    int before = g_failures;
    const int algs[] = { PQ_KEM_MLKEM512, PQ_KEM_MLKEM768, PQ_KEM_MLKEM1024 };
    for (int a = 0; a < 3; a++) {
        int alg = algs[a];
        const char *name = pq_kem_algorithm_name(alg);
        size_t pkl = pq_kem_publickey_bytes(alg), skl = pq_kem_secretkey_bytes(alg),
               ctl = pq_kem_ciphertext_bytes(alg);
        uint8_t *pk = malloc(pkl), *sk = malloc(skl), *ct = malloc(ctl), *ct2 = malloc(ctl);
        uint8_t *opk = malloc(pkl), *osk = malloc(skl);
        uint8_t ss1[32], ss2[32], seed[64], m[32];
        CHECK(pk && sk && ct && ct2 && opk && osk);
        for (int it = 0; it < 4; it++) {
            /* same seed -> same keys; same m -> same ciphertext and secret */
            RAND_bytes(seed, 64); RAND_bytes(m, 32);
            OQS_KEM *k = OQS_KEM_new(name);
            CHECK(k && OQS_KEM_keypair_derand(k, pk, sk, seed) == OQS_SUCCESS);
            EVP_PKEY_CTX *g = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
            OSSL_PARAM sp[] = { OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed, 64),
                                OSSL_PARAM_construct_end() };
            EVP_PKEY *ok = NULL;
            CHECK(g && EVP_PKEY_keygen_init(g) == 1 && EVP_PKEY_CTX_set_params(g, sp) == 1 &&
                  EVP_PKEY_generate(g, &ok) == 1);
            EVP_PKEY_CTX_free(g);
            size_t l = pkl;
            CHECK(ok && EVP_PKEY_get_raw_public_key(ok, opk, &l) == 1 && l == pkl);
            l = skl;
            CHECK(ok && EVP_PKEY_get_raw_private_key(ok, osk, &l) == 1 && l == skl);
            CHECK(memcmp(pk, opk, pkl) == 0 && memcmp(sk, osk, skl) == 0);
            CHECK(k && OQS_KEM_encaps_derand(k, ct, ss1, pk, m) == OQS_SUCCESS);
            CHECK(ok && ossl_kem(ok, 1, m, ct2, ctl, ss2, 32));
            CHECK(memcmp(ct, ct2, ctl) == 0 && memcmp(ss1, ss2, 32) == 0);
            /* implicit rejection: both reject a tampered ciphertext the same way */
            ct2[ctl / 2] ^= 0x40;
            uint8_t r1[32], r2[32];
            CHECK(pq_kem_decapsulate(alg, r1, ct2, sk) == PQ_SUCCESS);
            CHECK(ok && ossl_kem(ok, 0, NULL, ct2, ctl, r2, 32));
            CHECK(memcmp(r1, r2, 32) == 0 && memcmp(r1, ss1, 32) != 0);
            EVP_PKEY_free(ok);
            OQS_KEM_free(k);

            /* project keygen -> OpenSSL encapsulates -> project decapsulates */
            CHECK(pq_kem_keypair(alg, pk, sk) == PQ_SUCCESS);
            EVP_PKEY *opub = EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, pk, pkl);
            CHECK(opub && ossl_kem(opub, 1, NULL, ct, ctl, ss1, 32));
            CHECK(pq_kem_decapsulate(alg, ss2, ct, sk) == PQ_SUCCESS && memcmp(ss1, ss2, 32) == 0);
            EVP_PKEY_free(opub);

            /* OpenSSL keygen -> project encapsulates -> OpenSSL decapsulates */
            EVP_PKEY *ok2 = EVP_PKEY_Q_keygen(NULL, NULL, name);
            l = pkl;
            CHECK(ok2 && EVP_PKEY_get_raw_public_key(ok2, opk, &l) == 1);
            CHECK(pq_kem_encapsulate(alg, ct, ss1, opk) == PQ_SUCCESS);
            CHECK(ok2 && ossl_kem(ok2, 0, NULL, ct, ctl, ss2, 32) && memcmp(ss1, ss2, 32) == 0);
            EVP_PKEY_free(ok2);
        }
        free(pk); free(sk); free(ct); free(ct2); free(opk); free(osk);
    }
    ERR_clear_error();
    if (g_failures == before) PASS("ML-KEM-512/768/1024 (liboqs) == OpenSSL native ML-KEM");
}

/* ------------------------------------------------------------------------ */
/* ML-DSA vs OpenSSL                                                        */
/* ------------------------------------------------------------------------ */

static int ossl_sig(EVP_PKEY *k, int sign, const uint8_t *msg, size_t ml, uint8_t *sig, size_t *sl) {
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = c && (sign ? EVP_DigestSignInit_ex(c, NULL, NULL, NULL, NULL, k, NULL) == 1 &&
                          EVP_DigestSign(c, sig, sl, msg, ml) == 1
                        : EVP_DigestVerifyInit_ex(c, NULL, NULL, NULL, NULL, k, NULL) == 1 &&
                          EVP_DigestVerify(c, sig, *sl, msg, ml) == 1);
    EVP_MD_CTX_free(c);
    ERR_clear_error();
    return ok;
}

static void test_mldsa_vs_openssl(void) {
    int before = g_failures;
    const int algs[] = { PQ_SIG_MLDSA44, PQ_SIG_MLDSA65, PQ_SIG_MLDSA87 };
    for (int a = 0; a < 3; a++) {
        int alg = algs[a];
        const char *name = pq_sig_algorithm_name(alg);
        size_t pkl = pq_sig_publickey_bytes(alg), skl = pq_sig_secretkey_bytes(alg),
               sgl = pq_sig_signature_bytes(alg);
        uint8_t *pk = malloc(pkl), *sk = malloc(skl), *sig = malloc(sgl);
        uint8_t msg[200];
        CHECK(pk && sk && sig);
        for (int it = 0; it < 3; it++) {
            size_t ml = (size_t)it * 77;
            RAND_bytes(msg, sizeof(msg));
            /* project sign -> OpenSSL verify */
            size_t sl = sgl;
            CHECK(pq_sig_keypair(alg, pk, sk) == PQ_SUCCESS);
            CHECK(pq_sig_sign(alg, sig, &sl, msg, ml, sk) == PQ_SUCCESS && sl == sgl);
            EVP_PKEY *opub = EVP_PKEY_new_raw_public_key_ex(NULL, name, NULL, pk, pkl);
            CHECK(opub && ossl_sig(opub, 0, msg, ml, sig, &sl));
            sig[10] ^= 1;
            CHECK(opub && !ossl_sig(opub, 0, msg, ml, sig, &sl));
            EVP_PKEY_free(opub);

            /* OpenSSL sign -> project verify */
            EVP_PKEY *ok = EVP_PKEY_Q_keygen(NULL, NULL, name);
            size_t l = pkl;
            CHECK(ok && EVP_PKEY_get_raw_public_key(ok, pk, &l) == 1 && l == pkl);
            sl = sgl;
            CHECK(ok && ossl_sig(ok, 1, msg, ml, sig, &sl) && sl == sgl);
            CHECK(pq_sig_verify(alg, msg, ml, sig, sl, pk) == PQ_SUCCESS);
            CHECK(pq_sig_verify(alg, msg, ml + 1, sig, sl, pk) != PQ_SUCCESS);
            CHECK(pq_sig_verify(alg, msg, ml, sig, sl - 1, pk) != PQ_SUCCESS);
            EVP_PKEY_free(ok);
        }
        free(pk); free(sk); free(sig);
    }
    if (g_failures == before) PASS("ML-DSA-44/65/87 (liboqs) == OpenSSL native ML-DSA");
}

/* ------------------------------------------------------------------------ */
/* Registry TLS hybrid entries vs the hybrid KEMs OpenSSL uses in TLS       */
/* ------------------------------------------------------------------------ */

static void hybrid_vs_openssl(const pq_registry_t *reg, const char *group, int both_ways) {
    const pq_hybrid_kem_t *h = pq_registry_find_hybrid(reg, group);
    CHECK(h && h->classical && h->pq && h->combiner);
    if (!h || !h->classical || !h->pq || !h->combiner) return;
    const pq_algorithm_metadata_t *cm = h->classical->metadata(), *pm = h->pq->metadata();
    int pq_first = h->combiner->method == PQ_COMBINER_TLS_CONCAT_PQ_FIRST;
    CHECK(pq_first || h->combiner->method == PQ_COMBINER_TLS_CONCAT_CLASSICAL_FIRST);

    EVP_PKEY *ok = EVP_PKEY_Q_keygen(NULL, NULL, group);
    CHECK(ok != NULL);
    if (!ok) return;
    uint8_t *pub = NULL;
    size_t pub_len = EVP_PKEY_get1_encoded_public_key(ok, &pub);
    CHECK(pub_len == cm->pk_size + pm->pk_size);   /* key share = both public keys */
    const uint8_t *c_pk = pub + (pq_first ? pm->pk_size : 0);
    const uint8_t *p_pk = pub + (pq_first ? 0 : cm->pk_size);

    /* registry encapsulation (server side) -> OpenSSL decapsulation (client) */
    size_t ct_len = cm->ct_size + pm->ct_size, ss_len = cm->ss_size + pm->ss_size;
    uint8_t *ct = malloc(ct_len), *c_ss = malloc(cm->ss_size), *p_ss = malloc(pm->ss_size);
    uint8_t out[160], oss[160];
    size_t out_len = sizeof(out), oss_len = sizeof(oss);
    uint8_t *c_ct = ct + (pq_first ? pm->ct_size : 0), *p_ct = ct + (pq_first ? 0 : cm->ct_size);
    CHECK(ct && c_ss && p_ss && pub_len == cm->pk_size + pm->pk_size);
    if (ct && c_ss && p_ss && pub_len == cm->pk_size + pm->pk_size) {
        CHECK(h->classical->encapsulate(c_pk, c_ct, c_ss) == PQ_SUCCESS);
        CHECK(h->pq->encapsulate(p_pk, p_ct, p_ss) == PQ_SUCCESS);
        CHECK(h->combiner->combine(c_ss, cm->ss_size, p_ss, pm->ss_size, out, &out_len,
                                   NULL, 0) == PQ_SUCCESS && out_len == ss_len);
        EVP_PKEY_CTX *d = EVP_PKEY_CTX_new_from_pkey(NULL, ok, NULL);
        CHECK(d && EVP_PKEY_decapsulate_init(d, NULL) == 1 &&
              EVP_PKEY_decapsulate(d, oss, &oss_len, ct, ct_len) == 1);
        EVP_PKEY_CTX_free(d);
        CHECK(oss_len == ss_len && memcmp(out, oss, ss_len) == 0);
    }

    /* OpenSSL encapsulation -> registry decapsulation (X25519MLKEM768 only:
     * OpenSSL exports that key's private half as ML-KEM dk || X25519 sk) */
    if (both_ways && ct && c_ss && p_ss) {
        uint8_t priv[4096];
        size_t priv_len = sizeof(priv);
        CHECK(EVP_PKEY_get_raw_private_key(ok, priv, &priv_len) == 1 &&
              priv_len == pm->sk_size + 32);
        uint8_t csk[64];                         /* registry X25519 sk = priv || pub */
        memcpy(csk, priv + pm->sk_size, 32);
        memcpy(csk + 32, c_pk, 32);
        EVP_PKEY_CTX *e = EVP_PKEY_CTX_new_from_pkey(NULL, ok, NULL);
        oss_len = sizeof(oss);
        size_t ocl = ct_len;
        CHECK(e && EVP_PKEY_encapsulate_init(e, NULL) == 1 &&
              EVP_PKEY_encapsulate(e, ct, &ocl, oss, &oss_len) == 1 && ocl == ct_len);
        EVP_PKEY_CTX_free(e);
        CHECK(h->classical->decapsulate(csk, c_ct, c_ss) == PQ_SUCCESS);
        CHECK(h->pq->decapsulate(priv, p_ct, p_ss) == PQ_SUCCESS);
        out_len = sizeof(out);
        CHECK(h->combiner->combine(c_ss, cm->ss_size, p_ss, pm->ss_size, out, &out_len,
                                   NULL, 0) == PQ_SUCCESS);
        CHECK(oss_len == ss_len && out_len == ss_len && memcmp(out, oss, ss_len) == 0);
        OPENSSL_cleanse(priv, sizeof(priv));
    }
    free(ct); free(c_ss); free(p_ss);
    OPENSSL_free(pub);
    EVP_PKEY_free(ok);
    ERR_clear_error();
}

static void test_registry_tls_hybrids(void) {
    int before = g_failures;
    pq_registry_t *reg = pq_registry_create();
    CHECK(reg && pq_registry_register_builtins(reg) == PQ_SUCCESS);
    for (int i = 0; i < 3; i++) {
        hybrid_vs_openssl(reg, "X25519MLKEM768", 1);
        hybrid_vs_openssl(reg, "SecP256r1MLKEM768", 0);
        hybrid_vs_openssl(reg, "SecP384r1MLKEM1024", 0);
    }
    pq_registry_destroy(reg);
    if (g_failures == before)
        PASS("registry X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024 == OpenSSL TLS hybrids");
}
#endif /* OPENSSL_VERSION_NUMBER >= 0x30500000L */

int run_crypto_xcheck_tests(void) {
    g_failures = 0;
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    test_hpke_vs_openssl();
#else
    printf("SKIP: HPKE interop (OpenSSL < 3.2 has no OSSL_HPKE)\n");
#endif
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    EVP_PKEY *probe = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
    if (probe) {
        EVP_PKEY_free(probe);
        test_hpke_mlkem_vs_openssl();
        test_mlkem_vs_openssl();
        test_mldsa_vs_openssl();
        test_registry_tls_hybrids();
    } else {
        ERR_clear_error();
        printf("SKIP: ML-KEM / ML-DSA cross-checks (OpenSSL default provider lacks ML-KEM)\n");
    }
#else
    printf("SKIP: ML-KEM / ML-DSA / TLS hybrid cross-checks (OpenSSL < 3.5)\n");
#endif
    return g_failures == 0 ? 0 : 1;
}
