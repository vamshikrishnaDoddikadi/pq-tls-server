/**
 * @file kem_classical.c
 * @brief Classical KEM Providers using OpenSSL EVP
 * @author Vamshi Krishna Doddikadi
 * @date 2026
 *
 * Implements pq_kem_provider_t for X25519, ECDH P-256 and ECDH P-384 using
 * the OpenSSL 3.0 EVP / OSSL_PARAM APIs (no deprecated EC_KEY calls).
 * These providers model ECDH as a KEM, the way a TLS 1.3 key share works:
 *   keygen()      = generate key pair                       (client share)
 *   encapsulate() = generate ephemeral key pair, derive shared secret;
 *                   the ephemeral public key is the ciphertext (server share)
 *   decapsulate() = derive shared secret from the peer's ephemeral key
 *
 * Secret-key format: private key || public key (X25519: 32 || 32 bytes;
 * P-256: 32 || 65; P-384: 48 || 97).  Carrying the public key lets
 * decapsulate() import the key pair without recomputing the public key, so
 * the operation costs one scalar multiplication (the ECDH itself), as in
 * TLS; encapsulate() never re-imports its ephemeral key.  The peer's public
 * key is always decoded and validated, as TLS does for a key share.
 *
 * Note: the raw ECDH output is returned as the "shared secret".  It is NOT
 * a uniformly random key and must be fed through a KDF / combiner before use.
 */

#include "kem_classical.h"
#include "pq_errors.h"

#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/param_build.h>
#include <string.h>
#include <stdbool.h>

/* ========================================================================
 * Shared EVP derive helper
 * ======================================================================== */

static int evp_derive_exact(EVP_PKEY *self, EVP_PKEY *peer, uint8_t *out, size_t expected)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(self, NULL);
    size_t out_len = expected;
    int rc = PQ_ERR_CRYPTO_FAILED;

    if (!ctx) return PQ_ERR_CRYPTO_FAILED;
    if (EVP_PKEY_derive_init(ctx) <= 0) goto done;
    if (EVP_PKEY_derive_set_peer(ctx, peer) <= 0) goto done;
    if (EVP_PKEY_derive(ctx, out, &out_len) <= 0 || out_len != expected) goto done;
    rc = PQ_SUCCESS;

done:
    if (rc != PQ_SUCCESS) OPENSSL_cleanse(out, expected);
    EVP_PKEY_CTX_free(ctx);
    return rc;
}

/* ========================================================================
 * X25519 Provider
 * ======================================================================== */

#define X25519_PK_SIZE  32
#define X25519_SK_SIZE  64   /* private key (32) || public key (32) */
#define X25519_CT_SIZE  32   /* ephemeral public key serves as ciphertext */
#define X25519_SS_SIZE  32

static const char *x25519_name(void) { return "X25519"; }

static const pq_algorithm_metadata_t x25519_meta = {
    .name       = "X25519",
    .oid        = "1.3.101.110",
    .tls_group  = "X25519",
    .family     = PQ_ALG_FAMILY_CLASSICAL,
    .status     = PQ_ALG_STATUS_STANDARD,
    .nist_level = 0,    /* classical: no post-quantum security */
    .pk_size    = X25519_PK_SIZE,
    .sk_size    = X25519_SK_SIZE,
    .ct_size    = X25519_CT_SIZE,
    .ss_size    = X25519_SS_SIZE,
};

static const pq_algorithm_metadata_t *x25519_metadata(void) { return &x25519_meta; }

static EVP_PKEY *x25519_generate(void)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (ctx && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_keygen(ctx, &pkey) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int x25519_keygen(uint8_t *pk, uint8_t *sk)
{
    EVP_PKEY *pkey = x25519_generate();
    if (!pkey) return PQ_ERR_KEY_GENERATION_FAILED;

    int rc = PQ_ERR_KEY_GENERATION_FAILED;
    size_t pk_len = X25519_PK_SIZE, priv_len = 32;
    if (EVP_PKEY_get_raw_public_key(pkey, pk, &pk_len) <= 0 || pk_len != X25519_PK_SIZE) goto done;
    if (EVP_PKEY_get_raw_private_key(pkey, sk, &priv_len) <= 0 || priv_len != 32) goto done;
    memcpy(sk + 32, pk, X25519_PK_SIZE);
    rc = PQ_SUCCESS;

done:
    if (rc != PQ_SUCCESS) OPENSSL_cleanse(sk, X25519_SK_SIZE);
    EVP_PKEY_free(pkey);
    return rc;
}

static int x25519_encapsulate(const uint8_t *pk, uint8_t *ct, uint8_t *ss)
{
    /* Ephemeral key pair, used directly; its public key is the ciphertext */
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, pk, X25519_PK_SIZE);
    EVP_PKEY *eph = peer ? x25519_generate() : NULL;
    size_t ct_len = X25519_CT_SIZE;
    int rc = PQ_ERR_CRYPTO_FAILED;

    if (eph && EVP_PKEY_get_raw_public_key(eph, ct, &ct_len) > 0 && ct_len == X25519_CT_SIZE)
        rc = evp_derive_exact(eph, peer, ss, X25519_SS_SIZE);  /* rejects low-order points */

    EVP_PKEY_free(peer);
    EVP_PKEY_free(eph);
    return rc;
}

/* Import private || public without recomputing the public key */
static EVP_PKEY *x25519_import_pair(const uint8_t *sk)
{
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, (void *)sk, 32),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, (void *)(sk + 32), 32),
        OSSL_PARAM_construct_end(),
    };
    if (!ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) <= 0)
        pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int x25519_decapsulate(const uint8_t *sk, const uint8_t *ct, uint8_t *ss)
{
    /* ct is the peer's ephemeral public key */
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, ct, X25519_CT_SIZE);
    EVP_PKEY *self = peer ? x25519_import_pair(sk) : NULL;

    int rc = (peer && self) ? evp_derive_exact(self, peer, ss, X25519_SS_SIZE)
                            : PQ_ERR_CRYPTO_FAILED;

    EVP_PKEY_free(peer);
    EVP_PKEY_free(self);
    return rc;
}

static bool x25519_is_available(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
    if (!ctx) return false;
    EVP_PKEY_CTX_free(ctx);
    return true;
}

static void x25519_cleanup(void) { }

static const pq_kem_provider_t x25519_provider = {
    .name          = x25519_name,
    .metadata      = x25519_metadata,
    .keygen        = x25519_keygen,
    .encapsulate   = x25519_encapsulate,
    .decapsulate   = x25519_decapsulate,
    .is_available  = x25519_is_available,
    .cleanup       = x25519_cleanup,
};

const pq_kem_provider_t *pq_kem_provider_x25519(void)
{
    return &x25519_provider;
}

/* ========================================================================
 * Raw P-256 helpers (exported via kem_classical.h)
 * ======================================================================== */

#define P256_GROUP_NAME SN_X9_62_prime256v1   /* "prime256v1" */

int pq_p256_public_from_private(const uint8_t sk[PQ_P256_SECRETKEY_BYTES],
                                uint8_t pk[PQ_P256_PUBLICKEY_BYTES])
{
    EC_GROUP *group = NULL;
    BN_CTX *bnctx = NULL;
    BIGNUM *d = NULL;
    EC_POINT *point = NULL;
    int rc = PQ_ERR_CRYPTO_FAILED;

    if (!sk || !pk) return PQ_ERR_NULL_POINTER;

    group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    bnctx = BN_CTX_secure_new();
    d = BN_secure_new();
    if (!group || !bnctx || !d) goto done;
    BN_set_flags(d, BN_FLG_CONSTTIME);
    if (!BN_bin2bn(sk, PQ_P256_SECRETKEY_BYTES, d)) goto done;

    /* Private scalar must satisfy 1 <= d < n */
    if (BN_is_zero(d) || BN_cmp(d, EC_GROUP_get0_order(group)) >= 0) {
        rc = PQ_ERR_INVALID_PARAMETER;
        goto done;
    }

    point = EC_POINT_new(group);
    if (!point) goto done;
    if (EC_POINT_mul(group, point, d, NULL, NULL, bnctx) != 1) goto done;
    if (EC_POINT_point2oct(group, point, POINT_CONVERSION_UNCOMPRESSED,
                           pk, PQ_P256_PUBLICKEY_BYTES, bnctx) != PQ_P256_PUBLICKEY_BYTES)
        goto done;
    rc = PQ_SUCCESS;

done:
    EC_POINT_clear_free(point);
    BN_clear_free(d);
    BN_CTX_free(bnctx);
    EC_GROUP_free(group);
    return rc;
}

/* Import (optional private scalar, public point) as an EVP_PKEY. */
static int p256_import(const uint8_t *sk, const uint8_t pk[PQ_P256_PUBLICKEY_BYTES],
                       EVP_PKEY **out)
{
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    BIGNUM *d = NULL;
    int selection = sk ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY;
    int rc = PQ_ERR_CRYPTO_FAILED;

    *out = NULL;
    if (!bld) return PQ_ERR_MEMORY_ALLOCATION;

    if (!OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, P256_GROUP_NAME, 0))
        goto done;
    if (!OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY,
                                          pk, PQ_P256_PUBLICKEY_BYTES))
        goto done;
    if (sk) {
        /* A secure BIGNUM makes the param builder place the scalar in the
         * secure (cleared-on-free) part of the OSSL_PARAM block. */
        d = BN_secure_new();
        if (!d || !BN_bin2bn(sk, PQ_P256_SECRETKEY_BYTES, d)) goto done;
        if (!OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, d)) goto done;
    }

    params = OSSL_PARAM_BLD_to_param(bld);
    if (!params) goto done;

    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!ctx) goto done;
    if (EVP_PKEY_fromdata_init(ctx) <= 0) goto done;
    if (EVP_PKEY_fromdata(ctx, out, selection, params) <= 0) {
        *out = NULL;
        goto done;
    }
    rc = PQ_SUCCESS;

done:
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);        /* clears the secure part holding d */
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(d);
    return rc;
}

int pq_p256_pkey_from_public(const uint8_t pk[PQ_P256_PUBLICKEY_BYTES], EVP_PKEY **out)
{
    if (!pk || !out) return PQ_ERR_NULL_POINTER;
    *out = NULL;

    /* Only the uncompressed SEC1 encoding is accepted */
    if (pk[0] != 0x04) return PQ_ERR_INVALID_FORMAT;

    EVP_PKEY *key = NULL;
    int rc = p256_import(NULL, pk, &key);
    if (rc != PQ_SUCCESS) return PQ_ERR_INVALID_FORMAT;

    /* SECURITY: explicit point validation (on curve, not the identity).
     * P-256 has cofactor 1, so the quick check is a full validation and
     * prevents invalid-curve attacks.  CWE-295 / CWE-347 */
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key, NULL);
    if (!ctx || EVP_PKEY_public_check_quick(ctx) != 1) {
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(key);
        return PQ_ERR_INVALID_FORMAT;
    }
    EVP_PKEY_CTX_free(ctx);

    *out = key;
    return PQ_SUCCESS;
}

int pq_p256_pkey_from_private(const uint8_t sk[PQ_P256_SECRETKEY_BYTES], EVP_PKEY **out)
{
    uint8_t pk[PQ_P256_PUBLICKEY_BYTES];

    if (!sk || !out) return PQ_ERR_NULL_POINTER;
    *out = NULL;

    /* OpenSSL 3.0 cannot run ECDH/ECDSA reliably on a private-only EC key
     * imported via fromdata, so recompute and import the public point too. */
    int rc = pq_p256_public_from_private(sk, pk);
    if (rc == PQ_SUCCESS) rc = p256_import(sk, pk, out);
    return rc;
}

int pq_p256_generate_raw(uint8_t pk[PQ_P256_PUBLICKEY_BYTES],
                         uint8_t sk[PQ_P256_SECRETKEY_BYTES])
{
    EVP_PKEY *pkey = NULL;
    BIGNUM *d = NULL;
    size_t pk_len = 0;
    int rc = PQ_ERR_KEY_GENERATION_FAILED;

    if (!pk || !sk) return PQ_ERR_NULL_POINTER;

    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!pkey) goto done;

    if (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &d) != 1) goto done;
    if (BN_bn2binpad(d, sk, PQ_P256_SECRETKEY_BYTES) != PQ_P256_SECRETKEY_BYTES) goto done;

    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                        pk, PQ_P256_PUBLICKEY_BYTES, &pk_len) != 1)
        goto done;
    if (pk_len != PQ_P256_PUBLICKEY_BYTES || pk[0] != 0x04) goto done;

    rc = PQ_SUCCESS;

done:
    if (rc != PQ_SUCCESS) OPENSSL_cleanse(sk, PQ_P256_SECRETKEY_BYTES);
    BN_clear_free(d);
    EVP_PKEY_free(pkey);
    return rc;
}

int pq_p256_ecdh_raw(const uint8_t sk[PQ_P256_SECRETKEY_BYTES],
                     const uint8_t peer_pk[PQ_P256_PUBLICKEY_BYTES],
                     uint8_t ss[PQ_P256_SHAREDSECRET_BYTES])
{
    EVP_PKEY *self = NULL, *peer = NULL;

    if (!sk || !peer_pk || !ss) return PQ_ERR_NULL_POINTER;

    int rc = pq_p256_pkey_from_public(peer_pk, &peer);
    if (rc == PQ_SUCCESS) rc = pq_p256_pkey_from_private(sk, &self);
    if (rc == PQ_SUCCESS) rc = evp_derive_exact(self, peer, ss, PQ_P256_SHAREDSECRET_BYTES);

    if (rc != PQ_SUCCESS) OPENSSL_cleanse(ss, PQ_P256_SHAREDSECRET_BYTES);
    EVP_PKEY_free(self);
    EVP_PKEY_free(peer);
    return rc;
}

/* ========================================================================
 * ECDH providers for NIST curves (P-256, P-384)
 *
 * pk / ct = uncompressed SEC1 point, sk = d (big-endian, n bytes) || pk.
 * ======================================================================== */

typedef struct {
    const char *curve;      /* OpenSSL group name */
    size_t      n;          /* field / scalar size in bytes */
} ec_curve_t;

#define EC_PK_SIZE(n) (1 + 2 * (n))

/* Import a public point (validated: encoding, on the curve, not infinity) or,
 * with @p d, a key pair whose public point is taken as given. */
static int ec_import(const ec_curve_t *c, const uint8_t *d, const uint8_t *pub,
                     EVP_PKEY **out)
{
    OSSL_PARAM_BLD *bld = OSSL_PARAM_BLD_new();
    OSSL_PARAM *params = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    BIGNUM *bn = NULL;
    int rc = PQ_ERR_CRYPTO_FAILED;

    *out = NULL;
    if (!bld) return PQ_ERR_MEMORY_ALLOCATION;
    if (pub[0] != 0x04) { rc = PQ_ERR_INVALID_FORMAT; goto done; }
    if (!OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, c->curve, 0) ||
        !OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, pub, EC_PK_SIZE(c->n)))
        goto done;
    if (d) {
        bn = BN_secure_new();
        if (!bn || !BN_bin2bn(d, (int)c->n, bn) || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, bn))
            goto done;
    }
    params = OSSL_PARAM_BLD_to_param(bld);
    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if (!params || !ctx || EVP_PKEY_fromdata_init(ctx) <= 0 ||
        EVP_PKEY_fromdata(ctx, out, d ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY, params) <= 0) {
        *out = NULL;
        rc = PQ_ERR_INVALID_FORMAT;
        goto done;
    }
    if (!d) {
        EVP_PKEY_CTX *chk = EVP_PKEY_CTX_new(*out, NULL);
        int ok = chk && EVP_PKEY_public_check_quick(chk) == 1;
        EVP_PKEY_CTX_free(chk);
        if (!ok) {
            EVP_PKEY_free(*out);
            *out = NULL;
            rc = PQ_ERR_INVALID_FORMAT;
            goto done;
        }
    }
    rc = PQ_SUCCESS;

done:
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_clear_free(bn);
    return rc;
}

static int ec_export_pub(const ec_curve_t *c, EVP_PKEY *k, uint8_t *pub)
{
    size_t len = 0;
    if (EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY,
                                        pub, EC_PK_SIZE(c->n), &len) != 1 ||
        len != EC_PK_SIZE(c->n) || pub[0] != 0x04)
        return PQ_ERR_CRYPTO_FAILED;
    return PQ_SUCCESS;
}

static int ec_keygen(const ec_curve_t *c, uint8_t *pk, uint8_t *sk)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", c->curve);
    BIGNUM *d = NULL;
    int rc = PQ_ERR_KEY_GENERATION_FAILED;

    if (!k) return rc;
    if (EVP_PKEY_get_bn_param(k, OSSL_PKEY_PARAM_PRIV_KEY, &d) != 1 ||
        BN_bn2binpad(d, sk, (int)c->n) != (int)c->n)
        goto done;
    if (ec_export_pub(c, k, pk) != PQ_SUCCESS) goto done;
    memcpy(sk + c->n, pk, EC_PK_SIZE(c->n));
    rc = PQ_SUCCESS;

done:
    if (rc != PQ_SUCCESS) OPENSSL_cleanse(sk, c->n + EC_PK_SIZE(c->n));
    BN_clear_free(d);
    EVP_PKEY_free(k);
    return rc;
}

static int ec_encapsulate(const ec_curve_t *c, const uint8_t *pk, uint8_t *ct, uint8_t *ss)
{
    EVP_PKEY *peer = NULL, *eph = NULL;

    /* Validate the recipient's public key before doing anything else */
    int rc = ec_import(c, NULL, pk, &peer);
    if (rc != PQ_SUCCESS) return rc;

    /* Ephemeral key pair, used directly; its public key is the ciphertext */
    eph = EVP_PKEY_Q_keygen(NULL, NULL, "EC", c->curve);
    if (!eph) rc = PQ_ERR_KEY_GENERATION_FAILED;
    else rc = ec_export_pub(c, eph, ct);
    if (rc == PQ_SUCCESS) rc = evp_derive_exact(eph, peer, ss, c->n);

    EVP_PKEY_free(eph);
    EVP_PKEY_free(peer);
    return rc;
}

static int ec_decapsulate(const ec_curve_t *c, const uint8_t *sk, const uint8_t *ct, uint8_t *ss)
{
    EVP_PKEY *self = NULL, *peer = NULL;

    int rc = ec_import(c, NULL, ct, &peer);   /* peer's ephemeral key, validated */
    if (rc == PQ_SUCCESS) rc = ec_import(c, sk, sk + c->n, &self);
    if (rc == PQ_SUCCESS) rc = evp_derive_exact(self, peer, ss, c->n);

    if (rc != PQ_SUCCESS) OPENSSL_cleanse(ss, c->n);
    EVP_PKEY_free(self);
    EVP_PKEY_free(peer);
    return rc;
}

static bool ec_is_available(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!ctx) return false;
    EVP_PKEY_CTX_free(ctx);
    return true;
}

static void ec_cleanup(void) { }

#define DEFINE_EC_PROVIDER(tag, NAME, OID, CURVE, N)                                  \
    static const ec_curve_t tag##_curve = { CURVE, N };                               \
    static const char *tag##_name(void) { return NAME; }                              \
    static const pq_algorithm_metadata_t tag##_meta = {                               \
        .name = NAME, .oid = OID, .tls_group = NAME,                                  \
        .family = PQ_ALG_FAMILY_CLASSICAL, .status = PQ_ALG_STATUS_STANDARD,          \
        .nist_level = 0,  /* classical: no post-quantum security */                   \
        .pk_size = EC_PK_SIZE(N), .sk_size = (N) + EC_PK_SIZE(N),                     \
        .ct_size = EC_PK_SIZE(N), .ss_size = N,                                       \
    };                                                                                \
    static const pq_algorithm_metadata_t *tag##_metadata(void) { return &tag##_meta; }\
    static int tag##_keygen(uint8_t *pk, uint8_t *sk)                                 \
    { return ec_keygen(&tag##_curve, pk, sk); }                                       \
    static int tag##_encapsulate(const uint8_t *pk, uint8_t *ct, uint8_t *ss)         \
    { return ec_encapsulate(&tag##_curve, pk, ct, ss); }                              \
    static int tag##_decapsulate(const uint8_t *sk, const uint8_t *ct, uint8_t *ss)   \
    { return ec_decapsulate(&tag##_curve, sk, ct, ss); }                              \
    static const pq_kem_provider_t tag##_provider = {                                 \
        .name = tag##_name, .metadata = tag##_metadata,                               \
        .keygen = tag##_keygen, .encapsulate = tag##_encapsulate,                     \
        .decapsulate = tag##_decapsulate, .is_available = ec_is_available,            \
        .cleanup = ec_cleanup,                                                        \
    }

DEFINE_EC_PROVIDER(p256, "P-256", "1.2.840.10045.3.1.7", "P-256", 32);
DEFINE_EC_PROVIDER(p384, "P-384", "1.3.132.0.34", "P-384", 48);

const pq_kem_provider_t *pq_kem_provider_p256(void)
{
    return &p256_provider;
}

const pq_kem_provider_t *pq_kem_provider_p384(void)
{
    return &p384_provider;
}
