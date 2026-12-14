/**
 * @file sig_providers.c
 * @brief Signature Provider Implementations using liboqs + OpenSSL
 * @author Vamshi Krishna Doddikadi
 * @date 2026
 *
 * Adapts pq_sig.h to the pq_sig_provider_t interface (crypto_provider.h).
 *
 * sign() contract: per crypto_provider.h the signature buffer is metadata()
 * ->ct_size bytes and *sig_len is OUTPUT only.  pq_sig_sign() needs the
 * buffer capacity in *sig_len, so the wrappers below always set it to
 * ct_size first (never trusting the caller's input value, which may be 0 or
 * uninitialised).
 *
 * Ed25519 is implemented here directly on EVP (not through pq_sig.c): its
 * secret key is seed || public key (64 bytes).  sign() imports the seed,
 * lets OpenSSL derive the public key and refuses a stored public half that
 * does not match it (signing under a wrong public key leaks the private
 * scalar), so a registry Ed25519 signature costs one key derivation more
 * than a TLS server holding its EVP_PKEY.
 *
 * is_available() runs pq_sig_self_test() once per algorithm (pthread_once,
 * so it is thread-safe and cheap after the first call): it checks that the
 * backend exists, that liboqs's sizes match the constants used for the
 * metadata below, and that a sign/verify round trip works.  All key
 * material used by the self test is wiped.
 */

#include "sig_providers.h"
#include "pq_sig.h"
#include "pq_errors.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdbool.h>
#include <string.h>

/* ========================================================================
 * Shared helpers
 * ======================================================================== */

static int provider_sign(int alg, const pq_algorithm_metadata_t *meta,
                         const uint8_t *sk, const uint8_t *msg, size_t msg_len,
                         uint8_t *sig, size_t *sig_len)
{
    if (!sig_len) return PQ_ERR_NULL_POINTER;
    *sig_len = meta->ct_size;   /* buffer capacity per the provider contract */
    return pq_sig_sign(alg, sig, sig_len, msg, msg_len, sk);
}

#define DEFINE_SIG_PROVIDER(tag, ALG, NAME, OID, FAMILY, LEVEL, PK, SK, SIG)        \
    static const char *tag##_name(void) { return NAME; }                              \
                                                                                      \
    static const pq_algorithm_metadata_t tag##_meta = {                               \
        .name       = NAME,                                                           \
        .oid        = OID,                                                            \
        .tls_group  = NULL,                                                           \
        .family     = FAMILY,                                                         \
        .status     = PQ_ALG_STATUS_STANDARD,                                         \
        .nist_level = LEVEL,                                                          \
        .pk_size    = PK,                                                             \
        .sk_size    = SK,                                                             \
        .ct_size    = SIG,                                                            \
        .ss_size    = 0,                                                              \
    };                                                                                \
                                                                                      \
    static const pq_algorithm_metadata_t *tag##_metadata(void) { return &tag##_meta; }\
                                                                                      \
    static int tag##_keygen(uint8_t *pk, uint8_t *sk)                                 \
    {                                                                                 \
        return pq_sig_keypair(ALG, pk, sk);                                           \
    }                                                                                 \
                                                                                      \
    static int tag##_sign(const uint8_t *sk, const uint8_t *msg, size_t msg_len,      \
                          uint8_t *sig, size_t *sig_len)                              \
    {                                                                                 \
        return provider_sign(ALG, &tag##_meta, sk, msg, msg_len, sig, sig_len);       \
    }                                                                                 \
                                                                                      \
    static int tag##_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len,    \
                            const uint8_t *sig, size_t sig_len)                       \
    {                                                                                 \
        return pq_sig_verify(ALG, msg, msg_len, sig, sig_len, pk);                    \
    }                                                                                 \
                                                                                      \
    static pthread_once_t tag##_once = PTHREAD_ONCE_INIT;                             \
    static bool tag##_available = false;                                              \
    static void tag##_probe(void)                                                     \
    {                                                                                 \
        tag##_available = (pq_sig_self_test(ALG) == PQ_SUCCESS);                      \
    }                                                                                 \
    static bool tag##_is_available(void)                                              \
    {                                                                                 \
        pthread_once(&tag##_once, tag##_probe);                                       \
        return tag##_available;                                                       \
    }                                                                                 \
                                                                                      \
    static void tag##_cleanup(void) { }                                               \
                                                                                      \
    static const pq_sig_provider_t tag##_provider = {                                 \
        .name          = tag##_name,                                                  \
        .metadata      = tag##_metadata,                                              \
        .keygen        = tag##_keygen,                                                \
        .sign          = tag##_sign,                                                  \
        .verify        = tag##_verify,                                                \
        .is_available  = tag##_is_available,                                          \
        .cleanup       = tag##_cleanup,                                               \
    }

/* ========================================================================
 * ML-DSA-44 (NIST Level 2)
 * ======================================================================== */

DEFINE_SIG_PROVIDER(mldsa44, PQ_SIG_MLDSA44, "ML-DSA-44", "2.16.840.1.101.3.4.3.17",
                    PQ_ALG_FAMILY_LATTICE, 2,
                    PQ_SIG_MLDSA44_PUBLICKEY_BYTES, PQ_SIG_MLDSA44_SECRETKEY_BYTES,
                    PQ_SIG_MLDSA44_SIGNATURE_BYTES);

const pq_sig_provider_t *pq_sig_provider_mldsa44(void) { return &mldsa44_provider; }

/* ========================================================================
 * ML-DSA-65 (NIST Level 3)
 * ======================================================================== */

DEFINE_SIG_PROVIDER(mldsa65, PQ_SIG_MLDSA65, "ML-DSA-65", "2.16.840.1.101.3.4.3.18",
                    PQ_ALG_FAMILY_LATTICE, 3,
                    PQ_SIG_MLDSA65_PUBLICKEY_BYTES, PQ_SIG_MLDSA65_SECRETKEY_BYTES,
                    PQ_SIG_MLDSA65_SIGNATURE_BYTES);

const pq_sig_provider_t *pq_sig_provider_mldsa65(void) { return &mldsa65_provider; }

/* ========================================================================
 * ML-DSA-87 (NIST Level 5)
 * ======================================================================== */

DEFINE_SIG_PROVIDER(mldsa87, PQ_SIG_MLDSA87, "ML-DSA-87", "2.16.840.1.101.3.4.3.19",
                    PQ_ALG_FAMILY_LATTICE, 5,
                    PQ_SIG_MLDSA87_PUBLICKEY_BYTES, PQ_SIG_MLDSA87_SECRETKEY_BYTES,
                    PQ_SIG_MLDSA87_SIGNATURE_BYTES);

const pq_sig_provider_t *pq_sig_provider_mldsa87(void) { return &mldsa87_provider; }

/* ========================================================================
 * Ed25519 (Classical) - sk = seed (32) || public key (32)
 * ======================================================================== */

#define ED25519_PK 32
#define ED25519_SK 64
#define ED25519_SIG 64

static const char *ed25519_name(void) { return "Ed25519"; }

static const pq_algorithm_metadata_t ed25519_meta = {
    .name       = "Ed25519",
    .oid        = "1.3.101.112",
    .tls_group  = NULL,
    .family     = PQ_ALG_FAMILY_CLASSICAL,
    .status     = PQ_ALG_STATUS_STANDARD,
    .nist_level = 0,    /* classical: no post-quantum security */
    .pk_size    = ED25519_PK,
    .sk_size    = ED25519_SK,
    .ct_size    = ED25519_SIG,
    .ss_size    = 0,
};

static const pq_algorithm_metadata_t *ed25519_metadata(void) { return &ed25519_meta; }

static int ed25519_keygen(uint8_t *pk, uint8_t *sk)
{
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    size_t pl = ED25519_PK, sl = 32;
    int rc = PQ_ERR_KEY_GENERATION_FAILED;
    if (k && EVP_PKEY_get_raw_public_key(k, pk, &pl) > 0 && pl == ED25519_PK &&
        EVP_PKEY_get_raw_private_key(k, sk, &sl) > 0 && sl == 32) {
        memcpy(sk + 32, pk, ED25519_PK);
        rc = PQ_SUCCESS;
    } else {
        OPENSSL_cleanse(sk, ED25519_SK);
    }
    EVP_PKEY_free(k);
    return rc;
}

static int ed25519_sign(const uint8_t *sk, const uint8_t *msg, size_t msg_len,
                        uint8_t *sig, size_t *sig_len)
{
    if (!sk || !sig || !sig_len || (!msg && msg_len)) return PQ_ERR_NULL_POINTER;
    /* Import only the seed (OpenSSL derives the public key A) and refuse a
     * stored public half that differs: A is hashed into the challenge while
     * R depends only on seed and message, so signing one message under two
     * values of A would reveal the private scalar. */
    EVP_PKEY *k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, sk, 32);
    EVP_MD_CTX *md = NULL;
    uint8_t pk[ED25519_PK];
    size_t pl = sizeof(pk), len = ED25519_SIG;
    int rc = PQ_ERR_SIGNATURE_FAILED;

    if (!k || EVP_PKEY_get_raw_public_key(k, pk, &pl) != 1 || pl != ED25519_PK ||
        CRYPTO_memcmp(pk, sk + 32, ED25519_PK) != 0)
        goto done;
    md = EVP_MD_CTX_new();
    if (md && EVP_DigestSignInit(md, NULL, NULL, NULL, k) == 1 &&
        EVP_DigestSign(md, sig, &len, msg, msg_len) == 1 && len == ED25519_SIG) {
        *sig_len = len;
        rc = PQ_SUCCESS;
    }

done:
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(k);
    return rc;
}

static int ed25519_verify(const uint8_t *pk, const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len)
{
    return pq_sig_verify(PQ_SIG_ED25519, msg, msg_len, sig, sig_len, pk);
}

static pthread_once_t ed25519_once = PTHREAD_ONCE_INIT;
static bool ed25519_available = false;
static void ed25519_probe(void)
{
    uint8_t pk[ED25519_PK], sk[ED25519_SK], sig[ED25519_SIG];
    size_t sl = 0;
    static const uint8_t msg[] = "self test";
    ed25519_available = ed25519_keygen(pk, sk) == PQ_SUCCESS &&
                        ed25519_sign(sk, msg, sizeof(msg), sig, &sl) == PQ_SUCCESS &&
                        ed25519_verify(pk, msg, sizeof(msg), sig, sl) == PQ_SUCCESS;
    OPENSSL_cleanse(sk, sizeof(sk));
}
static bool ed25519_is_available(void)
{
    pthread_once(&ed25519_once, ed25519_probe);
    return ed25519_available;
}

static void ed25519_cleanup(void) { }

static const pq_sig_provider_t ed25519_provider = {
    .name          = ed25519_name,
    .metadata      = ed25519_metadata,
    .keygen        = ed25519_keygen,
    .sign          = ed25519_sign,
    .verify        = ed25519_verify,
    .is_available  = ed25519_is_available,
    .cleanup       = ed25519_cleanup,
};

const pq_sig_provider_t *pq_sig_provider_ed25519(void) { return &ed25519_provider; }
