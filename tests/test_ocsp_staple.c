/*
 * test_ocsp_staple.c - Tests for loading a pre-fetched OCSP response
 *
 * Builds a CA, two leaf certificates and OCSP responses in memory, so the
 * validity window can be set precisely (an already expired response,
 * one without nextUpdate) and responses for the wrong certificate or from
 * the wrong signer can be produced.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/ocsp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include "../src/core/ocsp_staple.h"

#define TEST(name) static void name(void)
#define ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)
#define PASS(name) printf("PASS: %s\n", name)

static EVP_PKEY *new_key(void) {
    EVP_PKEY *k = EVP_EC_gen("P-256");
    ASSERT(k);
    return k;
}

static X509 *new_cert(EVP_PKEY *key, const char *cn, X509 *issuer, EVP_PKEY *issuer_key,
                      long serial, int is_ca) {
    X509 *x = X509_new();
    ASSERT(x);
    ASSERT(X509_set_version(x, 2) == 1);
    ASN1_INTEGER_set(X509_get_serialNumber(x), serial);
    X509_gmtime_adj(X509_getm_notBefore(x), -3600);
    X509_gmtime_adj(X509_getm_notAfter(x), 86400);
    ASSERT(X509_set_pubkey(x, key) == 1);
    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    ASSERT(X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer) : name) == 1);
    X509V3_CTX v3;
    X509V3_set_ctx_nodb(&v3);
    X509V3_set_ctx(&v3, issuer ? issuer : x, x, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &v3, NID_basic_constraints,
                                              is_ca ? "critical,CA:TRUE" : "CA:FALSE");
    ASSERT(ext && X509_add_ext(x, ext, -1) == 1);
    X509_EXTENSION_free(ext);
    if (is_ca) {
        ext = X509V3_EXT_conf_nid(NULL, &v3, NID_key_usage, "critical,keyCertSign,cRLSign");
        ASSERT(ext && X509_add_ext(x, ext, -1) == 1);
        X509_EXTENSION_free(ext);
    }
    ASSERT(X509_sign(x, issuer_key ? issuer_key : key, EVP_sha256()) > 0);
    return x;
}

/* Write a DER OCSP response for @p cert (status good) signed by @p signer.
 * next_offset: seconds from now for nextUpdate, or 0 for none. */
static void write_response(const char *path, X509 *cert, X509 *issuer, X509 *signer,
                           EVP_PKEY *signer_key, long this_offset, long next_offset) {
    OCSP_BASICRESP *bs = OCSP_BASICRESP_new();
    OCSP_CERTID *id = OCSP_cert_to_id(EVP_sha1(), cert, issuer);
    ASN1_TIME *thisupd = X509_gmtime_adj(NULL, this_offset);
    ASN1_TIME *nextupd = next_offset ? X509_gmtime_adj(NULL, next_offset) : NULL;
    ASSERT(bs && id && thisupd);
    ASSERT(OCSP_basic_add1_status(bs, id, V_OCSP_CERTSTATUS_GOOD, 0, NULL,
                                  thisupd, nextupd) != NULL);
    ASSERT(OCSP_basic_sign(bs, signer, signer_key, EVP_sha256(), NULL, 0) == 1);
    OCSP_RESPONSE *resp = OCSP_response_create(OCSP_RESPONSE_STATUS_SUCCESSFUL, bs);
    ASSERT(resp);
    unsigned char *der = NULL;
    int len = i2d_OCSP_RESPONSE(resp, &der);
    ASSERT(len > 0);
    FILE *fp = fopen(path, "wb");
    ASSERT(fp && fwrite(der, 1, (size_t)len, fp) == (size_t)len);
    fclose(fp);
    OPENSSL_free(der);
    OCSP_RESPONSE_free(resp);
    ASN1_TIME_free(thisupd);
    ASN1_TIME_free(nextupd);
    OCSP_CERTID_free(id);
    OCSP_BASICRESP_free(bs);
}

static SSL_CTX *server_ctx(X509 *leaf, EVP_PKEY *key, X509 *ca) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    ASSERT(ctx);
    ASSERT(SSL_CTX_use_certificate(ctx, leaf) == 1);
    ASSERT(SSL_CTX_use_PrivateKey(ctx, key) == 1);
    ASSERT(SSL_CTX_add1_chain_cert(ctx, ca) == 1);
    return ctx;
}

/* Load @p path into a fresh context; returns the result, *next its nextUpdate. */
static int load(X509 *leaf, EVP_PKEY *key, X509 *ca, const char *path, time_t *next) {
    char msg[512];
    SSL_CTX *ctx = server_ctx(leaf, key, ca);
    int r = pq_ocsp_stapling_configure(ctx, path, msg, sizeof(msg));
    *next = pq_ocsp_staple_next_update(ctx);
    printf("      %s -> %d: %s\n", strrchr(path, '/') + 1, r, msg);
    SSL_CTX_free(ctx);
    return r;
}

TEST(test_ocsp_responses) {
    char dir[] = "/tmp/pqocspXXXXXX";
    ASSERT(mkdtemp(dir));
    char path[128];

    EVP_PKEY *ca_key = new_key(), *other_ca_key = new_key();
    EVP_PKEY *leaf_key = new_key(), *renewed_key = new_key();
    X509 *ca = new_cert(ca_key, "test CA", NULL, NULL, 1, 1);
    X509 *other_ca = new_cert(other_ca_key, "other CA", NULL, NULL, 2, 1);
    X509 *leaf = new_cert(leaf_key, "localhost", ca, ca_key, 10, 0);
    X509 *renewed = new_cert(renewed_key, "localhost", ca, ca_key, 11, 0);
    time_t now = time(NULL), next;

    /* A current response is stapled until its nextUpdate. */
    snprintf(path, sizeof(path), "%s/good.ocsp", dir);
    write_response(path, leaf, ca, ca, ca_key, -60, 3600);
    ASSERT(load(leaf, leaf_key, ca, path, &next) == PQ_OCSP_STAPLING);
    ASSERT(next > now + 3500 && next < now + 3700);

    /* After a renewal the old response is for another certificate: warn
     * and do not staple, but keep the new certificate usable. */
    ASSERT(load(renewed, renewed_key, ca, path, &next) == PQ_OCSP_NOT_STAPLED);
    ASSERT(next == 0);

    /* Signed by a CA other than the issuer: not stapled, not fatal. */
    snprintf(path, sizeof(path), "%s/foreign.ocsp", dir);
    write_response(path, leaf, ca, other_ca, other_ca_key, -60, 3600);
    ASSERT(load(leaf, leaf_key, ca, path, &next) == PQ_OCSP_NOT_STAPLED);
    ASSERT(next == 0);

    /* Expired a minute ago: within OCSP_check_validity's clock-skew
     * allowance, but it would never be stapled, so it is not loaded. */
    snprintf(path, sizeof(path), "%s/expired.ocsp", dir);
    write_response(path, leaf, ca, ca, ca_key, -7200, -60);
    ASSERT(load(leaf, leaf_key, ca, path, &next) == PQ_OCSP_NOT_STAPLED);
    ASSERT(next == 0);

    /* No nextUpdate: stapled, reported as (time_t)-1. */
    snprintf(path, sizeof(path), "%s/nonext.ocsp", dir);
    write_response(path, leaf, ca, ca, ca_key, -60, 0);
    ASSERT(load(leaf, leaf_key, ca, path, &next) == PQ_OCSP_STAPLING);
    ASSERT(next == (time_t)-1);

    /* Not an OCSP response at all: an error. */
    snprintf(path, sizeof(path), "%s/garbage.ocsp", dir);
    FILE *fp = fopen(path, "w");
    ASSERT(fp);
    fputs("not ocsp", fp);
    fclose(fp);
    ASSERT(load(leaf, leaf_key, ca, path, &next) == PQ_OCSP_ERROR);

    const char *names[] = { "good", "foreign", "expired", "nonext", "garbage" };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        snprintf(path, sizeof(path), "%s/%s.ocsp", dir, names[i]);
        unlink(path);
    }
    rmdir(dir);
    X509_free(ca); X509_free(other_ca); X509_free(leaf); X509_free(renewed);
    EVP_PKEY_free(ca_key); EVP_PKEY_free(other_ca_key);
    EVP_PKEY_free(leaf_key); EVP_PKEY_free(renewed_key);
    PASS("test_ocsp_responses");
}

int run_ocsp_staple_tests(void) {
    test_ocsp_responses();
    return 0;
}
