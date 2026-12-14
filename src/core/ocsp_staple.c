/**
 * @file ocsp_staple.c
 * @brief OCSP stapling from a pre-fetched response file (see ocsp_staple.h)
 * @author Vamshi Krishna Doddikadi
 */

#include "ocsp_staple.h"

#include <openssl/err.h>
#include <openssl/ocsp.h>
#include <openssl/x509v3.h>

#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>

/* Allowed clock skew when checking thisUpdate/nextUpdate (seconds). */
#define OCSP_SKEW_SEC 300

typedef struct {
    unsigned char *der;
    size_t         len;
    time_t         next_update;   /* (time_t)-1: response has none */
} staple_t;

static int            g_ex_idx = -1;
static pthread_once_t g_ex_once = PTHREAD_ONCE_INIT;

static void staple_free(void *parent, void *ptr, CRYPTO_EX_DATA *ad, int idx,
                        long argl, void *argp) {
    (void)parent; (void)ad; (void)idx; (void)argl; (void)argp;
    staple_t *s = ptr;
    if (!s) return;
    OPENSSL_free(s->der);
    OPENSSL_free(s);
}

static void init_ex_index(void) {
    g_ex_idx = SSL_CTX_get_ex_new_index(0, NULL, NULL, NULL, staple_free);
}

static staple_t *get_staple(const SSL_CTX *ctx) {
    pthread_once(&g_ex_once, init_ex_index);
    return g_ex_idx < 0 ? NULL : SSL_CTX_get_ex_data(ctx, g_ex_idx);
}

/* Called during each handshake whose ClientHello asked for OCSP status. */
static int status_cb(SSL *ssl, void *arg) {
    (void)arg;
    const staple_t *s = get_staple(SSL_get_SSL_CTX(ssl));
    if (!s) return SSL_TLSEXT_ERR_NOACK;
    if (s->next_update != (time_t)-1 && time(NULL) >= s->next_update)
        return SSL_TLSEXT_ERR_NOACK;             /* stale: better none than expired */
    unsigned char *copy = OPENSSL_memdup(s->der, s->len);  /* OpenSSL takes ownership */
    if (!copy) return SSL_TLSEXT_ERR_NOACK;
    if (SSL_set_tlsext_status_ocsp_resp(ssl, copy, (long)s->len) != 1) {
        OPENSSL_free(copy);
        return SSL_TLSEXT_ERR_NOACK;
    }
    return SSL_TLSEXT_ERR_OK;
}

static time_t asn1_to_time_t(const ASN1_GENERALIZEDTIME *t) {
    int days = 0, secs = 0;
    if (!t || !ASN1_TIME_diff(&days, &secs, NULL, t)) return (time_t)-1;
    return time(NULL) + (time_t)days * 86400 + (time_t)secs;
}

static int read_file(const char *path, unsigned char **out, size_t *out_len,
                     char *msg, size_t msg_len) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        snprintf(msg, msg_len, "cannot open '%s': %s", path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fileno(fp), &st) != 0 || !S_ISREG(st.st_mode) ||
        st.st_size <= 0 || st.st_size > PQ_OCSP_MAX_RESPONSE) {
        snprintf(msg, msg_len, "'%s' is not a regular file of 1..%d bytes", path,
                 PQ_OCSP_MAX_RESPONSE);
        fclose(fp);
        return -1;
    }
    size_t len = (size_t)st.st_size;
    unsigned char *buf = OPENSSL_malloc(len);
    if (!buf || fread(buf, 1, len, fp) != len) {
        snprintf(msg, msg_len, "cannot read '%s'", path);
        OPENSSL_free(buf);
        fclose(fp);
        return -1;
    }
    fclose(fp);
    *out = buf;
    *out_len = len;
    return 0;
}

/* Find the SingleResponse for @p leaf. Responders may identify the
 * certificate with any hash algorithm, so the CertID is rebuilt with the
 * algorithm each entry uses. */
static OCSP_SINGLERESP *find_single(OCSP_BASICRESP *bs, X509 *leaf, X509 *issuer) {
    int n = OCSP_resp_count(bs);
    for (int i = 0; i < n; i++) {
        OCSP_SINGLERESP *single = OCSP_resp_get0(bs, i);
        const OCSP_CERTID *cid = OCSP_SINGLERESP_get0_id(single);
        ASN1_OBJECT *md_oid = NULL;
        if (!cid || !OCSP_id_get0_info(NULL, &md_oid, NULL, NULL, (OCSP_CERTID *)cid))
            continue;
        const EVP_MD *md = EVP_get_digestbyobj(md_oid);
        if (!md) continue;
        OCSP_CERTID *mine = OCSP_cert_to_id(md, leaf, issuer);
        int same = mine && OCSP_id_cmp(mine, cid) == 0;
        OCSP_CERTID_free(mine);
        if (same) return single;
    }
    return NULL;
}

int pq_ocsp_stapling_configure(SSL_CTX *ctx, const char *path, char *msg, size_t msg_len) {
    int result = PQ_OCSP_ERROR;
    unsigned char *der = NULL;
    size_t der_len = 0;
    OCSP_RESPONSE *resp = NULL;
    OCSP_BASICRESP *bs = NULL;
    X509_STORE *store = NULL;

    msg[0] = '\0';
    pthread_once(&g_ex_once, init_ex_index);
    if (g_ex_idx < 0) {
        snprintf(msg, msg_len, "cannot allocate SSL_CTX ex_data index");
        return PQ_OCSP_ERROR;
    }

    X509 *leaf = SSL_CTX_get0_certificate(ctx);
    STACK_OF(X509) *chain = NULL;
    if (!leaf || SSL_CTX_get0_chain_certs(ctx, &chain) != 1) {
        snprintf(msg, msg_len, "no server certificate loaded");
        return PQ_OCSP_ERROR;
    }
    X509 *issuer = NULL;
    for (int i = 0; chain && i < sk_X509_num(chain); i++) {
        X509 *c = sk_X509_value(chain, i);
        if (X509_check_issued(c, leaf) == X509_V_OK) { issuer = c; break; }
    }
    if (!issuer) {
        snprintf(msg, msg_len, "the certificate file must also contain the issuing CA "
                 "certificate, which is needed to check the OCSP response");
        return PQ_OCSP_ERROR;
    }

    if (read_file(path, &der, &der_len, msg, msg_len) != 0) goto out;

    const unsigned char *p = der;
    resp = d2i_OCSP_RESPONSE(NULL, &p, (long)der_len);
    if (!resp || p != der + der_len) {
        snprintf(msg, msg_len, "'%s' is not a DER-encoded OCSP response", path);
        goto out;
    }
    int rstatus = OCSP_response_status(resp);
    if (rstatus != OCSP_RESPONSE_STATUS_SUCCESSFUL) {
        snprintf(msg, msg_len, "'%s': responder returned '%s'", path,
                 OCSP_response_status_str(rstatus));
        goto out;
    }
    bs = OCSP_response_get1_basic(resp);
    if (!bs) {
        snprintf(msg, msg_len, "'%s' is not a basic OCSP response", path);
        goto out;
    }

    /* Signed by the issuer, or by a responder certificate it delegated to.
     * The issuer may be an intermediate, hence PARTIAL_CHAIN. */
    store = X509_STORE_new();
    if (!store || X509_STORE_add_cert(store, issuer) != 1 ||
        X509_STORE_set_flags(store, X509_V_FLAG_PARTIAL_CHAIN) != 1) {
        snprintf(msg, msg_len, "out of memory");
        goto out;
    }
    /* A response for another certificate (typically the previous one, right
     * after a renewal, until the next OCSP fetch) is not stapled, but it
     * must not keep the new certificate from being used. */
    if (OCSP_basic_verify(bs, chain, store, 0) <= 0) {
        char err[160] = "";
        ERR_error_string_n(ERR_peek_last_error(), err, sizeof(err));
        snprintf(msg, msg_len, "'%s': signature does not verify against the certificate's "
                 "issuer (%s); fetch a response for the current certificate", path, err);
        result = PQ_OCSP_NOT_STAPLED;
        goto out;
    }

    OCSP_SINGLERESP *single = find_single(bs, leaf, issuer);
    if (!single) {
        snprintf(msg, msg_len, "'%s' is not a response for this server certificate "
                 "(fetch one for the current certificate)", path);
        result = PQ_OCSP_NOT_STAPLED;
        goto out;
    }
    int reason = 0;
    ASN1_GENERALIZEDTIME *revtime = NULL, *thisupd = NULL, *nextupd = NULL;
    int cstatus = OCSP_single_get0_status(single, &reason, &revtime, &thisupd, &nextupd);

    /* OCSP_check_validity tolerates OCSP_SKEW_SEC of clock skew, but
     * status_cb never staples a response past its nextUpdate: treat one
     * that has already expired as expired here too. */
    time_t next_update = nextupd ? asn1_to_time_t(nextupd) : (time_t)-1;
    if (!OCSP_check_validity(thisupd, nextupd, OCSP_SKEW_SEC, -1) ||
        (nextupd && next_update <= time(NULL))) {
        snprintf(msg, msg_len, "'%s' is outside its validity period (fetch a fresh "
                 "response; a replaced file is picked up automatically)", path);
        result = PQ_OCSP_NOT_STAPLED;
        goto out;
    }
    if (cstatus != V_OCSP_CERTSTATUS_GOOD) {
        snprintf(msg, msg_len, "'%s' reports the certificate as %s",
                 path, cstatus == V_OCSP_CERTSTATUS_REVOKED ? "REVOKED" : "unknown");
        result = PQ_OCSP_NOT_STAPLED;
        goto out;
    }

    staple_t *s = OPENSSL_zalloc(sizeof(*s));
    if (!s) {
        snprintf(msg, msg_len, "out of memory");
        goto out;
    }
    s->der = der;
    s->len = der_len;
    s->next_update = next_update;
    if (SSL_CTX_set_ex_data(ctx, g_ex_idx, s) != 1) {
        OPENSSL_free(s);
        snprintf(msg, msg_len, "out of memory");
        goto out;
    }
    der = NULL;                                   /* owned by the SSL_CTX now */
    SSL_CTX_set_tlsext_status_cb(ctx, status_cb);

    if (s->next_update == (time_t)-1) {
        snprintf(msg, msg_len, "stapling '%s' (status good, no nextUpdate)", path);
    } else {
        long left = (long)(s->next_update - time(NULL));
        snprintf(msg, msg_len, "stapling '%s' (status good, next update in %ldh%02ldm)",
                 path, left / 3600, (left % 3600) / 60);
    }
    result = PQ_OCSP_STAPLING;

out:
    X509_STORE_free(store);
    OCSP_BASICRESP_free(bs);
    OCSP_RESPONSE_free(resp);
    OPENSSL_free(der);
    ERR_clear_error();
    return result;
}

time_t pq_ocsp_staple_next_update(SSL_CTX *ctx) {
    const staple_t *s = ctx ? get_staple(ctx) : NULL;
    return s ? s->next_update : 0;
}

int pq_ocsp_cert_must_staple(SSL_CTX *ctx) {
    X509 *leaf = ctx ? SSL_CTX_get0_certificate(ctx) : NULL;
    if (!leaf) return 0;
    /* TLS Feature (RFC 7633): SEQUENCE OF INTEGER; 5 = status_request */
    STACK_OF(ASN1_INTEGER) *features = X509_get_ext_d2i(leaf, NID_tlsfeature, NULL, NULL);
    int must = 0;
    for (int i = 0; features && i < sk_ASN1_INTEGER_num(features); i++) {
        if (ASN1_INTEGER_get(sk_ASN1_INTEGER_value(features, i)) == 5) must = 1;
    }
    sk_ASN1_INTEGER_pop_free(features, ASN1_INTEGER_free);
    return must;
}
