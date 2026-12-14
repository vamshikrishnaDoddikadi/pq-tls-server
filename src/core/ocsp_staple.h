/**
 * @file ocsp_staple.h
 * @brief OCSP stapling from a pre-fetched response file
 *
 * The operator (or a cron job) fetches a DER-encoded OCSP response for the
 * server certificate, e.g.
 *
 *   openssl ocsp -issuer issuer.pem -cert server.pem -no_nonce -url "$(openssl \
 *       x509 -in server.pem -noout -ocsp_uri)" -respout server.ocsp
 *
 * and replaces the file (the connection manager reloads within ~10 s, or on
 * SIGHUP). The response is validated when the SSL_CTX is built: it must be
 * a successful basic OCSP response (otherwise loading fails), and the
 * certificate chain must contain the issuer. A response that is for another
 * certificate (e.g. the previous one after a renewal), is not signed by the
 * issuer or a responder it delegated to, is outside its validity window or
 * reports the certificate as revoked is not stapled (and reported as a
 * warning) rather than failing startup or a reload. A stapled response is
 * withdrawn automatically once its nextUpdate passes.
 *
 * @author Vamshi Krishna Doddikadi
 */

#ifndef PQ_OCSP_STAPLE_H
#define PQ_OCSP_STAPLE_H

#include <stddef.h>
#include <time.h>
#include <openssl/ssl.h>

/** Largest OCSP response file accepted. */
#define PQ_OCSP_MAX_RESPONSE (64 * 1024)

typedef enum {
    PQ_OCSP_STAPLING   = 0,   /**< response installed and stapled          */
    PQ_OCSP_NOT_STAPLED = 1,  /**< not usable for this certificate now
                                   (other cert, stale, revoked): see msg */
    PQ_OCSP_ERROR      = -1   /**< unusable file or configuration: see msg */
} pq_ocsp_result_t;

/**
 * Load the OCSP response at @p path for the certificate already configured
 * on @p ctx and, if it is usable, staple it on every handshake.
 * Call after the certificate chain has been loaded into @p ctx.
 *
 * @param msg receives a human-readable explanation (warning or error)
 * @return a pq_ocsp_result_t
 */
int pq_ocsp_stapling_configure(SSL_CTX *ctx, const char *path, char *msg, size_t msg_len);

/**
 * nextUpdate of the response stapled by @p ctx as a Unix time; 0 when
 * nothing is stapled; (time_t)-1 when the response has no nextUpdate.
 */
time_t pq_ocsp_staple_next_update(SSL_CTX *ctx);

/** 1 if the certificate on @p ctx carries the TLS Feature "status_request"
 *  extension (OCSP Must-Staple). */
int pq_ocsp_cert_must_staple(SSL_CTX *ctx);

#endif /* PQ_OCSP_STAPLE_H */
