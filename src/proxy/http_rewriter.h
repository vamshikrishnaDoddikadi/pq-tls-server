/**
 * @file http_rewriter.h
 * @brief Streaming HTTP/1.x request rewriter for the client -> backend path
 *
 * The TLS terminator is the trust boundary for everything the backend learns
 * about the client, so every request on a connection (not just the first) is
 * rewritten:
 *
 *   - Client-supplied X-Forwarded-For / X-Forwarded-Proto / X-Forwarded-Host /
 *     X-Forwarded-Port / X-Real-IP / Forwarded and all X-PQ-* headers are
 *     removed (also when spelled with other separators, such as
 *     X_Forwarded_For or X.Forwarded.For), and authoritative values are
 *     appended. If the peer is a
 *     configured trusted proxy, its X-Forwarded-* and Forwarded headers are
 *     kept instead: the peer address is appended to X-Forwarded-For and
 *     X-Real-IP is resolved from the chain (see
 *     pq_http_rewriter_new_forwarding).
 *   - Message framing is tracked exactly (Content-Length and chunked), so
 *     bytes inside a request body are never mistaken for a new header block.
 *   - Ambiguous framing that enables request smuggling is rejected with 400:
 *     Content-Length together with Transfer-Encoding, conflicting
 *     Content-Length values, a transfer coding that does not end in chunked
 *     or carries parameters, '_' spellings of Content-Length /
 *     Transfer-Encoding, whitespace before the colon, obs-fold, bare CR/LF,
 *     invalid chunk sizes.
 *   - Oversized request heads are rejected with 431, CONNECT with 405.
 *   - Anything that is not an HTTP/1.x request (a first byte that is not a
 *     method character, the h2c prior-knowledge preface "PRI * HTTP/2.0")
 *     is rejected with 400; "h2c" is removed from Upgrade (HTTP2-Settings is
 *     dropped). Non-HTTP protocols belong in mode = tcp.
 *
 * The backend's responses are followed too (status line, Content-Length /
 * chunked / close-delimited bodies, 1xx, HEAD, 204, 304), so the relay knows
 * whether a request is still unanswered (graceful drain, 502/504) and the
 * answer to an Upgrade request is told apart from the answers to requests
 * pipelined before it. Only a successful Upgrade (101) switches the
 * connection to a byte-for-byte relay.
 *
 * @author Vamshi Krishna Doddikadi
 */

#ifndef PQ_HTTP_REWRITER_H
#define PQ_HTTP_REWRITER_H

#include <stddef.h>

#include "../security/cidr.h"

/** Maximum size of a request head (request line + header fields). */
#define PQ_RW_MAX_HEAD      (32 * 1024)
/** Maximum size of the pre-rendered header block appended to each request. */
#define PQ_RW_MAX_INJECT    1024
/** Maximum number of trusted proxy ranges. */
#define PQ_RW_MAX_TRUSTED   64

typedef enum {
    PQ_RW_OK          = 0,
    PQ_RW_EMIT_FAILED = -1,   /**< emit callback reported an I/O error */
    PQ_RW_BAD_REQUEST = 400,  /**< malformed / ambiguous request         */
    PQ_RW_METHOD_NOT_ALLOWED = 405, /**< CONNECT                         */
    PQ_RW_TOO_LARGE   = 431,  /**< request head exceeds PQ_RW_MAX_HEAD   */
} pq_rw_status_t;

/** Output callback: forward @p len bytes to the backend. Return 0 on success. */
typedef int (*pq_rw_emit_fn)(void *ctx, const void *data, size_t len);

typedef struct pq_http_rewriter pq_http_rewriter_t;

/**
 * Create a rewriter.
 * @param inject  header block appended to every request head, already
 *                rendered as "Name: value\r\n...". Client-supplied
 *                forwarding and X-PQ-* headers are removed.
 * @return NULL on allocation failure or if @p inject is too large.
 */
pq_http_rewriter_t *pq_http_rewriter_new(const char *inject);

/**
 * Create a rewriter that sets the forwarding headers of every request for
 * a connection from @p peer_ip:
 *
 *   untrusted peer (the default):
 *     X-Forwarded-For: <peer>
 *     X-Real-IP: <peer>
 *     X-Forwarded-Proto: https
 *   peer inside one of the @p trusted ranges:
 *     X-Forwarded-For: <the peer's X-Forwarded-For chain>, <peer>
 *     X-Real-IP: the right-most chain address that is not a trusted proxy
 *     X-Forwarded-Proto / -Host / -Port and Forwarded: kept as sent
 *       (X-Forwarded-Proto: https is added if the peer sent none)
 *
 * X-PQ-* headers are always removed; @p extra (e.g. the output of
 * pq_http_render_pq_headers) is appended after the forwarding headers.
 * The trusted ranges are copied.
 * @return NULL on allocation failure or invalid arguments.
 */
pq_http_rewriter_t *pq_http_rewriter_new_forwarding(const char *peer_ip,
                                                    const pq_cidr_t *trusted,
                                                    int ntrusted, const char *extra);

void pq_http_rewriter_free(pq_http_rewriter_t *rw);

/**
 * Feed bytes received from the client. Rewritten output is delivered through
 * @p emit. Returns a pq_rw_status_t; after any non-OK status the rewriter is
 * in a terminal error state and the connection must be closed.
 */
int pq_http_rewriter_feed(pq_http_rewriter_t *rw, const unsigned char *in,
                          size_t len, pq_rw_emit_fn emit, void *ctx);

/**
 * After feed() rejected a request (400/405/431): if every byte emitted for
 * the rejected request (its head and part of its body; none if its head was
 * rejected) is among the last @p buffered bytes emitted, which the caller
 * has not sent yet, the request is no longer counted as forwarded and the
 * number of those bytes is returned: the caller drops them from the end of
 * its buffer, sends the rest, and may answer the rejection once every
 * earlier request is answered. Returns -1 if part of the request may have
 * reached the backend.
 */
long pq_http_rewriter_retract(pq_http_rewriter_t *rw, size_t buffered);

/**
 * Feed every byte the backend sent (after it was relayed to the client), so
 * responses are matched to requests. When the response to a pending
 * Upgrade request is complete, a "101" switches the connection to
 * byte-for-byte relaying and anything else resumes HTTP parsing; client
 * bytes buffered while waiting are then processed via @p emit. A response
 * stream that cannot be followed (malformed, or a response nobody asked
 * for) never opens a tunnel.
 */
int pq_http_rewriter_on_response(pq_http_rewriter_t *rw, const unsigned char *data,
                                 size_t len, pq_rw_emit_fn emit, void *ctx);

/** 1 from the first byte of a request head (including empty lines before
 *  the request line) until the head is complete, while the backend owes no
 *  response: the time the client takes to send a head (header timeouts).
 *  Empty lines after a request, while its answer is awaited, do not count. */
int pq_http_rewriter_in_head(const pq_http_rewriter_t *rw);

/** While a request body (or chunked trailer) is being received: the bytes
 *  of it received so far; otherwise -1 (for the body rate check). */
long long pq_http_rewriter_body_received(const pq_http_rewriter_t *rw);

/**
 * Requests forwarded that have no complete final response yet, or -1 while
 * a response is partially relayed or the response stream cannot be followed
 * (tunnel, close-delimited or unparseable response). 0 means nothing is in
 * flight, so the proxy may answer a bad request itself; > 0 means the next
 * byte the client gets must start a response (502/504 are possible).
 */
long pq_http_rewriter_unanswered(const pq_http_rewriter_t *rw);

/** Complete final responses the backend has sent on this connection. */
unsigned long pq_http_rewriter_response_count(const pq_http_rewriter_t *rw);

/** 1 if closing the connection now loses nothing: no request is partially
 *  received or unanswered (also 1 once relayed byte-for-byte or when the
 *  responses cannot be followed; idle time then decides). For graceful drain. */
int pq_http_rewriter_idle(const pq_http_rewriter_t *rw);

/** 1 while waiting for the backend's answer to an Upgrade request;
 *  the caller should stop reading from the client until it arrives. */
int pq_http_rewriter_awaiting_response(const pq_http_rewriter_t *rw);

/** 1 once the connection is relayed byte-for-byte. */
int pq_http_rewriter_is_passthrough(const pq_http_rewriter_t *rw);

/** Number of complete request heads rewritten so far. */
unsigned long pq_http_rewriter_request_count(const pq_http_rewriter_t *rw);

/**
 * Render the X-PQ-* headers describing this connection's TLS handshake
 * into @p out: X-PQ-KEM, X-PQ-Group, X-PQ-Cipher. Characters outside
 * visible ASCII are replaced, so values can never inject additional
 * header lines.
 * @return length written, or -1 if @p out is too small.
 */
int pq_http_render_pq_headers(char *out, size_t out_len, const char *group,
                              const char *cipher, int is_pq);

#endif /* PQ_HTTP_REWRITER_H */
