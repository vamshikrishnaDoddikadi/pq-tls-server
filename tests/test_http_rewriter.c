/*
 * test_http_rewriter.c - Tests for the streaming HTTP/1.x request rewriter
 *
 * Covers header injection on every keep-alive request, removal of spoofed
 * forwarding headers, exact body framing, request-smuggling rejections,
 * Upgrade handling and arbitrary input fragmentation.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../src/proxy/http_rewriter.h"

#define TEST(name) static void name(void)
#define ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)
#define PASS(name) printf("PASS: %s\n", name)

/* ---- output capture ---- */

typedef struct {
    char   buf[256 * 1024];
    size_t len;
    int    fail_emit;
} sink_t;

static int sink_emit(void *ctx, const void *data, size_t len) {
    sink_t *s = ctx;
    if (s->fail_emit) return -1;
    if (s->len + len >= sizeof(s->buf)) return -1;
    memcpy(s->buf + s->len, data, len);
    s->len += len;
    s->buf[s->len] = '\0';
    return 0;
}

static const char *INJ = "X-Forwarded-For: 203.0.113.7\r\nX-PQ-KEM: X25519MLKEM768\r\n";

static int feed_all(pq_http_rewriter_t *rw, sink_t *s, const char *in) {
    return pq_http_rewriter_feed(rw, (const unsigned char *)in, strlen(in), sink_emit, s);
}

/* Feed one byte at a time: output must be identical to a single feed. */
static int feed_bytewise(pq_http_rewriter_t *rw, sink_t *s, const char *in, size_t len) {
    for (size_t i = 0; i < len; i++) {
        int rc = pq_http_rewriter_feed(rw, (const unsigned char *)in + i, 1, sink_emit, s);
        if (rc != PQ_RW_OK) return rc;
    }
    return PQ_RW_OK;
}

static int rewrite(const char *in, sink_t *s) {
    memset(s, 0, sizeof(*s));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(rw);
    int rc = feed_all(rw, s, in);
    pq_http_rewriter_free(rw);
    return rc;
}

static int count_occurrences(const char *hay, const char *needle) {
    int n = 0;
    for (const char *p = hay; (p = strstr(p, needle)); p += strlen(needle)) n++;
    return n;
}

static sink_t g_a, g_b;

/* ---- tests ---- */

TEST(test_injects_headers) {
    int rc = rewrite("GET / HTTP/1.1\r\nHost: a\r\n\r\n", &g_a);
    ASSERT(rc == PQ_RW_OK);
    ASSERT(strcmp(g_a.buf,
        "GET / HTTP/1.1\r\nHost: a\r\n"
        "X-Forwarded-For: 203.0.113.7\r\nX-PQ-KEM: X25519MLKEM768\r\n\r\n") == 0);
    PASS("test_injects_headers");
}

TEST(test_strips_spoofed_headers) {
    int rc = rewrite("GET / HTTP/1.1\r\nHost: a\r\n"
                     "X-Forwarded-For: 127.0.0.1\r\n"
                     "x-pq-kem: X25519MLKEM768\r\n"
                     "X-Real-IP: 10.0.0.1\r\n"
                     "Forwarded: for=10.0.0.1\r\n"
                     "X_Forwarded_For: 10.9.9.9\r\n"
                     "X.Forwarded.For: 10.9.9.8\r\n"
                     "X~Real~IP: 10.9.9.7\r\n"
                     "x.pq.kem: 10.9.9.6\r\n"
                     "X-Forwarded-Proto: http\r\n"
                     "Accept: */*\r\n\r\n", &g_a);
    ASSERT(rc == PQ_RW_OK);
    ASSERT(strstr(g_a.buf, "127.0.0.1") == NULL);
    ASSERT(strstr(g_a.buf, "10.0.0.1") == NULL);
    ASSERT(strstr(g_a.buf, "10.9.9.") == NULL);     /* PRX-R7: any separator */
    ASSERT(strstr(g_a.buf, "X-Forwarded-Proto: http\r") == NULL);
    ASSERT(count_occurrences(g_a.buf, "X-Forwarded-For:") == 1);
    ASSERT(count_occurrences(g_a.buf, "X-PQ-KEM:") == 1);
    ASSERT(strstr(g_a.buf, "Accept: */*\r\n") != NULL);
    PASS("test_strips_spoofed_headers");
}

TEST(test_keepalive_every_request_rewritten) {
    int rc = rewrite("GET /1 HTTP/1.1\r\nHost: a\r\n\r\n"
                     "GET /2 HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n"
                     "GET /3 HTTP/1.1\r\nHost: a\r\n\r\n", &g_a);
    ASSERT(rc == PQ_RW_OK);
    ASSERT(count_occurrences(g_a.buf, "X-Forwarded-For: 203.0.113.7") == 3);
    ASSERT(strstr(g_a.buf, "6.6.6.6") == NULL);
    PASS("test_keepalive_every_request_rewritten");
}

TEST(test_content_length_body_not_parsed) {
    /* Body looks like a header block; it must be forwarded verbatim. */
    const char *body = "X-Forwarded-For: 1.1.1.1\r\n\r\n";
    char req[512];
    snprintf(req, sizeof(req),
             "POST /p HTTP/1.1\r\nHost: a\r\nContent-Length: %zu\r\n\r\n%s"
             "GET /n HTTP/1.1\r\nHost: a\r\n\r\n", strlen(body), body);
    int rc = rewrite(req, &g_a);
    ASSERT(rc == PQ_RW_OK);
    ASSERT(strstr(g_a.buf, body) != NULL);
    ASSERT(count_occurrences(g_a.buf, "X-Forwarded-For: 203.0.113.7") == 2);
    PASS("test_content_length_body_not_parsed");
}

TEST(test_chunked_body) {
    const char *req =
        "POST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
        "1c\r\nX-Forwarded-For: 9.9.9.9\r\n\r\n\r\n"
        "3;ext=1\r\nabc\r\n"
        "0\r\nX-Checksum: 1\r\nX-Real-IP: 8.8.8.8\r\n\r\n"
        "GET /n HTTP/1.1\r\nHost: a\r\n\r\n";
    int rc = rewrite(req, &g_a);
    ASSERT(rc == PQ_RW_OK);
    /* chunk data is opaque */
    ASSERT(strstr(g_a.buf, "1c\r\nX-Forwarded-For: 9.9.9.9\r\n\r\n\r\n") != NULL);
    ASSERT(strstr(g_a.buf, "3;ext=1\r\nabc\r\n") != NULL);
    /* managed header dropped from trailers, others kept */
    ASSERT(strstr(g_a.buf, "X-Checksum: 1\r\n") != NULL);
    ASSERT(strstr(g_a.buf, "8.8.8.8") == NULL);
    ASSERT(count_occurrences(g_a.buf, "X-Forwarded-For: 203.0.113.7") == 2);
    PASS("test_chunked_body");
}

TEST(test_fragmentation_invariance) {
    const char *req =
        "\r\nPOST /c HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked\r\n"
        "X-Forwarded-For: 5.5.5.5\r\nConnection: keep-alive, X-Forwarded-For\r\n\r\n"
        "5\r\nhello\r\n0\r\n\r\n"
        "PUT /x HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbody"
        "GET /y HTTP/1.0\r\n\r\n";
    int rc = rewrite(req, &g_a);
    ASSERT(rc == PQ_RW_OK);

    memset(&g_b, 0, sizeof(g_b));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    rc = feed_bytewise(rw, &g_b, req, strlen(req));
    ASSERT(rc == PQ_RW_OK);
    ASSERT(pq_http_rewriter_request_count(rw) == 3);
    pq_http_rewriter_free(rw);

    ASSERT(g_a.len == g_b.len);
    ASSERT(memcmp(g_a.buf, g_b.buf, g_a.len) == 0);
    ASSERT(strstr(g_a.buf, "Connection: keep-alive\r\n") != NULL);
    ASSERT(strstr(g_a.buf, "5.5.5.5") == NULL);
    PASS("test_fragmentation_invariance");
}

TEST(test_smuggling_rejected) {
    static const char *const bad[] = {
        /* CL + TE */
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        /* conflicting CL */
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        /* whitespace before colon */
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding : chunked\r\n\r\n",
        /* obs-fold */
        "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n folded\r\n\r\n",
        /* chunked not final */
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        /* chunked twice */
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
        /* TE in HTTP/1.0 */
        "POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n",
        /* signed / junk CL */
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5abc\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 99999999999999999999\r\n\r\n",
        /* bare LF line ending */
        "GET / HTTP/1.1\nHost: a\n\n",
        /* bare CR inside a field */
        "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r2\r\n\r\n",
        /* missing / duplicate Host in HTTP/1.1 */
        "GET / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        /* malformed request lines */
        "GET  / HTTP/1.1\r\nHost: a\r\n\r\n",
        "GET / HTTP/1.1 \r\nHost: a\r\n\r\n",
        "GET / HTTP/9.9\r\nHost: a\r\n\r\n",
        /* invalid chunk size / missing CRLF after chunk data */
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabcX\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n11111111111111111\r\n",
        NULL
    };
    for (int i = 0; bad[i]; i++) {
        int rc = rewrite(bad[i], &g_a);
        if (rc != PQ_RW_BAD_REQUEST) {
            fprintf(stderr, "case %d not rejected (rc=%d): %s\n", i, rc, bad[i]);
        }
        ASSERT(rc == PQ_RW_BAD_REQUEST);
    }
    PASS("test_smuggling_rejected");
}

TEST(test_error_is_sticky) {
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n") == PQ_RW_BAD_REQUEST);
    ASSERT(feed_all(rw, &g_a, "GET / HTTP/1.1\r\nHost: a\r\n\r\n") == PQ_RW_BAD_REQUEST);
    ASSERT(g_a.len == 0);
    pq_http_rewriter_free(rw);
    PASS("test_error_is_sticky");
}

TEST(test_oversized_head) {
    static char big[PQ_RW_MAX_HEAD + 256];
    int n = snprintf(big, sizeof(big), "GET / HTTP/1.1\r\nHost: a\r\nX-Big: ");
    memset(big + n, 'A', sizeof(big) - (size_t)n - 1);
    big[sizeof(big) - 1] = '\0';
    ASSERT(rewrite(big, &g_a) == PQ_RW_TOO_LARGE);
    PASS("test_oversized_head");
}

/* Feed raw bytes to a fresh rewriter; returns the status, output in g_a. */
static int rewrite_raw(const void *in, size_t len) {
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(rw);
    int rc = pq_http_rewriter_feed(rw, in, len, sink_emit, &g_a);
    ASSERT(!pq_http_rewriter_is_passthrough(rw));
    pq_http_rewriter_free(rw);
    return rc;
}

/* Feed a backend response string. */
static int respond(pq_http_rewriter_t *rw, sink_t *s, const char *resp) {
    return pq_http_rewriter_on_response(rw, (const unsigned char *)resp, strlen(resp), sink_emit, s);
}

TEST(test_non_http_rejected) {
    /* CONN-01 / HTTP-02 / HTTP-03: these used to switch the connection to an
     * unrewritten relay; Python http.server and h2c backends accepted the
     * spoofed headers. Now: 400 and nothing reaches the backend. */
    static const char *const bad[] = {
        " GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n",
        "\tGET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n",
        "\x0bGET / HTTP/1.1\r\nHost: a\r\n\r\n",
        "\x0cGET / HTTP/1.1\r\nHost: a\r\n\r\n",
        "\r\n \r\nGET / HTTP/1.1\r\nHost: a\r\n\r\n",
        "\x85GET / HTTP/1.1\r\nHost: a\r\n\r\n",
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        "PRI * HTTP/2.0\r\n\r\nGET /afterpri HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n",
        NULL
    };
    for (int i = 0; bad[i]; i++) {
        int rc = rewrite_raw(bad[i], strlen(bad[i]));
        if (rc != PQ_RW_BAD_REQUEST || g_a.len != 0)
            fprintf(stderr, "case %d: rc=%d out=%zu\n", i, rc, g_a.len);
        ASSERT(rc == PQ_RW_BAD_REQUEST && g_a.len == 0);
    }
    const unsigned char tls_like[] = {0x16, 0x03, 0x01, 0x00, 0x05, 'X', '-', 'P', 'Q', 0};
    ASSERT(rewrite_raw(tls_like, sizeof(tls_like)) == PQ_RW_BAD_REQUEST && g_a.len == 0);

    /* A later request on the connection gets the same treatment. */
    const char *two = "GET /1 HTTP/1.1\r\nHost: a\r\n\r\n GET /2 HTTP/1.1\r\nHost: a\r\n\r\n";
    ASSERT(rewrite_raw(two, strlen(two)) == PQ_RW_BAD_REQUEST);
    ASSERT(count_occurrences(g_a.buf, "GET ") == 1);
    PASS("test_non_http_rejected");
}

TEST(test_underscore_framing_rejected) {
    /* HTTP-01: 'Content_Length' was taken as framing by the proxy but not by
     * backends (CL.0 smuggling). Every '_' spelling is refused. */
    static const char *const bad[] = {
        "POST / HTTP/1.1\r\nHost: a\r\nContent_Length: 5\r\n\r\nGET /",
        "POST / HTTP/1.1\r\nHost: a\r\ncontent_length: 5\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent_Length: 5\r\n\r\nabcde",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer_Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTRANSFER_ENCODING: chunked\r\n\r\n0\r\n\r\n",
        NULL
    };
    for (int i = 0; bad[i]; i++) {
        int rc = rewrite(bad[i], &g_a);
        if (rc != PQ_RW_BAD_REQUEST) fprintf(stderr, "case %d not rejected: %s\n", i, bad[i]);
        ASSERT(rc == PQ_RW_BAD_REQUEST && g_a.len == 0);
    }
    /* The real names, in any case, still work. */
    ASSERT(rewrite("POST / HTTP/1.1\r\nHost: a\r\nCONTENT-LENGTH: 2\r\n\r\nok"
                   "GET /n HTTP/1.1\r\nHost: a\r\n\r\n", &g_a) == PQ_RW_OK);
    ASSERT(count_occurrences(g_a.buf, "X-Forwarded-For: 203.0.113.7") == 2);
    PASS("test_underscore_framing_rejected");
}

TEST(test_transfer_coding_params_rejected) {
    /* HTTP-06: "chunked" takes no parameters; codings must be bare tokens. */
    static const char *const bad[] = {
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked;\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip, chunked;\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked;x=1\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip;q=1, chunked\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \"chunked\"\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chun ked, chunked\r\n\r\n0\r\n\r\n",
        NULL
    };
    for (int i = 0; bad[i]; i++) {
        int rc = rewrite(bad[i], &g_a);
        if (rc != PQ_RW_BAD_REQUEST) fprintf(stderr, "case %d not rejected: %s\n", i, bad[i]);
        ASSERT(rc == PQ_RW_BAD_REQUEST);
    }
    ASSERT(rewrite("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip , ChUnKeD\r\n\r\n0\r\n\r\n",
                   &g_a) == PQ_RW_OK);
    ASSERT(rewrite("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip,,chunked\r\n\r\n0\r\n\r\n",
                   &g_a) == PQ_RW_OK);
    PASS("test_transfer_coding_params_rejected");
}

TEST(test_h2c_upgrade_stripped) {
    /* An h2c upgrade (101) would end header rewriting: it is removed. */
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET / HTTP/1.1\r\nHost: a\r\nConnection: Upgrade, HTTP2-Settings\r\n"
                              "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\n\r\n") == PQ_RW_OK);
    ASSERT(!pq_http_rewriter_awaiting_response(rw));
    ASSERT(strstr(g_a.buf, "h2c") == NULL);
    ASSERT(strstr(g_a.buf, "HTTP2-Settings") == NULL);
    ASSERT(strstr(g_a.buf, "Upgrade:") == NULL);
    ASSERT(strstr(g_a.buf, "Connection: Upgrade\r\n") != NULL);
    pq_http_rewriter_free(rw);

    memset(&g_a, 0, sizeof(g_a));
    rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /ws HTTP/1.1\r\nHost: a\r\nConnection: upgrade\r\n"
                              "Upgrade: H2C, websocket\r\n\r\n") == PQ_RW_OK);
    ASSERT(strstr(g_a.buf, "\r\nUpgrade: websocket\r\n") != NULL);
    ASSERT(pq_http_rewriter_awaiting_response(rw));
    pq_http_rewriter_free(rw);
    PASS("test_h2c_upgrade_stripped");
}

static const char *OK0 = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

TEST(test_head_timer_state) {
    /* HTTP-07 / CONN-05: the head timer covers empty lines before the
     * request line, and a new head starts after each complete request. */
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(!pq_http_rewriter_in_head(rw));
    ASSERT(feed_all(rw, &g_a, "\r\n") == PQ_RW_OK);
    ASSERT(pq_http_rewriter_in_head(rw));
    ASSERT(feed_all(rw, &g_a, "GET /1 HTTP/1.1\r\nHost: a\r\n\r\n") == PQ_RW_OK);
    ASSERT(!pq_http_rewriter_in_head(rw));
    /* PRX-R3: an empty line after a request (old clients send one after a
     * POST body) is not a head the client is slow to send: ignored while
     * the backend owes the answer, and the connection is idle after it. */
    ASSERT(feed_all(rw, &g_a, "\r\n") == PQ_RW_OK);
    ASSERT(!pq_http_rewriter_in_head(rw));
    ASSERT(respond(rw, &g_a, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no") == 0);
    ASSERT(!pq_http_rewriter_in_head(rw));
    ASSERT(respond(rw, &g_a, "k") == 0);
    ASSERT(!pq_http_rewriter_in_head(rw) && pq_http_rewriter_idle(rw));
    ASSERT(feed_all(rw, &g_a, "\r\n") == PQ_RW_OK);   /* now it counts */
    ASSERT(pq_http_rewriter_in_head(rw) && !pq_http_rewriter_idle(rw));
    /* A head pipelined behind an unanswered request is timed once the
     * answer is complete. */
    ASSERT(feed_all(rw, &g_a, "GET /2 HTTP/1.1\r\nHost: a\r\n\r\nGET /3 HT") == PQ_RW_OK);
    ASSERT(!pq_http_rewriter_in_head(rw) && pq_http_rewriter_request_count(rw) == 2);
    ASSERT(respond(rw, &g_a, OK0) == 0 && respond(rw, &g_a, OK0) == 0);
    ASSERT(pq_http_rewriter_in_head(rw));
    ASSERT(feed_all(rw, &g_a, "TP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nab") == PQ_RW_OK);
    ASSERT(!pq_http_rewriter_in_head(rw));
    pq_http_rewriter_free(rw);

    /* Responses that cannot be followed do not stop the head timer. */
    memset(&g_a, 0, sizeof(g_a));
    rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /1 HTTP/1.1\r\nHost: a\r\n\r\n") == PQ_RW_OK);
    ASSERT(respond(rw, &g_a, "garbage\r\n") == 0);
    ASSERT(feed_all(rw, &g_a, "\r\n") == PQ_RW_OK);
    ASSERT(pq_http_rewriter_in_head(rw));
    pq_http_rewriter_free(rw);
    PASS("test_head_timer_state");
}

TEST(test_body_received) {
    /* PRX-R8: the relay's body rate check reads this. */
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(pq_http_rewriter_body_received(rw) == -1);
    ASSERT(feed_all(rw, &g_a, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_body_received(rw) == 0);
    ASSERT(feed_all(rw, &g_a, "abc") == 0 && pq_http_rewriter_body_received(rw) == 3);
    ASSERT(feed_all(rw, &g_a, "defghij") == 0 && pq_http_rewriter_body_received(rw) == -1);
    ASSERT(feed_all(rw, &g_a, "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
                              "3\r\nabc\r\n") == 0);
    ASSERT(pq_http_rewriter_body_received(rw) == 8);  /* framing counts */
    ASSERT(feed_all(rw, &g_a, "0\r\nX-T: 1\r") == 0 && pq_http_rewriter_body_received(rw) == 18);
    ASSERT(feed_all(rw, &g_a, "\n\r\nPOST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_body_received(rw) == 0);  /* a new body */
    pq_http_rewriter_free(rw);
    PASS("test_body_received");
}

TEST(test_retract_rejected) {
    /* PRX-R9: a head and a bad chunk in one read: the head is still in the
     * caller's buffer, so the request is taken back and can get a 400. */
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /0 HTTP/1.1\r\nHost: a\r\n\r\n") == 0);
    size_t first = g_a.len;
    ASSERT(feed_all(rw, &g_a, "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n"
                              "2\r\nab\r\nzz\r\n") == PQ_RW_BAD_REQUEST);
    ASSERT(pq_http_rewriter_request_count(rw) == 2);
    ASSERT(pq_http_rewriter_retract(rw, g_a.len - first - 1) == -1);  /* partly sent */
    ASSERT(pq_http_rewriter_request_count(rw) == 2);
    ASSERT(pq_http_rewriter_retract(rw, g_a.len) == (long)(g_a.len - first));
    ASSERT(pq_http_rewriter_request_count(rw) == 1);
    ASSERT(respond(rw, &g_a, OK0) == 0 && pq_http_rewriter_unanswered(rw) == 0);
    pq_http_rewriter_free(rw);

    /* A bad request pipelined behind a valid one: nothing of it was
     * emitted, the valid one stays counted (its answer comes first). */
    memset(&g_a, 0, sizeof(g_a));
    rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /1 HTTP/1.1\r\nHost: a\r\n\r\nGET /2 HTTP/1.1\r\nHost: a\r\n"
                              "Content_Length: 3\r\n\r\n") == PQ_RW_BAD_REQUEST);
    ASSERT(pq_http_rewriter_retract(rw, 0) == 0 && pq_http_rewriter_request_count(rw) == 1);
    ASSERT(pq_http_rewriter_unanswered(rw) == 1);
    pq_http_rewriter_free(rw);

    /* Not after an emit failure, nor without an error. */
    memset(&g_a, 0, sizeof(g_a));
    rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /1 HTTP/1.1\r\nHost: a\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_retract(rw, g_a.len) == -1);
    g_a.fail_emit = 1;
    ASSERT(feed_all(rw, &g_a, "GET /2 HTTP/1.1\r\nHost: a\r\n\r\n") == PQ_RW_EMIT_FAILED);
    ASSERT(pq_http_rewriter_retract(rw, 1 << 20) == -1);
    pq_http_rewriter_free(rw);
    PASS("test_retract_rejected");
}

TEST(test_inflight_bound) {
    /* PRX-R5: beyond 256 unanswered requests the responses are no longer
     * followed: no 504 for them, and a later Upgrade cannot tunnel. */
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    for (int k = 0; k < 256; k++)
        ASSERT(feed_all(rw, &g_a, "GET / HTTP/1.1\r\nHost: a\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == 256);
    ASSERT(feed_all(rw, &g_a, "GET / HTTP/1.1\r\nHost: a\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == -1);
    ASSERT(feed_all(rw, &g_a, "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n"
                              "Connection: Upgrade\r\n\r\nGET /x HTTP/1.1\r\nHost: a\r\n"
                              "X-Forwarded-For: 6.6.6.6\r\n\r\n") == 0);
    ASSERT(!pq_http_rewriter_awaiting_response(rw));
    for (int k = 0; k < 257; k++) ASSERT(respond(rw, &g_a, OK0) == 0);
    ASSERT(respond(rw, &g_a, "HTTP/1.1 101 Switching Protocols\r\n\r\n") == 0);
    ASSERT(!pq_http_rewriter_is_passthrough(rw) && strstr(g_a.buf, "6.6.6.6") == NULL);
    pq_http_rewriter_free(rw);
    PASS("test_inflight_bound");
}

TEST(test_tiny_chunk_responses) {
    /* PRX-R10: chunk framing read in place gives the same result as
     * byte-by-byte delivery, including the fallbacks. */
    static const char *const ok[] = {
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "1\r\na\r\n1\r\nb\r\n2;x=y\r\ncd\r\n000a\r\n0123456789\r\n0\r\nT: 1\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "1 \r\na\r\n0\r\n\r\n",
    };
    static const char *const lost[] = {
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
        "00000000000000001\r\na\r\n0\r\n\r\n",      /* 17 hex digits */
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nab\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nz\r\n",
    };
    for (int pass = 0; pass < 2; pass++) {
        for (size_t t = 0; t < 2 + 3; t++) {
            const char *r = t < 2 ? ok[t] : lost[t - 2];
            memset(&g_a, 0, sizeof(g_a));
            pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
            ASSERT(feed_all(rw, &g_a, "GET / HTTP/1.1\r\nHost: a\r\n\r\n") == 0);
            if (pass == 0) {
                ASSERT(respond(rw, &g_a, r) == 0);
            } else {
                for (size_t k = 0; r[k]; k++)
                    ASSERT(pq_http_rewriter_on_response(rw, (const unsigned char *)r + k, 1,
                                                        sink_emit, &g_a) == 0);
            }
            ASSERT(pq_http_rewriter_unanswered(rw) == (t < 2 ? 0 : -1));
            pq_http_rewriter_free(rw);
        }
    }
    PASS("test_tiny_chunk_responses");
}

TEST(test_response_tracking) {
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(pq_http_rewriter_unanswered(rw) == 0 && pq_http_rewriter_idle(rw));
    ASSERT(feed_all(rw, &g_a, "GET /1 HTTP/1.1\r\nHost: a\r\n\r\nHEAD /2 HTTP/1.1\r\nHost: a\r\n\r\n"
                              "GET /3 HTTP/1.1\r\nHost: a\r\n\r\nPOST /4 HTTP/1.1\r\nHost: a\r\n"
                              "Expect: 100-continue\r\nContent-Length: 2\r\n\r\nok"
                              "GET /5 HTTP/1.1\r\nHost: a\r\n\r\nGET /6 HTTP/1.1\r\nHost: a\r\n\r\n")
           == PQ_RW_OK);
    ASSERT(pq_http_rewriter_unanswered(rw) == 6 && !pq_http_rewriter_idle(rw));

    /* Content-Length body, delivered byte by byte */
    const char *r1 = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
    for (size_t k = 0; k < strlen(r1); k++) {
        ASSERT(pq_http_rewriter_on_response(rw, (const unsigned char *)r1 + k, 1, sink_emit, &g_a) == 0);
        if (k + 1 < strlen(r1)) ASSERT(pq_http_rewriter_unanswered(rw) == -1);
    }
    ASSERT(pq_http_rewriter_unanswered(rw) == 5 && pq_http_rewriter_response_count(rw) == 1);
    /* HEAD: headers only, even with a Content-Length */
    ASSERT(respond(rw, &g_a, "HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == 4);
    /* chunked with extensions and trailers, split mid-line */
    ASSERT(respond(rw, &g_a, "HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
                             "5;x=1\r\nhel") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == -1);
    ASSERT(respond(rw, &g_a, "lo\r\n0\r\nX-T: 1\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == 3);
    /* interim 100 then the final 201 */
    ASSERT(respond(rw, &g_a, "HTTP/1.1 100 Continue\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == 3);
    ASSERT(respond(rw, &g_a, "HTTP/1.1 201 Created\r\ncontent-length: 0\r\n\r\n") == 0);
    /* 204 and 304 have no body */
    ASSERT(respond(rw, &g_a, "HTTP/1.1 204 No Content\r\nContent-Length: 7\r\n\r\n"
                             "HTTP/1.1 304 Not Modified\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == 0 && pq_http_rewriter_idle(rw));
    ASSERT(pq_http_rewriter_response_count(rw) == 6);

    /* A request in progress is not idle (graceful drain waits for it). */
    ASSERT(feed_all(rw, &g_a, "POST /7 HTTP/1.1\r\nHost: a\r\nContent-Length: 10\r\n\r\nabc") == 0);
    ASSERT(!pq_http_rewriter_idle(rw) && pq_http_rewriter_unanswered(rw) == 1);
    ASSERT(feed_all(rw, &g_a, "defghij") == 0);
    /* close-delimited body: the stream cannot be followed past it */
    ASSERT(respond(rw, &g_a, "HTTP/1.0 200 OK\r\n\r\nbody...") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == -1 && !pq_http_rewriter_idle(rw));
    pq_http_rewriter_free(rw);

    /* A response nobody asked for: boundaries are lost, drain falls back
     * to idle time. */
    memset(&g_a, 0, sizeof(g_a));
    rw = pq_http_rewriter_new(INJ);
    ASSERT(respond(rw, &g_a, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == -1 && pq_http_rewriter_idle(rw));
    pq_http_rewriter_free(rw);
    PASS("test_response_tracking");
}

TEST(test_connect_refused) {
    /* PRX-R2 / E3: CONNECT is answered 405 by the proxy and never reaches
     * the backend: a backend that answers 200 to every method (Go's
     * catch-all handlers) used to open a tunnel for every later byte. */
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "CONNECT t:443 HTTP/1.1\r\nHost: t:443\r\n\r\n\x16\x03\x01")
           == PQ_RW_METHOD_NOT_ALLOWED);
    ASSERT(g_a.len == 0 && pq_http_rewriter_request_count(rw) == 0);
    ASSERT(pq_http_rewriter_retract(rw, 0) == 0 && pq_http_rewriter_unanswered(rw) == 0);
    pq_http_rewriter_free(rw);

    /* Pipelined behind a GET: the GET is forwarded, nothing after it. */
    memset(&g_a, 0, sizeof(g_a));
    rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /c1 HTTP/1.1\r\nHost: t\r\n\r\n"
                              "CONNECT t:443 HTTP/1.1\r\nHost: t:443\r\n\r\n"
                              "GET /c-smuggled HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n")
           == PQ_RW_METHOD_NOT_ALLOWED);
    ASSERT(strstr(g_a.buf, "/c1") && !strstr(g_a.buf, "CONNECT") && !strstr(g_a.buf, "smuggled"));
    ASSERT(pq_http_rewriter_retract(rw, g_a.len) == 0 && pq_http_rewriter_unanswered(rw) == 1);
    ASSERT(respond(rw, &g_a, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc") == 0);
    ASSERT(pq_http_rewriter_unanswered(rw) == 0 && !pq_http_rewriter_is_passthrough(rw));
    pq_http_rewriter_free(rw);

    /* "connect" is another method (methods are case-sensitive). */
    ASSERT(rewrite("connect / HTTP/1.1\r\nHost: t\r\n\r\n", &g_a) == PQ_RW_OK);

    /* An earlier response whose body looks like a 101 does not open an
     * Upgrade tunnel. */
    memset(&g_a, 0, sizeof(g_a));
    rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /echo HTTP/1.1\r\nHost: t\r\n\r\n"
                              "GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                              "GET /x HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n") == 0);
    const char *fake = "HTTP/1.1 101 Switching Protocols\r\n\r\n";
    char r[256];
    snprintf(r, sizeof(r), "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s", strlen(fake), fake);
    ASSERT(respond(rw, &g_a, r) == 0);
    ASSERT(pq_http_rewriter_awaiting_response(rw));
    ASSERT(respond(rw, &g_a, "HTTP/1.1 426 Upgrade Required\r\nContent-Length: 0\r\n\r\n") == 0);
    ASSERT(!pq_http_rewriter_is_passthrough(rw) && strstr(g_a.buf, "6.6.6.6") == NULL);
    pq_http_rewriter_free(rw);

    /* A malformed response never opens a tunnel. */
    memset(&g_a, 0, sizeof(g_a));
    rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /ws HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                              "GET /y HTTP/1.1\r\nHost: t\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n") == 0);
    ASSERT(respond(rw, &g_a, "garbage\r\n") == 0);
    ASSERT(!pq_http_rewriter_is_passthrough(rw) && strstr(g_a.buf, "6.6.6.6") == NULL);
    pq_http_rewriter_free(rw);
    PASS("test_connect_refused");
}

TEST(test_upgrade_accepted) {
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n"
                              "Connection: Upgrade\r\n\r\n") == PQ_RW_OK);
    ASSERT(pq_http_rewriter_awaiting_response(rw));
    /* client bytes arriving early are held back */
    size_t before = g_a.len;
    ASSERT(feed_all(rw, &g_a, "\x81\x05hello") == PQ_RW_OK);
    ASSERT(g_a.len == before);
    const char *resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n";
    ASSERT(pq_http_rewriter_on_response(rw, (const unsigned char *)resp, strlen(resp),
                                        sink_emit, &g_a) == PQ_RW_OK);
    ASSERT(pq_http_rewriter_awaiting_response(rw));     /* head not complete yet */
    ASSERT(respond(rw, &g_a, "\r\n") == PQ_RW_OK);
    ASSERT(pq_http_rewriter_is_passthrough(rw));
    ASSERT(g_a.len == before + 7);
    /* frames are relayed verbatim, even if they look like HTTP */
    ASSERT(feed_all(rw, &g_a, "GET / HTTP/1.1\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n") == PQ_RW_OK);
    ASSERT(strstr(g_a.buf, "X-Forwarded-For: 1.2.3.4") != NULL);
    pq_http_rewriter_free(rw);
    PASS("test_upgrade_accepted");
}

TEST(test_upgrade_refused_resumes_http) {
    memset(&g_a, 0, sizeof(g_a));
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n"
                              "Connection: upgrade\r\n\r\n"
                              "GET /next HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n")
           == PQ_RW_OK);
    ASSERT(pq_http_rewriter_awaiting_response(rw));
    const char *resp = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
    ASSERT(pq_http_rewriter_on_response(rw, (const unsigned char *)resp, 5, sink_emit, &g_a) == PQ_RW_OK);
    ASSERT(pq_http_rewriter_awaiting_response(rw));      /* needs the whole head */
    ASSERT(pq_http_rewriter_on_response(rw, (const unsigned char *)resp + 5,
                                        strlen(resp) - 5, sink_emit, &g_a) == PQ_RW_OK);
    ASSERT(!pq_http_rewriter_is_passthrough(rw));
    /* the held-back request was rewritten, not tunnelled */
    ASSERT(strstr(g_a.buf, "6.6.6.6") == NULL);
    ASSERT(count_occurrences(g_a.buf, "X-Forwarded-For: 203.0.113.7") == 2);
    pq_http_rewriter_free(rw);
    PASS("test_upgrade_refused_resumes_http");
}

TEST(test_emit_failure) {
    memset(&g_a, 0, sizeof(g_a));
    g_a.fail_emit = 1;
    pq_http_rewriter_t *rw = pq_http_rewriter_new(INJ);
    ASSERT(feed_all(rw, &g_a, "GET / HTTP/1.1\r\nHost: a\r\n\r\n") == PQ_RW_EMIT_FAILED);
    pq_http_rewriter_free(rw);
    PASS("test_emit_failure");
}

TEST(test_render_pq_headers) {
    char out[PQ_RW_MAX_INJECT];
    int n = pq_http_render_pq_headers(out, sizeof(out), "X25519MLKEM768",
                                      "TLS_AES_256_GCM_SHA384", 1);
    ASSERT(n > 0);
    ASSERT(strcmp(out, "X-PQ-KEM: X25519MLKEM768\r\n"
                       "X-PQ-Group: X25519MLKEM768\r\n"
                       "X-PQ-Cipher: TLS_AES_256_GCM_SHA384\r\n") == 0);

    n = pq_http_render_pq_headers(out, sizeof(out), "x25519\r\nEvil: 1", "C", 0);
    ASSERT(n > 0);
    ASSERT(strstr(out, "\r\nEvil") == NULL);
    ASSERT(strstr(out, "X-PQ-KEM: none\r\n") != NULL);
    ASSERT(pq_http_render_pq_headers(out, 8, "g", "c", 0) == -1);
    PASS("test_render_pq_headers");
}

/* ---- forwarding mode / trusted proxies ---- */

static const char *PQH = "X-PQ-KEM: X25519MLKEM768\r\n";

static pq_cidr_t g_trusted[4];

static int forward(const char *peer, int ntrusted, const char *in, sink_t *s) {
    memset(s, 0, sizeof(*s));
    pq_http_rewriter_t *rw = pq_http_rewriter_new_forwarding(peer, g_trusted, ntrusted, PQH);
    ASSERT(rw);
    int rc = feed_all(rw, s, in);
    pq_http_rewriter_free(rw);
    return rc;
}

static void set_trusted(const char *a, const char *b) {
    ASSERT(pq_cidr_parse(a, &g_trusted[0]) == 0);
    if (b) ASSERT(pq_cidr_parse(b, &g_trusted[1]) == 0);
}

static const char *SPOOFED =
    "GET / HTTP/1.1\r\nHost: a\r\n"
    "X-Forwarded-For: 1.1.1.1\r\nX-Real-IP: 2.2.2.2\r\n"
    "X-Forwarded-Proto: http\r\nX-Forwarded-Host: evil\r\n"
    "Forwarded: for=3.3.3.3\r\nX-PQ-KEM: fake\r\n\r\n";

TEST(test_forwarding_untrusted_peer) {
    ASSERT(forward("198.51.100.2", 0, SPOOFED, &g_a) == PQ_RW_OK);
    ASSERT(strcmp(g_a.buf,
        "GET / HTTP/1.1\r\nHost: a\r\n"
        "X-Forwarded-For: 198.51.100.2\r\n"
        "X-Real-IP: 198.51.100.2\r\n"
        "X-Forwarded-Proto: https\r\n"
        "X-PQ-KEM: X25519MLKEM768\r\n\r\n") == 0);

    /* A trusted list that does not contain the peer changes nothing, and a
     * dual-stack peer address is reported in its IPv4 form. */
    set_trusted("10.0.0.0/8", NULL);
    ASSERT(forward("::ffff:198.51.100.2", 1, SPOOFED, &g_b) == PQ_RW_OK);
    ASSERT(strcmp(g_a.buf, g_b.buf) == 0);
    PASS("test_forwarding_untrusted_peer");
}

TEST(test_forwarding_trusted_peer) {
    set_trusted("10.0.0.0/8", NULL);
    ASSERT(forward("10.0.0.5", 1,
        "GET / HTTP/1.1\r\nHost: a\r\n"
        "X-Forwarded-For: 203.0.113.9, 10.0.0.3\r\n"
        "X-Real-IP: 6.6.6.6\r\n"
        "X-Forwarded-Proto: http\r\n"
        "Forwarded: for=203.0.113.9\r\n"
        "X-Forwarded-For: 10.0.0.4\r\n"
        "X-PQ-KEM: fake\r\n\r\n", &g_a) == PQ_RW_OK);
    ASSERT(strcmp(g_a.buf,
        "GET / HTTP/1.1\r\nHost: a\r\n"
        "X-Forwarded-Proto: http\r\n"
        "Forwarded: for=203.0.113.9\r\n"
        "X-Forwarded-For: 203.0.113.9, 10.0.0.3, 10.0.0.4, 10.0.0.5\r\n"
        "X-Real-IP: 203.0.113.9\r\n"
        "X-PQ-KEM: X25519MLKEM768\r\n\r\n") == 0);

    /* HTTP-05: '_' spellings come from the LB's client, never from the LB:
     * they are dropped even from a trusted peer, so they can neither join
     * the chain (and become X-Real-IP) nor suppress X-Forwarded-Proto. */
    ASSERT(forward("10.0.0.5", 1,
        "GET / HTTP/1.1\r\nHost: a\r\n"
        "X-Forwarded-For: 203.0.113.9\r\n"
        "X_Forwarded_For: 6.6.6.6\r\n"
        "X-Forwarded_For: 6.6.6.7\r\n"
        "X_Forwarded_Proto: http\r\n"
        "X.Forwarded.For: 6.6.6.8\r\n"
        "x_forwarded_host: evil\r\n\r\n", &g_a) == PQ_RW_OK);
    ASSERT(strstr(g_a.buf, "6.6.6.") == NULL && strstr(g_a.buf, "evil") == NULL);
    ASSERT(strstr(g_a.buf, "X-Forwarded-For: 203.0.113.9, 10.0.0.5\r\n"
                           "X-Real-IP: 203.0.113.9\r\nX-Forwarded-Proto: https\r\n") != NULL);

    /* No forwarding headers from the proxy: the peer is the client. */
    ASSERT(forward("10.0.0.5", 1, "GET / HTTP/1.1\r\nHost: a\r\n\r\n", &g_a) == PQ_RW_OK);
    ASSERT(strstr(g_a.buf, "X-Forwarded-For: 10.0.0.5\r\nX-Real-IP: 10.0.0.5\r\n"
                           "X-Forwarded-Proto: https\r\n") != NULL);
    PASS("test_forwarding_trusted_peer");
}

static void expect_real_ip(const char *peer, const char *xff, const char *want) {
    char req[512];
    snprintf(req, sizeof(req), "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: %s\r\n\r\n", xff);
    ASSERT(forward(peer, 2, req, &g_a) == PQ_RW_OK);
    char line[128];
    snprintf(line, sizeof(line), "\r\nX-Real-IP: %s\r\n", want);
    if (!strstr(g_a.buf, line)) {
        fprintf(stderr, "X-Forwarded-For '%s': expected X-Real-IP %s in:\n%s\n", xff, want, g_a.buf);
        ASSERT(0);
    }
}

TEST(test_forwarding_real_ip_resolution) {
    set_trusted("10.0.0.0/8", "2001:db8:ffff::/48");
    /* The right-most untrusted address wins; a client cannot spoof itself
     * past the proxy by prepending addresses. */
    expect_real_ip("10.0.0.5", "1.1.1.1, 203.0.113.9", "203.0.113.9");
    expect_real_ip("10.0.0.5", "1.1.1.1, 203.0.113.9, 10.9.9.9", "203.0.113.9");
    /* All hops trusted: the left-most one. */
    expect_real_ip("10.0.0.5", "10.0.0.1, 10.0.0.2", "10.0.0.1");
    /* Garbage stops the walk at the trusted hop that reported it. */
    expect_real_ip("10.0.0.5", "evil, 10.0.0.3", "10.0.0.3");
    expect_real_ip("10.0.0.5", "<script>", "10.0.0.5");
    expect_real_ip("10.0.0.5", "203.0.113.9:abc", "10.0.0.5");
    /* Ports, brackets, IPv6, canonical output, unknown. */
    expect_real_ip("10.0.0.5", "192.0.2.1:8080", "192.0.2.1");
    expect_real_ip("10.0.0.5", "[2001:DB8::0001]:443", "2001:db8::1");
    expect_real_ip("10.0.0.5", "2001:db8::7, [2001:db8:ffff::1]", "2001:db8::7");
    expect_real_ip("2001:db8:ffff::9", "198.51.100.1", "198.51.100.1");
    expect_real_ip("10.0.0.5", "unknown", "10.0.0.5");
    PASS("test_forwarding_real_ip_resolution");
}

TEST(test_forwarding_limits_and_injection) {
    set_trusted("10.0.0.0/8", NULL);

    /* Too many X-Forwarded-For lines from a trusted peer. */
    char req[4096] = "GET / HTTP/1.1\r\nHost: a\r\n";
    for (int i = 0; i < 17; i++) strcat(req, "X-Forwarded-For: 10.0.0.1\r\n");
    strcat(req, "\r\n");
    ASSERT(forward("10.0.0.5", 1, req, &g_a) == PQ_RW_BAD_REQUEST);

    /* A long chain is passed through; only the last hops are examined. */
    char chain[2048] = "198.51.100.77";
    for (int i = 0; i < 100; i++) strcat(chain, ", 10.1.1.1");
    expect_real_ip("10.0.0.5", "198.51.100.77, 203.0.113.1", "203.0.113.1");
    char big[2304];
    snprintf(big, sizeof(big), "GET / HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: %s\r\n\r\n", chain);
    ASSERT(forward("10.0.0.5", 1, big, &g_a) == PQ_RW_OK);
    ASSERT(strstr(g_a.buf, chain) != NULL);
    ASSERT(strstr(g_a.buf, "\r\nX-Real-IP: 10.1.1.1\r\n") != NULL);

    /* An unparseable peer address cannot inject header lines. */
    ASSERT(forward("bad\r\nEvil: 1", 1, "GET / HTTP/1.1\r\nHost: a\r\n\r\n", &g_a) == PQ_RW_OK);
    ASSERT(strstr(g_a.buf, "\r\nEvil") == NULL);
    ASSERT(strstr(g_a.buf, "X-Forwarded-For: bad__Evil:_1\r\n") != NULL);

    /* Every keep-alive request is rewritten. */
    ASSERT(forward("10.0.0.5", 1,
        "GET /1 HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 203.0.113.1\r\n\r\n"
        "GET /2 HTTP/1.1\r\nHost: a\r\nX-Forwarded-For: 203.0.113.2\r\n\r\n", &g_a) == PQ_RW_OK);
    ASSERT(count_occurrences(g_a.buf, "X-Real-IP: ") == 2);
    ASSERT(strstr(g_a.buf, "X-Real-IP: 203.0.113.1\r\n") != NULL);
    ASSERT(strstr(g_a.buf, "X-Real-IP: 203.0.113.2\r\n") != NULL);

    /* Argument validation. */
    ASSERT(pq_http_rewriter_new_forwarding("1.2.3.4", g_trusted, PQ_RW_MAX_TRUSTED + 1, NULL) == NULL);
    ASSERT(pq_http_rewriter_new_forwarding("1.2.3.4", NULL, 1, NULL) == NULL);
    PASS("test_forwarding_limits_and_injection");
}

int run_http_rewriter_tests(void) {
    test_injects_headers();
    test_strips_spoofed_headers();
    test_keepalive_every_request_rewritten();
    test_content_length_body_not_parsed();
    test_chunked_body();
    test_fragmentation_invariance();
    test_smuggling_rejected();
    test_error_is_sticky();
    test_oversized_head();
    test_non_http_rejected();
    test_underscore_framing_rejected();
    test_transfer_coding_params_rejected();
    test_h2c_upgrade_stripped();
    test_head_timer_state();
    test_body_received();
    test_retract_rejected();
    test_inflight_bound();
    test_tiny_chunk_responses();
    test_response_tracking();
    test_connect_refused();
    test_upgrade_accepted();
    test_upgrade_refused_resumes_http();
    test_emit_failure();
    test_render_pq_headers();
    test_forwarding_untrusted_peer();
    test_forwarding_trusted_peer();
    test_forwarding_real_ip_resolution();
    test_forwarding_limits_and_injection();
    return 0;
}
