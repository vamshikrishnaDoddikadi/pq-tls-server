/*
 * test_http_parser.c - Comprehensive tests for HTTP/1.1 parser
 *
 * Tests the incremental parsing of HTTP requests including headers,
 * methods, URIs, and edge cases.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <stdint.h>

/* Include the HTTP parser header */
#include "../src/http/http_parser.h"

/* Simple test framework macros */
#define TEST(name) static void name(void)
#define ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while(0)

#define PASS(name) printf("PASS: %s\n", name)

/* Test: Parse a simple GET request */
TEST(test_simple_get) {
    pq_http_request_t req;
    const char *data = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    size_t consumed = 0;

    pq_http_request_init(&req);

    pq_http_parse_status_t status = pq_http_request_parse(&req, data, strlen(data), &consumed);

    ASSERT(status == HTTP_PARSE_COMPLETE);
    ASSERT(req.method == HTTP_METHOD_GET);
    ASSERT(strcmp(req.uri, "/") == 0);
    ASSERT(req.version_major == 1);
    ASSERT(req.version_minor == 1);
    ASSERT(req.header_count == 1);

    const char *host = pq_http_request_get_header(&req, "Host");
    ASSERT(host != NULL);
    ASSERT(strcmp(host, "example.com") == 0);

    ASSERT(req.keep_alive == 1);  /* HTTP/1.1 defaults to keep-alive */

    PASS("test_simple_get");
}

/* Test: Parse POST with Content-Length */
TEST(test_post_with_content_length) {
    pq_http_request_t req;
    const char *data = "POST /api/submit HTTP/1.1\r\n"
                       "Host: api.example.com\r\n"
                       "Content-Length: 42\r\n\r\n";
    size_t consumed = 0;

    pq_http_request_init(&req);

    pq_http_parse_status_t status = pq_http_request_parse(&req, data, strlen(data), &consumed);

    ASSERT(status == HTTP_PARSE_COMPLETE);
    ASSERT(req.method == HTTP_METHOD_POST);
    ASSERT(strcmp(req.uri, "/api/submit") == 0);
    ASSERT(req.content_length == 42);
    ASSERT(req.chunked == 0);

    PASS("test_post_with_content_length");
}

/* Test: Parse request with Transfer-Encoding: chunked */
TEST(test_chunked_transfer) {
    pq_http_request_t req;
    const char *data = "POST /upload HTTP/1.1\r\n"
                       "Host: example.com\r\n"
                       "Transfer-Encoding: chunked\r\n\r\n";
    size_t consumed = 0;

    pq_http_request_init(&req);

    pq_http_parse_status_t status = pq_http_request_parse(&req, data, strlen(data), &consumed);

    ASSERT(status == HTTP_PARSE_COMPLETE);
    ASSERT(req.method == HTTP_METHOD_POST);
    ASSERT(req.chunked == 1);
    ASSERT(req.content_length == -1);

    PASS("test_chunked_transfer");
}

/* Test: Keep-alive detection (HTTP/1.1 default, HTTP/1.0 explicit) */
TEST(test_keep_alive_detection) {
    pq_http_request_t req;
    size_t consumed = 0;

    /* HTTP/1.1 defaults to keep-alive */
    pq_http_request_init(&req);
    const char *data_11 = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    pq_http_request_parse(&req, data_11, strlen(data_11), &consumed);
    ASSERT(req.keep_alive == 1);

    /* HTTP/1.0 defaults to close */
    pq_http_request_init(&req);
    const char *data_10 = "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";
    pq_http_request_parse(&req, data_10, strlen(data_10), &consumed);
    ASSERT(req.keep_alive == 0);

    /* Connection: close overrides HTTP/1.1 keep-alive default */
    pq_http_request_init(&req);
    const char *data_close = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
    pq_http_request_parse(&req, data_close, strlen(data_close), &consumed);
    ASSERT(req.keep_alive == 0);

    PASS("test_keep_alive_detection");
}

/* Test: Incremental parsing (byte-by-byte) */
TEST(test_incremental_parse) {
    pq_http_request_t req;
    const char *data = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    size_t total_len = strlen(data);

    pq_http_request_init(&req);

    /* Feed data one byte at a time */
    for (size_t i = 0; i < total_len - 1; i++) {
        size_t consumed = 0;
        pq_http_parse_status_t status = pq_http_request_parse(&req, data + i, 1, &consumed);
        ASSERT(status == HTTP_PARSE_INCOMPLETE || status == HTTP_PARSE_COMPLETE);
        if (status == HTTP_PARSE_COMPLETE) {
            break;
        }
    }

    /* Final byte should complete the parse */
    size_t consumed = 0;
    pq_http_parse_status_t status = pq_http_request_parse(&req, data + total_len - 1, 1, &consumed);
    ASSERT(status == HTTP_PARSE_COMPLETE);
    ASSERT(req.method == HTTP_METHOD_GET);

    PASS("test_incremental_parse");
}

/* Test: Parse request with multiple headers */
TEST(test_multiple_headers) {
    pq_http_request_t req;
    const char *data = "GET / HTTP/1.1\r\n"
                       "Host: example.com\r\n"
                       "User-Agent: TestClient/1.0\r\n"
                       "Accept: text/html\r\n"
                       "Accept-Encoding: gzip\r\n\r\n";
    size_t consumed = 0;

    pq_http_request_init(&req);

    pq_http_parse_status_t status = pq_http_request_parse(&req, data, strlen(data), &consumed);

    ASSERT(status == HTTP_PARSE_COMPLETE);
    ASSERT(req.header_count == 4);

    ASSERT(pq_http_request_get_header(&req, "Host") != NULL);
    ASSERT(pq_http_request_get_header(&req, "User-Agent") != NULL);
    ASSERT(pq_http_request_get_header(&req, "Accept") != NULL);
    ASSERT(pq_http_request_get_header(&req, "Accept-Encoding") != NULL);

    PASS("test_multiple_headers");
}

/* Test: pq_http_method_str for all methods */
TEST(test_method_strings) {
    ASSERT(strcmp(pq_http_method_str(HTTP_METHOD_GET), "GET") == 0);
    ASSERT(strcmp(pq_http_method_str(HTTP_METHOD_POST), "POST") == 0);
    ASSERT(strcmp(pq_http_method_str(HTTP_METHOD_PUT), "PUT") == 0);
    ASSERT(strcmp(pq_http_method_str(HTTP_METHOD_DELETE), "DELETE") == 0);
    ASSERT(strcmp(pq_http_method_str(HTTP_METHOD_PATCH), "PATCH") == 0);
    ASSERT(strcmp(pq_http_method_str(HTTP_METHOD_HEAD), "HEAD") == 0);
    ASSERT(strcmp(pq_http_method_str(HTTP_METHOD_OPTIONS), "OPTIONS") == 0);
    ASSERT(strcmp(pq_http_method_str(HTTP_METHOD_CONNECT), "CONNECT") == 0);

    PASS("test_method_strings");
}

/* Test: Malformed request detection */
TEST(test_malformed_request) {
    pq_http_request_t req;
    size_t consumed = 0;

    pq_http_request_init(&req);

    /* Invalid request line */
    const char *garbage = "GARBAGE\r\nBAD\r\n\r\n";
    pq_http_parse_status_t status = pq_http_request_parse(&req, garbage, strlen(garbage), &consumed);

    ASSERT(status == HTTP_PARSE_ERROR);

    PASS("test_malformed_request");
}

/* Test: Request reset and reparse */
TEST(test_request_reset) {
    pq_http_request_t req;
    size_t consumed = 0;

    /* Parse first request */
    pq_http_request_init(&req);
    const char *req1 = "GET /first HTTP/1.1\r\nHost: example.com\r\n\r\n";
    pq_http_request_parse(&req, req1, strlen(req1), &consumed);
    ASSERT(strcmp(req.uri, "/first") == 0);

    /* Reset */
    pq_http_request_reset(&req);

    /* Parse second request */
    const char *req2 = "POST /second HTTP/1.1\r\nHost: example.com\r\n\r\n";
    consumed = 0;
    pq_http_request_parse(&req, req2, strlen(req2), &consumed);
    ASSERT(strcmp(req.uri, "/second") == 0);
    ASSERT(req.method == HTTP_METHOD_POST);

    PASS("test_request_reset");
}

/* Test: Case-insensitive header lookup */
TEST(test_header_case_insensitive) {
    pq_http_request_t req;
    const char *data = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
    size_t consumed = 0;

    pq_http_request_init(&req);
    pq_http_request_parse(&req, data, strlen(data), &consumed);

    /* All these should find the header */
    ASSERT(pq_http_request_get_header(&req, "Host") != NULL);
    ASSERT(pq_http_request_get_header(&req, "host") != NULL);
    ASSERT(pq_http_request_get_header(&req, "HOST") != NULL);
    ASSERT(pq_http_request_get_header(&req, "HoSt") != NULL);

    /* Non-existent header */
    ASSERT(pq_http_request_get_header(&req, "NonExistent") == NULL);

    PASS("test_header_case_insensitive");
}

/* Test: Header overflow protection */
TEST(test_max_header_overflow) {
    pq_http_request_t req;
    size_t consumed = 0;

    pq_http_request_init(&req);

    /* Build a request with headers exceeding PQ_HTTP_MAX_HEADER_SIZE */
    char large_data[PQ_HTTP_MAX_HEADER_SIZE + 1024];
    size_t pos = 0;
    int ret = snprintf(large_data, sizeof(large_data), "%s", "GET / HTTP/1.1\r\nHost: example.com\r\n");
    if (ret > 0) pos = (size_t)ret;
    if (pos >= sizeof(large_data)) pos = sizeof(large_data) - 1;

    /* Add headers until we exceed the max */
    for (int i = 0; i < 100; i++) {
        ret = snprintf(large_data + pos, sizeof(large_data) - pos, "%s", "X-Custom-Header: value-with-some-data-to-make-it-longer\r\n");
        if (ret > 0) pos += (size_t)ret;
        if (pos >= sizeof(large_data)) pos = sizeof(large_data) - 1;
    }
    ret = snprintf(large_data + pos, sizeof(large_data) - pos, "%s", "\r\n");
    if (ret > 0) pos += (size_t)ret;

    pq_http_parse_status_t status = pq_http_request_parse(&req, large_data, strlen(large_data), &consumed);

    /* Should either error or complete, not crash */
    ASSERT(status == HTTP_PARSE_ERROR || status == HTTP_PARSE_COMPLETE);

    PASS("test_max_header_overflow");
}

/* ---- Request smuggling / strictness regression tests ---------------- */

/* Parse a complete request in one shot; returns the status */
static pq_http_parse_status_t parse_one(pq_http_request_t *req, const char *data, size_t len)
{
    size_t consumed = 0;
    pq_http_request_init(req);
    return pq_http_request_parse(req, data, len, &consumed);
}

#define PARSE_STR(req, s) parse_one((req), (s), strlen(s))

/* Test: header names must be tokens immediately followed by ':' */
TEST(test_header_name_must_be_token) {
    pq_http_request_t req;

    /* Whitespace before the colon: previously stored as "Transfer-Encoding "
       which escaped the TE checks and let CL+TE through (smuggling). */
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\n"
                           "Transfer-Encoding : chunked\r\n"
                           "Content-Length: 5\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\n"
                           "Content-Length\t: 5\r\n\r\n") == HTTP_PARSE_ERROR);

    /* Empty field name */
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\n: v\r\n\r\n") == HTTP_PARSE_ERROR);

    /* Space / separators / non-ASCII inside a name */
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\nBad Name: v\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\nX(y): v\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\nX-\xe9: v\r\n\r\n") == HTTP_PARSE_ERROR);

    /* No colon at all */
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\nNoColon\r\n\r\n") == HTTP_PARSE_ERROR);

    /* All tchar punctuation is accepted */
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\n"
                           "X!#$%&'*+-.^_`|~9: v\r\n\r\n") == HTTP_PARSE_COMPLETE);
    ASSERT(pq_http_request_get_header(&req, "X!#$%&'*+-.^_`|~9") != NULL);

    PASS("test_header_name_must_be_token");
}

/* Test: every line must end in CRLF; bare CR / bare LF / NUL rejected */
TEST(test_bare_cr_lf_rejected) {
    pq_http_request_t req;

    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\rX-Foo: b\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\nX-Foo: b\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\nX: \r\r\n\r\n") == HTTP_PARSE_ERROR);

    {
        static const char nul_req[] = "GET / HTTP/1.1\r\nHost: a\0b\r\n\r\n";
        ASSERT(parse_one(&req, nul_req, sizeof(nul_req) - 1) == HTTP_PARSE_ERROR);
    }

    /* Control characters in a field value */
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\x01" "b\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\x7f\r\n\r\n") == HTTP_PARSE_ERROR);

    /* HTAB and obs-text inside a value are fine (no ctype UB on high bytes) */
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\nX: a\tb \xff\xfe\r\n\r\n") == HTTP_PARSE_COMPLETE);
    ASSERT(strcmp(pq_http_request_get_header(&req, "X"), "a\tb \xff\xfe") == 0);

    PASS("test_bare_cr_lf_rejected");
}

/* Test: obs-fold continuation lines are rejected */
TEST(test_obs_fold_rejected) {
    pq_http_request_t req;

    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n  folded\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\nX-A: 1\r\n\tfolded\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\n Host: a\r\n\r\n") == HTTP_PARSE_ERROR);

    PASS("test_obs_fold_rejected");
}

/* Test: Content-Length must be 1*DIGIT without sign or overflow */
TEST(test_content_length_strict) {
    pq_http_request_t req;
    static const char *bad[] = {
        "+5", "-1", "5a", "0x10", "", "5 5", "5,5", "5, 5",
        "9223372036854775808", "99999999999999999999999",
    };
    char buf[256];

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(buf, sizeof(buf), "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: %s\r\n\r\n", bad[i]);
        if (PARSE_STR(&req, buf) != HTTP_PARSE_ERROR) {
            fprintf(stderr, "Content-Length '%s' accepted\n", bad[i]);
            ASSERT(0);
        }
    }

    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n") == HTTP_PARSE_COMPLETE);
    ASSERT(req.content_length == 0);
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length:  \t42 \t\r\n\r\n") == HTTP_PARSE_COMPLETE);
    ASSERT(req.content_length == 42);
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\n"
                           "Content-Length: 9223372036854775807\r\n\r\n") == HTTP_PARSE_COMPLETE);
    ASSERT(req.content_length == INT64_MAX);

    PASS("test_content_length_strict");
}

/* Test: duplicate Content-Length only allowed with identical values */
TEST(test_duplicate_content_length) {
    pq_http_request_t req;

    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\n"
                           "Content-Length: 5\r\ncontent-length: 6\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\n"
                           "Content-Length: 5\r\nContent-Length: 5\r\n\r\n") == HTTP_PARSE_COMPLETE);
    ASSERT(req.content_length == 5);

    PASS("test_duplicate_content_length");
}

/* Test: Transfer-Encoding must be exactly "chunked" */
TEST(test_transfer_encoding_strict) {
    pq_http_request_t req;
    static const char *bad[] = {
        "gzip, chunked", "chunked, gzip", "identity", "xchunked", "chunked;q=1",
        "chunked, chunked", "", "\"chunked\"",
    };
    char buf[256];

    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        snprintf(buf, sizeof(buf), "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: %s\r\n\r\n", bad[i]);
        if (PARSE_STR(&req, buf) != HTTP_PARSE_ERROR) {
            fprintf(stderr, "Transfer-Encoding '%s' accepted\n", bad[i]);
            ASSERT(0);
        }
    }

    /* Case-insensitive, surrounding OWS allowed */
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: \t ChUnKeD \t\r\n\r\n") == HTTP_PARSE_COMPLETE);
    ASSERT(req.chunked == 1);

    /* Repeated Transfer-Encoding field */
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\n"
                           "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n") == HTTP_PARSE_ERROR);

    /* CL + TE in either order */
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\n"
                           "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.1\r\nHost: a\r\n"
                           "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n") == HTTP_PARSE_ERROR);

    /* TE in an HTTP/1.0 request is faulty framing */
    ASSERT(PARSE_STR(&req, "POST / HTTP/1.0\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n") == HTTP_PARSE_ERROR);

    PASS("test_transfer_encoding_strict");
}

/* Test: more than one Host field line is rejected */
TEST(test_duplicate_host_rejected) {
    pq_http_request_t req;

    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1\r\nHost: a\r\n\r\n") == HTTP_PARSE_COMPLETE);
    ASSERT(req.host != NULL && strcmp(req.host, "a") == 0);

    PASS("test_duplicate_host_rejected");
}

/* Test: request line is method SP target SP HTTP/d.d exactly */
TEST(test_request_line_strict) {
    pq_http_request_t req;

    ASSERT(PARSE_STR(&req, "GET  / HTTP/1.1\r\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1 \r\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/1.1x\r\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / http/1.1\r\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET / HTTP/2.0\r\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, " GET / HTTP/1.1\r\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "G(T / HTTP/1.1\r\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET /a\x01 HTTP/1.1\r\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);
    ASSERT(PARSE_STR(&req, "GET /a\tb HTTP/1.1\r\nHost: a\r\n\r\n") == HTTP_PARSE_ERROR);

    ASSERT(PARSE_STR(&req, "PROPFIND /x HTTP/1.1\r\nHost: a\r\n\r\n") == HTTP_PARSE_COMPLETE);
    ASSERT(req.method == HTTP_METHOD_UNKNOWN);

    PASS("test_request_line_strict");
}

/* Test: feeding more data after completion does not re-parse headers */
TEST(test_parse_after_complete) {
    pq_http_request_t req;
    const char *head = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nab";
    size_t consumed = 0;

    pq_http_request_init(&req);
    ASSERT(pq_http_request_parse(&req, head, strlen(head), &consumed) == HTTP_PARSE_COMPLETE);
    ASSERT(consumed == strlen(head));
    ASSERT(req.header_count == 2);
    ASSERT(req._buf_len - req._body_offset == 2);

    ASSERT(pq_http_request_parse(&req, "c", 1, &consumed) == HTTP_PARSE_COMPLETE);
    ASSERT(consumed == 0);
    ASSERT(req.header_count == 2);
    ASSERT(req.content_length == 3);

    PASS("test_parse_after_complete");
}

/* Test (HTTP-10): a complete head followed in the same call by more than
 * the head buffer holds (body / pipelined data) parses, and *consumed tells
 * the caller where its part starts. */
TEST(test_head_plus_large_body_one_call) {
    static char data[PQ_HTTP_MAX_HEADER_SIZE + 600];
    const char *head = "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 8500\r\n\r\n";
    size_t hl = strlen(head), total = hl + 8500;
    ASSERT(total <= sizeof(data));
    memcpy(data, head, hl);
    memset(data + hl, 'b', 8500);

    pq_http_request_t req;
    size_t consumed = 0;
    pq_http_request_init(&req);
    ASSERT(pq_http_request_parse(&req, data, total, &consumed) == HTTP_PARSE_COMPLETE);
    ASSERT(req.content_length == 8500);
    ASSERT(consumed == PQ_HTTP_MAX_HEADER_SIZE && consumed < total);
    ASSERT(req._body_offset == hl);

    /* A head that really is too large is still refused. */
    static char big[PQ_HTTP_MAX_HEADER_SIZE + 100];
    memset(big, 'a', sizeof(big));
    memcpy(big, "GET / HTTP/1.1\r\nX: ", 19);
    pq_http_request_init(&req);
    ASSERT(pq_http_request_parse(&req, big, sizeof(big), &consumed) == HTTP_PARSE_ERROR);

    PASS("test_head_plus_large_body_one_call");
}

/* Run all HTTP parser tests */
int run_http_parser_tests(void) {
    test_simple_get();
    test_post_with_content_length();
    test_chunked_transfer();
    test_keep_alive_detection();
    test_incremental_parse();
    test_multiple_headers();
    test_method_strings();
    test_malformed_request();
    test_request_reset();
    test_header_case_insensitive();
    test_max_header_overflow();
    test_header_name_must_be_token();
    test_bare_cr_lf_rejected();
    test_obs_fold_rejected();
    test_content_length_strict();
    test_duplicate_content_length();
    test_transfer_encoding_strict();
    test_duplicate_host_rejected();
    test_request_line_strict();
    test_parse_after_complete();
    test_head_plus_large_body_one_call();

    return 0;
}
