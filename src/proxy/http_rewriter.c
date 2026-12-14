/**
 * @file http_rewriter.c
 * @brief Streaming HTTP/1.x request rewriter (see http_rewriter.h)
 *
 * Framing rules follow RFC 9112 §6 (message body length) and §7.1 (chunked
 * transfer coding); anything ambiguous is rejected rather than guessed, since
 * a disagreement between this proxy and the backend about where a request
 * ends is exactly what request smuggling exploits.
 *
 * @author Vamshi Krishna Doddikadi
 */

#include "http_rewriter.h"
#include "../security/cidr.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define PQ_RW_MAX_LINE 4096  /* chunk-size line or single trailer line */
#define PQ_RW_MAX_XFF_LINES 16   /* X-Forwarded-For field lines per request */
#define PQ_RW_MAX_XFF_HOPS  64   /* chain elements examined for X-Real-IP */
#define PQ_RW_MAX_INFLIGHT 256   /* unanswered requests whose responses are followed */
#define PQ_RW_MAX_RLINE    1024  /* kept prefix of one response line */

typedef enum {
    ST_HEAD,         /* accumulating a request head                 */
    ST_BODY,         /* forwarding a Content-Length body            */
    ST_CHUNK_SIZE,   /* reading a chunk-size line                   */
    ST_CHUNK_DATA,   /* forwarding chunk data                       */
    ST_CHUNK_CRLF,   /* expecting the CRLF that ends chunk data     */
    ST_TRAILER,      /* reading trailer fields after the last chunk */
    ST_AWAIT,        /* Upgrade sent, waiting for the response      */
    ST_PASSTHROUGH,  /* byte-for-byte relay                         */
    ST_ERROR
} rw_state_t;

/* Response side: where the backend's byte stream is. */
typedef enum {
    RS_STATUS,       /* expecting a status line (a response boundary)  */
    RS_HEADERS,      /* reading response header fields                 */
    RS_BODY,         /* Content-Length body                            */
    RS_CHUNK_SIZE,
    RS_CHUNK_DATA,
    RS_CHUNK_CRLF,
    RS_TRAILER,
    RS_CLOSE,        /* body ends when the backend closes              */
    RS_TUNNEL,       /* after 101: opaque                              */
    RS_LOST          /* cannot be followed: boundaries unknown         */
} rs_state_t;

struct pq_http_rewriter {
    rw_state_t    st;
    int           err;
    int           head_begun;       /* bytes of the next request head (or empty lines) seen */
    unsigned long requests;
    uint64_t      cur_emitted;      /* bytes emitted for the current request */
    uint64_t      body_bytes;       /* body bytes of the current request received */

    unsigned char head[PQ_RW_MAX_HEAD];
    size_t        head_len;

    uint64_t      remaining;        /* ST_BODY / ST_CHUNK_DATA */
    int           crlf_pos;         /* ST_CHUNK_CRLF */
    unsigned char line[PQ_RW_MAX_LINE];
    size_t        line_len;
    size_t        trailer_bytes;

    int           await_after_body; /* request asked for Upgrade */
    unsigned char *pending;         /* client bytes received during ST_AWAIT */
    size_t        pending_len;

    /* Response tracking (pq_http_rewriter_on_response) */
    rs_state_t    rs;
    unsigned long responses;        /* complete final responses */
    unsigned char req_head[PQ_RW_MAX_INFLIGHT]; /* request n was HEAD, at n % MAX */
    int           rs_code;
    int           rs_cl_seen, rs_te, rs_chunked;
    uint64_t      rs_cl, rs_remaining;
    unsigned char rline[PQ_RW_MAX_RLINE];
    size_t        rline_len;
    int           rline_over;       /* the line was longer than rline */

    char          inject[PQ_RW_MAX_INJECT];
    size_t        inject_len;

    /* Forwarding mode (pq_http_rewriter_new_forwarding) */
    int           fwd;
    int           peer_trusted;     /* keep and extend the peer's forwarding headers */
    uint8_t       peer_addr[16];
    char          peer_text[64];
    pq_cidr_t     trusted[PQ_RW_MAX_TRUSTED];
    int           ntrusted;
    unsigned char out[PQ_RW_MAX_HEAD + PQ_RW_MAX_INJECT + 8];
};

/* ======================================================================== */
/* Character classes (RFC 9110 §5.6)                                        */
/* ======================================================================== */

static int is_alnum(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

static int is_tchar(unsigned char c) {
    return is_alnum(c) || (c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

/* field-vchar / SP / HTAB, including obs-text */
static int is_field_char(unsigned char c) {
    return c == '\t' || c == ' ' || (c >= 0x21 && c != 0x7f);
}

static int is_ows(unsigned char c) { return c == ' ' || c == '\t'; }

static int is_digit(unsigned char c) { return c >= '0' && c <= '9'; }

static int hexval(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int name_cmp(const unsigned char *name, size_t len, const char *lit, int sep) {
    size_t n = strlen(lit);
    if (len != n) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char a = name[i], b = (unsigned char)lit[i];
        if (sep && !is_alnum(a)) a = '-';
        if (a >= 'A' && a <= 'Z') a = (unsigned char)(a - 'A' + 'a');
        if (a != b) return 0;
    }
    return 1;
}

/* Exact, case-insensitive name comparison (what every backend does). */
static int name_is(const unsigned char *name, size_t len, const char *lit) {
    return name_cmp(name, len, lit, 0);
}

/* Case-insensitive comparison that treats every character other than a
 * letter or digit as '-', because CGI/FastCGI/WSGI-style backends map each of
 * them to '_' ("X_Forwarded_For" or "X.Forwarded.For" would otherwise smuggle
 * a spoofed HTTP_X_FORWARDED_FOR past the filter). Never used for framing:
 * backends do not read 'Content_Length' as Content-Length. */
static int name_eq(const unsigned char *name, size_t len, const char *lit) {
    return name_cmp(name, len, lit, 1);
}

/* A name with separators other than '-' ("X_Forwarded_For"). */
static int odd_spelling(const unsigned char *name, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (!is_alnum(name[i]) && name[i] != '-') return 1;
    }
    return 0;
}

/* Headers the proxy owns. */
typedef enum {
    MH_NONE = 0,
    MH_XFF,          /* X-Forwarded-For                                */
    MH_REAL_IP,      /* X-Real-IP                                      */
    MH_PROTO,        /* X-Forwarded-Proto                              */
    MH_KEEPABLE,     /* X-Forwarded-Host / -Port, Forwarded            */
    MH_PQ            /* X-PQ-*: describes this proxy's own handshake   */
} managed_kind_t;

static managed_kind_t managed_kind(const unsigned char *name, size_t len) {
    if (name_eq(name, len, "x-forwarded-for"))   return MH_XFF;
    if (name_eq(name, len, "x-real-ip"))         return MH_REAL_IP;
    if (name_eq(name, len, "x-forwarded-proto")) return MH_PROTO;
    if (name_eq(name, len, "x-forwarded-host") ||
        name_eq(name, len, "x-forwarded-port") ||
        name_eq(name, len, "forwarded"))         return MH_KEEPABLE;
    if (len >= 5 && name_eq(name, 5, "x-pq-"))   return MH_PQ;
    return MH_NONE;
}

static int is_managed_header(const unsigned char *name, size_t len) {
    return managed_kind(name, len) != MH_NONE;
}

/* ======================================================================== */
/* Helpers                                                                  */
/* ======================================================================== */

static int fail(pq_http_rewriter_t *rw, int code) {
    rw->st = ST_ERROR;
    rw->err = code;
    return code;
}

static int emit_or_fail(pq_http_rewriter_t *rw, pq_rw_emit_fn emit, void *ctx,
                        const void *data, size_t len) {
    if (len == 0) return PQ_RW_OK;
    if (emit(ctx, data, len) != 0) return fail(rw, PQ_RW_EMIT_FAILED);
    rw->cur_emitted += len;
    return PQ_RW_OK;
}

/* The backend owes a response it is known to be working on. */
static int owed(const pq_http_rewriter_t *rw) {
    return rw->requests > rw->responses && rw->rs != RS_LOST && rw->rs != RS_TUNNEL;
}

static void finish_request(pq_http_rewriter_t *rw) {
    rw->head_len = 0;
    rw->line_len = 0;
    rw->cur_emitted = 0;
    /* Wait for the Upgrade answer, unless the responses cannot be
     * followed: then no tunnel is ever opened and parsing simply goes on. */
    if (rw->await_after_body && rw->rs != RS_LOST) {
        rw->await_after_body = 0;
        rw->st = ST_AWAIT;
    } else {
        rw->await_after_body = 0;
        rw->st = ST_HEAD;
    }
}

/* Validate "name: value" (no CRLF). Returns length of the name, or 0 if the
 * line is not a well-formed field line. Sets v0..v1 to the trimmed value. */
static size_t parse_field_line(const unsigned char *line, size_t len,
                               size_t *v0, size_t *v1) {
    if (len == 0 || is_ows(line[0])) return 0;          /* obs-fold */
    if (memchr(line, '\r', len)) return 0;               /* bare CR */
    size_t c = 0;
    while (c < len && is_tchar(line[c])) c++;
    if (c == 0 || c >= len || line[c] != ':') return 0;  /* incl. "Name :" */
    size_t a = c + 1, b = len;
    while (a < b && is_ows(line[a])) a++;
    while (b > a && is_ows(line[b - 1])) b--;
    for (size_t i = a; i < b; i++) {
        if (!is_field_char(line[i])) return 0;
    }
    *v0 = a;
    *v1 = b;
    return c;
}

/* Iterate comma-separated list elements of a field value, trimming OWS and
 * stripping ";params". Returns 0 when exhausted. */
static int next_list_elem(const unsigned char *v, size_t len, size_t *pos,
                          const unsigned char **tok, size_t *tok_len) {
    while (*pos < len) {
        size_t s = *pos;
        while (*pos < len && v[*pos] != ',') (*pos)++;
        size_t e = *pos;
        if (*pos < len) (*pos)++;                        /* skip ',' */
        const unsigned char *semi = memchr(v + s, ';', e - s);
        if (semi) e = (size_t)(semi - v);
        while (s < e && is_ows(v[s])) s++;
        while (e > s && is_ows(v[e - 1])) e--;
        if (e > s) { *tok = v + s; *tok_len = e - s; return 1; }
    }
    return 0;
}

/* Every element of a comma-separated list is a bare token (empty elements
 * allowed): no parameters, quotes or inner whitespace. */
static int is_token_list(const unsigned char *v, size_t len) {
    size_t i = 0;
    while (i < len) {
        while (i < len && (is_ows(v[i]) || v[i] == ',')) i++;
        while (i < len && is_tchar(v[i])) i++;
        while (i < len && is_ows(v[i])) i++;
        if (i < len && v[i] != ',') return 0;
    }
    return 1;
}

/* Replace anything outside visible ASCII so a value can never inject
 * additional header lines. */
static void sanitize_value(char *dst, size_t dst_len, const char *src) {
    size_t j = 0;
    if (!src || !*src) src = "unknown";
    for (size_t i = 0; src[i] && j + 1 < dst_len; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[j++] = (c >= 0x21 && c <= 0x7e) ? (char)c : '_';
    }
    dst[j] = '\0';
}

/* ======================================================================== */
/* Forwarding headers                                                       */
/* ======================================================================== */

typedef struct { size_t off, len; } span_t;

/* Address of one X-Forwarded-For element: "a.b.c.d", "a.b.c.d:port", an
 * IPv6 address, "[v6]" or "[v6]:port". Returns 0 and fills @p addr, or -1. */
static int xff_elem_addr(const unsigned char *tok, size_t len, uint8_t addr[16]) {
    char b[64];
    if (len == 0 || len >= sizeof(b)) return -1;
    memcpy(b, tok, len);
    b[len] = '\0';
    char *a = b, *port = NULL;
    if (a[0] == '[') {
        char *rb = strchr(a, ']');
        if (!rb) return -1;
        *rb = '\0';
        a++;
        if (rb[1] == ':') port = rb + 2;
        else if (rb[1] != '\0') return -1;
    } else {
        char *c = strchr(a, ':');
        if (c && !strchr(c + 1, ':')) {                 /* IPv4:port */
            *c = '\0';
            port = c + 1;
        }
    }
    if (port) {
        size_t pl = strlen(port);
        if (pl == 0 || pl > 5) return -1;
        for (size_t k = 0; k < pl; k++) {
            if (port[k] < '0' || port[k] > '9') return -1;
        }
    }
    return pq_cidr_parse_addr(a, addr) < 0 ? -1 : 0;
}

/* Client address for X-Real-IP behind trusted proxies: the right-most
 * element of "<X-Forwarded-For chain>, <peer>" that is not a trusted proxy
 * (or the left-most one if all are). An element that is not a valid address
 * ends the walk at the trusted hop that reported it, so unvalidated text
 * never becomes X-Real-IP. Only the last PQ_RW_MAX_XFF_HOPS elements are
 * examined. */
static void resolve_client(const pq_http_rewriter_t *rw, const unsigned char *h,
                           const span_t *xff, int nxff, uint8_t out[16]) {
    const unsigned char *tok[PQ_RW_MAX_XFF_HOPS];
    size_t tlen[PQ_RW_MAX_XFF_HOPS];
    int count = 0;
    for (int i = 0; i < nxff; i++) {
        size_t p = 0;
        const unsigned char *t;
        size_t l;
        while (next_list_elem(h + xff[i].off, xff[i].len, &p, &t, &l)) {
            tok[count % PQ_RW_MAX_XFF_HOPS] = t;
            tlen[count % PQ_RW_MAX_XFF_HOPS] = l;
            count++;
        }
    }

    memcpy(out, rw->peer_addr, 16);
    int oldest = count > PQ_RW_MAX_XFF_HOPS ? count - PQ_RW_MAX_XFF_HOPS : 0;
    for (int k = count - 1; k >= oldest; k--) {
        uint8_t a[16];
        int slot = k % PQ_RW_MAX_XFF_HOPS;
        if (xff_elem_addr(tok[slot], tlen[slot], a) != 0) return;
        memcpy(out, a, 16);
        if (!pq_cidr_list_match(rw->trusted, rw->ntrusted, a)) return;
    }
}

/* ======================================================================== */
/* Request head                                                             */
/* ======================================================================== */

/* Bounds-checked append to the rebuilt request head. */
#define OUT_APPEND(data, len) do {                                          \
        size_t _l = (len);                                                  \
        if (olen + _l > sizeof(rw->out)) return fail(rw, PQ_RW_TOO_LARGE);  \
        memcpy(o + olen, (data), _l);                                       \
        olen += _l;                                                         \
    } while (0)

static int process_head(pq_http_rewriter_t *rw, pq_rw_emit_fn emit, void *ctx) {
    const unsigned char *h = rw->head;
    size_t n = rw->head_len;                 /* ends with CRLF CRLF */
    unsigned char *o = rw->out;
    size_t olen = 0;
    rw->head_begun = 0;

    /* ---- request-line: method SP request-target SP HTTP-version ---- */
    const unsigned char *lf = memchr(h, '\n', n);
    size_t rl_len = (size_t)(lf - h) - 1;
    if (memchr(h, '\r', rl_len)) return fail(rw, PQ_RW_BAD_REQUEST);

    size_t i = 0;
    while (i < rl_len && is_tchar(h[i])) i++;
    size_t method_len = i;
    if (method_len == 0 || method_len > 32 || i >= rl_len || h[i] != ' ')
        return fail(rw, PQ_RW_BAD_REQUEST);
    size_t t0 = ++i;
    while (i < rl_len && h[i] > 0x20 && h[i] != 0x7f) i++;
    size_t target_len = i - t0;
    if (target_len == 0 || i >= rl_len || h[i] != ' ')
        return fail(rw, PQ_RW_BAD_REQUEST);
    const unsigned char *ver = h + i + 1;
    size_t ver_len = rl_len - i - 1;

    /* Only HTTP/1.x: the h2c prior-knowledge preface ("PRI * HTTP/2.0")
     * would carry requests this rewriter cannot see. */
    int v11;
    if (ver_len == 8 && memcmp(ver, "HTTP/1.1", 8) == 0) {
        v11 = 1;
    } else if (ver_len == 8 && memcmp(ver, "HTTP/1.0", 8) == 0) {
        v11 = 0;
    } else {
        return fail(rw, PQ_RW_BAD_REQUEST);
    }

    /* A reverse proxy has no use for CONNECT, and a backend that answers
     * it with 2xx while it keeps parsing HTTP would get every later byte
     * unrewritten if that opened a tunnel. */
    if (method_len == 7 && memcmp(h, "CONNECT", 7) == 0)
        return fail(rw, PQ_RW_METHOD_NOT_ALLOWED);
    int is_head = (method_len == 4 && memcmp(h, "HEAD", 4) == 0);

    OUT_APPEND(h, rl_len + 2);

    /* ---- header fields ---- */
    int host_count = 0, has_cl = 0, has_te = 0;
    int chunked_count = 0, last_chunked = 0;
    int has_upgrade = 0, conn_upgrade = 0;
    uint64_t cl = 0;
    span_t xff[PQ_RW_MAX_XFF_LINES];
    int nxff = 0, saw_proto = 0;

    size_t pos = rl_len + 2;
    for (;;) {
        const unsigned char *e = memchr(h + pos, '\n', n - pos);
        size_t line_end = (size_t)(e - h) - 1;          /* index of '\r' */
        if (line_end == pos) break;                     /* empty line */
        const unsigned char *line = h + pos;
        size_t llen = line_end - pos;
        size_t v0, v1;
        size_t nlen = parse_field_line(line, llen, &v0, &v1);
        if (nlen == 0) return fail(rw, PQ_RW_BAD_REQUEST);
        const unsigned char *val = line + v0;
        size_t vlen = v1 - v0;
        pos = line_end + 2;

        managed_kind_t mk = managed_kind(line, nlen);
        if (mk != MH_NONE) {
            /* Client-supplied values are dropped, unless the peer is a
             * trusted proxy whose forwarding headers are kept and extended.
             * X-Real-IP and X-PQ-* are always set by this proxy alone, and
             * other spellings ("X_Forwarded_For", "X.Forwarded.For") are
             * always dropped: a load balancer maintains only the real names
             * and passes the others through from its client. */
            if (!rw->peer_trusted || mk == MH_REAL_IP || mk == MH_PQ ||
                odd_spelling(line, nlen))
                continue;
            if (mk == MH_XFF) {
                if (vlen == 0) continue;
                if (nxff >= PQ_RW_MAX_XFF_LINES) return fail(rw, PQ_RW_BAD_REQUEST);
                xff[nxff].off = (size_t)(val - h);
                xff[nxff].len = vlen;
                nxff++;
                continue;
            }
            if (mk == MH_PROTO) saw_proto = 1;
            OUT_APPEND(line, llen + 2);
            continue;
        }

        if (name_is(line, nlen, "host")) {
            host_count++;
        } else if (name_is(line, nlen, "content-length")) {
            if (vlen == 0 || vlen > 19) return fail(rw, PQ_RW_BAD_REQUEST);
            uint64_t v = 0;
            for (size_t k = 0; k < vlen; k++) {
                if (val[k] < '0' || val[k] > '9') return fail(rw, PQ_RW_BAD_REQUEST);
                v = v * 10 + (uint64_t)(val[k] - '0');
            }
            if (has_cl) {
                if (v != cl) return fail(rw, PQ_RW_BAD_REQUEST);
                continue;                               /* drop identical duplicate */
            }
            has_cl = 1;
            cl = v;
        } else if (name_is(line, nlen, "transfer-encoding")) {
            /* "chunked" takes no parameters; codings are bare tokens */
            if (!is_token_list(val, vlen)) return fail(rw, PQ_RW_BAD_REQUEST);
            has_te = 1;
            size_t p = 0;
            const unsigned char *tok;
            size_t tlen;
            while (next_list_elem(val, vlen, &p, &tok, &tlen)) {
                last_chunked = (tlen == 7 && strncasecmp((const char *)tok, "chunked", 7) == 0);
                if (last_chunked) chunked_count++;
            }
        } else if (name_eq(line, nlen, "content-length") ||
                   name_eq(line, nlen, "transfer-encoding")) {
            /* "Content_Length": framing for some backends, an unrelated
             * header for others (request smuggling either way). */
            return fail(rw, PQ_RW_BAD_REQUEST);
        } else if (name_eq(line, nlen, "http2-settings")) {
            continue;                                   /* h2c upgrade only */
        } else if (name_is(line, nlen, "upgrade")) {
            /* h2c is cleartext HTTP/2 (RFC 7540 §3.2): after its 101 the
             * requests could no longer be rewritten. Other protocols stay. */
            size_t start = olen;
            OUT_APPEND("Upgrade: ", 9);
            size_t first_tok = olen;
            size_t p = 0;
            const unsigned char *tok;
            size_t tlen;
            while (next_list_elem(val, vlen, &p, &tok, &tlen)) {
                if (tlen == 3 && strncasecmp((const char *)tok, "h2c", 3) == 0) continue;
                if (olen > first_tok) OUT_APPEND(", ", 2);
                OUT_APPEND(tok, tlen);
            }
            if (olen == first_tok) {
                olen = start;
            } else {
                OUT_APPEND("\r\n", 2);
                has_upgrade = 1;
            }
            continue;
        } else if (name_is(line, nlen, "connection")) {
            /* Drop connection options that name proxy-owned headers, so an
             * intermediary cannot be told to strip them as hop-by-hop. */
            size_t start = olen;
            OUT_APPEND("Connection: ", 12);
            size_t first_tok = olen;
            size_t p = 0;
            const unsigned char *tok;
            size_t tlen;
            while (next_list_elem(val, vlen, &p, &tok, &tlen)) {
                if (is_managed_header(tok, tlen) || name_eq(tok, tlen, "http2-settings"))
                    continue;
                if (name_is(tok, tlen, "upgrade")) conn_upgrade = 1;
                if (olen > first_tok) OUT_APPEND(",", 1);
                OUT_APPEND(tok, tlen);
            }
            if (olen == first_tok) {
                olen = start;                           /* nothing left */
            } else {
                OUT_APPEND("\r\n", 2);
            }
            continue;
        }

        OUT_APPEND(line, llen + 2);                     /* incl. CRLF */
    }

    /* ---- framing decisions (RFC 9112 §3.2, §6.1, §6.3) ---- */
    if (host_count > 1 || (v11 && host_count == 0))
        return fail(rw, PQ_RW_BAD_REQUEST);
    if (has_te && has_cl) return fail(rw, PQ_RW_BAD_REQUEST);
    if (has_te && (!v11 || !last_chunked || chunked_count != 1))
        return fail(rw, PQ_RW_BAD_REQUEST);

    if (rw->fwd) {
        char real[64];
        uint8_t client[16];
        if (rw->peer_trusted) {
            resolve_client(rw, h, xff, nxff, client);
            if (pq_cidr_format_addr(client, real, sizeof(real)) != 0)
                snprintf(real, sizeof(real), "%s", rw->peer_text);
        } else {
            snprintf(real, sizeof(real), "%s", rw->peer_text);
        }
        OUT_APPEND("X-Forwarded-For: ", 17);
        for (int k = 0; k < nxff; k++) {
            OUT_APPEND(h + xff[k].off, xff[k].len);
            OUT_APPEND(", ", 2);
        }
        OUT_APPEND(rw->peer_text, strlen(rw->peer_text));
        OUT_APPEND("\r\nX-Real-IP: ", 13);
        OUT_APPEND(real, strlen(real));
        OUT_APPEND("\r\n", 2);
        if (!saw_proto) OUT_APPEND("X-Forwarded-Proto: https\r\n", 26);
    }
    OUT_APPEND(rw->inject, rw->inject_len);
    OUT_APPEND("\r\n", 2);

    int rc = emit_or_fail(rw, emit, ctx, o, olen);
    if (rc != PQ_RW_OK) return rc;
    /* Remember what the response must look like (HEAD: no body). */
    if (rw->rs != RS_TUNNEL && rw->requests - rw->responses >= PQ_RW_MAX_INFLIGHT)
        rw->rs = RS_LOST;
    rw->req_head[rw->requests % PQ_RW_MAX_INFLIGHT] = (unsigned char)is_head;
    rw->requests++;
    rw->body_bytes = 0;

    rw->await_after_body = has_upgrade && conn_upgrade;

    if (has_te) {
        rw->line_len = 0;
        rw->st = ST_CHUNK_SIZE;
    } else if (has_cl && cl > 0) {
        rw->remaining = cl;
        rw->st = ST_BODY;
    } else {
        finish_request(rw);
    }
    return PQ_RW_OK;
}

#undef OUT_APPEND

/* ======================================================================== */
/* Chunked body                                                             */
/* ======================================================================== */

static int process_chunk_size_line(pq_http_rewriter_t *rw, pq_rw_emit_fn emit, void *ctx) {
    const unsigned char *l = rw->line;
    size_t len = rw->line_len - 2;                      /* without CRLF */
    if (memchr(l, '\r', len)) return fail(rw, PQ_RW_BAD_REQUEST);

    uint64_t size = 0;
    size_t k = 0;
    int hv;
    while (k < len && (hv = hexval(l[k])) >= 0) {
        if (k >= 16) return fail(rw, PQ_RW_BAD_REQUEST);
        size = (size << 4) | (uint64_t)hv;
        k++;
    }
    if (k == 0) return fail(rw, PQ_RW_BAD_REQUEST);
    if (k < len) {
        size_t j = k;
        while (j < len && is_ows(l[j])) j++;            /* BWS */
        if (j >= len || l[j] != ';') return fail(rw, PQ_RW_BAD_REQUEST);
        for (; j < len; j++) {
            if (!is_field_char(l[j])) return fail(rw, PQ_RW_BAD_REQUEST);
        }
    }

    int rc = emit_or_fail(rw, emit, ctx, rw->line, rw->line_len);
    if (rc != PQ_RW_OK) return rc;
    rw->line_len = 0;
    if (size == 0) {
        rw->trailer_bytes = 0;
        rw->st = ST_TRAILER;
    } else {
        rw->remaining = size;
        rw->st = ST_CHUNK_DATA;
    }
    return PQ_RW_OK;
}

static int process_trailer_line(pq_http_rewriter_t *rw, pq_rw_emit_fn emit, void *ctx) {
    rw->trailer_bytes += rw->line_len;
    if (rw->trailer_bytes > PQ_RW_MAX_HEAD) return fail(rw, PQ_RW_TOO_LARGE);

    if (rw->line_len == 2) {                            /* end of trailer section */
        int rc = emit_or_fail(rw, emit, ctx, "\r\n", 2);
        if (rc != PQ_RW_OK) return rc;
        finish_request(rw);
        return PQ_RW_OK;
    }
    size_t v0, v1;
    size_t nlen = parse_field_line(rw->line, rw->line_len - 2, &v0, &v1);
    if (nlen == 0) return fail(rw, PQ_RW_BAD_REQUEST);
    size_t len = rw->line_len;
    rw->line_len = 0;
    if (is_managed_header(rw->line, nlen)) return PQ_RW_OK;
    return emit_or_fail(rw, emit, ctx, rw->line, len);
}

/* Accumulate one CRLF-terminated line into rw->line. Returns 1 when a full
 * line is available, 0 if more input is needed, <0 on error. */
static int take_line(pq_http_rewriter_t *rw, const unsigned char *in, size_t len,
                     size_t *i) {
    const unsigned char *lf = memchr(in + *i, '\n', len - *i);
    size_t take = lf ? (size_t)(lf - (in + *i)) + 1 : len - *i;
    if (rw->line_len + take > sizeof(rw->line)) return -1;
    memcpy(rw->line + rw->line_len, in + *i, take);
    rw->line_len += take;
    *i += take;
    if (!lf) return 0;
    if (rw->line_len < 2 || rw->line[rw->line_len - 2] != '\r') return -1;
    return 1;
}

/* ======================================================================== */
/* Public API                                                               */
/* ======================================================================== */

pq_http_rewriter_t *pq_http_rewriter_new(const char *inject) {
    size_t ilen = inject ? strlen(inject) : 0;
    if (ilen >= PQ_RW_MAX_INJECT) return NULL;
    pq_http_rewriter_t *rw = calloc(1, sizeof(*rw));
    if (!rw) return NULL;
    rw->st = ST_HEAD;
    rw->rs = RS_STATUS;
    if (ilen) memcpy(rw->inject, inject, ilen);
    rw->inject_len = ilen;
    return rw;
}

pq_http_rewriter_t *pq_http_rewriter_new_forwarding(const char *peer_ip,
                                                    const pq_cidr_t *trusted,
                                                    int ntrusted, const char *extra) {
    if (ntrusted < 0 || ntrusted > PQ_RW_MAX_TRUSTED || (ntrusted > 0 && !trusted))
        return NULL;
    pq_http_rewriter_t *rw = pq_http_rewriter_new(extra);
    if (!rw) return NULL;
    rw->fwd = 1;
    if (pq_cidr_parse_addr(peer_ip, rw->peer_addr) >= 0 &&
        pq_cidr_format_addr(rw->peer_addr, rw->peer_text, sizeof(rw->peer_text)) == 0) {
        if (ntrusted > 0) {
            memcpy(rw->trusted, trusted, (size_t)ntrusted * sizeof(*trusted));
            rw->ntrusted = ntrusted;
            rw->peer_trusted = pq_cidr_list_match(rw->trusted, ntrusted, rw->peer_addr);
        }
    } else {
        sanitize_value(rw->peer_text, sizeof(rw->peer_text), peer_ip);
    }
    return rw;
}

void pq_http_rewriter_free(pq_http_rewriter_t *rw) {
    if (!rw) return;
    free(rw->pending);
    free(rw);
}

int pq_http_rewriter_feed(pq_http_rewriter_t *rw, const unsigned char *in,
                          size_t len, pq_rw_emit_fn emit, void *ctx) {
    if (!rw || !emit) return PQ_RW_EMIT_FAILED;
    if (rw->st == ST_ERROR) return rw->err;

    size_t i = 0;
    while (i < len) {
        int rc;
        switch (rw->st) {
        case ST_PASSTHROUGH:
            return emit_or_fail(rw, emit, ctx, in + i, len - i);

        case ST_AWAIT: {
            size_t n = len - i;
            if (rw->pending_len + n > PQ_RW_MAX_HEAD) return fail(rw, PQ_RW_TOO_LARGE);
            if (!rw->pending) {
                rw->pending = malloc(PQ_RW_MAX_HEAD);
                if (!rw->pending) return fail(rw, PQ_RW_EMIT_FAILED);
            }
            memcpy(rw->pending + rw->pending_len, in + i, n);
            rw->pending_len += n;
            return PQ_RW_OK;
        }

        case ST_HEAD: {
            if (rw->head_len == 0) {
                /* RFC 9112 §2.2: ignore empty lines before a request-line.
                 * They count for the head timer, unless they follow a
                 * request whose answer is still owed (old clients send one
                 * after a POST body). */
                size_t i0 = i;
                while (i < len && (in[i] == '\r' || in[i] == '\n')) i++;
                if (i > i0 && !owed(rw)) rw->head_begun = 1;
                if (i == len) return PQ_RW_OK;
                rw->head_begun = 1;
                /* A request-line starts with a method token. Anything else
                 * (leading whitespace, a binary protocol) is not HTTP/1.x
                 * and must not reach the backend unrewritten. */
                if (!is_tchar(in[i])) return fail(rw, PQ_RW_BAD_REQUEST);
            }
            size_t old = rw->head_len;
            size_t room = PQ_RW_MAX_HEAD - old;
            size_t take = (len - i < room) ? len - i : room;
            memcpy(rw->head + old, in + i, take);

            size_t term = 0;
            for (size_t k = old; k < old + take; k++) {
                if (rw->head[k] != '\n') continue;
                if (k == 0 || rw->head[k - 1] != '\r') return fail(rw, PQ_RW_BAD_REQUEST);
                if (k >= 3 && rw->head[k - 2] == '\n' && rw->head[k - 3] == '\r') {
                    term = k + 1;
                    break;
                }
            }
            if (!term) {
                rw->head_len = old + take;
                i += take;
                if (rw->head_len >= PQ_RW_MAX_HEAD) return fail(rw, PQ_RW_TOO_LARGE);
                continue;
            }
            rw->head_len = term;
            i += term - old;
            rc = process_head(rw, emit, ctx);
            if (rc != PQ_RW_OK) return rc;
            continue;
        }

        case ST_BODY:
        case ST_CHUNK_DATA: {
            size_t n = len - i;
            if ((uint64_t)n > rw->remaining) n = (size_t)rw->remaining;
            rc = emit_or_fail(rw, emit, ctx, in + i, n);
            if (rc != PQ_RW_OK) return rc;
            i += n;
            rw->remaining -= n;
            rw->body_bytes += n;
            if (rw->remaining == 0) {
                if (rw->st == ST_BODY) {
                    finish_request(rw);
                } else {
                    rw->crlf_pos = 0;
                    rw->st = ST_CHUNK_CRLF;
                }
            }
            continue;
        }

        case ST_CHUNK_CRLF: {
            unsigned char c = in[i++];
            rw->body_bytes++;
            if (rw->crlf_pos == 0) {
                if (c != '\r') return fail(rw, PQ_RW_BAD_REQUEST);
                rw->crlf_pos = 1;
            } else {
                if (c != '\n') return fail(rw, PQ_RW_BAD_REQUEST);
                rc = emit_or_fail(rw, emit, ctx, "\r\n", 2);
                if (rc != PQ_RW_OK) return rc;
                rw->line_len = 0;
                rw->st = ST_CHUNK_SIZE;
            }
            continue;
        }

        case ST_CHUNK_SIZE:
        case ST_TRAILER: {
            size_t i0 = i;
            int got = take_line(rw, in, len, &i);
            rw->body_bytes += i - i0;
            if (got < 0) return fail(rw, PQ_RW_BAD_REQUEST);
            if (got == 0) continue;
            rc = (rw->st == ST_CHUNK_SIZE) ? process_chunk_size_line(rw, emit, ctx)
                                           : process_trailer_line(rw, emit, ctx);
            if (rc != PQ_RW_OK) return rc;
            continue;
        }

        case ST_ERROR:
        default:
            return rw->err ? rw->err : PQ_RW_BAD_REQUEST;
        }
    }
    return PQ_RW_OK;
}

/* ======================================================================== */
/* Response tracking                                                        */
/* ======================================================================== */

/* The response to the pending Upgrade request is known: open the
 * tunnel, or resume parsing the client bytes held back meanwhile. */
static int settle_await(pq_http_rewriter_t *rw, int tunnel, pq_rw_emit_fn emit, void *ctx) {
    unsigned char *pend = rw->pending;
    size_t pend_len = rw->pending_len;
    rw->pending = NULL;
    rw->pending_len = 0;

    int rc = PQ_RW_OK;
    if (tunnel) {
        rw->st = ST_PASSTHROUGH;
        rw->rs = RS_TUNNEL;
        if (pend_len) rc = emit_or_fail(rw, emit, ctx, pend, pend_len);
    } else {
        rw->st = ST_HEAD;
        rw->head_len = 0;
        if (pend_len) rc = pq_http_rewriter_feed(rw, pend, pend_len, emit, ctx);
    }
    free(pend);
    return rc;
}

static void response_done(pq_http_rewriter_t *rw) {
    rw->responses++;
    rw->rs = RS_STATUS;
}

static void status_line(pq_http_rewriter_t *rw, const unsigned char *l, size_t n) {
    if (n == 0) return;                                 /* stray empty line */
    if (rw->responses >= rw->requests ||                /* nobody asked */
        n < 12 || memcmp(l, "HTTP/1.", 7) != 0 || (l[7] != '0' && l[7] != '1') ||
        l[8] != ' ' || !is_digit(l[9]) || !is_digit(l[10]) || !is_digit(l[11]) ||
        (n > 12 && l[12] != ' ')) {
        rw->rs = RS_LOST;
        return;
    }
    rw->rs_code = (l[9] - '0') * 100 + (l[10] - '0') * 10 + (l[11] - '0');
    rw->rs_cl_seen = rw->rs_te = rw->rs_chunked = 0;
    rw->rs_cl = 0;
    rw->rs = RS_HEADERS;
}

static void header_line(pq_http_rewriter_t *rw, const unsigned char *l, size_t n) {
    if (is_ows(l[0])) return;                           /* obs-fold continuation */
    const unsigned char *colon = memchr(l, ':', n);
    if (!colon) { rw->rs = RS_LOST; return; }
    size_t nl = (size_t)(colon - l), a = nl + 1, b = n;
    while (a < b && is_ows(l[a])) a++;
    while (b > a && is_ows(l[b - 1])) b--;

    if (name_is(l, nl, "content-length")) {
        uint64_t v = 0;
        if (rw->rline_over || a == b || b - a > 19) { rw->rs = RS_LOST; return; }
        for (size_t k = a; k < b; k++) {
            if (l[k] < '0' || l[k] > '9') { rw->rs = RS_LOST; return; }
            v = v * 10 + (uint64_t)(l[k] - '0');
        }
        if (rw->rs_cl_seen && v != rw->rs_cl) { rw->rs = RS_LOST; return; }
        rw->rs_cl_seen = 1;
        rw->rs_cl = v;
    } else if (name_is(l, nl, "transfer-encoding")) {
        if (rw->rline_over) { rw->rs = RS_LOST; return; }
        size_t p = 0;
        const unsigned char *tok;
        size_t tlen;
        rw->rs_te = 1;
        while (next_list_elem(l + a, b - a, &p, &tok, &tlen))
            rw->rs_chunked = (tlen == 7 && strncasecmp((const char *)tok, "chunked", 7) == 0);
    }
}

/* End of a response head (RFC 9112 §6.3). */
static int end_of_head(pq_http_rewriter_t *rw, pq_rw_emit_fn emit, void *ctx) {
    int code = rw->rs_code;
    int awaited = rw->st == ST_AWAIT && rw->responses + 1 == rw->requests;
    int tunnel = awaited && code == 101;

    if (tunnel) {
        rw->responses++;
        return settle_await(rw, 1, emit, ctx);
    }
    if (code == 101) {                       /* switched without being asked */
        rw->rs = RS_LOST;
        return awaited ? settle_await(rw, 0, emit, ctx) : PQ_RW_OK;
    }
    if (code < 200) {                        /* interim; the final response follows */
        rw->rs = RS_STATUS;
        return PQ_RW_OK;
    }
    if (rw->req_head[rw->responses % PQ_RW_MAX_INFLIGHT] || code == 204 || code == 304) {
        response_done(rw);
    } else if (rw->rs_te) {
        rw->rs = rw->rs_chunked ? RS_CHUNK_SIZE : RS_CLOSE;
    } else if (rw->rs_cl_seen) {
        if (rw->rs_cl == 0) {
            response_done(rw);
        } else {
            rw->rs_remaining = rw->rs_cl;
            rw->rs = RS_BODY;
        }
    } else {
        rw->rs = RS_CLOSE;
    }
    return awaited ? settle_await(rw, 0, emit, ctx) : PQ_RW_OK;
}

static void chunk_size_line(pq_http_rewriter_t *rw, const unsigned char *l, size_t n) {
    uint64_t size = 0;
    size_t k = 0;
    int hv;
    while (k < n && (hv = hexval(l[k])) >= 0) {
        if (k >= 16) { rw->rs = RS_LOST; return; }
        size = (size << 4) | (uint64_t)hv;
        k++;
    }
    if (k == 0 || (k < n && l[k] != ';' && !is_ows(l[k]))) { rw->rs = RS_LOST; return; }
    if (size == 0) {
        rw->rs = RS_TRAILER;
    } else {
        rw->rs_remaining = size;
        rw->rs = RS_CHUNK_DATA;
    }
}

/* Chunks whose framing lies entirely in d[i..len) are skipped in place: with
 * one-byte chunks a line copy per chunk cost ~6x the CPU. Anything else
 * (extensions, BWS, a split line) is left to the line parser. Returns the
 * new position. */
static size_t skip_chunks(pq_http_rewriter_t *rw, const unsigned char *d, size_t len, size_t i) {
    if (rw->rs == RS_CHUNK_CRLF) {
        if (len - i < 2 || d[i] != '\r' || d[i + 1] != '\n') return i;
        i += 2;
        rw->rs = RS_CHUNK_SIZE;
    }
    while (i < len) {
        uint64_t size = 0;
        size_t k = i;
        int hv;
        while (k < len && k - i < 16 && (hv = hexval(d[k])) >= 0) {
            size = (size << 4) | (uint64_t)hv;
            k++;
        }
        if (k == i || len - k < 2 || d[k] != '\r' || d[k + 1] != '\n') break;
        i = k + 2;
        if (size == 0) {
            rw->rs = RS_TRAILER;
            break;
        }
        if (len - i < 2 || size > len - i - 2 || d[i + size] != '\r' || d[i + size + 1] != '\n') {
            rw->rs_remaining = size;
            rw->rs = RS_CHUNK_DATA;
            break;
        }
        i += (size_t)size + 2;                          /* the whole chunk is here */
    }
    return i;
}

int pq_http_rewriter_on_response(pq_http_rewriter_t *rw, const unsigned char *data,
                                 size_t len, pq_rw_emit_fn emit, void *ctx) {
    if (!rw) return PQ_RW_OK;
    size_t i = 0;
    int rc = PQ_RW_OK;
    while (i < len && rc == PQ_RW_OK) {
        rs_state_t st = rw->rs;
        if (st == RS_CLOSE || st == RS_TUNNEL || st == RS_LOST) break;

        if (st == RS_BODY || st == RS_CHUNK_DATA) {
            size_t n = len - i;
            if ((uint64_t)n > rw->rs_remaining) n = (size_t)rw->rs_remaining;
            i += n;
            rw->rs_remaining -= n;
            if (rw->rs_remaining == 0) {
                if (st == RS_BODY) response_done(rw);
                else rw->rs = RS_CHUNK_CRLF;
            }
            continue;
        }

        if ((st == RS_CHUNK_SIZE || st == RS_CHUNK_CRLF) && rw->rline_len == 0 && !rw->rline_over) {
            size_t j = skip_chunks(rw, data, len, i);
            if (j != i) {
                i = j;
                continue;
            }
        }

        /* Line states: collect one LF-terminated line (CR stripped). */
        const unsigned char *lf = memchr(data + i, '\n', len - i);
        size_t take = lf ? (size_t)(lf - (data + i)) : len - i;
        size_t room = sizeof(rw->rline) - rw->rline_len;
        size_t copy = take < room ? take : room;
        memcpy(rw->rline + rw->rline_len, data + i, copy);
        rw->rline_len += copy;
        if (copy < take) rw->rline_over = 1;
        i += take + (lf ? 1 : 0);
        if (!lf) break;

        const unsigned char *l = rw->rline;
        size_t n = rw->rline_len;
        if (n > 0 && l[n - 1] == '\r') n--;
        switch (st) {
        case RS_STATUS:     status_line(rw, l, n); break;
        case RS_HEADERS:    if (n == 0) rc = end_of_head(rw, emit, ctx);
                            else header_line(rw, l, n);
                            break;
        case RS_CHUNK_SIZE: chunk_size_line(rw, l, n); break;
        case RS_CHUNK_CRLF: rw->rs = n == 0 ? RS_CHUNK_SIZE : RS_LOST; break;
        case RS_TRAILER:    if (n == 0) response_done(rw); break;
        default:            break;
        }
        rw->rline_len = 0;
        rw->rline_over = 0;
    }
    /* A stream that cannot be followed never opens a tunnel. */
    if (rc == PQ_RW_OK && rw->rs == RS_LOST && rw->st == ST_AWAIT)
        rc = settle_await(rw, 0, emit, ctx);
    return rc;
}

long pq_http_rewriter_unanswered(const pq_http_rewriter_t *rw) {
    if (!rw || rw->st == ST_PASSTHROUGH || rw->rs != RS_STATUS || rw->rline_len || rw->rline_over)
        return -1;
    return (long)(rw->requests - rw->responses);
}

unsigned long pq_http_rewriter_response_count(const pq_http_rewriter_t *rw) {
    return rw ? rw->responses : 0;
}

int pq_http_rewriter_idle(const pq_http_rewriter_t *rw) {
    if (!rw || rw->st == ST_PASSTHROUGH || rw->rs == RS_TUNNEL || rw->rs == RS_LOST) return 1;
    return rw->st == ST_HEAD && !rw->head_begun && pq_http_rewriter_unanswered(rw) == 0;
}

int pq_http_rewriter_in_head(const pq_http_rewriter_t *rw) {
    return rw && rw->st == ST_HEAD && rw->head_begun && !owed(rw);
}

long long pq_http_rewriter_body_received(const pq_http_rewriter_t *rw) {
    if (!rw) return -1;
    switch (rw->st) {
    case ST_BODY: case ST_CHUNK_SIZE: case ST_CHUNK_DATA: case ST_CHUNK_CRLF: case ST_TRAILER:
        return (long long)rw->body_bytes;
    default:
        return -1;
    }
}

long pq_http_rewriter_retract(pq_http_rewriter_t *rw, size_t buffered) {
    if (!rw || rw->st != ST_ERROR || rw->err == PQ_RW_EMIT_FAILED) return -1;
    if (rw->cur_emitted > buffered) return -1;
    long n = (long)rw->cur_emitted;
    if (n > 0) rw->requests--;              /* its head was counted */
    rw->cur_emitted = 0;
    return n;
}

int pq_http_rewriter_awaiting_response(const pq_http_rewriter_t *rw) {
    return rw && rw->st == ST_AWAIT;
}

int pq_http_rewriter_is_passthrough(const pq_http_rewriter_t *rw) {
    return rw && rw->st == ST_PASSTHROUGH;
}

unsigned long pq_http_rewriter_request_count(const pq_http_rewriter_t *rw) {
    return rw ? rw->requests : 0;
}

int pq_http_render_pq_headers(char *out, size_t out_len, const char *group,
                              const char *cipher, int is_pq) {
    char grp[128], ciph[128];
    sanitize_value(grp, sizeof(grp), group);
    sanitize_value(ciph, sizeof(ciph), cipher);
    int n = snprintf(out, out_len,
                     "X-PQ-KEM: %s\r\n"
                     "X-PQ-Group: %s\r\n"
                     "X-PQ-Cipher: %s\r\n",
                     is_pq ? grp : "none", grp, ciph);
    if (n < 0 || (size_t)n >= out_len) return -1;
    return n;
}
