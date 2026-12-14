/**
 * @file http_proxy.c
 * @brief Bidirectional TCP/HTTP proxy implementation
 */

#include "http_proxy.h"
#include "http_rewriter.h"

#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <limits.h>
#include <time.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include "../core/server_log.h"

#define PROXY_BUF_SIZE  65536  /* holds several 16 KiB TLS records */
#define RELAY_TICK_MS   1000   /* granularity of timeout / shutdown checks */
#define BODY_MIN_RATE   500    /* bytes/s a request body must average after
                                  the first header_timeout_ms */

/* ======================================================================== */
/* Connect to upstream                                                      */
/* ======================================================================== */

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int set_blocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
}

int pq_proxy_connect_upstream(const char *host, uint16_t port, int timeout_ms) {
    /* Resolve hostname */
    struct addrinfo hints, *res, *rp;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", port);

    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0) {
        /* SECURITY: Log upstream connection failures for debugging */
        pq_server_log(PQ_LOG_DEBUG, "proxy: getaddrinfo(%s:%s) failed: %s", host, port_str, gai_strerror(gai));
        return -1;
    }

    int fd = -1;
    int last_err = 0;
    for (rp = res; rp; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) {
            last_err = errno;
            pq_server_log(PQ_LOG_DEBUG, "proxy: socket() for %s failed: %s", host, strerror(errno));
            continue;
        }

        /* Non-blocking connect with timeout */
        set_nonblocking(fd);
        int ret = connect(fd, rp->ai_addr, rp->ai_addrlen);
        if (ret == 0) {
            /* Connected immediately */
            set_blocking(fd);
            break;
        }
        if (errno != EINPROGRESS) {
            last_err = errno;
            pq_server_log(PQ_LOG_DEBUG, "proxy: connect() to %s:%s failed: %s", host, port_str, strerror(errno));
            close(fd); fd = -1;
            continue;
        }

        /* Wait for connect to complete */
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        ret = poll(&pfd, 1, timeout_ms);
        if (ret <= 0) {
            last_err = (ret == 0) ? ETIMEDOUT : errno;
            pq_server_log(PQ_LOG_DEBUG, "proxy: poll() timeout connecting to %s:%s", host, port_str);
            close(fd); fd = -1;
            continue;
        }

        /* Check for connect errors */
        int err = 0;
        socklen_t elen = sizeof(err);
        getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen);
        if (err != 0) {
            last_err = err;
            pq_server_log(PQ_LOG_DEBUG, "proxy: SO_ERROR=%d connecting to %s:%s: %s", err, host, port_str, strerror(err));
            close(fd); fd = -1;
            continue;
        }

        set_blocking(fd);
        break;
    }

    freeaddrinfo(res);

    if (fd >= 0) {
        int opt = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
    } else {
        /* SECURITY: Log when all connection attempts fail */
        pq_server_log(PQ_LOG_DEBUG, "proxy: all connect attempts to %s:%s failed (last error: %s)",
               host, port_str, strerror(last_err));
    }

    return fd;
}


/* ======================================================================== */
/* I/O helpers                                                              */
/* ======================================================================== */

static long elapsed_ms(const struct timespec *since) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (long)(now.tv_sec - since->tv_sec) * 1000L +
           (long)(now.tv_nsec - since->tv_nsec) / 1000000L;
}

/* Wait for @p ev on a non-blocking socket. Fails once timeout_ms pass in
 * which the peer took none of the bytes queued for it: a peer that stops
 * reading cannot pin the thread forever, but a slow reader is not idle (a
 * full send buffer reports POLLOUT only after draining to about half, which
 * can take far longer than timeout_ms at a slow but steady rate). */
static int wait_io(int fd, short ev, int timeout_ms) {
    int q0 = -1;
#ifdef TIOCOUTQ
    if (ev == POLLOUT && ioctl(fd, TIOCOUTQ, &q0) != 0) q0 = -1;
#endif
    for (;;) {
        struct pollfd pfd = { .fd = fd, .events = ev };
        int r = poll(&pfd, 1, timeout_ms);
        if (r > 0 || (r < 0 && errno == EINTR)) return 0;
        if (r < 0 || q0 < 0) return -1;
#ifdef TIOCOUTQ
        int q;
        if (ioctl(fd, TIOCOUTQ, &q) != 0 || q >= q0) return -1;
        q0 = q;                                         /* progress */
#endif
    }
}

/* Write everything to a non-blocking socket (stalls bounded by wait_io). */
static int send_all(int fd, const void *data, size_t len, int timeout_ms) {
    const unsigned char *p = data;
    while (len > 0) {
        ssize_t w = send(fd, p, len, MSG_NOSIGNAL);
        if (w > 0) {
            p += w;
            len -= (size_t)w;
            continue;
        }
        if (w < 0 && errno == EINTR) continue;
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (wait_io(fd, POLLOUT, timeout_ms) == 0) continue;
            return -1;                                  /* timed out */
        }
        return -1;
    }
    return 0;
}

static int ssl_write_all(SSL *ssl, const void *data, size_t len, int timeout_ms) {
    const unsigned char *p = data;
    int fd = SSL_get_fd(ssl);
    while (len > 0) {
        int chunk = len > (size_t)INT_MAX ? INT_MAX : (int)len;
        int w = SSL_write(ssl, p, chunk);
        if (w > 0) {
            p += w;
            len -= (size_t)w;
            continue;
        }
        int e = SSL_get_error(ssl, w);
        short ev = (e == SSL_ERROR_WANT_WRITE) ? POLLOUT
                 : (e == SSL_ERROR_WANT_READ)  ? POLLIN : 0;
        if (!ev) { ERR_clear_error(); return -1; }
        if (wait_io(fd, ev, timeout_ms) != 0) return -1;
    }
    return 0;
}

void pq_proxy_send_status(SSL *ssl, int status, int timeout_ms) {
    const char *reason;
    switch (status) {
    case 400: reason = "Bad Request"; break;
    case 405: reason = "Method Not Allowed"; break;
    case 408: reason = "Request Timeout"; break;
    case 431: reason = "Request Header Fields Too Large"; break;
    case 502: reason = "Bad Gateway"; break;
    case 503: reason = "Service Unavailable"; break;
    case 504: reason = "Gateway Timeout"; break;
    default:  reason = "Error"; break;
    }
    char resp[256];
    int body_len = (int)strlen(reason) + 2;
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 %d %s\r\n%sContent-Type: text/plain\r\n"
                     "Content-Length: %d\r\nConnection: close\r\n\r\n%s\r\n",
                     status, reason,
                     status == 405 ? "Allow: GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH\r\n" : "",
                     body_len, reason);
    if (n > 0 && (size_t)n < sizeof(resp))
        (void)ssl_write_all(ssl, resp, (size_t)n, timeout_ms);
}

/* Backend transport: a plain socket or a TLS session over it. */
typedef struct {
    int  fd;
    SSL *ssl;           /* NULL: plain TCP / unix socket */
    int  want_write;    /* the last SSL_read needs the socket writable */
} backend_t;

static int backend_write_all(const backend_t *b, const void *data, size_t len, int timeout_ms) {
    return b->ssl ? ssl_write_all(b->ssl, data, len, timeout_ms)
                  : send_all(b->fd, data, len, timeout_ms);
}

/* Buffered writer for rewritten client data (coalesces small pieces such
 * as chunk-size lines into few writes / TLS records). */
typedef struct {
    const backend_t *be;
    int            timeout_ms;
    unsigned char *buf;
    size_t         len;
    size_t         cap;
} backend_out_t;

static int out_flush(backend_out_t *o) {
    if (o->len == 0) return 0;
    int r = backend_write_all(o->be, o->buf, o->len, o->timeout_ms);
    o->len = 0;
    return r;
}

static int out_emit(void *ctx, const void *data, size_t len) {
    backend_out_t *o = ctx;
    if (o->len + len > o->cap) {
        if (out_flush(o) != 0) return -1;
        if (len > o->cap) return backend_write_all(o->be, data, len, o->timeout_ms);
    }
    memcpy(o->buf + o->len, data, len);
    o->len += len;
    return 0;
}

/* True if SSL_read's failure means the peer finished sending (close_notify,
 * or a TCP FIN without one), as opposed to a protocol error. */
static int tls_eof_error(int ssl_err) {
    if (ssl_err == SSL_ERROR_ZERO_RETURN) return 1;
    if (ssl_err == SSL_ERROR_SYSCALL && ERR_peek_error() == 0) return 1;
#ifdef SSL_R_UNEXPECTED_EOF_WHILE_READING
    if (ssl_err == SSL_ERROR_SSL &&
        ERR_GET_REASON(ERR_peek_error()) == SSL_R_UNEXPECTED_EOF_WHILE_READING)
        return 1;
#endif
    return 0;
}

/* Read from the backend: >0 bytes, 0 when it finished sending, -1 on
 * error, -2 when nothing is available right now. */
static ssize_t backend_read(backend_t *b, void *buf, size_t len) {
    if (!b->ssl) {
        ssize_t n = recv(b->fd, buf, len, 0);
        if (n >= 0) return n;
        return (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) ? -2 : -1;
    }
    b->want_write = 0;
    int n = SSL_read(b->ssl, buf, len > (size_t)INT_MAX ? INT_MAX : (int)len);
    if (n > 0) return n;
    int e = SSL_get_error(b->ssl, n);
    ssize_t r;
    if (e == SSL_ERROR_WANT_READ) {
        r = -2;
    } else if (e == SSL_ERROR_WANT_WRITE) {
        b->want_write = 1;
        r = -2;
    } else {
        r = tls_eof_error(e) ? 0 : -1;
    }
    ERR_clear_error();
    return r;
}

/* Tell the client the backend finished sending (close_notify); the client
 * may keep sending. */
static void ssl_close_notify(SSL *ssl, int timeout_ms) {
    for (;;) {
        int r = SSL_shutdown(ssl);
        if (r >= 0 || SSL_get_error(ssl, r) != SSL_ERROR_WANT_WRITE) break;
        struct pollfd pfd = { .fd = SSL_get_fd(ssl), .events = POLLOUT };
        if (poll(&pfd, 1, timeout_ms) <= 0) break;
    }
    ERR_clear_error();
}

/* Pass a client half-close on: TCP FIN, or close_notify on a TLS backend
 * (the backend can still send its response afterwards). */
static void backend_shutdown_write(const backend_t *b) {
    if (b->ssl) {
        SSL_shutdown(b->ssl);
        ERR_clear_error();
    } else {
        shutdown(b->fd, SHUT_WR);
    }
}

/* ======================================================================== */
/* TLS to backends                                                          */
/* ======================================================================== */

static int is_ip_literal(const char *s) {
    unsigned char a[sizeof(struct in6_addr)];
    return inet_pton(AF_INET, s, a) == 1 || inet_pton(AF_INET6, s, a) == 1;
}

SSL *pq_proxy_backend_tls(SSL_CTX *ctx, int fd, const char *host, const char *sni,
                          int alpn_http1, int timeout_ms, char *err, size_t err_len) {
    const char *name = (sni && sni[0]) ? sni : host;
    SSL *ssl = SSL_new(ctx);
    if (!ssl || SSL_set_fd(ssl, fd) != 1) {
        snprintf(err, err_len, "SSL_new failed");
        SSL_free(ssl);
        ERR_clear_error();
        return NULL;
    }

    /* The certificate must match the name we connect to. IP literals are
     * checked against IP SANs and never sent as SNI (RFC 6066 §3). */
    int setup_ok;
    if (is_ip_literal(name)) {
        setup_ok = X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name) == 1;
    } else {
        SSL_set_hostflags(ssl, X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        setup_ok = SSL_set_tlsext_host_name(ssl, name) == 1 && SSL_set1_host(ssl, name) == 1;
    }
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
    /* A backend that ends a close-delimited response with a bare FIN has
     * finished, not failed. */
    SSL_set_options(ssl, SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif
    /* SSL_set_alpn_protos returns 0 on success */
    if (setup_ok && alpn_http1)
        setup_ok = SSL_set_alpn_protos(ssl, (const unsigned char *)"\x08http/1.1", 9) == 0;
    if (!setup_ok) {
        snprintf(err, err_len, "cannot use '%s' as TLS server name", name);
        SSL_free(ssl);
        ERR_clear_error();
        return NULL;
    }

    /* Against an absolute deadline: SO_RCVTIMEO bounds only each read. */
    int flags = fcntl(fd, F_GETFL, 0), r, timed_out = 0;
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    struct timespec t0, now;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    while ((r = SSL_connect(ssl)) != 1) {
        int e = SSL_get_error(ssl, r);
        if (flags < 0 || (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)) break;
        clock_gettime(CLOCK_MONOTONIC, &now);
        long left = timeout_ms - ((now.tv_sec - t0.tv_sec) * 1000L +
                                  (now.tv_nsec - t0.tv_nsec) / 1000000L);
        struct pollfd pfd = { .fd = fd, .events = e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT };
        int pr = left > 0 ? poll(&pfd, 1, (int)left) : 0;
        if (pr == 0) { timed_out = 1; break; }
        if (pr < 0 && errno != EINTR) break;
    }
    if (flags >= 0) fcntl(fd, F_SETFL, flags);
    if (r != 1 && timed_out) {
        snprintf(err, err_len, "TLS handshake not completed within %d ms", timeout_ms);
        SSL_free(ssl);
        ERR_clear_error();
        return NULL;
    }
    if (r != 1) {
        long vr = SSL_get_verify_result(ssl);
        unsigned long e = ERR_peek_last_error();
        if (vr != X509_V_OK) {
            snprintf(err, err_len, "certificate verification failed for '%s': %s",
                     name, X509_verify_cert_error_string(vr));
        } else if (e) {
            char buf[200];
            ERR_error_string_n(e, buf, sizeof(buf));
            snprintf(err, err_len, "TLS handshake failed: %s", buf);
        } else {
            snprintf(err, err_len, "TLS handshake failed: connection closed or timed out");
        }
        SSL_free(ssl);
        ERR_clear_error();
        return NULL;
    }
    return ssl;
}

/* ======================================================================== */
/* Bidirectional relay                                                      */
/* ======================================================================== */

/* The proxy may answer the client itself: nothing of a backend response is
 * in flight and the backend owes none (400/405/408/431), or owes the next one
 * (502/504). */
static int may_answer(const pq_http_rewriter_t *rw, int backend_owes) {
    long u = pq_http_rewriter_unanswered(rw);
    return backend_owes ? u > 0 : u == 0;
}

/* The rewriter rejected a request (4xx): keep what was emitted for the
 * requests before it and hold the answer back until they are answered (never
 * inside a response). Returns PQ_RW_OK, or rc unchanged when part of the
 * rejected request may already have reached the backend (no answer then). */
static int hold_reject(pq_http_rewriter_t *rw, backend_out_t *out, int rc, int *reject) {
    if (rc != PQ_RW_BAD_REQUEST && rc != PQ_RW_METHOD_NOT_ALLOWED && rc != PQ_RW_TOO_LARGE)
        return rc;
    long drop = pq_http_rewriter_retract(rw, out->len);
    if (drop < 0) return rc;
    out->len -= (size_t)drop;
    *reject = rc;
    return PQ_RW_OK;
}

/* Answer a rejected request with @p status if @p ok, else only record it. */
static void reject_reply(SSL *ssl, pq_proxy_result_t *r, int status, int ok) {
    if (ok) {
        pq_proxy_send_status(ssl, status, 1000);
        r->http_status = status;
    } else {
        r->unsent_status = status;
    }
    r->error = -1;
}

pq_proxy_result_t pq_proxy_relay(SSL *ssl, int backend_fd, SSL *backend_ssl,
                                 int idle_timeout_ms, const pq_proxy_info_t *info) {
    pq_proxy_result_t result = {0};
    const int client_fd = SSL_get_fd(ssl);
    const int client_flags = fcntl(client_fd, F_GETFL, 0);
    const int tick = idle_timeout_ms < RELAY_TICK_MS ? idle_timeout_ms : RELAY_TICK_MS;

    unsigned char *buf  = malloc(PROXY_BUF_SIZE);
    unsigned char *obuf = malloc(PROXY_BUF_SIZE);
    pq_http_rewriter_t *rw = NULL;
    backend_t be = { backend_fd, backend_ssl, 0 };
    backend_out_t out = { &be, idle_timeout_ms, obuf, 0, PROXY_BUF_SIZE };

    if (!buf || !obuf) { result.error = -1; goto done; }

    if (info && info->rewrite_http) {
        char pq_headers[PQ_RW_MAX_INJECT];
        if (pq_http_render_pq_headers(pq_headers, sizeof(pq_headers), info->group_name,
                                      info->cipher_name, info->is_pq) < 0 ||
            !(rw = pq_http_rewriter_new_forwarding(info->client_addr, info->trusted_proxies,
                                                   info->trusted_count, pq_headers))) {
            result.error = -1;
            goto done;
        }
    }

    /* Non-blocking on both sides: a TLS record that arrives byte by byte
     * makes SSL_read return WANT_READ instead of blocking inside OpenSSL,
     * so the idle and request-head timers keep running (slowloris). */
    set_nonblocking(backend_fd);
    set_nonblocking(client_fd);
#ifdef SSL_OP_IGNORE_UNEXPECTED_EOF
    /* A client that half-closes with a bare TCP FIN (no close_notify) still
     * gets its response: without this, OpenSSL 3 marks the session failed
     * and every later SSL_write is refused. */
    SSL_set_options(ssl, SSL_OP_IGNORE_UNEXPECTED_EOF);
#endif

    struct timespec last_activity, head_started, body_started;
    clock_gettime(CLOCK_MONOTONIC, &last_activity);
    int in_head = 0, in_body = 0;
    unsigned long head_req = 0, body_req = 0;
    int client_eof = 0, backend_eof = 0, client_want_write = 0;
    int reject = 0;     /* 4xx for a rejected request, sent once the earlier ones are answered */

    for (;;) {
        if (info && info->force_stop && atomic_load(info->force_stop)) break;
        if (reject && pq_http_rewriter_unanswered(rw) == 0) {
            reject_reply(ssl, &result, reject, 1);
            break;
        }
        int draining = info && info->running && !atomic_load(info->running);

        /* After a rejected request nothing more is read from the client. */
        int want_client = !client_eof && !reject && !(rw && pq_http_rewriter_awaiting_response(rw));
        /* Data already decrypted inside OpenSSL never shows up in poll(). */
        int client_pending  = want_client ? SSL_pending(ssl) : 0;
        int backend_pending = (!backend_eof && be.ssl) ? SSL_pending(be.ssl) : 0;
        int pending = client_pending > 0 || backend_pending > 0;

        struct pollfd fds[2];
        fds[0].fd = want_client ? client_fd : -1;   /* -1: not polled at all */
        fds[0].events = POLLIN | (client_want_write ? POLLOUT : 0);
        fds[0].revents = 0;
        fds[1].fd = backend_eof ? -1 : backend_fd;
        fds[1].events = POLLIN | (be.want_write ? POLLOUT : 0);
        fds[1].revents = 0;

        int nready = 0;
        if (!pending) {
            nready = poll(fds, 2, tick);
            if (nready < 0) {
                if (errno == EINTR) continue;
                result.error = -1;
                break;
            }
        }

        /* Timers are checked on every pass (the idle timer at its end):
         * bytes that never complete a TLS record wake poll() but are not
         * activity. Slow request heads (slowloris) are bounded per request,
         * from the first byte of the head (or of the empty lines before it)
         * while no response is owed, independently of the idle timeout that
         * trickled bytes would keep resetting. A request body must average
         * BODY_MIN_RATE after a first header_timeout_ms. */
        if (rw && info->header_timeout_ms > 0) {
            int now_in_head = pq_http_rewriter_in_head(rw);
            long long body = pq_http_rewriter_body_received(rw);
            unsigned long reqs = pq_http_rewriter_request_count(rw);
            if (now_in_head && (!in_head || reqs != head_req))
                clock_gettime(CLOCK_MONOTONIC, &head_started);
            if (body >= 0 && (!in_body || reqs != body_req))
                clock_gettime(CLOCK_MONOTONIC, &body_started);
            in_head = now_in_head;
            in_body = body >= 0;
            head_req = body_req = reqs;
            if (in_head && elapsed_ms(&head_started) >= info->header_timeout_ms) {
                reject_reply(ssl, &result, 408, may_answer(rw, 0));
                break;
            }
            if (in_body && elapsed_ms(&body_started) >=
                    info->header_timeout_ms + body * 1000 / BODY_MIN_RATE) {
                /* 408 answers this request if the backend has not */
                reject_reply(ssl, &result, 408, pq_http_rewriter_unanswered(rw) == 1);
                break;
            }
        }

        if (!pending && nready == 0) {
            /* Drain: close once nothing is in progress or unanswered; the
             * drain_timeout force-close bounds slow ones. */
            if (draining && (!rw || pq_http_rewriter_idle(rw))) break;
            goto check_idle;
        }

        /* ---- client -> backend ---- */
        if (want_client && (client_pending > 0 || fds[0].revents)) {
            client_want_write = 0;
            int n = SSL_read(ssl, buf, PROXY_BUF_SIZE);
            if (n > 0) {
                result.bytes_from_client += (size_t)n;
                if (rw) {
                    int rc = pq_http_rewriter_feed(rw, buf, (size_t)n, out_emit, &out);
                    rc = hold_reject(rw, &out, rc, &reject);
                    if (rc == PQ_RW_OK && out_flush(&out) != 0) rc = PQ_RW_EMIT_FAILED;
                    if (rc != PQ_RW_OK) {
                        if (rc > 0) result.unsent_status = rc;
                        result.error = -1;
                        break;
                    }
                } else if (backend_write_all(&be, buf, (size_t)n, idle_timeout_ms) != 0) {
                    result.error = -1;
                    break;
                }
                /* Set after the write: time spent writing to a peer that is
                 * slowly taking the data is progress, not idle time. */
                clock_gettime(CLOCK_MONOTONIC, &last_activity);
            } else {
                int e = SSL_get_error(ssl, n);
                if (e == SSL_ERROR_WANT_READ) {
                    /* partial TLS record; poll again */
                } else if (e == SSL_ERROR_WANT_WRITE) {
                    client_want_write = 1;
                } else if (tls_eof_error(e)) {
                    /* Client finished sending: pass the half-close on and
                     * keep delivering the backend's response. */
                    client_eof = 1;
                    backend_shutdown_write(&be);
                    if (backend_eof) { ERR_clear_error(); break; }
                } else {
                    ERR_clear_error();
                    result.error = -1;
                    break;
                }
                ERR_clear_error();
            }
        }

        /* ---- backend -> client ---- */
        if (!backend_eof && (backend_pending > 0 || fds[1].revents)) {
            ssize_t n = backend_read(&be, buf, PROXY_BUF_SIZE);
            if (n > 0) {
                if (ssl_write_all(ssl, buf, (size_t)n, idle_timeout_ms) != 0) {
                    result.error = -1;
                    break;
                }
                result.bytes_from_backend += (size_t)n;  /* delivered */
                if (rw) {
                    /* (may parse client bytes held back during an Upgrade) */
                    int rc = pq_http_rewriter_on_response(rw, buf, (size_t)n, out_emit, &out);
                    rc = hold_reject(rw, &out, rc, &reject);
                    if (rc == PQ_RW_OK && out_flush(&out) != 0) rc = PQ_RW_EMIT_FAILED;
                    if (rc != PQ_RW_OK) {
                        if (rc > 0) result.unsent_status = rc;
                        result.error = -1;
                        break;
                    }
                }
                clock_gettime(CLOCK_MONOTONIC, &last_activity);   /* after the writes */
            } else if (info && info->force_stop && atomic_load(info->force_stop)) {
                break;  /* the drain timeout shut the sockets down: no backend failure */
            } else if (n == 0 && (!rw || pq_http_rewriter_is_passthrough(rw))) {
                /* Opaque stream: pass the half-close on and keep relaying
                 * what the client still sends. */
                backend_eof = 1;
                ssl_close_notify(ssl, idle_timeout_ms);
                if (client_eof) break;
            } else if (n == 0 || n == -1) {
                /* Closed (or reset) before answering the first request on
                 * this connection: tell the client. On a reused connection
                 * the close is relayed as it is, so clients retry as they
                 * would against the backend itself. */
                if (rw && may_answer(rw, 1) && pq_http_rewriter_response_count(rw) == 0) {
                    pq_proxy_send_status(ssl, 502, 1000);
                    result.upstream_status = 502;
                }
                if (n == -1) result.error = -1;
                break;
            }
        }

    check_idle:
        if (elapsed_ms(&last_activity) >= idle_timeout_ms) {
            if (rw && may_answer(rw, 1)) {           /* backend never answered */
                pq_proxy_send_status(ssl, 504, 1000);
                result.upstream_status = 504;
            }
            break;
        }
    }
    if (reject && !result.http_status) result.unsent_status = reject;
    if (info && info->force_stop && atomic_load(info->force_stop)) result.force_closed = 1;

done:
    if (client_flags >= 0) fcntl(client_fd, F_SETFL, client_flags);
    if (rw) {
        result.requests = pq_http_rewriter_request_count(rw);
        pq_http_rewriter_free(rw);
    }
    free(buf);
    free(obuf);
    return result;
}
