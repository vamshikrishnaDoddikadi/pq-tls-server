/**
 * @file mgmt_server.c
 * @brief Management HTTP server: request reader, router, static files, SSE
 *
 * One event-loop thread accepts connections and reads every request with
 * poll() on non-blocking sockets. A slow or silent client therefore costs
 * a table slot, never the thread, and each request must arrive completely
 * within MGMT_REQ_TIMEOUT_MS of its accept. Cheap public answers (/health,
 * /metrics, /api/stats, static files, errors) are written from the loop
 * without blocking, so they never wait behind other clients. API requests
 * (PBKDF2 logins, config writes) go to a small worker pool; long-lived
 * streams get their own bounded threads, with slots reserved for
 * authenticated clients.
 */

#include "mgmt_server.h"
#include "mgmt_api.h"
#include "mgmt_auth.h"
#include "log_streamer.h"
#include "static_assets.h"
#include "../core/server_log.h"
#include "../metrics/prometheus.h"
#include "../security/cidr.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <poll.h>
#include <errno.h>
#include <time.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

#define MGMT_MAX_CONNS           128   /* connections being read or answered by the loop */
#define MGMT_MAX_CONNS_PER_IP    16
#define MGMT_REQ_TIMEOUT_MS      10000 /* whole request (head + body), from accept */
#define MGMT_REQ_MAX             65536 /* head + body */
#define MGMT_WORKERS             4
#define MGMT_QUEUE_MAX           64
#define MGMT_IO_TIMEOUT_SEC      5     /* send timeout on worker and stream sockets */
#define MGMT_AUTH_STREAMS        8     /* reserved for clients with a valid session */
#define MGMT_ANON_STREAMS        8
#define MGMT_ANON_STREAMS_PER_IP 4
#define MGMT_ANON_STREAM_SEC     600   /* then the client reconnects (EventSource does) */

static atomic_int mgmt_running;
static atomic_int mgmt_live;            /* threads started and not yet joined */
static atomic_int g_listen_fd = -1;
static pq_conn_manager_t *g_mgr;
static pq_server_config_t *g_config;
static char g_config_path[2048];
static char g_bind_desc[80];            /* "127.0.0.1:9090" */
static pq_cidr_t g_allow[PQ_MAX_MGMT_ALLOW];
static int g_allow_n;
static int g_enabled;                   /* [mgmt] enabled: UI and API, not just probes */
static char g_origin[PQ_MAX_MGMT_ORIGIN][128];  /* [mgmt] origin */
static int g_origin_n;
static pthread_t g_loop_tid;
static pthread_t g_worker_tid[MGMT_WORKERS];
static int g_workers_started;
static __thread int t_mgmt_thread;      /* loop and worker threads */

static long now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

/* ======================================================================== */
/* HTTP helpers                                                             */
/* ======================================================================== */

/* Scripts only from this origin, no inline script: the dashboard names its
 * event handlers in data-on-* attributes and binds them from its own
 * script. Inline style attributes are still used. Everything is locked to
 * this origin (all assets, Chart.js included, are embedded; fonts are
 * system fonts), and framing / plugins / foreign form targets are refused. */
#define MGMT_CSP "default-src 'self'; script-src 'self'; " \
                 "style-src 'self' 'unsafe-inline'; " \
                 "font-src 'self'; img-src 'self' data:; " \
                 "connect-src 'self'; object-src 'none'; base-uri 'none'; " \
                 "form-action 'self'; frame-ancestors 'none'"

static int build_head(char *buf, size_t cap, const char *status, const char *ctype,
                      size_t body_len) {
    int is_html = strncmp(ctype, "text/html", 9) == 0;
    int n = snprintf(buf, cap,
        "HTTP/1.1 %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "%s%s%s"
        "Connection: close\r\n\r\n",
        status, ctype, body_len,
        is_html ? "Content-Security-Policy: " : "",
        is_html ? MGMT_CSP : "",
        is_html ? "\r\n" : "");
    return (n < 0 || (size_t)n >= cap) ? -1 : n;
}

static int send_all(int fd, const char *p, size_t n) {
    while (n > 0) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

/* Blocking response (worker threads; the socket has a send timeout). */
static void send_response(int fd, const char *status, const char *ctype,
                          const char *body, size_t body_len) {
    char head[1536];
    int hl = build_head(head, sizeof(head), status, ctype, body_len);
    if (hl < 0 || send_all(fd, head, (size_t)hl) != 0) return;
    if (body && body_len) send_all(fd, body, body_len);
}

static void send_json_error(int fd, const char *status, const char *json) {
    send_response(fd, status, "application/json", json, strlen(json));
}

static const char *get_content_type(const char *path) {
    const char *ext = strrchr(path, '.');
    if (!ext) return "application/octet-stream";
    if (strcmp(ext, ".html") == 0) return "text/html; charset=utf-8";
    if (strcmp(ext, ".css") == 0)  return "text/css; charset=utf-8";
    if (strcmp(ext, ".js") == 0)   return "application/javascript; charset=utf-8";
    if (strcmp(ext, ".json") == 0) return "application/json";
    if (strcmp(ext, ".png") == 0)  return "image/png";
    if (strcmp(ext, ".svg") == 0)  return "image/svg+xml";
    if (strcmp(ext, ".ico") == 0)  return "image/x-icon";
    return "application/octet-stream";
}

/* Value of header @p name (case-insensitive) in the request head, trimmed;
 * NULL if absent. *count (optional) gets the number of occurrences. */
static const char *find_header(const char *head, size_t head_len, const char *name,
                               size_t *vlen, int *count) {
    size_t nl = strlen(name);
    const char *end = head + head_len, *found = NULL;
    int cnt = 0;
    const char *p = memchr(head, '\n', head_len);          /* skip the request line */
    while (p && ++p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        if (!eol) break;
        const char *le = (eol > p && eol[-1] == '\r') ? eol - 1 : eol;
        if ((size_t)(le - p) > nl && p[nl] == ':' && strncasecmp(p, name, nl) == 0) {
            const char *v = p + nl + 1, *ve = le;
            while (v < ve && (*v == ' ' || *v == '\t')) v++;
            while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            if (!found) { found = v; *vlen = (size_t)(ve - v); }
            cnt++;
        }
        p = eol;
    }
    if (count) *count = cnt;
    return found;
}

/* Only "Authorization: Bearer <token>" authenticates (no cookies). */
static void bearer_token(const char *head, size_t head_len, char *token, size_t cap) {
    size_t n = 0;
    const char *a = find_header(head, head_len, "Authorization", &n, NULL);
    token[0] = '\0';
    if (a && n > 7 && strncasecmp(a, "Bearer ", 7) == 0) {
        a += 7; n -= 7;
        while (n && *a == ' ') { a++; n--; }
        if (n < cap) { memcpy(token, a, n); token[n] = '\0'; }
    }
}

/* Client-supplied header text for an error message: printable ASCII
 * without quotes or backslashes, at most 100 characters. */
static void clean_copy(char *out, size_t cap, const char *v, size_t n) {
    size_t j = 0;
    for (size_t i = 0; i < n && j + 1 < cap && j < 100; i++)
        out[j++] = (v[i] > 0x20 && v[i] < 0x7f && v[i] != '"' && v[i] != '\\') ? v[i] : '?';
    out[j] = '\0';
}

/* Login and setup are the only state-changing requests that need no token,
 * so they are the only ones a cross-site page could forge: every other one
 * needs the Authorization header, which another origin cannot send (the
 * CORS preflight grants nothing). Refused only when the browser says it
 * comes from an origin that is neither this Host, the X-Forwarded-Host a
 * reverse proxy passes, nor an [mgmt] origin entry; clients that send no
 * Origin (curl, scripts) pass. Returns 1 if allowed; else err is set. */
static int origin_ok(const char *head, size_t head_len, char *err, size_t errcap) {
    size_t n = 0, hn = 0, xn = 0;
    const char *o = find_header(head, head_len, "Origin", &n, NULL);
    if (!o) return 1;
    for (int i = 0; i < g_origin_n; i++)
        if (strlen(g_origin[i]) == n && strncasecmp(g_origin[i], o, n) == 0) return 1;
    const char *sep = n > 3 ? memmem(o, n, "://", 3) : NULL;
    const char *auth = sep ? sep + 3 : o;
    size_t alen = n - (size_t)(auth - o);
    const char *host = find_header(head, head_len, "Host", &hn, NULL);
    if (sep && host && hn == alen && strncasecmp(host, auth, alen) == 0) return 1;
    const char *xfh = find_header(head, head_len, "X-Forwarded-Host", &xn, NULL);
    if (xfh) {                                   /* "a, b": the first is the client's */
        const char *c = memchr(xfh, ',', xn);
        if (c) xn = (size_t)(c - xfh);
        while (xn && (xfh[xn - 1] == ' ' || xfh[xn - 1] == '\t')) xn--;
        if (sep && xn == alen && strncasecmp(xfh, auth, alen) == 0) return 1;
    }
    char ov[128], hv[128];
    clean_copy(ov, sizeof(ov), o, n);
    clean_copy(hv, sizeof(hv), host ? host : "", host ? hn : 0);
    snprintf(err, errcap, "{\"error\":\"Cross-origin request refused: Origin %s does not match "
             "the Host header (%s). Behind a reverse proxy, pass the original Host header "
             "(nginx: proxy_set_header Host $host; Apache: ProxyPreserveHost On) or "
             "X-Forwarded-Host, or add '[mgmt] origin = %s' to the configuration.\"}",
             ov, hv, ov);
    return 0;
}

/* DNS rebinding: a page on attacker.example that resolves to this server
 * is same-origin with it. Anonymous API requests and logins are therefore
 * answered only for Host names that cannot be rebound: IP literals,
 * localhost, and the hosts of [mgmt] origin entries. No Host (HTTP/1.0)
 * is no browser. */
static int host_ok(const char *head, size_t head_len, char *err, size_t errcap) {
    size_t n = 0;
    const char *h = find_header(head, head_len, "Host", &n, NULL);
    if (!h) return 1;
    char name[256];
    unsigned char a[16];
    if (n == 0 || n >= sizeof(name)) goto refuse;
    memcpy(name, h, n);
    name[n] = '\0';
    if (name[0] == '[') {                       /* "[::1]:9090" */
        char *e = strchr(name, ']');
        if (!e) goto refuse;
        *e = '\0';
        if (inet_pton(AF_INET6, name + 1, a) == 1) return 1;
        goto refuse;
    }
    char *colon = strchr(name, ':');
    if (colon) *colon = '\0';
    if (inet_pton(AF_INET, name, a) == 1 || strcasecmp(name, "localhost") == 0) return 1;
    for (int i = 0; i < g_origin_n; i++) {
        const char *oh = strstr(g_origin[i], "://") + 3;
        size_t ol = strcspn(oh, oh[0] == '[' ? "]" : ":");
        if (oh[0] == '[') { oh++; ol--; }
        if (strlen(name) == ol && strncasecmp(name, oh, ol) == 0) return 1;
    }
refuse: ;
    char hv[128];
    clean_copy(hv, sizeof(hv), h, n);
    snprintf(err, errcap, "{\"error\":\"Unknown Host '%s': the management server answers "
             "anonymous requests and logins only for an IP address, localhost or the host of "
             "an '[mgmt] origin' entry (add '[mgmt] origin = https://%s' if this is its "
             "name)\"}", hv, hv);
    return 0;
}

/* ======================================================================== */
/* Streams (SSE)                                                            */
/* ======================================================================== */

typedef struct {
    int    fd;
    void (*fn)(int fd, void *arg);
    void  *arg;
    int    anon_slot;                   /* -1: authenticated pool */
} stream_task_t;

static pthread_mutex_t g_stream_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_int g_streams;            /* live stream threads (stop waits for 0) */
static int g_auth_streams;
static char g_anon_ip[MGMT_ANON_STREAMS][64];   /* source key; "" = free slot */
static __thread long t_stream_deadline;         /* 0 = none */

/* The request a worker is handling (for pq_mgmt_spawn_stream). */
static __thread const char *t_req_ip;
static __thread const char *t_req_token;
static __thread int t_fd_taken;

static void stream_release(int anon_slot) {
    pthread_mutex_lock(&g_stream_lock);
    if (anon_slot >= 0) g_anon_ip[anon_slot][0] = '\0';
    else g_auth_streams--;
    pthread_mutex_unlock(&g_stream_lock);
}

static void *stream_thread(void *p) {
    stream_task_t t = *(stream_task_t *)p;
    free(p);
    t_stream_deadline = t.anon_slot >= 0 ? now_ms() + MGMT_ANON_STREAM_SEC * 1000L : 0;
    t.fn(t.fd, t.arg);                 /* fn closes fd */
    stream_release(t.anon_slot);
    atomic_fetch_sub(&g_streams, 1);
    return NULL;
}

int pq_mgmt_spawn_stream(int fd, void (*fn)(int fd, void *arg), void *arg) {
    int authed = t_req_token && t_req_token[0] && mgmt_auth_validate_session(t_req_token);
    char ip[64];
    mgmt_auth_source_key(t_req_ip && t_req_ip[0] ? t_req_ip : "?", ip, sizeof(ip));
    int slot = -1, ok = 0;

    pthread_mutex_lock(&g_stream_lock);
    if (authed) {
        ok = g_auth_streams < MGMT_AUTH_STREAMS;
        if (ok) g_auth_streams++;
    } else {
        int same = 0;
        for (int i = 0; i < MGMT_ANON_STREAMS; i++) {
            if (!g_anon_ip[i][0]) { if (slot < 0) slot = i; }
            else if (strcmp(g_anon_ip[i], ip) == 0) same++;
        }
        ok = slot >= 0 && same < MGMT_ANON_STREAMS_PER_IP;
        if (ok) snprintf(g_anon_ip[slot], sizeof(g_anon_ip[slot]), "%s", ip);
    }
    pthread_mutex_unlock(&g_stream_lock);
    if (!ok) return -1;

    stream_task_t *t = malloc(sizeof(*t));
    pthread_t th;
    pthread_attr_t attr;
    int created = 0;
    atomic_fetch_add(&g_streams, 1);
    if (t && pthread_attr_init(&attr) == 0) {
        *t = (stream_task_t){ .fd = fd, .fn = fn, .arg = arg, .anon_slot = authed ? -1 : slot };
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        created = pthread_create(&th, &attr, stream_thread, t) == 0;
        pthread_attr_destroy(&attr);
    }
    if (!created) {
        free(t);
        stream_release(authed ? -1 : slot);
        atomic_fetch_sub(&g_streams, 1);
        return -1;
    }
    t_fd_taken = 1;
    return 0;
}

static void sse_stream_fn(int fd, void *arg) {
    pq_conn_manager_t *mgr = arg;

    const char *headers =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-cache\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: keep-alive\r\n\r\n";
    send(fd, headers, strlen(headers), MSG_NOSIGNAL);

    while (atomic_load(&mgmt_running) &&
           (t_stream_deadline == 0 || now_ms() < t_stream_deadline)) {
        char buf[2048];
        pq_conn_manager_metrics_json(mgr, buf, sizeof(buf));

        char event[2200];
        int n = snprintf(event, sizeof(event), "data: %s\n\n", buf);
        if (n < 0 || n >= (int)sizeof(event)) break;
        if (send_all(fd, event, (size_t)n) != 0) break;

        usleep(1000000);
    }

    close(fd);
}

/* ======================================================================== */
/* Worker pool: API requests                                                */
/* ======================================================================== */

typedef struct {
    int    fd;
    char   ip[64];
    char  *buf;                         /* whole request, NUL-terminated */
    size_t len;
    size_t head_len;
    char   method[16];
    char   path[2048];                  /* with the query string */
    char   clean[2048];                 /* without */
} mgmt_req_t;

static pthread_mutex_t g_q_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_q_cond = PTHREAD_COND_INITIALIZER;
static mgmt_req_t *g_queue[MGMT_QUEUE_MAX];
static int g_q_head, g_q_count;

static void req_free(mgmt_req_t *r) {
    free(r->buf);
    free(r);
}

static void handle_request(mgmt_req_t *r) {
    int fd = r->fd;
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    struct timeval tv = { .tv_sec = MGMT_IO_TIMEOUT_SEC, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    char token[128];
    bearer_token(r->buf, r->head_len, token, sizeof(token));

    t_req_ip = r->ip;
    t_req_token = token;
    t_fd_taken = 0;

    if (strcmp(r->clean, "/api/stream") == 0 && strcmp(r->method, "GET") == 0) {
        if (pq_mgmt_spawn_stream(fd, sse_stream_fn, g_mgr) != 0)
            send_json_error(fd, "503 Service Unavailable", "{\"error\":\"Too many open streams\"}");
    } else {
        mgmt_api_ctx_t ctx = {
            .mgr = g_mgr,
            .config = g_config,
            .config_path = g_config_path,
            .client_fd = fd,
            .method = r->method,
            .path = r->path,            /* the dispatcher routes on the part before '?' */
            .body = r->buf + r->head_len,
            .body_len = r->len - r->head_len,
            .auth_token = token[0] ? token : NULL,
        };
        snprintf(ctx.client_ip, sizeof(ctx.client_ip), "%s", r->ip);
        if (!mgmt_api_dispatch(&ctx))
            send_json_error(fd, "404 Not Found", "{\"error\":\"Not Found\"}");
    }

    if (!t_fd_taken) close(fd);         /* a stream thread owns it otherwise */
    t_req_ip = t_req_token = NULL;
    req_free(r);
}

static void *worker_thread(void *arg) {
    (void)arg;
    t_mgmt_thread = 1;
    for (;;) {
        pthread_mutex_lock(&g_q_lock);
        while (g_q_count == 0 && atomic_load(&mgmt_running))
            pthread_cond_wait(&g_q_cond, &g_q_lock);
        if (!atomic_load(&mgmt_running)) {
            pthread_mutex_unlock(&g_q_lock);
            return NULL;
        }
        mgmt_req_t *r = g_queue[g_q_head];
        g_q_head = (g_q_head + 1) % MGMT_QUEUE_MAX;
        g_q_count--;
        pthread_mutex_unlock(&g_q_lock);
        handle_request(r);
    }
}

/* ======================================================================== */
/* Event loop: accept, read requests, answer the cheap ones                 */
/* ======================================================================== */

typedef struct {
    int     fd;                         /* -1 = free */
    char    ip[64];
    char    src[64];                    /* per-client limit key (IPv6: /64) */
    long    accepted, deadline;         /* monotonic ms */
    long    last_io;                    /* last bytes received (or answer started) */
    int     head_only;                  /* HEAD: no body */
    char   *buf;                        /* request being read */
    size_t  len, cap;
    int     writing;                    /* 1 = answering, 2 = lingering after it */
    char   *out;                        /* response head (+ copied body) */
    size_t  out_len, out_off;
    const unsigned char *ext;           /* static body, not owned */
    size_t  ext_len, ext_off;
} conn_t;

static conn_t g_conns[MGMT_MAX_CONNS];

static void conn_close(conn_t *c) {
    if (c->fd >= 0) close(c->fd);
    free(c->buf);
    free(c->out);
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

static void conn_write(conn_t *c) {
    while (c->out_off < c->out_len) {
        ssize_t w = send(c->fd, c->out + c->out_off, c->out_len - c->out_off,
                         MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) { c->out_off += (size_t)w; continue; }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
        conn_close(c);
        return;
    }
    while (c->ext_off < c->ext_len) {
        ssize_t w = send(c->fd, c->ext + c->ext_off, c->ext_len - c->ext_off,
                         MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) { c->ext_off += (size_t)w; continue; }
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
        conn_close(c);
        return;
    }
    /* Lingering close: closing with unread input (an early 413, say) would
     * send a RST that can destroy the response before the client reads it.
     * Send FIN, discard input until the client closes, at most 2 s. */
    shutdown(c->fd, SHUT_WR);
    c->writing = 2;
    c->deadline = now_ms() + 2000;
}

static void conn_linger(conn_t *c) {
    char sink[4096];
    ssize_t n = recv(c->fd, sink, sizeof(sink), 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
    if (n <= 0) conn_close(c);
}

/* Answer from the loop: never blocks, the rest is sent as the socket drains.
 * A static body is referenced, any other body is copied. */
static void conn_respond(conn_t *c, const char *status, const char *ctype,
                         const void *body, size_t blen, int static_body) {
    char head[1536];
    int hl = build_head(head, sizeof(head), status, ctype, blen);
    if (c->head_only) blen = 0;         /* Content-Length of the GET answer, no body */
    size_t own = (size_t)(hl < 0 ? 0 : hl) + (static_body ? 0 : blen);
    free(c->buf);
    c->buf = NULL;
    c->out = hl < 0 ? NULL : malloc(own);
    if (!c->out) { conn_close(c); return; }
    memcpy(c->out, head, (size_t)hl);
    if (!static_body && blen) memcpy(c->out + hl, body, blen);
    c->out_len = own;
    c->ext = static_body ? body : NULL;
    c->ext_len = static_body ? blen : 0;
    c->writing = 1;
    c->last_io = now_ms();
    c->deadline = c->last_io + MGMT_REQ_TIMEOUT_MS;
    conn_write(c);
}

static void conn_json(conn_t *c, const char *status, const char *json) {
    conn_respond(c, status, "application/json", json, strlen(json), 0);
}

static void enqueue(conn_t *c, size_t head_len, const char *method, const char *path,
                    const char *clean) {
    mgmt_req_t *r = calloc(1, sizeof(*r));
    if (!r) { conn_close(c); return; }
    pthread_mutex_lock(&g_q_lock);
    if (g_q_count >= MGMT_QUEUE_MAX) {
        pthread_mutex_unlock(&g_q_lock);
        free(r);
        conn_json(c, "503 Service Unavailable", "{\"error\":\"Server busy\"}");
        return;
    }
    r->fd = c->fd;
    snprintf(r->ip, sizeof(r->ip), "%s", c->ip);
    r->buf = c->buf;
    r->len = c->len;
    r->head_len = head_len;
    snprintf(r->method, sizeof(r->method), "%s", method);
    snprintf(r->path, sizeof(r->path), "%s", path);
    snprintf(r->clean, sizeof(r->clean), "%s", clean);
    g_queue[(g_q_head + g_q_count) % MGMT_QUEUE_MAX] = r;
    g_q_count++;
    pthread_cond_signal(&g_q_cond);
    pthread_mutex_unlock(&g_q_lock);
    c->buf = NULL;                      /* the worker owns fd and buffer now */
    c->fd = -1;
    conn_close(c);
}

static void route(conn_t *c, size_t head_len) {
    char method[16], path[2048], clean[2048];
    if (sscanf(c->buf, "%15s %2047s", method, path) != 2) {
        conn_json(c, "400 Bad Request", "{\"error\":\"Bad request\"}");
        return;
    }
    if (strncasecmp(path, "http://", 7) == 0 || strncasecmp(path, "https://", 8) == 0) {
        /* absolute form: route on its path */
        const char *pp = strchr(strstr(path, "://") + 3, '/');
        memmove(path, pp ? pp : "/", strlen(pp ? pp : "/") + 1);
    }
    snprintf(clean, sizeof(clean), "%.*s", (int)strcspn(path, "?"), path);
    c->head_only = strcmp(method, "HEAD") == 0;
    int get = strcmp(method, "GET") == 0 || c->head_only;

    /* Probes and scrapes: always served, never queued behind API work. */
    if (get && strcmp(clean, "/health") == 0) {
        conn_json(c, "200 OK", "{\"status\":\"ok\"}");
        return;
    }
    if (get && strcmp(clean, "/metrics") == 0) {
        char buf[8192];
        pq_prometheus_format(g_mgr, buf, sizeof(buf));
        conn_respond(c, "200 OK", "text/plain; version=0.0.4; charset=utf-8",
                     buf, strlen(buf), 0);
        return;
    }
    if (!g_enabled) {                   /* [mgmt] enabled = false: probes only */
        conn_json(c, "404 Not Found", "{\"error\":\"Not Found\"}");
        return;
    }
    int api = strncmp(clean, "/api/", 5) == 0;
    int login = strcmp(method, "POST") == 0 &&
                (strcmp(clean, "/api/auth/login") == 0 || strcmp(clean, "/api/auth/setup") == 0);
    char err[1024], token[128];
    if (api) bearer_token(c->buf, head_len, token, sizeof(token));
    if (api && (login || !token[0] || !mgmt_auth_validate_session(token)) &&
        !host_ok(c->buf, head_len, err, sizeof(err))) {
        conn_json(c, "421 Misdirected Request", err);
        return;
    }
    if (get && strcmp(clean, "/api/stats") == 0) {
        char buf[2048];
        pq_conn_manager_metrics_json(g_mgr, buf, sizeof(buf));
        conn_json(c, "200 OK", buf);
        return;
    }
    if (login && !origin_ok(c->buf, head_len, err, sizeof(err))) {
        conn_json(c, "403 Forbidden", err);
        return;
    }
    if (api && strcmp(method, "OPTIONS") == 0) {
        /* CORS preflight: answered, but nothing is granted. */
        conn_respond(c, "204 No Content", "text/plain", NULL, 0, 0);
        return;
    }
    if (api) {
        enqueue(c, head_len, method, path, clean);
        return;
    }
    if (get) {
        const char *lookup = strcmp(clean, "/") == 0 ? "index.html" : clean + 1;
        const embedded_asset_t *asset = find_embedded_asset(lookup);
        /* SPA fallback: serve index.html for unknown routes, but not for a
         * missing file (last segment has an extension): HTML in place of a
         * script or stylesheet only hides the error. */
        const char *last = strrchr(clean, '/');
        if (!asset && !strchr(last ? last : clean, '.')) {
            lookup = "index.html";
            asset = find_embedded_asset(lookup);
        }
        if (asset) {
            conn_respond(c, "200 OK", get_content_type(lookup), asset->data, asset->size, 1);
            return;
        }
    }
    conn_json(c, "404 Not Found", "{\"error\":\"Not Found\"}");
}

static int grow(conn_t *c, size_t need) {
    if (need <= c->cap) return 0;
    size_t cap = c->cap ? c->cap : 4096;
    while (cap < need) cap *= 2;
    if (cap > MGMT_REQ_MAX) cap = MGMT_REQ_MAX;
    char *nb = realloc(c->buf, cap + 1);
    if (!nb) return -1;
    c->buf = nb;
    c->cap = cap;
    return 0;
}

/* Length of the request head (up to and including the empty line), 0 if
 * incomplete. Lines may end in CRLF or a bare LF (RFC 9112 2.2). */
static size_t head_end(const char *b, size_t len) {
    for (const char *p = memchr(b, '\n', len); p; p = memchr(p + 1, '\n', len - (size_t)(p + 1 - b))) {
        size_t rest = len - (size_t)(p + 1 - b);
        if (rest >= 1 && p[1] == '\n') return (size_t)(p + 2 - b);
        if (rest >= 2 && p[1] == '\r' && p[2] == '\n') return (size_t)(p + 3 - b);
        if (rest == 0) break;
    }
    return 0;
}

/* Every header line is "name: value" with a token as name: whitespace
 * before the colon, a missing colon or a folded line is refused
 * (RFC 9112 5.1), not read as some other header. */
static int head_fields_valid(const char *head, size_t head_len) {
    const char *end = head + head_len;
    const char *p = memchr(head, '\n', head_len);     /* skip the request line */
    while (p && ++p < end) {
        const char *eol = memchr(p, '\n', (size_t)(end - p));
        if (!eol) break;
        const char *le = (eol > p && eol[-1] == '\r') ? eol - 1 : eol;
        if (le == p) break;                            /* the empty line */
        const char *colon = memchr(p, ':', (size_t)(le - p));
        if (!colon || colon == p) return 0;
        for (const char *q = p; q < colon; q++)
            if (*q <= ' ' || *q >= 0x7f || strchr("\"(),/;<=>?@[\\]{}", *q)) return 0;
        p = eol;
    }
    return 1;
}

static void conn_read(conn_t *c) {
    if (c->len == c->cap) {
        if (c->cap >= MGMT_REQ_MAX) {
            conn_json(c, "431 Request Header Fields Too Large", "{\"error\":\"Request too large\"}");
            return;
        }
        if (grow(c, c->len + 1) != 0) { conn_close(c); return; }
    }
    ssize_t n = recv(c->fd, c->buf + c->len, c->cap - c->len, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
    if (n <= 0) { conn_close(c); return; }
    c->len += (size_t)n;
    c->buf[c->len] = '\0';
    c->last_io = now_ms();

    size_t head_len = head_end(c->buf, c->len), vlen = 0;
    if (!head_len) {
        if (c->len >= MGMT_REQ_MAX)
            conn_json(c, "431 Request Header Fields Too Large", "{\"error\":\"Request too large\"}");
        return;
    }
    if (!head_fields_valid(c->buf, head_len)) {
        conn_json(c, "400 Bad Request", "{\"error\":\"Malformed header line\"}");
        return;
    }
    int cnt = 0;
    if (find_header(c->buf, head_len, "Transfer-Encoding", &vlen, NULL)) {
        conn_json(c, "501 Not Implemented", "{\"error\":\"Transfer-Encoding is not supported\"}");
        return;
    }
    const char *cl = find_header(c->buf, head_len, "Content-Length", &vlen, &cnt);
    size_t body = 0;
    if (cl) {
        int valid = cnt == 1 && vlen > 0;
        for (size_t i = 0; valid && i < vlen; i++)
            if (cl[i] < '0' || cl[i] > '9') valid = 0;
        if (!valid) {
            conn_json(c, "400 Bad Request", "{\"error\":\"Invalid Content-Length\"}");
            return;
        }
        body = vlen > 7 ? (size_t)MGMT_REQ_MAX + 1 : (size_t)strtoul(cl, NULL, 10);
    }
    if (head_len + body > MGMT_REQ_MAX) {
        conn_json(c, "413 Payload Too Large", "{\"error\":\"Request body too large\"}");
        return;
    }
    if (c->len < head_len + body) {
        if (grow(c, head_len + body) != 0) conn_close(c);
        return;
    }
    c->len = head_len + body;          /* ignore anything after the body */
    c->buf[c->len] = '\0';
    route(c, head_len);
}

static void format_peer(const struct sockaddr_storage *ss, char *ip, size_t len) {
    snprintf(ip, len, "unknown");
    if (ss->ss_family == AF_INET) {
        inet_ntop(AF_INET, &((const struct sockaddr_in *)ss)->sin_addr, ip, (socklen_t)len);
    } else if (ss->ss_family == AF_INET6) {
        const struct in6_addr *a = &((const struct sockaddr_in6 *)ss)->sin6_addr;
        if (IN6_IS_ADDR_V4MAPPED(a)) inet_ntop(AF_INET, &a->s6_addr[12], ip, (socklen_t)len);
        else inet_ntop(AF_INET6, a, ip, (socklen_t)len);
    }
}

static int client_allowed(const char *ip) {
    uint8_t addr[16];
    if (g_allow_n == 0) return 1;
    return pq_cidr_parse_addr(ip, addr) > 0 && pq_cidr_list_match(g_allow, g_allow_n, addr);
}

static int evict_rank(const conn_t *c) {
    return c->writing == 2 ? 0 : (!c->writing && c->len == 0) ? 1 : 2;
}

/* Should @p c be evicted rather than @p than (NULL: anything)? */
static int evict_before(const conn_t *c, const conn_t *than) {
    if (!than) return 1;
    int a = evict_rank(c), b = evict_rank(than);
    return a != b ? a < b : c->last_io < than->last_io;
}

/* Accept what is pending. On EMFILE/ENFILE stop polling the listener for a
 * moment instead of spinning on it. */
static void accept_ready(long *paused_until) {
    static long last_warn;
    for (int k = 0; k < 64; k++) {
        struct sockaddr_storage ss;
        socklen_t sl = sizeof(ss);
        int fd = accept4(atomic_load(&g_listen_fd), (struct sockaddr *)&ss, &sl,
                         SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                long now = now_ms();
                *paused_until = now + 100;
                if (now - last_warn > 10000) {
                    last_warn = now;
                    pq_server_log(PQ_LOG_ERROR, "Management port: accept: %s - backing off",
                           strerror(errno));
                }
            }
            return;
        }
        char ip[64];
        format_peer(&ss, ip, sizeof(ip));
        if (!client_allowed(ip)) {
            static const char deny[] = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n"
                                       "Connection: close\r\n\r\n";
            send(fd, deny, sizeof(deny) - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
            close(fd);
            continue;
        }
        /* No refusals: when this client (IPv6: its /64) or the whole table
         * is at its limit, one of its (the table's) connections makes room,
         * so a probe always gets in and idle connections cannot pin slots.
         * The victim is the least useful one: lingering after its answer,
         * then sent nothing yet, then idle longest; so a flood of empty
         * connections cannot cut off a request that is still arriving. */
        char src[64];
        mgmt_auth_source_key(ip, src, sizeof(src));
        conn_t *slot = NULL, *victim = NULL, *victim_same = NULL;
        int same = 0;
        for (int i = 0; i < MGMT_MAX_CONNS; i++) {
            conn_t *c = &g_conns[i];
            if (c->fd < 0) { if (!slot) slot = c; continue; }
            if (strcmp(c->src, src) == 0) {
                same++;
                if (evict_before(c, victim_same)) victim_same = c;
            }
            if (evict_before(c, victim)) victim = c;
        }
        if (same >= MGMT_MAX_CONNS_PER_IP) slot = victim_same;
        else if (!slot) slot = victim;
        if (slot->fd >= 0) conn_close(slot);
        slot->fd = fd;
        snprintf(slot->ip, sizeof(slot->ip), "%s", ip);
        snprintf(slot->src, sizeof(slot->src), "%s", src);
        slot->accepted = slot->last_io = now_ms();
        slot->deadline = slot->accepted + MGMT_REQ_TIMEOUT_MS;
    }
}

static void *loop_thread(void *arg) {
    (void)arg;
    t_mgmt_thread = 1;
    static struct pollfd pfd[MGMT_MAX_CONNS + 1];
    static int idx[MGMT_MAX_CONNS + 1];
    long paused_until = 0;

    for (int i = 0; i < MGMT_MAX_CONNS; i++) g_conns[i].fd = -1;

    while (atomic_load(&mgmt_running)) {
        long now = now_ms();
        int n = 0, timeout = 200;
        if (now >= paused_until) {
            pfd[n] = (struct pollfd){ .fd = atomic_load(&g_listen_fd), .events = POLLIN };
            idx[n++] = -1;
        } else if (paused_until - now < timeout) {
            timeout = (int)(paused_until - now);
        }
        for (int i = 0; i < MGMT_MAX_CONNS; i++) {
            conn_t *c = &g_conns[i];
            if (c->fd < 0) continue;
            if (now >= c->deadline) {   /* too slow: drop it */
                if (!c->writing && c->len > 0) {
                    static const char tmo[] = "HTTP/1.1 408 Request Timeout\r\n"
                                              "Content-Length: 0\r\nConnection: close\r\n\r\n";
                    send(c->fd, tmo, sizeof(tmo) - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
                }
                conn_close(c);
                continue;
            }
            pfd[n] = (struct pollfd){ .fd = c->fd, .events = c->writing == 1 ? POLLOUT : POLLIN };
            idx[n++] = i;
            if (c->deadline - now < timeout) timeout = (int)(c->deadline - now);
        }

        if (poll(pfd, (nfds_t)n, timeout < 1 ? 1 : timeout) <= 0) continue;

        for (int k = 0; k < n; k++) {
            if (!pfd[k].revents) continue;
            if (idx[k] < 0) { accept_ready(&paused_until); continue; }
            conn_t *c = &g_conns[idx[k]];
            if (c->fd != pfd[k].fd) continue;   /* closed and reused meanwhile */
            if (c->writing == 1) conn_write(c);
            else if (c->writing == 2) conn_linger(c);
            else conn_read(c);
        }
    }

    for (int i = 0; i < MGMT_MAX_CONNS; i++)
        if (g_conns[i].fd >= 0) conn_close(&g_conns[i]);
    return NULL;
}

/* ======================================================================== */
/* Public API                                                               */
/* ======================================================================== */

int pq_mgmt_listen(const pq_server_config_t *cfg) {
    if (atomic_load(&g_listen_fd) >= 0) return 0;

    struct sockaddr_storage ss;
    socklen_t sl;
    memset(&ss, 0, sizeof(ss));
    struct sockaddr_in *v4 = (struct sockaddr_in *)&ss;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&ss;
    if (inet_pton(AF_INET, cfg->mgmt_bind, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons((uint16_t)cfg->health_port);
        sl = sizeof(*v4);
        snprintf(g_bind_desc, sizeof(g_bind_desc), "%s:%d", cfg->mgmt_bind, cfg->health_port);
    } else if (inet_pton(AF_INET6, cfg->mgmt_bind, &v6->sin6_addr) == 1) {
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons((uint16_t)cfg->health_port);
        sl = sizeof(*v6);
        snprintf(g_bind_desc, sizeof(g_bind_desc), "[%s]:%d", cfg->mgmt_bind, cfg->health_port);
    } else {
        pq_server_log(PQ_LOG_ERROR, "Invalid management bind address '%s'", cfg->mgmt_bind);
        return -1;
    }

    g_allow_n = 0;
    for (int i = 0; i < cfg->mgmt_allow_count && i < PQ_MAX_MGMT_ALLOW; i++) {
        if (pq_cidr_parse(cfg->mgmt_allow[i], &g_allow[g_allow_n]) != 0) {
            pq_server_log(PQ_LOG_ERROR, "Invalid [mgmt] allow entry '%s'", cfg->mgmt_allow[i]);
            return -1;
        }
        g_allow_n++;
    }

    int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        pq_server_log(PQ_LOG_ERROR, "Management port %s: socket: %s", g_bind_desc, strerror(errno));
        return -1;
    }
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(fd, (struct sockaddr *)&ss, sl) != 0 || listen(fd, 64) != 0) {
        pq_server_log(PQ_LOG_ERROR, "Cannot listen on management port %s: %s",
               g_bind_desc, strerror(errno));
        close(fd);
        return -1;
    }
    atomic_store(&g_listen_fd, fd);
    return 0;
}

static int is_loopback(const char *addr) {
    return strncmp(addr, "127.", 4) == 0 || strcmp(addr, "::1") == 0;
}

int pq_mgmt_start(pq_conn_manager_t *mgr, pq_server_config_t *config,
                  const char *config_path) {
    if (atomic_load(&g_listen_fd) < 0 || atomic_load(&mgmt_live)) return -1;

    g_mgr = mgr;
    g_config = config;
    g_enabled = config->mgmt_enabled;
    snprintf(g_config_path, sizeof(g_config_path), "%s", config_path ? config_path : "");
    for (g_origin_n = 0; g_origin_n < config->mgmt_origin_count && g_origin_n < PQ_MAX_MGMT_ORIGIN;
         g_origin_n++)
        snprintf(g_origin[g_origin_n], sizeof(g_origin[0]), "%s", config->mgmt_origin[g_origin_n]);

    mgmt_auth_init();
    log_streamer_init(NULL);
    atomic_store(&mgmt_running, 1);
    g_workers_started = 0;
    if (pthread_create(&g_loop_tid, NULL, loop_thread, NULL) != 0) {
        atomic_store(&mgmt_running, 0);
        pq_server_log(PQ_LOG_ERROR, "Management server: cannot create thread");
        return -1;
    }
    atomic_store(&mgmt_live, 1);
    for (int i = 0; i < MGMT_WORKERS; i++) {
        if (pthread_create(&g_worker_tid[i], NULL, worker_thread, NULL) != 0) break;
        g_workers_started++;
    }
    if (g_workers_started == 0) {
        pq_server_log(PQ_LOG_ERROR, "Management server: cannot create worker threads");
        pq_mgmt_stop();
        return -1;
    }

    if (g_enabled) {
        pq_server_log(PQ_LOG_INFO, "Management dashboard on http://%s", g_bind_desc);
    } else {
        pq_server_log(PQ_LOG_INFO, "Health and metrics on http://%s (management UI and API "
               "disabled by [mgmt] enabled = false)", g_bind_desc);
    }
    if (!is_loopback(config->mgmt_bind))
        pq_server_log(PQ_LOG_WARN, "Management port %s accepts plain-HTTP connections from the "
               "network%s", g_bind_desc,
               config->mgmt_allow_count ? "" : "; restrict it with [mgmt] allow or a firewall");
    /* Earlier versions wrote "localhost_only = false" into every saved [mgmt]; the
     * alias still decides the address (behaviour is kept), but say so. */
    if (config->mgmt_bind_by_alias == 2 ||
        (config->mgmt_bind_by_alias == 1 && !is_loopback(config->mgmt_bind)))
        pq_server_log(PQ_LOG_WARN | PQ_LOG_ALWAYS, "Management port %s: the address comes from "
               "the deprecated line 'localhost_only = %s' in [mgmt] of %s%s%s. Earlier versions "
               "wrote that line into every saved configuration. Replace it with "
               "'bind = 127.0.0.1' to keep the dashboard on this host only, or with "
               "'bind = %s' to keep the current address.",
               g_bind_desc, is_loopback(config->mgmt_bind) ? "true" : "false",
               config_path && config_path[0] ? config_path : "the configuration file",
               is_loopback(config->mgmt_bind) ? "" : ", so it listens on ALL network interfaces",
               config->mgmt_bind_by_alias == 2 ? " (it overrides the 'bind' line above it)" : "",
               config->mgmt_bind);

    if (g_enabled && mgmt_auth_needs_setup(config)) {
        const char *tok = mgmt_auth_setup_token_init();
        pq_server_log(PQ_LOG_WARN | PQ_LOG_ALWAYS,
               "First-run setup: open the management dashboard (http://%s) and enter this "
               "one-time setup token to create the admin account: %s", g_bind_desc, tok);
    }
    return 0;
}

void pq_mgmt_stop(void) {
    atomic_store(&mgmt_running, 0);
    /* Called from a request handler (the restart endpoint): the threads
     * exit on their own; the owner joins them later from another thread. */
    if (t_mgmt_thread) return;

    if (atomic_exchange(&mgmt_live, 0)) {
        pthread_mutex_lock(&g_q_lock);
        pthread_cond_broadcast(&g_q_cond);
        pthread_mutex_unlock(&g_q_lock);
        pthread_join(g_loop_tid, NULL);
        for (int i = 0; i < g_workers_started; i++) pthread_join(g_worker_tid[i], NULL);
        g_workers_started = 0;
        while (g_q_count > 0) {         /* accepted but never handled */
            mgmt_req_t *r = g_queue[g_q_head];
            g_q_head = (g_q_head + 1) % MGMT_QUEUE_MAX;
            g_q_count--;
            close(r->fd);
            req_free(r);
        }
        /* Streams reference the manager: wait for them (they notice the
         * stop within ~1 s; sends are bounded by the socket timeout). */
        log_streamer_cleanup();
        for (int i = 0; i < 150 && atomic_load(&g_streams) > 0; i++)
            usleep(50000);
        mgmt_auth_cleanup();
    }
    int fd = atomic_exchange(&g_listen_fd, -1);
    if (fd >= 0) close(fd);
}
