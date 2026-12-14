/**
 * @file connection_manager.c
 * @brief Multi-client PQ-TLS connection manager
 *
 * Architecture:
 *   - Acceptor threads accept() on the shared listen socket, refuse clients
 *     the ACL or the rate limiter turns away, and hand every other
 *     connection to its own thread, bounded by max_connections, so slow or
 *     idle keep-alive clients can never starve the server.
 *   - Connection thread: TLS handshake (bounded by handshake_timeout) ->
 *     PQ policy check -> weighted upstream selection -> relay (http_proxy.c)
 *     -> cleanup.
 *   - SSL_CTX is swapped under a read-write lock for SIGHUP / API hot-reload;
 *     the live configuration is guarded by config_lock.
 *   - Shutdown stops accepting, lets in-flight connections finish for up to
 *     drain_timeout, then force-closes whatever is left.
 *
 * @author Vamshi Krishna Doddikadi
 */

#include "connection_manager.h"
#include "server_log.h"
#include "tls_policy.h"
#include "ocsp_staple.h"
#include "../proxy/http_proxy.h"
#include "../mgmt/mgmt_server.h"
#include "../mgmt/log_streamer.h"
#include "../security/rate_limiter.h"
#include "../security/acl.h"
#include "../security/cidr.h"
#include "../common/crypto_registry.h"

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/crypto.h>
#include <openssl/provider.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <limits.h>
#include <libgen.h>
#include <pthread.h>
#include <poll.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

/* Stack for connection threads: TLS handshakes with ML-DSA certificates
 * (liboqs keeps large polynomial vectors on the stack) need well over the
 * 64-128 KiB that would otherwise suffice. */
#define PQ_CONN_STACK_SIZE  (512 * 1024)

/* ======================================================================== */
/* Logging                                                                  */
/* ======================================================================== */

static const char *level_str[] = {"DEBUG", "INFO", "WARN", "ERROR"};

static void json_escape(char *dst, size_t dst_len, const char *src) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j + 7 < dst_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            dst[j++] = '\\';
            dst[j++] = (char)c;
        } else if (c < 0x20) {
            j += (size_t)snprintf(dst + j, dst_len - j, "\\u%04x", c);
        } else {
            dst[j++] = (char)c;
        }
    }
    dst[j] = '\0';
}

/* ISO 8601 local time with UTC offset, e.g. 2026-12-14T09:00:00+01:00 */
static void log_timestamp(char *ts, size_t len) {
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    size_t n = strftime(ts, len, "%Y-%m-%dT%H:%M:%S", &tm);
    long off = tm.tm_gmtoff / 60;
    snprintf(ts + n, len - n, "%c%02ld:%02ld", off < 0 ? '-' : '+',
             labs(off) / 60, labs(off) % 60);
}

static void mgr_log_msg(pq_conn_manager_t *mgr, int lvl, int always, const char *msg) {
    if (lvl < 0) lvl = 0;
    if (lvl > 3) lvl = 3;
    if (!always && lvl < atomic_load_explicit(&mgr->log_level, memory_order_relaxed)) return;

    char ts[40];
    log_timestamp(ts, sizeof(ts));
    const char *level = level_str[lvl];

    /* Feed the dashboard's live log viewer (no-op when it is not running). */
    log_streamer_push(level, msg);

    pthread_mutex_lock(&mgr->log_mutex);
    if (mgr->json_logging) {
        char esc[2048];
        json_escape(esc, sizeof(esc), msg);
        fprintf(mgr->log_fp, "{\"ts\":\"%s\",\"level\":\"%s\",\"msg\":\"%s\"}\n",
                ts, level, esc);
    } else {
        fprintf(mgr->log_fp, "[%s] [%s] %s\n", ts, level, msg);
    }
    fflush(mgr->log_fp);
    pthread_mutex_unlock(&mgr->log_mutex);
}

__attribute__((format(printf, 3, 4)))
static void mgr_log(pq_conn_manager_t *mgr, int lvl, const char *fmt, ...) {
    if (lvl < atomic_load_explicit(&mgr->log_level, memory_order_relaxed)) return;

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    mgr_log_msg(mgr, lvl, 0, msg);
}

/* The manager whose logger pq_server_log() uses (set while one exists). */
static pq_conn_manager_t *_Atomic g_log_mgr;

void pq_server_log(int lvl, const char *fmt, ...) {
    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);

    pq_conn_manager_t *mgr = atomic_load(&g_log_mgr);
    if (mgr) {
        mgr_log_msg(mgr, lvl & 0xff, (lvl & PQ_LOG_ALWAYS) != 0, msg);
    } else {
        char ts[40];
        log_timestamp(ts, sizeof(ts));
        fprintf(stderr, "[%s] [%s] %s\n", ts, level_str[(lvl & 0xff) > 3 ? 3 : lvl & 0xff], msg);
    }
}

#define LOG_DEBUG(mgr, ...) mgr_log(mgr, 0, __VA_ARGS__)
#define LOG_INFO(mgr, ...)  mgr_log(mgr, 1, __VA_ARGS__)
#define LOG_WARN(mgr, ...)  mgr_log(mgr, 2, __VA_ARGS__)
#define LOG_ERROR(mgr, ...) mgr_log(mgr, 3, __VA_ARGS__)

/* At most one message per second per call site (for overload conditions). */
#define LOG_THROTTLED(mgr, lvl, ...) do {                                   \
        static atomic_long _last_log;                                       \
        long _now = (long)time(NULL);                                       \
        long _prev = atomic_load(&_last_log);                               \
        if (_now != _prev &&                                                \
            atomic_compare_exchange_strong(&_last_log, &_prev, _now))       \
            mgr_log(mgr, lvl, __VA_ARGS__);                                 \
    } while (0)

/* ======================================================================== */
/* Live configuration lock                                                  */
/* ======================================================================== */

void pq_conn_manager_config_rdlock(pq_conn_manager_t *mgr) { pthread_rwlock_rdlock(&mgr->config_lock); }
void pq_conn_manager_config_wrlock(pq_conn_manager_t *mgr) { pthread_rwlock_wrlock(&mgr->config_lock); }
void pq_conn_manager_config_unlock(pq_conn_manager_t *mgr) {
    /* The logger reads its level without the lock: refresh its copy while
     * the lock still keeps writers out. */
    atomic_store_explicit(&mgr->log_level, mgr->config->log_level, memory_order_relaxed);
    pthread_rwlock_unlock(&mgr->config_lock);
}

/* ======================================================================== */
/* Providers                                                                */
/* ======================================================================== */

void pq_setup_oqs_provider_path(void) {
    const char *existing = getenv("OPENSSL_MODULES");
    if (existing) {
        char check[PATH_MAX];
        snprintf(check, sizeof(check), "%s/oqsprovider.so", existing);
        if (access(check, R_OK) == 0) return;
    }

    char exe_path[PATH_MAX];
    ssize_t len = readlink("/proc/self/exe", exe_path, sizeof(exe_path) - 1);
    if (len < 0) return;
    exe_path[len] = '\0';

    char copy1[PATH_MAX], copy2[PATH_MAX], copy3[PATH_MAX];
    snprintf(copy1, sizeof(copy1), "%s", exe_path);
    char *bin_dir = dirname(copy1);
    snprintf(copy2, sizeof(copy2), "%s", bin_dir);
    char *build_dir = dirname(copy2);
    snprintf(copy3, sizeof(copy3), "%s", build_dir);
    char *root = dirname(copy3);

    const char *suffixes[] = {
        "/vendor/oqs-provider/build/lib",
        "/vendor/lib64/ossl-modules",
        "/vendor/openssl/lib64/ossl-modules",
        "/vendor/openssl/lib/ossl-modules",
        "/lib/ossl-modules",
        NULL
    };

    char path[PATH_MAX], provider[PATH_MAX + 20];
    for (int i = 0; suffixes[i]; i++) {
        snprintf(path, sizeof(path), "%s%s", root, suffixes[i]);
        snprintf(provider, sizeof(provider), "%s/oqsprovider.so", path);
        if (access(provider, R_OK) == 0) {
            setenv("OPENSSL_MODULES", path, 1);
            return;
        }
    }

    const char *sys_paths[] = {
        "/usr/lib/x86_64-linux-gnu/ossl-modules",
        "/usr/lib/aarch64-linux-gnu/ossl-modules",
        "/usr/lib64/ossl-modules",
        "/usr/local/lib64/ossl-modules",
        "/usr/local/lib/ossl-modules",
        NULL
    };
    for (int i = 0; sys_paths[i]; i++) {
        snprintf(provider, sizeof(provider), "%s/oqsprovider.so", sys_paths[i]);
        if (access(provider, R_OK) == 0) {
            setenv("OPENSSL_MODULES", sys_paths[i], 1);
            return;
        }
    }
}

/* Groups the operator asked for: the configured list, or the default one
 * if that is empty. */
static void requested_groups(const pq_server_config_t *cfg, char *out, size_t len) {
    const char *g = cfg->tls_groups;
    snprintf(out, len, "%s", g[0] ? g : PQ_DEFAULT_TLS_GROUPS);
}

/**
 * Load the default provider and — only when needed — oqs-provider.
 * OpenSSL >= 3.5 implements ML-KEM hybrids natively; oqs-provider is then
 * loaded only if a configured group is not available natively.
 */
static int load_providers(pq_conn_manager_t *mgr) {
    mgr->default_provider = OSSL_PROVIDER_load(NULL, "default");
    if (!mgr->default_provider) {
        fprintf(stderr, "Failed to load OpenSSL default provider\n");
        ERR_print_errors_fp(stderr);
        return -1;
    }

    int need_oqs = 1;
    if (OpenSSL_version_num() >= 0x30500000L) {
        char req[PQ_MAX_GROUPS], resolved[PQ_MAX_GROUPS];
        pq_tls_dropped_t dropped;
        requested_groups(mgr->config, req, sizeof(req));
        pq_tls_resolve_groups(req, 0, resolved, sizeof(resolved), &dropped);
        /* Only groups OpenSSL does not implement can come from oqs-provider. */
        need_oqs = dropped.unsupported[0] != '\0';
        if (!need_oqs)
            LOG_INFO(mgr, "Using OpenSSL %s native post-quantum key exchange",
                     OpenSSL_version(OPENSSL_VERSION_STRING));
    }

    if (need_oqs) {
        pq_setup_oqs_provider_path();
        mgr->oqs_provider = OSSL_PROVIDER_load(NULL, "oqsprovider");
        ERR_clear_error();
        if (mgr->oqs_provider) {
            LOG_INFO(mgr, "Loaded oqs-provider from %s",
                     getenv("OPENSSL_MODULES") ? getenv("OPENSSL_MODULES") : "default module path");
        } else {
            LOG_WARN(mgr, "oqs-provider not available (OPENSSL_MODULES=%s)",
                     getenv("OPENSSL_MODULES") ? getenv("OPENSSL_MODULES") : "not set");
        }
    }
    return 0;
}

static void unload_providers(pq_conn_manager_t *mgr) {
    if (mgr->oqs_provider) OSSL_PROVIDER_unload(mgr->oqs_provider);
    if (mgr->default_provider) OSSL_PROVIDER_unload(mgr->default_provider);
    mgr->oqs_provider = NULL;
    mgr->default_provider = NULL;
}

/* ======================================================================== */
/* SSL context                                                              */
/* ======================================================================== */

static void log_openssl_error(pq_conn_manager_t *mgr, const char *what) {
    unsigned long e = ERR_peek_last_error();
    char buf[256] = "unknown error";
    if (e) ERR_error_string_n(e, buf, sizeof(buf));
    LOG_ERROR(mgr, "%s: %s", what, buf);
    ERR_clear_error();
}

/**
 * Build a fully configured SSL_CTX from @p cfg (the live configuration or a
 * private snapshot of it). Used both at startup and for hot reload, so a
 * reload can never weaken the policy (groups, --require-pq, protocol floor)
 * that startup enforced. Publishes pq_available / ocsp_next_update only on
 * success.
 */
static SSL_CTX *build_ssl_ctx(pq_conn_manager_t *mgr, const pq_server_config_t *cfg,
                              char *effective, size_t eff_len) {

    /* ---- key-exchange groups ---- */
    char req[PQ_MAX_GROUPS], groups[PQ_MAX_GROUPS];
    pq_tls_dropped_t dropped;
    requested_groups(cfg, req, sizeof(req));
    int n = pq_tls_resolve_groups(req, cfg->require_pq, groups, sizeof(groups), &dropped);
    if (n < 0) {
        LOG_ERROR(mgr, "Failed to evaluate TLS groups '%s'", req);
        return NULL;
    }
    if (dropped.unsupported[0])
        LOG_WARN(mgr, "Skipping TLS groups %s: not supported by the loaded providers",
                 dropped.unsupported);
    if (dropped.duplicate[0])
        LOG_WARN(mgr, "Skipping TLS groups %s: the same group is already listed",
                 dropped.duplicate);
    if (dropped.classical[0])
        LOG_INFO(mgr, "Not offering classical TLS groups %s (--require-pq)", dropped.classical);

    /* Why no PQ group is left: the list has none, or none is supported. */
    const int req_has_pq = pq_tls_groups_have_pq(req);
    const char *why_no_pq = !req_has_pq
        ? "the configured group list contains no post-quantum group"
        : OpenSSL_version_num() >= 0x30500000L
            ? "this OpenSSL build and its providers support none of the configured "
              "post-quantum groups"
            : "OpenSSL < 3.5 needs oqs-provider for them: install it (OPENSSL_MODULES) "
              "or use OpenSSL >= 3.5";
    if (n == 0) {
        if (cfg->require_pq) {
            LOG_ERROR(mgr, "--require-pq: no post-quantum key exchange is available "
                      "(requested '%s'): %s", req, why_no_pq);
        } else {
            LOG_ERROR(mgr, "No usable TLS key exchange group in '%s'", req);
        }
        return NULL;
    }
    int have_pq = pq_tls_groups_have_pq(groups);
    if (!have_pq) {
        LOG_WARN(mgr, "POST-QUANTUM KEY EXCHANGE IS NOT AVAILABLE: offering only "
                 "classical groups (%s): %s", groups, why_no_pq);
    }

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) {
        log_openssl_error(mgr, "SSL_CTX_new");
        return NULL;
    }

    /* ---- protocol versions & ciphers ---- */
    int min_ver = (cfg->tls_min_version == 0x0303) ? TLS1_2_VERSION : TLS1_3_VERSION;
    if (cfg->require_pq && min_ver < TLS1_3_VERSION) {
        LOG_WARN(mgr, "--require-pq: raising minimum TLS version to 1.3 "
                 "(TLS 1.2 cannot negotiate post-quantum key exchange)");
        min_ver = TLS1_3_VERSION;
    }
    if (SSL_CTX_set_min_proto_version(ctx, min_ver) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1) {
        log_openssl_error(mgr, "Setting TLS protocol versions");
        goto fail;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION |
                             SSL_OP_CIPHER_SERVER_PREFERENCE);
    if (SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:"
                                      "TLS_CHACHA20_POLY1305_SHA256:"
                                      "TLS_AES_128_GCM_SHA256") != 1) {
        log_openssl_error(mgr, "Setting TLS 1.3 cipher suites");
        goto fail;
    }
    /* TLS 1.2 (if enabled): forward-secret AEAD suites only. */
    if (min_ver == TLS1_2_VERSION &&
        SSL_CTX_set_cipher_list(ctx, "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!SHA1") != 1) {
        log_openssl_error(mgr, "Setting TLS 1.2 cipher list");
        goto fail;
    }

    if (SSL_CTX_set1_groups_list(ctx, groups) != 1) {
        log_openssl_error(mgr, "Setting TLS groups");
        goto fail;
    }

    /* ---- certificate & key ---- */
    if (SSL_CTX_use_certificate_chain_file(ctx, cfg->cert_file) != 1) {
        log_openssl_error(mgr, "Loading certificate chain");
        goto fail;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, cfg->key_file, SSL_FILETYPE_PEM) != 1) {
        log_openssl_error(mgr, "Loading private key");
        goto fail;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        log_openssl_error(mgr, "Private key does not match certificate");
        goto fail;
    }

    /* ---- OCSP stapling ---- */
    if (cfg->ocsp_response_file[0]) {
        char msg[512];
        int r = pq_ocsp_stapling_configure(ctx, cfg->ocsp_response_file, msg, sizeof(msg));
        if (r == PQ_OCSP_ERROR) {
            LOG_ERROR(mgr, "OCSP stapling: %s", msg);
            goto fail;
        }
        if (r == PQ_OCSP_NOT_STAPLED) LOG_WARN(mgr, "OCSP stapling disabled: %s", msg);
        else LOG_INFO(mgr, "OCSP stapling: %s", msg);
    }
    if (pq_ocsp_cert_must_staple(ctx) && pq_ocsp_staple_next_update(ctx) == 0) {
        LOG_WARN(mgr, "The certificate requires OCSP stapling (Must-Staple) but no valid "
                 "OCSP response is stapled: clients that enforce it will refuse to connect");
    }

    /* ---- client authentication (mTLS) ---- */
    if (cfg->require_client_auth) {
        if (SSL_CTX_load_verify_locations(ctx, cfg->ca_file, NULL) != 1) {
            log_openssl_error(mgr, "Loading client CA file");
            goto fail;
        }
        STACK_OF(X509_NAME) *names = SSL_load_client_CA_file(cfg->ca_file);
        if (names) SSL_CTX_set_client_CA_list(ctx, names);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        SSL_CTX_set_verify_depth(ctx, 4);
    }

    /* ---- session resumption ----
     * TLS 1.3 resumption uses psk_dhe_ke (OpenSSL never enables psk_ke
     * unless SSL_OP_ALLOW_NO_DHE_KEX is set), so every resumed session still
     * performs a fresh (PQ) key exchange. */
    static const unsigned char sid_ctx[] = "pq-tls-server";
    SSL_CTX_set_session_id_context(ctx, sid_ctx, sizeof(sid_ctx) - 1);
    if (cfg->session_cache_size > 0) {
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_SERVER);
        SSL_CTX_sess_set_cache_size(ctx, (long)cfg->session_cache_size);
        SSL_CTX_set_timeout(ctx, 3600);
    } else {
        SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
        SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET);
        SSL_CTX_set_num_tickets(ctx, 0);
    }

    /* ---- misc ---- */
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);
    if (cfg->proxy_mode == PQ_PROXY_MODE_HTTP)
        SSL_CTX_set_alpn_select_cb(ctx, pq_tls_alpn_select_http1, NULL);

    snprintf(effective, eff_len, "%s", groups);
    atomic_store(&mgr->pq_available, have_pq);
    atomic_store(&mgr->pq_required, cfg->require_pq != 0);
    atomic_store(&mgr->ocsp_next_update, (long)pq_ocsp_staple_next_update(ctx));
    ERR_clear_error();
    return ctx;

fail:
    SSL_CTX_free(ctx);
    return NULL;
}

/**
 * Client-side SSL_CTX for tls:// backends. It offers the same key exchange
 * groups as the frontend, post-quantum first, but does not require them:
 * --require-pq is a policy for clients, and backends often run older TLS
 * stacks.
 */
static SSL_CTX *build_backend_ctx(pq_conn_manager_t *mgr, const pq_server_config_t *cfg) {
    char req[PQ_MAX_GROUPS], groups[PQ_MAX_GROUPS];
    requested_groups(cfg, req, sizeof(req));
    int ngroups = pq_tls_resolve_groups(req, 0, groups, sizeof(groups), NULL);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        log_openssl_error(mgr, "SSL_CTX_new (backend)");
        return NULL;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1 ||
        SSL_CTX_set_ciphersuites(ctx, "TLS_AES_256_GCM_SHA384:"
                                      "TLS_CHACHA20_POLY1305_SHA256:"
                                      "TLS_AES_128_GCM_SHA256") != 1 ||
        SSL_CTX_set_cipher_list(ctx, "ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!SHA1") != 1 ||
        (ngroups > 0 && SSL_CTX_set1_groups_list(ctx, groups) != 1)) {
        log_openssl_error(mgr, "Configuring backend TLS");
        goto fail;
    }
    SSL_CTX_set_options(ctx, SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION);
    SSL_CTX_set_mode(ctx, SSL_MODE_RELEASE_BUFFERS | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (cfg->backend_tls_verify) {
        int ok = cfg->backend_tls_ca[0]
            ? SSL_CTX_load_verify_locations(ctx, cfg->backend_tls_ca, NULL)
            : SSL_CTX_set_default_verify_paths(ctx);
        if (ok != 1) {
            log_openssl_error(mgr, "Loading backend CA certificates");
            goto fail;
        }
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }

    if (cfg->backend_tls_cert[0]) {
        if (SSL_CTX_use_certificate_chain_file(ctx, cfg->backend_tls_cert) != 1 ||
            SSL_CTX_use_PrivateKey_file(ctx, cfg->backend_tls_key, SSL_FILETYPE_PEM) != 1 ||
            SSL_CTX_check_private_key(ctx) != 1) {
            log_openssl_error(mgr, "Loading backend client certificate");
            goto fail;
        }
    }

    for (int i = 0; i < cfg->upstream_count; i++) {
        if (cfg->upstreams[i].use_tls && !cfg->backend_tls_verify) {
            LOG_WARN(mgr, "Backend certificate verification is DISABLED ([upstream] "
                     "tls_verify = false): tls:// backends are encrypted but not "
                     "authenticated");
            break;
        }
    }
    ERR_clear_error();
    return ctx;

fail:
    SSL_CTX_free(ctx);
    return NULL;
}

/* Session ticket keys survive a rebuild of the TLS context, so a reload
 * (SIGHUP, management API, every OCSP file refresh) does not force every
 * client back to a full handshake. They are renewed when the client
 * certificate policy changes (a session must not outlive the
 * authentication it was established with) and after PQ_TICKET_KEY_MAX_AGE. */
#define PQ_TICKET_KEY_MAX_AGE (12 * 3600)

/* The client certificate policy a context is built with: client_auth and
 * the trusted CA file, by path and by a SHA-256 of its contents (revoking
 * a client CA means editing that file in place). Taken before the context
 * is built, so a file replaced in between renews the keys at the next
 * reload; an unreadable file never matches. */
static void ticket_auth_of(const pq_server_config_t *cfg, char *out, size_t len) {
    if (!cfg->require_client_auth) { snprintf(out, len, "0"); return; }
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    FILE *fp = fopen(cfg->ca_file, "rb");
    EVP_MD_CTX *c = EVP_MD_CTX_new();
    int ok = fp && c && EVP_DigestInit_ex(c, EVP_sha256(), NULL) == 1;
    unsigned char buf[4096];
    size_t n;
    while (ok && (n = fread(buf, 1, sizeof(buf), fp)) > 0) ok = EVP_DigestUpdate(c, buf, n) == 1;
    ok = ok && !ferror(fp) && EVP_DigestFinal_ex(c, md, &mdlen) == 1;
    if (!ok) {
        mdlen = 32;
        if (RAND_bytes(md, (int)mdlen) != 1) memset(md, 0, mdlen);
    }
    EVP_MD_CTX_free(c);
    if (fp) fclose(fp);
    ERR_clear_error();
    char hex[2 * EVP_MAX_MD_SIZE + 1];
    for (unsigned int i = 0; i < mdlen; i++) snprintf(hex + 2 * i, 3, "%02x", md[i]);
    hex[2 * mdlen] = '\0';
    snprintf(out, len, "1:%s:%s", hex, cfg->ca_file);
}

static void keep_ticket_keys(pq_conn_manager_t *mgr, SSL_CTX *ctx,
                             const pq_server_config_t *cfg, const char *auth) {
    if (cfg->session_cache_size <= 0) return;           /* tickets disabled */
    time_t now = time(NULL);
    if (mgr->ticket_keys_set && strcmp(auth, mgr->ticket_auth) == 0 &&
        now - mgr->ticket_keys_born < PQ_TICKET_KEY_MAX_AGE &&
        SSL_CTX_set_tlsext_ticket_keys(ctx, mgr->ticket_keys, sizeof(mgr->ticket_keys)) == 1)
        return;
    /* Adopt the fresh keys of the new context. */
    if (SSL_CTX_get_tlsext_ticket_keys(ctx, mgr->ticket_keys, sizeof(mgr->ticket_keys)) == 1) {
        mgr->ticket_keys_set = 1;
        mgr->ticket_keys_born = now;
        snprintf(mgr->ticket_auth, sizeof(mgr->ticket_auth), "%s", auth);
    } else {
        mgr->ticket_keys_set = 0;
    }
    ERR_clear_error();
}

/* ======================================================================== */
/* Listening socket                                                         */
/* ======================================================================== */

static int create_listen_socket(pq_conn_manager_t *mgr) {
    const pq_server_config_t *cfg = mgr->config;
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags    = AI_PASSIVE | AI_NUMERICHOST | AI_NUMERICSERV;

    char port[8];
    snprintf(port, sizeof(port), "%u", cfg->listen_port);
    int gai = getaddrinfo(cfg->bind_address, port, &hints, &res);
    if (gai != 0 || !res) {
        fprintf(stderr, "Invalid listen address '%s': %s\n", cfg->bind_address,
                gai_strerror(gai));
        return -1;
    }

    int fd = socket(res->ai_family, res->ai_socktype | SOCK_CLOEXEC, res->ai_protocol);
    if (fd < 0) {
        perror("socket");
        freeaddrinfo(res);
        return -1;
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    if (res->ai_family == AF_INET6) {
        int v6only = 0;                     /* "::" also accepts IPv4 */
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
    }

    if (bind(fd, res->ai_addr, res->ai_addrlen) < 0) {
        fprintf(stderr, "bind %s:%u: %s\n", cfg->bind_address, cfg->listen_port,
                strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return -1;
    }
    freeaddrinfo(res);

    if (listen(fd, SOMAXCONN) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }
    return fd;
}

/* Render a peer address; IPv4-mapped IPv6 is shown as plain IPv4 so ACLs and
 * rate limits treat both listen modes identically. */
static void format_peer(const struct sockaddr_storage *ss, char *ip, size_t ip_len,
                        uint16_t *port) {
    *port = 0;
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        if (!inet_ntop(AF_INET, &s4->sin_addr, ip, (socklen_t)ip_len)) goto unknown;
        *port = ntohs(s4->sin_port);
        return;
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        *port = ntohs(s6->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&s6->sin6_addr)) {
            if (!inet_ntop(AF_INET, &s6->sin6_addr.s6_addr[12], ip, (socklen_t)ip_len))
                goto unknown;
        } else if (!inet_ntop(AF_INET6, &s6->sin6_addr, ip, (socklen_t)ip_len)) {
            goto unknown;
        }
        return;
    }
unknown:
    snprintf(ip, ip_len, "unknown");
}

/* ======================================================================== */
/* Connection slots (lets shutdown unblock threads stuck in I/O)            */
/* ======================================================================== */

int pq_conn_manager_max_connections(const pq_conn_manager_t *mgr) {
    pq_conn_manager_t *m = (pq_conn_manager_t *)mgr;   /* only for the lock */
    pq_conn_manager_config_rdlock(m);
    int limit = mgr->config->max_connections;
    pq_conn_manager_config_unlock(m);
    return limit < mgr->slot_count ? limit : mgr->slot_count;
}

static int slot_acquire(pq_conn_manager_t *mgr) {
    int limit = pq_conn_manager_max_connections(mgr);
    pthread_mutex_lock(&mgr->slot_lock);
    int in_use = mgr->slot_count - mgr->free_top;
    int slot = -1;
    if (mgr->free_top > 0 && in_use < limit) {
        slot = mgr->free_slots[--mgr->free_top];
        mgr->slots[slot].client_fd = -1;
        mgr->slots[slot].backend_fd = -1;
    }
    pthread_mutex_unlock(&mgr->slot_lock);
    return slot;
}

static void slot_release(pq_conn_manager_t *mgr, int slot) {
    pthread_mutex_lock(&mgr->slot_lock);
    mgr->slots[slot].client_fd = -1;
    mgr->slots[slot].backend_fd = -1;
    mgr->free_slots[mgr->free_top++] = slot;
    pthread_mutex_unlock(&mgr->slot_lock);
}

static void slot_set(pq_conn_manager_t *mgr, int slot, int client_fd, int backend_fd) {
    pthread_mutex_lock(&mgr->slot_lock);
    mgr->slots[slot].client_fd = client_fd;
    mgr->slots[slot].backend_fd = backend_fd;
    pthread_mutex_unlock(&mgr->slot_lock);
}

/* Unregister and close an fd; unregistering first guarantees the force-close
 * path never shuts down a recycled descriptor. */
static void slot_close_fds(pq_conn_manager_t *mgr, int slot, int *client_fd, int *backend_fd) {
    slot_set(mgr, slot, -1, -1);
    if (*backend_fd >= 0) { close(*backend_fd); *backend_fd = -1; }
    if (*client_fd >= 0)  { close(*client_fd);  *client_fd = -1; }
}

static void force_close_all(pq_conn_manager_t *mgr) {
    pthread_mutex_lock(&mgr->slot_lock);
    for (int i = 0; i < mgr->slot_count; i++) {
        if (mgr->slots[i].client_fd >= 0)  shutdown(mgr->slots[i].client_fd, SHUT_RDWR);
        if (mgr->slots[i].backend_fd >= 0) shutdown(mgr->slots[i].backend_fd, SHUT_RDWR);
    }
    pthread_mutex_unlock(&mgr->slot_lock);
}

/* ======================================================================== */
/* Weighted round-robin load balancing with health checks                   */
/* ======================================================================== */

static int clamp_weight(int w) { return w < 1 ? 1 : (w > 100 ? 100 : w); }

/**
 * Weighted round-robin upstream selection over healthy backends; falls back
 * to plain round-robin when every backend is marked down.
 * Caller must hold config_lock (read).
 */
static int pick_upstream_locked(pq_conn_manager_t *mgr) {
    static atomic_uint rr_counter;
    int n = mgr->config->upstream_count;
    if (n <= 0) return -1;
    if (n > PQ_MAX_UPSTREAMS) n = PQ_MAX_UPSTREAMS;

    unsigned int total = 0;
    for (int i = 0; i < n; i++) {
        if (atomic_load(&mgr->upstream_healthy[i]))
            total += (unsigned int)clamp_weight(mgr->config->upstreams[i].weight);
    }
    unsigned int ticket = atomic_fetch_add(&rr_counter, 1u);
    if (total == 0) return (int)(ticket % (unsigned int)n);

    unsigned int target = ticket % total, cumulative = 0;
    for (int i = 0; i < n; i++) {
        if (!atomic_load(&mgr->upstream_healthy[i])) continue;
        cumulative += (unsigned int)clamp_weight(mgr->config->upstreams[i].weight);
        if (target < cumulative) return i;
    }
    return 0;
}

static int connect_unix_socket(const char *path, int timeout_ms) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) { close(fd); return -1; }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) { close(fd); return -1; }

    int ret = connect(fd, (struct sockaddr*)&addr, sizeof(addr));
    if (ret != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) { close(fd); return -1; }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        if (poll(&pfd, 1, timeout_ms) <= 0) { close(fd); return -1; }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    fcntl(fd, F_SETFL, flags); /* restore blocking */
    return fd;
}

static int connect_backend(const pq_upstream_t *up, int timeout_ms) {
    if (strncmp(up->host, "unix:", 5) == 0)
        return connect_unix_socket(up->host + 5, timeout_ms);
    return pq_proxy_connect_upstream(up->host, up->port, timeout_ms);
}

/**
 * Health check thread — periodically probes backends with a connect().
 * Probes run on a snapshot, without holding the config lock.
 */
/* Identity of a file version: replacing it (rename or rewrite) changes it. */
typedef struct { dev_t dev; ino_t ino; off_t size; struct timespec mtime; } file_stamp_t;

static int file_stamp(const char *path, file_stamp_t *out) {
    struct stat st;
    if (!path[0] || stat(path, &st) != 0) return -1;
    memset(out, 0, sizeof(*out));
    out->dev = st.st_dev;
    out->ino = st.st_ino;
    out->size = st.st_size;
    out->mtime = st.st_mtim;
    return 0;
}

static int file_stamp_eq(const file_stamp_t *a, const file_stamp_t *b) {
    return a->dev == b->dev && a->ino == b->ino && a->size == b->size &&
           a->mtime.tv_sec == b->mtime.tv_sec && a->mtime.tv_nsec == b->mtime.tv_nsec;
}

/* Reload the TLS context when the OCSP response file is replaced, so a cron
 * job or sidecar only has to write the new file (no SIGHUP needed). */
static void check_ocsp_file(pq_conn_manager_t *mgr, file_stamp_t *seen, int *have_seen) {
    char path[PQ_MAX_PATH];
    pq_conn_manager_config_rdlock(mgr);
    snprintf(path, sizeof(path), "%s", mgr->config->ocsp_response_file);
    pq_conn_manager_config_unlock(mgr);

    file_stamp_t now;
    if (file_stamp(path, &now) != 0) return;
    if (!*have_seen) {
        *seen = now;
        *have_seen = 1;
        return;
    }
    if (file_stamp_eq(seen, &now)) return;
    *seen = now;                                  /* one attempt per version */
    LOG_INFO(mgr, "OCSP response file %s changed, reloading TLS configuration", path);
    pq_conn_manager_reload(mgr);
}

static void* health_check_thread(void *arg) {
    pq_conn_manager_t *mgr = (pq_conn_manager_t*)arg;
    const int interval_sec = 10;
    file_stamp_t ocsp_seen;
    int ocsp_have_seen = 0;

    while (atomic_load(&mgr->running)) {
        check_ocsp_file(mgr, &ocsp_seen, &ocsp_have_seen);

        pq_upstream_t snap[PQ_MAX_UPSTREAMS];
        int n, connect_timeout;

        pq_conn_manager_config_rdlock(mgr);
        n = mgr->config->upstream_count;
        if (n > PQ_MAX_UPSTREAMS) n = PQ_MAX_UPSTREAMS;
        memcpy(snap, mgr->config->upstreams, sizeof(pq_upstream_t) * (size_t)n);
        connect_timeout = mgr->config->upstream_connect_timeout_ms;
        pq_conn_manager_config_unlock(mgr);

        for (int i = 0; i < n && atomic_load(&mgr->running); i++) {
            int fd = connect_backend(&snap[i], connect_timeout < 2000 ? connect_timeout : 2000);
            int healthy = fd >= 0;
            if (fd >= 0) close(fd);

            /* Only record the result if the list did not change meanwhile. */
            pq_conn_manager_config_rdlock(mgr);
            int same = i < mgr->config->upstream_count &&
                       strcmp(mgr->config->upstreams[i].host, snap[i].host) == 0 &&
                       mgr->config->upstreams[i].port == snap[i].port;
            if (same) {
                int was = atomic_exchange(&mgr->upstream_healthy[i], healthy);
                if (was != healthy)
                    mgr_log(mgr, healthy ? 1 : 2, "Backend %s:%u is %s",
                            snap[i].host, snap[i].port, healthy ? "UP" : "DOWN");
            }
            pq_conn_manager_config_unlock(mgr);
        }

        /* Periodic rate limiter cleanup */
        pq_rate_limiter_cleanup();

        /* Refusals not reported by the throttled accept-path messages */
        long refused = atomic_exchange(&mgr->acl_unlogged, 0);
        if (refused) LOG_INFO(mgr, "ACL: %ld more connection(s) denied", refused);
        refused = atomic_exchange(&mgr->rate_limited_unlogged, 0);
        if (refused) LOG_WARN(mgr, "Rate limiter: %ld more connection(s) refused", refused);

        for (int s = 0; s < interval_sec && atomic_load(&mgr->running); s++)
            sleep(1);
    }
    return NULL;
}

/* ======================================================================== */
/* Per-connection handler (runs in its own thread)                          */
/* ======================================================================== */

static void set_io_timeout(int fd, int timeout_ms) {
    struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/**
 * SSL_accept bounded by an absolute deadline. SO_RCVTIMEO only bounds each
 * read, so a client trickling its ClientHello one byte at a time could hold
 * a connection slot indefinitely.
 * @return 1 on success, 0 on a handshake error, -1 when the deadline passed.
 */
static int accept_with_deadline(SSL *ssl, int fd, int timeout_ms) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return SSL_accept(ssl) == 1 ? 1 : 0;
    struct timespec t0, now;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    int rc;
    for (;;) {
        int r = SSL_accept(ssl);
        if (r == 1) { rc = 1; break; }
        int e = SSL_get_error(ssl, r);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) { rc = 0; break; }
        clock_gettime(CLOCK_MONOTONIC, &now);
        long left = timeout_ms - ((now.tv_sec - t0.tv_sec) * 1000L +
                                  (now.tv_nsec - t0.tv_nsec) / 1000000L);
        if (left <= 0) { rc = -1; break; }
        struct pollfd pfd = { .fd = fd, .events = e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT };
        int pr = poll(&pfd, 1, (int)left);
        if (pr == 0) { rc = -1; break; }
        if (pr < 0 && errno != EINTR) { rc = 0; break; }
    }
    fcntl(fd, F_SETFL, flags);
    return rc;
}

/* 1 if a failed handshake means the client offered no group we accept. */
static int no_shared_group(unsigned long err) {
    if (ERR_GET_LIB(err) != ERR_LIB_SSL) return 0;
    int reason = ERR_GET_REASON(err);
    return reason == SSL_R_NO_SUITABLE_KEY_SHARE
#ifdef SSL_R_NO_SHARED_GROUPS
        || reason == SSL_R_NO_SHARED_GROUPS
#endif
        ;
}

/* 1 if the client's supported_groups (kept after a failed ClientHello)
 * name a post-quantum group known here. */
static int client_offers_pq(SSL *ssl) {
    int ids[256];
    int n = (int)SSL_get1_groups(ssl, NULL);
    if (n <= 0 || n > (int)(sizeof(ids) / sizeof(ids[0])) || SSL_get1_groups(ssl, ids) != n)
        return 0;
    for (int i = 0; i < n; i++)
        if (pq_tls_group_is_pq(SSL_group_to_name(ssl, ids[i]))) return 1;
    return 0;
}

static void handle_connection(pq_conn_manager_t *mgr, int client_fd,
                              const struct sockaddr_storage *peer, int slot) {
    pq_connection_t conn;
    memset(&conn, 0, sizeof(conn));
    conn.client_fd  = client_fd;
    conn.backend_fd = -1;
    conn.state      = CONN_STATE_TLS_HANDSHAKE;
    clock_gettime(CLOCK_MONOTONIC, &conn.connected_at);
    format_peer(peer, conn.client_addr, sizeof(conn.client_addr), &conn.client_port);
    slot_set(mgr, slot, client_fd, -1);

    /* Snapshot the settings this connection uses. */
    pq_conn_manager_config_rdlock(mgr);
    const int hs_timeout      = mgr->config->handshake_timeout_ms;
    const int idle_timeout    = mgr->config->upstream_timeout_ms;
    const int connect_timeout = mgr->config->upstream_connect_timeout_ms;
    const int require_pq      = mgr->config->require_pq;
    const int http_mode       = mgr->config->proxy_mode == PQ_PROXY_MODE_HTTP;
    const int access_log      = mgr->config->access_log;
    pq_cidr_t trusted[PQ_MAX_TRUSTED_PROXIES];
    int ntrusted = 0;
    for (int i = 0; http_mode && i < mgr->config->forwarding_proxy_count &&
                    i < PQ_MAX_TRUSTED_PROXIES; i++) {
        if (pq_cidr_parse(mgr->config->forwarding_proxies[i], &trusted[ntrusted]) == 0)
            ntrusted++;
    }
    pq_conn_manager_config_unlock(mgr);

    int counted_active = 0;
    SSL *ssl = NULL;
    SSL *backend_ssl = NULL;
    const char *backend_group = "";

    atomic_fetch_add(&mgr->active_connections, 1);
    atomic_fetch_add(&mgr->total_connections, 1);
    counted_active = 1;

    int opt = 1;
    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &opt, sizeof(opt));
    setsockopt(client_fd, SOL_SOCKET, SO_KEEPALIVE, &opt, sizeof(opt));
    /* A peer that stalls mid-handshake is cut off after hs_timeout. */
    set_io_timeout(client_fd, hs_timeout);

    /* --- TLS handshake --- */
    pthread_rwlock_rdlock(&mgr->ssl_ctx_lock);
    ssl = SSL_new(mgr->ssl_ctx);
    pthread_rwlock_unlock(&mgr->ssl_ctx_lock);
    if (!ssl || SSL_set_fd(ssl, client_fd) != 1) {
        LOG_ERROR(mgr, "SSL_new failed for %s:%u", conn.client_addr, conn.client_port);
        goto cleanup;
    }
    conn.ssl = ssl;

    struct timespec hs_start, hs_end;
    clock_gettime(CLOCK_MONOTONIC, &hs_start);
    int hs = accept_with_deadline(ssl, client_fd, hs_timeout);
    if (hs != 1) {
        unsigned long err = ERR_peek_last_error();
        char err_buf[256] = "connection closed";
        if (hs < 0) snprintf(err_buf, sizeof(err_buf), "not completed within %d ms", hs_timeout);
        else if (err) ERR_error_string_n(err, err_buf, sizeof(err_buf));
        ERR_clear_error();
        atomic_fetch_add(&mgr->total_handshake_failures, 1);
        /* A client that offers post-quantum groups, just none of ours, is
         * not counted as one without post-quantum key exchange. */
        const int pq_client = require_pq && hs == 0 && no_shared_group(err) &&
                              client_offers_pq(ssl);
        if (pq_client)
            snprintf(err_buf, sizeof(err_buf), "none of the post-quantum groups it offers is "
                     "enabled here (--require-pq)");
        /* Under --require-pq only PQ groups are offered, so a classical-only
         * client fails here rather than in the policy check below. */
        if (require_pq && hs == 0 && no_shared_group(err) && !pq_client) {
            atomic_fetch_add(&mgr->rejected_non_pq, 1);
            LOG_WARN(mgr, "Rejected %s:%u: no post-quantum key exchange offered (--require-pq)",
                     conn.client_addr, conn.client_port);
            pq_registry_log_tls_handshake(mgr->crypto_registry, ssl, conn.client_addr,
                                          conn.client_port, "none", false, false);   /* audit log */
        } else {
            LOG_INFO(mgr, "TLS handshake failed from %s:%u: %s",
                     conn.client_addr, conn.client_port, err_buf);
        }
        goto cleanup;
    }
    clock_gettime(CLOCK_MONOTONIC, &hs_end);
    double hs_ms = (double)(hs_end.tv_sec - hs_start.tv_sec) * 1000.0 +
                   (double)(hs_end.tv_nsec - hs_start.tv_nsec) / 1e6;
    conn.state = CONN_STATE_ACTIVE;

    const char *proto  = SSL_get_version(ssl);
    const char *cipher = SSL_get_cipher(ssl);
    const char *group  = pq_tls_negotiated_group(ssl);
    int is_pq = pq_tls_group_is_pq(group);
    pq_registry_log_tls_handshake(mgr->crypto_registry, ssl, conn.client_addr, conn.client_port,
                                  group, is_pq, !(require_pq && !is_pq));   /* audit log */

    /* --- PQ policy: defense in depth on top of the PQ-only group list --- */
    if (require_pq && !is_pq) {
        atomic_fetch_add(&mgr->rejected_non_pq, 1);
        LOG_WARN(mgr, "Rejected %s:%u: classical key exchange '%s' under --require-pq",
                 conn.client_addr, conn.client_port, group);
        goto cleanup;
    }
    atomic_fetch_add(is_pq ? &mgr->pq_negotiations : &mgr->classical_negotiations, 1);

    LOG_INFO(mgr, "Handshake OK %s:%u  proto=%s cipher=%s group=%s pq=%s  %.1fms",
             conn.client_addr, conn.client_port, proto, cipher ? cipher : "?",
             group, is_pq ? "yes" : "no", hs_ms);

    /* From here on, SO_RCVTIMEO/SO_SNDTIMEO bound individual blocking TLS
     * reads/writes; the relay enforces the idle timeout. */
    set_io_timeout(client_fd, idle_timeout);

    /* --- Select and connect to an upstream --- */
    pq_upstream_t up;
    pq_conn_manager_config_rdlock(mgr);
    int ui = pick_upstream_locked(mgr);
    if (ui >= 0) up = mgr->config->upstreams[ui];
    pq_conn_manager_config_unlock(mgr);

    if (ui < 0) {
        LOG_ERROR(mgr, "No upstream backend configured for %s:%u",
                  conn.client_addr, conn.client_port);
        if (http_mode) pq_proxy_send_status(ssl, 503, 1000);
        goto cleanup;
    }
    conn.upstream_idx = ui;
    conn.backend_fd = connect_backend(&up, connect_timeout);
    if (conn.backend_fd < 0) {
        LOG_ERROR(mgr, "Upstream connect failed %s:%u -> %s:%u",
                  conn.client_addr, conn.client_port, up.host, up.port);
        /* Out of rotation until the health check sees it again; log the
         * change (the health check only logs the ones it makes). */
        pq_conn_manager_config_rdlock(mgr);
        if (ui < mgr->config->upstream_count &&
            strcmp(mgr->config->upstreams[ui].host, up.host) == 0 &&
            mgr->config->upstreams[ui].port == up.port &&
            atomic_exchange(&mgr->upstream_healthy[ui], 0))
            LOG_WARN(mgr, "Backend %s:%u is DOWN", up.host, up.port);
        pq_conn_manager_config_unlock(mgr);
        if (http_mode) pq_proxy_send_status(ssl, 502, 1000);
        goto cleanup;
    }
    slot_set(mgr, slot, client_fd, conn.backend_fd);

    if (up.use_tls) {
        pthread_rwlock_rdlock(&mgr->ssl_ctx_lock);
        SSL_CTX *bctx = mgr->backend_ctx;
        if (bctx) SSL_CTX_up_ref(bctx);
        pthread_rwlock_unlock(&mgr->ssl_ctx_lock);

        char err[256] = "backend TLS is not initialized";
        set_io_timeout(conn.backend_fd, connect_timeout);
        if (bctx) {
            backend_ssl = pq_proxy_backend_tls(bctx, conn.backend_fd, up.host, up.sni,
                                               http_mode, connect_timeout, err, sizeof(err));
            SSL_CTX_free(bctx);                 /* the SSL holds its own reference */
        }
        if (!backend_ssl) {
            atomic_fetch_add(&mgr->backend_tls_failures, 1);
            LOG_ERROR(mgr, "Upstream TLS failed %s:%u -> tls://%s:%u: %s",
                      conn.client_addr, conn.client_port, up.host, up.port, err);
            if (http_mode) pq_proxy_send_status(ssl, 502, 1000);
            goto cleanup;
        }
        backend_group = pq_tls_negotiated_group(backend_ssl);
    }
    LOG_DEBUG(mgr, "Upstream connected %s:%u -> %s%s:%u%s%s",
              conn.client_addr, conn.client_port, up.use_tls ? "tls://" : "",
              up.host, up.port, backend_ssl ? " group=" : "",
              backend_ssl ? backend_group : "");

    /* --- Relay --- */
    pq_proxy_info_t info = {
        .group_name        = group,
        .cipher_name       = cipher ? cipher : "unknown",
        .client_addr       = conn.client_addr,
        .trusted_proxies   = trusted,
        .trusted_count     = ntrusted,
        .is_pq             = is_pq,
        .rewrite_http      = http_mode,
        .header_timeout_ms = hs_timeout,
        .running           = &mgr->running,
        .force_stop        = &mgr->force_close,
    };
    pq_proxy_result_t result = pq_proxy_relay(ssl, conn.backend_fd, backend_ssl,
                                              idle_timeout, &info);

    conn.bytes_in  = result.bytes_from_client;
    conn.bytes_out = result.bytes_from_backend;
    atomic_fetch_add(&mgr->total_bytes_in,  (long)conn.bytes_in);
    atomic_fetch_add(&mgr->total_bytes_out, (long)conn.bytes_out);
    if (result.http_status) {
        atomic_fetch_add(&mgr->bad_requests, 1);
        LOG_WARN(mgr, "Rejected request from %s:%u with HTTP %d",
                 conn.client_addr, conn.client_port, result.http_status);
    } else if (result.unsent_status) {
        LOG_INFO(mgr, "Closed %s:%u: HTTP %d not sent, the backend owed or was sending a response",
                 conn.client_addr, conn.client_port, result.unsent_status);
    }
    if (result.force_closed)
        LOG_INFO(mgr, "Closed %s:%u: drain timeout", conn.client_addr, conn.client_port);
    if (result.upstream_status) {
        LOG_WARN(mgr, "Backend %s:%u %s: answered %s:%u with HTTP %d", up.host, up.port,
                 result.upstream_status == 504 ? "did not answer in time"
                                               : "closed the connection without answering",
                 conn.client_addr, conn.client_port, result.upstream_status);
    }

    if (access_log) {
        LOG_INFO(mgr, "CLOSE %s:%u  upstream=%s%s:%u%s%s  requests=%lu in=%zu out=%zu",
                 conn.client_addr, conn.client_port, up.use_tls ? "tls://" : "",
                 up.host, up.port, backend_ssl ? " upstream_group=" : "",
                 backend_ssl ? backend_group : "",
                 result.requests, conn.bytes_in, conn.bytes_out);
    }

cleanup:
    conn.state = CONN_STATE_CLOSED;
    if (backend_ssl) {
        SSL_shutdown(backend_ssl);                  /* best effort close_notify */
        SSL_free(backend_ssl);
        ERR_clear_error();
    }
    if (ssl) {
        if (SSL_is_init_finished(ssl)) {
            set_io_timeout(client_fd, 1000);        /* don't linger on close_notify */
            SSL_shutdown(ssl);
        }
        SSL_free(ssl);
        ERR_clear_error();
    }
    slot_close_fds(mgr, slot, &conn.client_fd, &conn.backend_fd);
    if (counted_active) atomic_fetch_sub(&mgr->active_connections, 1);
}

typedef struct {
    pq_conn_manager_t      *mgr;
    int                     fd;
    int                     slot;
    struct sockaddr_storage peer;
} conn_task_t;

static void *connection_thread(void *arg) {
    conn_task_t *t = arg;
    pq_conn_manager_t *mgr = t->mgr;
    handle_connection(mgr, t->fd, &t->peer, t->slot);
    slot_release(mgr, t->slot);
    free(t);
    /* Last touch of mgr: the manager may be destroyed once this reaches 0. */
    atomic_fetch_sub(&mgr->conn_threads, 1);
    return NULL;
}

/* ======================================================================== */
/* Acceptor threads                                                         */
/* ======================================================================== */

typedef struct {
    pq_conn_manager_t *mgr;
    int                thread_id;
} worker_arg_t;

static void* acceptor_thread(void *arg) {
    worker_arg_t *wa = (worker_arg_t*)arg;
    pq_conn_manager_t *mgr = wa->mgr;
    int tid = wa->thread_id;
    free(wa);

    LOG_DEBUG(mgr, "Acceptor %d started", tid);

    while (atomic_load(&mgr->running)) {
        struct sockaddr_storage peer;
        socklen_t addr_len = sizeof(peer);
        int fd = accept4(mgr->listen_fd, (struct sockaddr*)&peer, &addr_len, SOCK_CLOEXEC);
        if (fd < 0) {
            if (!atomic_load(&mgr->running)) break;
            if (errno == EINTR || errno == EAGAIN || errno == ECONNABORTED) continue;
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                /* Out of descriptors/memory: back off instead of spinning. */
                LOG_THROTTLED(mgr, 3, "accept: %s — backing off (raise ulimit -n "
                              "or lower max_connections)", strerror(errno));
                usleep(100000);
                continue;
            }
            LOG_ERROR(mgr, "Acceptor %d: accept failed: %s", tid, strerror(errno));
            usleep(10000);
            continue;
        }

        /* ACL and rate limit first: refused clients take no slot or thread.
         * A flood is logged at most once a second, with the count. */
        char ip[64];
        uint16_t port;
        format_peer(&peer, ip, sizeof(ip), &port);
        if (!pq_acl_check(ip)) {
            atomic_fetch_add(&mgr->acl_denied, 1);
            atomic_fetch_add(&mgr->acl_unlogged, 1);
            LOG_THROTTLED(mgr, 1, "ACL denied %s:%u (%ld connection(s) denied since the "
                          "last message)", ip, port, atomic_exchange(&mgr->acl_unlogged, 0));
            close(fd);
            continue;
        }
        if (!pq_rate_limiter_allow(ip)) {
            atomic_fetch_add(&mgr->rate_limited_connections, 1);
            atomic_fetch_add(&mgr->rate_limited_unlogged, 1);
            LOG_THROTTLED(mgr, 2, "Rate limited %s:%u (%ld connection(s) refused since the "
                          "last message)", ip, port,
                          atomic_exchange(&mgr->rate_limited_unlogged, 0));
            close(fd);
            continue;
        }

        int slot = slot_acquire(mgr);
        if (slot < 0) {
            atomic_fetch_add(&mgr->rejected_overload, 1);
            LOG_THROTTLED(mgr, 2, "Connection limit reached (max_connections=%d); "
                          "rejecting new connections", pq_conn_manager_max_connections(mgr));
            close(fd);
            continue;
        }

        conn_task_t *t = malloc(sizeof(*t));
        if (!t) {
            slot_release(mgr, slot);
            close(fd);
            continue;
        }
        t->mgr = mgr;
        t->fd = fd;
        t->slot = slot;
        t->peer = peer;

        atomic_fetch_add(&mgr->conn_threads, 1);
        pthread_t th;
        int rc = pthread_create(&th, &mgr->conn_attr, connection_thread, t);
        if (rc != 0) {
            atomic_fetch_sub(&mgr->conn_threads, 1);
            slot_release(mgr, slot);
            close(fd);
            free(t);
            LOG_THROTTLED(mgr, 3, "Cannot create connection thread: %s", strerror(rc));
            usleep(10000);
        }
    }

    LOG_DEBUG(mgr, "Acceptor %d stopped", tid);
    return NULL;
}

/* ======================================================================== */
/* Public API                                                               */
/* ======================================================================== */

pq_conn_manager_t* pq_conn_manager_create(const pq_server_config_t *cfg) {
    pq_conn_manager_t *mgr = calloc(1, sizeof(*mgr));
    if (!mgr) return NULL;

    mgr->config = cfg;
    mgr->listen_fd = -1;
    mgr->json_logging = cfg->json_logging;
    atomic_store(&mgr->log_level, cfg->log_level);
    mgr->start_time = time(NULL);
    pthread_mutex_init(&mgr->log_mutex, NULL);
    pthread_mutex_init(&mgr->slot_lock, NULL);
    pthread_rwlock_init(&mgr->ssl_ctx_lock, NULL);
    pthread_rwlock_init(&mgr->config_lock, NULL);
    pthread_mutexattr_t rl_attr;
    pthread_mutexattr_init(&rl_attr);
    pthread_mutexattr_settype(&rl_attr, PTHREAD_MUTEX_RECURSIVE);
    pthread_mutex_init(&mgr->reload_lock, &rl_attr);
    pthread_mutexattr_destroy(&rl_attr);
    pthread_attr_init(&mgr->conn_attr);
    pthread_attr_setdetachstate(&mgr->conn_attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&mgr->conn_attr, PQ_CONN_STACK_SIZE);

    if (cfg->log_file[0]) {
        mgr->log_fp = fopen(cfg->log_file, "a");
        if (!mgr->log_fp) {
            fprintf(stderr, "Cannot open log file '%s': %s\n", cfg->log_file, strerror(errno));
            goto fail;
        }
    } else {
        mgr->log_fp = stderr;
    }
    atomic_store(&g_log_mgr, mgr);

    /* Connection slots */
    mgr->slot_count = cfg->max_connections > 0 ? cfg->max_connections : 1;
    {
        struct rlimit rl;
        rlim_t need = (rlim_t)mgr->slot_count * 2 + 64;   /* client + backend fds */
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < need)
            LOG_WARN(mgr, "max_connections=%d needs ~%lu file descriptors but the limit is %lu; "
                     "connections will be refused early (raise ulimit -n)",
                     mgr->slot_count, (unsigned long)need, (unsigned long)rl.rlim_cur);
    }
    mgr->slots = calloc((size_t)mgr->slot_count, sizeof(pq_conn_slot_t));
    mgr->free_slots = calloc((size_t)mgr->slot_count, sizeof(int));
    if (!mgr->slots || !mgr->free_slots) goto fail;
    for (int i = 0; i < mgr->slot_count; i++) {
        mgr->slots[i].client_fd = mgr->slots[i].backend_fd = -1;
        mgr->free_slots[i] = mgr->slot_count - 1 - i;
    }
    mgr->free_top = mgr->slot_count;

    /* Crypto-agility registry: catalogue for /api/algorithms, negotiation
     * audit log, benchmarks.  TLS does not use its providers, so a failed
     * provider self test is reported, not fatal. */
    mgr->crypto_registry = pq_registry_create();
    if (mgr->crypto_registry) {
        pq_registry_register_builtins(mgr->crypto_registry);
        const char *bad[PQ_REGISTRY_MAX_KEM_PROVIDERS + PQ_REGISTRY_MAX_SIG_PROVIDERS];
        size_t nbad = pq_registry_unavailable(mgr->crypto_registry, bad,
                                              sizeof(bad) / sizeof(bad[0]));
        char list[512] = "";
        for (size_t i = 0, off = 0; i < nbad && off < sizeof(list); i++)
            off += (size_t)snprintf(list + off, sizeof(list) - off, "%s%s", i ? ", " : "", bad[i]);
        if (nbad)
            LOG_ERROR(mgr, "Crypto-agility: start-up self test failed for %s; reported as "
                      "unavailable in /api/algorithms and skipped by the registry benchmarks "
                      "(TLS does not use these providers)", list);
        LOG_INFO(mgr, "Crypto-agility: registered %zu KEMs, %zu SIGs, %zu failed the self test",
                 pq_registry_kem_count(mgr->crypto_registry),
                 pq_registry_sig_count(mgr->crypto_registry), nbad);
    }

    if (load_providers(mgr) != 0) goto fail;

    char auth[sizeof(mgr->ticket_auth)];
    ticket_auth_of(cfg, auth, sizeof(auth));
    mgr->ssl_ctx = build_ssl_ctx(mgr, cfg, mgr->effective_groups, sizeof(mgr->effective_groups));
    if (!mgr->ssl_ctx) goto fail;
    keep_ticket_keys(mgr, mgr->ssl_ctx, cfg, auth);
    mgr->backend_ctx = build_backend_ctx(mgr, cfg);
    if (!mgr->backend_ctx) goto fail;
    LOG_INFO(mgr, "TLS key exchange groups: %s%s", mgr->effective_groups,
             cfg->require_pq ? "  (post-quantum required)" : "");

    mgr->listen_fd = create_listen_socket(mgr);
    if (mgr->listen_fd < 0) goto fail;
    if (cfg->health_port > 0 && pq_mgmt_listen(cfg) != 0) goto fail;

    /* Acceptor threads: a few suffice, connections get their own threads. */
    mgr->worker_count = cfg->worker_threads;
    if (mgr->worker_count <= 0) {
        long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
        mgr->worker_count = ncpu < 1 ? 1 : (ncpu > 4 ? 4 : (int)ncpu);
    }

    if (cfg->rate_limit_per_ip > 0) {
        int burst = cfg->rate_limit_burst > 0 ? cfg->rate_limit_burst : cfg->rate_limit_per_ip * 2;
        pq_rate_limiter_init(cfg->rate_limit_per_ip, burst);
        LOG_INFO(mgr, "Rate limiting: %d/s per IP, burst=%d", cfg->rate_limit_per_ip, burst);
    }

    if (cfg->acl_mode != PQ_ACL_MODE_DISABLED) {
        /* An ACL that silently drops a bad entry could leave a blocklist open
         * or an allowlist wider than intended: refuse to start instead. */
        if (pq_acl_replace(cfg->acl_mode, (const char (*)[64])cfg->acl_entries,
                           cfg->acl_count) != 0) {
            LOG_ERROR(mgr, "Invalid [acl] entry: expected IPv4/IPv6 address or CIDR");
            goto fail;
        }
        LOG_INFO(mgr, "ACL: mode=%s, %d entries",
                 cfg->acl_mode == PQ_ACL_MODE_ALLOWLIST ? "allowlist" : "blocklist",
                 cfg->acl_count);
    }

    for (int i = 0; i < cfg->upstream_count && i < PQ_MAX_UPSTREAMS; i++)
        atomic_store(&mgr->upstream_healthy[i], 1);

    LOG_INFO(mgr, "PQ-TLS Server initialized  acceptors=%d max_connections=%d",
             mgr->worker_count, mgr->slot_count);
    return mgr;

fail:
    pq_mgmt_stop();
    atomic_store(&g_log_mgr, NULL);
    if (mgr->listen_fd >= 0) close(mgr->listen_fd);
    if (mgr->ssl_ctx) SSL_CTX_free(mgr->ssl_ctx);
    if (mgr->backend_ctx) SSL_CTX_free(mgr->backend_ctx);
    unload_providers(mgr);
    if (mgr->crypto_registry) pq_registry_destroy(mgr->crypto_registry);
    if (mgr->log_fp && mgr->log_fp != stderr) fclose(mgr->log_fp);
    free(mgr->slots);
    free(mgr->free_slots);
    pthread_attr_destroy(&mgr->conn_attr);
    pthread_rwlock_destroy(&mgr->config_lock);
    pthread_mutex_destroy(&mgr->reload_lock);
    pthread_rwlock_destroy(&mgr->ssl_ctx_lock);
    pthread_mutex_destroy(&mgr->slot_lock);
    pthread_mutex_destroy(&mgr->log_mutex);
    OPENSSL_cleanse(mgr->ticket_keys, sizeof(mgr->ticket_keys));
    free(mgr);
    return NULL;
}

/* Wait until all connection threads are gone or timeout_ms passes. */
static int wait_for_connections(pq_conn_manager_t *mgr, long timeout_ms) {
    struct timespec start, now;
    clock_gettime(CLOCK_MONOTONIC, &start);
    while (atomic_load(&mgr->conn_threads) > 0) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        long el = (now.tv_sec - start.tv_sec) * 1000L + (now.tv_nsec - start.tv_nsec) / 1000000L;
        if (el >= timeout_ms) return -1;
        usleep(20000);
    }
    return 0;
}

int pq_conn_manager_run(pq_conn_manager_t *mgr) {
    atomic_store(&mgr->running, 1);

    if (mgr->config->health_port > 0) {
        /* The management server writes back into the (shared) config. */
        pq_server_config_t *mutable_cfg = (pq_server_config_t *)mgr->config;
        if (pq_mgmt_start(mgr, mutable_cfg, mgr->config->config_file_path) != 0) {
            atomic_store(&mgr->running, 0);
            return -1;
        }
    }

    if (mgr->config->upstream_count > 0) {
        if (pthread_create(&mgr->health_tid, NULL, health_check_thread, mgr) == 0)
            mgr->health_started = 1;
        else
            LOG_WARN(mgr, "Failed to start health check thread");
    }

    mgr->workers = calloc((size_t)mgr->worker_count, sizeof(pthread_t));
    int *started = calloc((size_t)mgr->worker_count, sizeof(int));
    if (!mgr->workers || !started) {
        LOG_ERROR(mgr, "Failed to allocate acceptor thread array");
        free(started);
        pq_conn_manager_stop(mgr);
        if (mgr->health_started) { pthread_join(mgr->health_tid, NULL); mgr->health_started = 0; }
        return -1;
    }

    for (int i = 0; i < mgr->worker_count; i++) {
        worker_arg_t *wa = malloc(sizeof(*wa));
        if (!wa) continue;
        wa->mgr = mgr;
        wa->thread_id = i;
        int rc = pthread_create(&mgr->workers[i], NULL, acceptor_thread, wa);
        if (rc != 0) {
            LOG_ERROR(mgr, "Failed to create acceptor thread %d: %s", i, strerror(rc));
            free(wa);
        } else {
            started[i] = 1;
        }
    }

    LOG_INFO(mgr, "Listening on %s:%u  (%d acceptors, max %d connections)",
             mgr->config->bind_address, mgr->config->listen_port,
             mgr->worker_count, mgr->slot_count);
    if (mgr->on_ready) mgr->on_ready();

    for (int i = 0; i < mgr->worker_count; i++) {
        if (started[i]) pthread_join(mgr->workers[i], NULL);
    }
    free(started);

    /* ---- graceful drain ---- */
    int inflight = atomic_load(&mgr->conn_threads);
    if (inflight > 0) {
        LOG_INFO(mgr, "Draining %d connection(s) (up to %d ms)...",
                 inflight, mgr->config->drain_timeout_ms);
        if (wait_for_connections(mgr, mgr->config->drain_timeout_ms) != 0) {
            LOG_WARN(mgr, "Drain timeout: closing %d remaining connection(s)",
                     atomic_load(&mgr->conn_threads));
            atomic_store(&mgr->force_close, 1);
            force_close_all(mgr);
            if (wait_for_connections(mgr, 5000) != 0)
                LOG_ERROR(mgr, "%d connection thread(s) did not exit",
                          atomic_load(&mgr->conn_threads));
        }
    }

    if (mgr->health_started) {
        pthread_join(mgr->health_tid, NULL);
        mgr->health_started = 0;
    }
    return 0;
}

void pq_conn_manager_stop(pq_conn_manager_t *mgr) {
    if (!mgr) return;
    atomic_store(&mgr->running, 0);
    /* Idempotent; joins the management thread unless called from it. */
    pq_mgmt_stop();
    /* Wakes acceptors blocked in accept() (they get EINVAL). */
    if (mgr->listen_fd >= 0) shutdown(mgr->listen_fd, SHUT_RDWR);
}

void pq_conn_manager_destroy(pq_conn_manager_t *mgr) {
    if (!mgr) return;

    pq_conn_manager_stop(mgr);

    /* Connection threads reference mgr; never free it underneath them. */
    if (atomic_load(&mgr->conn_threads) > 0) {
        atomic_store(&mgr->force_close, 1);
        force_close_all(mgr);
        if (wait_for_connections(mgr, 5000) != 0) {
            fprintf(stderr, "pq_conn_manager_destroy: connection threads still running; "
                    "leaking manager to avoid use-after-free\n");
            return;
        }
    }
    if (mgr->health_started) pthread_join(mgr->health_tid, NULL);

    pq_rate_limiter_destroy();
    pq_acl_destroy();

    if (mgr->listen_fd >= 0) close(mgr->listen_fd);

    pthread_rwlock_wrlock(&mgr->ssl_ctx_lock);
    if (mgr->ssl_ctx) SSL_CTX_free(mgr->ssl_ctx);
    mgr->ssl_ctx = NULL;
    if (mgr->backend_ctx) SSL_CTX_free(mgr->backend_ctx);
    mgr->backend_ctx = NULL;
    pthread_rwlock_unlock(&mgr->ssl_ctx_lock);

    unload_providers(mgr);
    if (mgr->crypto_registry) pq_registry_destroy(mgr->crypto_registry);
    atomic_store(&g_log_mgr, NULL);
    if (mgr->log_fp && mgr->log_fp != stderr) fclose(mgr->log_fp);
    free(mgr->workers);
    free(mgr->slots);
    free(mgr->free_slots);
    pthread_attr_destroy(&mgr->conn_attr);
    pthread_rwlock_destroy(&mgr->config_lock);
    pthread_mutex_destroy(&mgr->reload_lock);
    pthread_rwlock_destroy(&mgr->ssl_ctx_lock);
    pthread_mutex_destroy(&mgr->slot_lock);
    pthread_mutex_destroy(&mgr->log_mutex);
    OPENSSL_cleanse(mgr->ticket_keys, sizeof(mgr->ticket_keys));
    free(mgr);
}

void pq_conn_manager_tls_groups(pq_conn_manager_t *mgr, char *buf, size_t len) {
    pthread_rwlock_rdlock(&mgr->ssl_ctx_lock);
    snprintf(buf, len, "%s", mgr->effective_groups);
    pthread_rwlock_unlock(&mgr->ssl_ctx_lock);
}

int pq_conn_manager_ocsp_stapling(const pq_conn_manager_t *mgr) {
    long next = atomic_load(&mgr->ocsp_next_update);
    return next == -1 || (next > 0 && (long)time(NULL) < next);
}

int pq_conn_manager_metrics_json(pq_conn_manager_t *mgr, char *buf, size_t len) {
    /* Individual atomic reads are consistent per field; the snapshot as a
     * whole is not. Acceptable for monitoring. */
    long uptime = (long)(time(NULL) - mgr->start_time);
    if (uptime < 0) uptime = 0;

    char groups[PQ_MAX_GROUPS];
    pq_conn_manager_tls_groups(mgr, groups, sizeof(groups));
    long ocsp_next = atomic_load(&mgr->ocsp_next_update);

    return snprintf(buf, len,
        "{"
        "\"status\":\"ok\","
        "\"total_connections\":%ld,"
        "\"active_connections\":%d,"
        "\"handshake_failures\":%ld,"
        "\"bytes_in\":%ld,"
        "\"bytes_out\":%ld,"
        "\"pq_negotiations\":%ld,"
        "\"classical_negotiations\":%ld,"
        "\"pq_rejected\":%ld,"
        "\"pq_available\":%s,"
        "\"pq_required\":%s,"
        "\"tls_groups\":\"%s\","
        "\"ocsp_stapling\":%s,"
        "\"ocsp_next_update\":%ld,"
        "\"acl_denied\":%ld,"
        "\"rate_limited\":%ld,"
        "\"overload_rejected\":%ld,"
        "\"bad_requests\":%ld,"
        "\"backend_tls_failures\":%ld,"
        "\"workers\":%d,"
        "\"max_connections\":%d,"
        "\"uptime_seconds\":%ld"
        "}",
        atomic_load(&mgr->total_connections),
        atomic_load(&mgr->active_connections),
        atomic_load(&mgr->total_handshake_failures),
        atomic_load(&mgr->total_bytes_in),
        atomic_load(&mgr->total_bytes_out),
        atomic_load(&mgr->pq_negotiations),
        atomic_load(&mgr->classical_negotiations),
        atomic_load(&mgr->rejected_non_pq),
        atomic_load(&mgr->pq_available) ? "true" : "false",
        atomic_load(&mgr->pq_required) ? "true" : "false",
        groups,
        pq_conn_manager_ocsp_stapling(mgr) ? "true" : "false",
        ocsp_next > 0 ? ocsp_next : 0L,
        atomic_load(&mgr->acl_denied),
        atomic_load(&mgr->rate_limited_connections),
        atomic_load(&mgr->rejected_overload),
        atomic_load(&mgr->bad_requests),
        atomic_load(&mgr->backend_tls_failures),
        mgr->worker_count,
        pq_conn_manager_max_connections(mgr),
        uptime);
}

/* Build both contexts from @p cfg and swap them in. Caller holds
 * reload_lock, so reloads are applied in order and a context built from an
 * older configuration can never replace a newer one. A failure is logged
 * only if @p log_failure is set. */
static int rebuild_contexts(pq_conn_manager_t *mgr, const pq_server_config_t *cfg,
                            int log_failure) {
    char groups[PQ_MAX_GROUPS], auth[sizeof(mgr->ticket_auth)];
    ticket_auth_of(cfg, auth, sizeof(auth));
    /* Backend context first: build_ssl_ctx publishes PQ/OCSP state on
     * success, which must only happen if the reload goes through. */
    SSL_CTX *new_backend_ctx = build_backend_ctx(mgr, cfg);
    SSL_CTX *new_ctx = new_backend_ctx ? build_ssl_ctx(mgr, cfg, groups, sizeof(groups)) : NULL;
    if (!new_ctx) {
        SSL_CTX_free(new_backend_ctx);
        if (log_failure) LOG_ERROR(mgr, "TLS reload FAILED — keeping the previous configuration");
        return -1;
    }
    keep_ticket_keys(mgr, new_ctx, cfg, auth);

    pthread_rwlock_wrlock(&mgr->ssl_ctx_lock);
    SSL_CTX *old_ctx = mgr->ssl_ctx;
    SSL_CTX *old_backend_ctx = mgr->backend_ctx;
    mgr->ssl_ctx = new_ctx;
    mgr->backend_ctx = new_backend_ctx;
    snprintf(mgr->effective_groups, sizeof(mgr->effective_groups), "%s", groups);
    pthread_rwlock_unlock(&mgr->ssl_ctx_lock);

    SSL_CTX_free(old_ctx);
    SSL_CTX_free(old_backend_ctx);

    LOG_INFO(mgr, "TLS configuration reloaded (groups: %s%s)", groups,
             cfg->require_pq ? ", post-quantum required" : "");
    return 0;
}

/**
 * Hot-reload the TLS configuration without dropping connections.
 *
 * Existing SSL* objects hold their own reference to the SSL_CTX they were
 * created from (SSL_new() up-refs it), so freeing the old context here only
 * drops our reference.
 */
int pq_conn_manager_reload(pq_conn_manager_t *mgr) {
    if (!mgr) return -1;
    pq_server_config_t *snap = malloc(sizeof(*snap));
    if (!snap) return -1;

    pthread_mutex_lock(&mgr->reload_lock);
    LOG_INFO(mgr, "Reloading TLS configuration...");
    pq_conn_manager_config_rdlock(mgr);
    memcpy(snap, mgr->config, sizeof(*snap));
    pq_conn_manager_config_unlock(mgr);
    int rc = rebuild_contexts(mgr, snap, 1);
    pthread_mutex_unlock(&mgr->reload_lock);
    free(snap);
    return rc;
}

/* The [tls] settings, which a reload applies. */
void pq_conn_manager_copy_tls_settings(pq_server_config_t *dst, const pq_server_config_t *src) {
    memcpy(dst->cert_file, src->cert_file, sizeof(dst->cert_file));
    memcpy(dst->key_file, src->key_file, sizeof(dst->key_file));
    memcpy(dst->ca_file, src->ca_file, sizeof(dst->ca_file));
    memcpy(dst->ocsp_response_file, src->ocsp_response_file, sizeof(dst->ocsp_response_file));
    memcpy(dst->tls_groups, src->tls_groups, sizeof(dst->tls_groups));
    dst->require_client_auth  = src->require_client_auth;
    dst->require_pq           = src->require_pq;
    dst->tls_min_version      = src->tls_min_version;
    dst->session_cache_size   = src->session_cache_size;
    dst->handshake_timeout_ms = src->handshake_timeout_ms;
}

/* First section whose settings differ (they need a restart), or NULL. */
static const char *restart_only_change(const pq_server_config_t *a, const pq_server_config_t *b) {
#define DIFF_STR(f) (strcmp(a->f, b->f) != 0)
#define DIFF(f)     (a->f != b->f)
    if (DIFF_STR(bind_address) || DIFF(listen_port) ||
        DIFF(forwarding_proxy_count)) return "[listen]";
    for (int i = 0; i < a->forwarding_proxy_count && i < PQ_MAX_TRUSTED_PROXIES; i++)
        if (DIFF_STR(forwarding_proxies[i])) return "[listen]";
    if (DIFF(upstream_count) || DIFF(upstream_timeout_ms) || DIFF(upstream_connect_timeout_ms) ||
        DIFF(proxy_mode) || DIFF_STR(backend_tls_ca) || DIFF_STR(backend_tls_cert) ||
        DIFF_STR(backend_tls_key) || DIFF(backend_tls_verify)) return "[upstream]";
    for (int i = 0; i < a->upstream_count && i < PQ_MAX_UPSTREAMS; i++) {
        const pq_upstream_t *x = &a->upstreams[i], *y = &b->upstreams[i];
        if (strcmp(x->host, y->host) || x->port != y->port || x->weight != y->weight ||
            x->use_tls != y->use_tls || strcmp(x->sni, y->sni)) return "[upstream]";
    }
    if (DIFF(worker_threads) || DIFF(max_connections) || DIFF(drain_timeout_ms) ||
        DIFF(daemonize) || DIFF_STR(pid_file)) return "[server]";
    if (DIFF_STR(log_file) || DIFF(log_level) || DIFF(access_log) || DIFF(json_logging))
        return "[logging]";
    if (DIFF(health_port)) return "[health]";
    if (DIFF(rate_limit_per_ip) || DIFF(rate_limit_burst)) return "[rate_limit]";
    if (DIFF(acl_mode) || DIFF(acl_count)) return "[acl]";
    for (int i = 0; i < a->acl_count && i < PQ_MAX_ACL; i++)
        if (DIFF_STR(acl_entries[i])) return "[acl]";
    if (DIFF(mgmt_enabled) || DIFF_STR(mgmt_bind) || DIFF_STR(mgmt_admin_user) ||
        DIFF_STR(mgmt_admin_pass_hash) || DIFF_STR(mgmt_totp_secret) ||
        DIFF_STR(cert_store_path) || DIFF(mgmt_allow_count) || DIFF(mgmt_origin_count))
        return "[mgmt]";
    for (int i = 0; i < a->mgmt_allow_count && i < PQ_MAX_MGMT_ALLOW; i++)
        if (DIFF_STR(mgmt_allow[i])) return "[mgmt]";
    for (int i = 0; i < a->mgmt_origin_count && i < PQ_MAX_MGMT_ORIGIN; i++)
        if (DIFF_STR(mgmt_origin[i])) return "[mgmt]";
    return NULL;
#undef DIFF_STR
#undef DIFF
}

int pq_conn_manager_reload_config(pq_conn_manager_t *mgr, const pq_server_config_t *fresh,
                                  const char *errors) {
    if (!mgr) return -1;
    pq_server_config_t *next = malloc(sizeof(*next));
    if (!next) return -1;

    pthread_mutex_lock(&mgr->reload_lock);
    pq_conn_manager_config_rdlock(mgr);
    memcpy(next, mgr->config, sizeof(*next));
    pq_conn_manager_config_unlock(mgr);
    const char *path = next->config_file_path;
    int rc = -1;
    if (!fresh) {
        LOG_ERROR(mgr, "Reload: cannot use %s — keeping the running configuration", path);
        for (const char *p = errors; p && *p; ) {
            const char *e = strchr(p, '\n');
            int len = e ? (int)(e - p) : (int)strlen(p);
            if (len > 0) LOG_ERROR(mgr, "  %.*s", len, p);
            p = e ? e + 1 : NULL;
        }
    } else {
        LOG_INFO(mgr, "Reloading TLS configuration from %s...", path);
        const char *other = restart_only_change(next, fresh);
        if (other)
            LOG_WARN(mgr, "Reload: settings in %s of %s changed; they take effect after a "
                     "restart (a reload applies [tls])", other, path);
        pq_conn_manager_copy_tls_settings(next, fresh);
        rc = rebuild_contexts(mgr, next, 0);
        if (rc != 0) {
            LOG_ERROR(mgr, "Reload: the [tls] settings of %s cannot be used", path);
            pq_conn_manager_config_rdlock(mgr);
            memcpy(next, mgr->config, sizeof(*next));
            pq_conn_manager_config_unlock(mgr);
        }
    }
    if (rc != 0) {
        /* Still re-read the certificate, key, CA and OCSP files: a renewed
         * certificate must not wait for a fix to an unrelated mistake. */
        LOG_WARN(mgr, "Reload: [tls] changes in %s not applied; re-reading the certificate, "
                 "key, CA and OCSP files with the running settings", path);
        rebuild_contexts(mgr, next, 1);
    }
    if (rc == 0) {
        /* The policy checks that connections apply themselves (require_pq,
         * handshake_timeout) follow the new context. */
        pq_conn_manager_config_wrlock(mgr);
        pq_conn_manager_copy_tls_settings((pq_server_config_t *)mgr->config, next);
        mgr->config_reloads++;
        pq_conn_manager_config_unlock(mgr);
    }
    pthread_mutex_unlock(&mgr->reload_lock);
    free(next);
    return rc;
}
