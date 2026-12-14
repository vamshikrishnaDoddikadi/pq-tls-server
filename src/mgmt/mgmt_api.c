/**
 * @file mgmt_api.c
 * @brief REST API endpoint handlers — config CRUD, cert ops, management ops
 */

#include "mgmt_api.h"
#include "mgmt_auth.h"
#include "json_helpers.h"
#include "config_writer.h"
#include "cert_manager.h"
#include "log_streamer.h"
#include "mgmt_server.h"
#include "../security/rate_limiter.h"
#include "../security/acl.h"
#include "../core/tls_policy.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <limits.h>
#include <pthread.h>
#include <sys/stat.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/err.h>

/* Set by the build from the CMake project version (one source of truth). */
#ifndef PQ_TLS_SERVER_VERSION
#define PQ_TLS_SERVER_VERSION "unknown"
#endif

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

/* Validate a name for use in file paths — reject traversal characters */
static int validate_path_name(const char *name) {
    if (!name || !name[0]) return 0;
    if (strstr(name, "..")) return 0;
    for (const char *p = name; *p; p++) {
        if (*p == '/' || *p == '\\' || *p == '\0') return 0;
        /* Only allow safe filename characters */
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
              (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.'))
            return 0;
    }
    return 1;
}

/* ======================================================================== */
/* Response helpers                                                          */
/* ======================================================================== */

static void send_http(int fd, const char *status, const char *content_type,
                      const char *body, size_t body_len) {
    char header[1024];
    int hlen = snprintf(header, sizeof(header),
        "HTTP/1.1 %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Connection: close\r\n\r\n",
        status, content_type, body_len);
    send(fd, header, (size_t)hlen, MSG_NOSIGNAL);
    if (body && body_len > 0)
        send(fd, body, body_len, MSG_NOSIGNAL);
}

static void send_json(int fd, const char *status, const char *json) {
    send_http(fd, status, "application/json", json, strlen(json));
}

static void send_error(int fd, const char *status, const char *message) {
    char buf[4096];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);
    jb_key_str(&jb, "error", message);
    jb_object_end(&jb);
    jb_finish(&jb);
    send_json(fd, status, buf);
}

static void send_error_fmt(int fd, const char *status, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));
static void send_error_fmt(int fd, const char *status, const char *fmt, ...) {
    char msg[2048];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    send_error(fd, status, msg);
}

static int require_auth(mgmt_api_ctx_t *ctx) {
    if (!ctx->auth_token || !mgmt_auth_validate_session(ctx->auth_token)) {
        send_error(ctx->client_fd, "401 Unauthorized", "Authentication required");
        return 0;
    }
    return 1;
}

/* Values that end up in certificates must not contain control characters. */
static int valid_text(const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
}

/* Why the INI file cannot hold value s as it is (NULL: it can). The loader
 * trims values and cuts them at an inline comment ('#' after a space; the
 * API also keeps ';', which starts backend options, out), and reads lines of
 * up to 1023 characters; control characters would inject lines. */
static const char *unstorable(const char *s) {
    size_t n = strlen(s);
    if (n > 1000) return "it is longer than 1000 characters";
    if (n && (s[0] == ' ' || s[n - 1] == ' ')) return "it starts or ends with a space";
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return "it contains a control character such as a line break";
        if ((c == '#' || c == ';') && (i == 0 || s[i - 1] == ' '))
            return "a '#' or ';' at its start or after a space would start a comment";
    }
    return NULL;
}

/* TLS server name for a backend: empty, or a DNS name (letters, digits,
 * '-', '.'; at most 253 characters). */
static int valid_sni(const char *s) {
    size_t n = strlen(s);
    if (n > 253) return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '.'))
            return 0;
    }
    return 1;
}

/* Backend host: an IP address, a DNS name (letters, digits, '-', '_', '.')
 * or unix:/absolute/path. Nothing that the config file syntax would read
 * differently (';' options, "tls://" prefixes, spaces, '#'). */
static int valid_backend_host(const char *h) {
    if (strncmp(h, "unix:", 5) == 0) {
        if (h[5] != '/') return 0;
        for (const char *p = h + 5; *p; p++)
            if ((unsigned char)*p <= ' ' || *p == ';' || *p == 0x7f) return 0;
        return 1;
    }
    unsigned char a[16];
    if (inet_pton(AF_INET, h, a) == 1 || inet_pton(AF_INET6, h, a) == 1) return 1;
    size_t n = strlen(h);
    if (n == 0 || n > 253 || h[0] == '.' || h[0] == '-') return 0;
    for (size_t i = 0; i < n; i++) {
        char c = h[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '.' || c == '_'))
            return 0;
    }
    return 1;
}

/* The backend, written as the config file spells it and parsed back by the
 * config loader, must come out unchanged: what is applied now is what the
 * server loads after a restart. */
static int backend_round_trips(const pq_upstream_t *u) {
    char spec[1024];
    pq_upstream_t back;
    return pq_config_format_backend(u, spec, sizeof(spec)) == 0 &&
           pq_server_config_parse_backend(spec, &back) == 0 &&
           strcmp(back.host, u->host) == 0 && back.port == u->port &&
           back.weight == u->weight && back.use_tls == u->use_tls &&
           strcmp(back.sni, u->sni) == 0;
}

/* TLS group lists: names, separators and OpenSSL 3.5 list syntax only. */
static int valid_groups(const char *s) {
    for (; *s; s++) {
        char c = *s;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == ':' || c == '_' || c == '-' || c == '/' || c == '?' || c == '*' || c == '.'))
            return 0;
    }
    return 1;
}

/* ======================================================================== */
/* Saving the configuration                                                  */
/* ======================================================================== */

/* The API is served by several worker threads. Requests that can change
 * state (every method but GET) run one at a time, under g_mutate, held from
 * the request's first change through apply, save and undo: a save writes the
 * state its own request left, and an undo restores only the fields its
 * request changed. Lock order: g_mutate, mgr->reload_lock, config_lock. */
static pthread_mutex_t g_mutate = PTHREAD_MUTEX_INITIALIZER;

/* (g_mutate) g_saved: the settings as last saved (until the first save: as
 * the server started). Only the settings that differ from it are written, so
 * values given on the command line never end up in the file. g_reloads:
 * mgr->config_reloads when its [tls] part was last taken from the file. */
static pq_server_config_t g_saved;
static unsigned g_reloads;
static int g_saved_ready;

/* persist_config() results */
enum { SAVE_OK = 0, SAVE_FAILED = -1, SAVE_NO_FILE = 1 };

#define NO_FILE_HINT "start the server with --config FILE (a file it can write) to keep changes"

static int has_config_file(const mgmt_api_ctx_t *ctx) {
    return ctx->config_path && ctx->config_path[0];
}

/* Bring g_saved up to date before a change: the first time from the running
 * configuration; after a SIGHUP, which applied the file's [tls] settings,
 * its [tls] part from them. Caller holds g_mutate (for a [tls] change also
 * reload_lock, so no SIGHUP can come between this and the save). */
static void sync_saved_state(mgmt_api_ctx_t *ctx) {
    pq_conn_manager_config_rdlock(ctx->mgr);
    if (!g_saved_ready) {
        g_saved = *ctx->config;
        g_saved_ready = 1;
    } else if (g_reloads != ctx->mgr->config_reloads) {
        pq_conn_manager_copy_tls_settings(&g_saved, ctx->config);
    }
    g_reloads = ctx->mgr->config_reloads;
    pq_conn_manager_config_unlock(ctx->mgr);
}

/* Authenticate a request that changes the configuration, then take the
 * state it starts from. */
static int begin_change(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return 0;
    sync_saved_state(ctx);
    return 1;
}

/* Save the settings changed since the last save (caller holds g_mutate).
 * @return SAVE_OK, SAVE_FAILED (reason in err) or SAVE_NO_FILE (the server
 *         runs without a configuration file: nothing to save to). */
static int persist_config(mgmt_api_ctx_t *ctx, char *err, size_t errlen) {
    if (!has_config_file(ctx)) return SAVE_NO_FILE;
    pq_server_config_t *snap = malloc(sizeof(*snap));
    if (!snap) { snprintf(err, errlen, "out of memory"); return SAVE_FAILED; }
    pq_conn_manager_config_rdlock(ctx->mgr);
    *snap = *ctx->config;
    pq_conn_manager_config_unlock(ctx->mgr);
    /* --backend replaces the file's list at every start: never write a list
     * that came from it (or a change to it) over the file's own. */
    if (snap->backends_from_cli) {
        memcpy(snap->upstreams, g_saved.upstreams, sizeof(snap->upstreams));
        snap->upstream_count = g_saved.upstream_count;
    }
    int rc = pq_server_config_save_changes(snap, &g_saved, ctx->config_path, err, errlen);
    if (rc == 0) g_saved = *snap;
    OPENSSL_cleanse(snap, sizeof(*snap));
    free(snap);
    return rc == 0 ? SAVE_OK : SAVE_FAILED;
}

/* Can the configuration be saved? (For the UI to warn before a change.) A
 * save reads the file and replaces it with a new file created in the
 * directory of its real path, so that directory must be writable. */
static int config_writable(const mgmt_api_ctx_t *ctx) {
    if (!has_config_file(ctx)) return 0;
    char real[PATH_MAX], dir[PATH_MAX];
    const char *path = ctx->config_path;
    if (realpath(path, real)) {
        if (access(real, R_OK) != 0) return 0;
        path = real;
    } else if (errno != ENOENT) {
        return 0;
    }
    snprintf(dir, sizeof(dir), "%s", path);
    char *slash = strrchr(dir, '/');
    if (!slash) return access(".", W_OK | X_OK) == 0;
    if (slash == dir) slash[1] = '\0';
    else *slash = '\0';
    return access(dir, W_OK | X_OK) == 0;
}

/* ======================================================================== */
/* Auth endpoints                                                            */
/* ======================================================================== */

void mgmt_api_auth_login(mgmt_api_ctx_t *ctx) {
    char username[64] = {0}, password[256] = {0};

    if (json_extract_string(ctx->body, "username", username, sizeof(username)) != 0 ||
        json_extract_string(ctx->body, "password", password, sizeof(password)) != 0) {
        send_error(ctx->client_fd, "400 Bad Request", "Missing username or password");
        return;
    }

    /* ── Rate limiting (C-1 fix) ── */
    if (!mgmt_auth_login_rate_check(ctx->client_ip, 0)) {
        mgmt_auth_audit_log(ctx->client_ip, username, "LOGIN_BLOCKED");
        send_error(ctx->client_fd, "429 Too Many Requests",
                   "Too many login attempts — try again later");
        return;
    }

    /* Always verify password to prevent timing side-channel on username */
    int pw_valid = mgmt_auth_verify_password(password, ctx->config->mgmt_admin_pass_hash);
    /* Constant-time username compare */
    size_t ulen = strlen(username);
    size_t stored_ulen = strlen(ctx->config->mgmt_admin_user);
    int user_valid = (ulen == stored_ulen) &&
                     (CRYPTO_memcmp(username, ctx->config->mgmt_admin_user, ulen) == 0);
    /* With 2FA the code is checked only after a right password (so a wrong
     * password cannot burn a code), but every failed combination gets the
     * same answer: the response must not tell whether the password was
     * right. */
    int totp_on = mgmt_auth_is_totp_enabled(ctx->config);
    int ok = user_valid && pw_valid;
    if (!ok) {
        mgmt_auth_audit_log(ctx->client_ip, username, "LOGIN_FAIL");
    } else if (totp_on) {
        char totp_code[16] = {0};
        ok = json_extract_string(ctx->body, "totp_code", totp_code, sizeof(totp_code)) == 0
             && mgmt_auth_totp_verify_nr(totp_code, ctx->config->mgmt_totp_secret);
        if (!ok) mgmt_auth_audit_log(ctx->client_ip, username, "TOTP_FAIL");
    }
    if (!ok) {
        send_json(ctx->client_fd, "401 Unauthorized", totp_on
                  ? "{\"error\":\"Invalid credentials\",\"totp_required\":true}"
                  : "{\"error\":\"Invalid credentials\"}");
        return;
    }

    /* Successful login — record in rate limiter and audit */
    mgmt_auth_login_rate_check(ctx->client_ip, 1);
    mgmt_auth_audit_log(ctx->client_ip, username, "LOGIN_SUCCESS");

    char token[MGMT_TOKEN_HEX_LEN + 1];
    if (mgmt_auth_create_session(username, token) != 0) {
        send_error(ctx->client_fd, "500 Internal Server Error", "Session creation failed");
        return;
    }

    char resp[256];
    snprintf(resp, sizeof(resp), "{\"token\":\"%s\"}", token);
    send_json(ctx->client_fd, "200 OK", resp);
}

void mgmt_api_auth_logout(mgmt_api_ctx_t *ctx) {
    if (ctx->auth_token) {
        mgmt_auth_destroy_session(ctx->auth_token);
    }
    send_json(ctx->client_fd, "200 OK", "{\"status\":\"ok\"}");
}

void mgmt_api_auth_status(mgmt_api_ctx_t *ctx) {
    if (ctx->auth_token && mgmt_auth_validate_session(ctx->auth_token)) {
        send_json(ctx->client_fd, "200 OK", "{\"authenticated\":true}");
    } else {
        int needs_setup = mgmt_auth_needs_setup(ctx->config);
        char buf[128];
        /* totp_required tells the login form to ask for the 2FA code */
        snprintf(buf, sizeof(buf),
                 "{\"authenticated\":false,\"needs_setup\":%s,\"totp_required\":%s}",
                 needs_setup ? "true" : "false",
                 mgmt_auth_is_totp_enabled(ctx->config) ? "true" : "false");
        send_json(ctx->client_fd, "200 OK", buf);
    }
}

void mgmt_api_auth_setup(mgmt_api_ctx_t *ctx) {
    if (!mgmt_auth_needs_setup(ctx->config)) {
        send_error(ctx->client_fd, "403 Forbidden", "Setup already completed");
        return;
    }

    /* Anyone who can reach the dashboard could otherwise claim the admin
     * account first: require the one-time token printed in the server log. */
    if (!mgmt_auth_login_rate_check(ctx->client_ip, 0)) {   /* counts the attempt */
        send_error(ctx->client_fd, "429 Too Many Requests", "Too many attempts, try again later");
        return;
    }
    char setup_token[64] = {0};
    if (json_extract_string(ctx->body, "setup_token", setup_token, sizeof(setup_token)) != 0 ||
        !mgmt_auth_setup_token_check(setup_token)) {
        mgmt_auth_audit_log(ctx->client_ip, "-", "SETUP_TOKEN_FAIL");
        send_error(ctx->client_fd, "403 Forbidden",
                   "Invalid setup token (it is printed in the server log at startup)");
        return;
    }

    char username[64] = {0}, password[256] = {0};
    if (json_extract_string(ctx->body, "username", username, sizeof(username)) != 0 ||
        json_extract_string(ctx->body, "password", password, sizeof(password)) != 0) {
        send_error(ctx->client_fd, "400 Bad Request", "Missing username or password");
        return;
    }

    if (strlen(username) < 3) {
        send_error(ctx->client_fd, "400 Bad Request", "Username must be at least 3 characters");
        return;
    }
    if (strlen(password) < 8) {
        send_error(ctx->client_fd, "400 Bad Request", "Password must be at least 8 characters");
        return;
    }
    const char *why = unstorable(username);
    if (why) {
        send_error_fmt(ctx->client_fd, "400 Bad Request",
                       "Invalid username: the configuration file cannot store it (%s)", why);
        return;
    }

    char hash[128];
    if (mgmt_auth_hash_password(password, hash, sizeof(hash)) != 0) {
        send_error(ctx->client_fd, "500 Internal Server Error", "Password hashing failed");
        return;
    }

    /* Create the account and save it. An account that cannot be saved is
     * not created: it would vanish at the next restart and reopen setup.
     * Without a configuration file it is kept in memory, with a warning. */
    sync_saved_state(ctx);
    pq_server_config_t *c = ctx->config;
    char old_user[sizeof(c->mgmt_admin_user)], old_hash[sizeof(c->mgmt_admin_pass_hash)];
    pq_conn_manager_config_wrlock(ctx->mgr);
    memcpy(old_user, c->mgmt_admin_user, sizeof(old_user));
    memcpy(old_hash, c->mgmt_admin_pass_hash, sizeof(old_hash));
    int old_enabled = c->mgmt_enabled;
    snprintf(c->mgmt_admin_user, sizeof(c->mgmt_admin_user), "%s", username);
    snprintf(c->mgmt_admin_pass_hash, sizeof(c->mgmt_admin_pass_hash), "%s", hash);
    c->mgmt_enabled = 1;
    pq_conn_manager_config_unlock(ctx->mgr);

    char err[1024];
    int rc = persist_config(ctx, err, sizeof(err));
    OPENSSL_cleanse(hash, sizeof(hash));
    if (rc == SAVE_FAILED) {
        pq_conn_manager_config_wrlock(ctx->mgr);
        memcpy(c->mgmt_admin_user, old_user, sizeof(old_user));
        memcpy(c->mgmt_admin_pass_hash, old_hash, sizeof(old_hash));
        c->mgmt_enabled = old_enabled;
        pq_conn_manager_config_unlock(ctx->mgr);
        mgmt_auth_audit_log(ctx->client_ip, username, "SETUP_SAVE_FAILED");
        send_error_fmt(ctx->client_fd, "500 Internal Server Error",
                       "The admin account was not created because it could not be saved: %s. "
                       "Make sure the server can write the configuration file and its directory "
                       "(or start it with --config pointing to a file it can write), then run "
                       "the setup again.", err);
        return;
    }
    mgmt_auth_setup_token_clear();
    mgmt_auth_login_rate_check(ctx->client_ip, 1);
    mgmt_auth_audit_log(ctx->client_ip, username,
                        rc == SAVE_OK ? "SETUP_COMPLETE" : "SETUP_COMPLETE_NOT_SAVED");

    /* Create session */
    char token[MGMT_TOKEN_HEX_LEN + 1];
    if (mgmt_auth_create_session(username, token) != 0) {
        send_error(ctx->client_fd, "500 Internal Server Error", "Session creation failed");
        return;
    }

    char resp[1024];
    json_builder_t jb;
    jb_init(&jb, resp, sizeof(resp));
    jb_object_start(&jb);
    jb_key_str(&jb, "status", "ok");
    jb_key_str(&jb, "token", token);
    jb_key_bool(&jb, "saved", rc == SAVE_OK);
    if (rc == SAVE_NO_FILE)
        jb_key_str(&jb, "warning", "The server runs without a configuration file: the admin "
                   "account is kept in memory only and is lost at the next restart (setup is "
                   "then needed again). To keep it, " NO_FILE_HINT ".");
    jb_object_end(&jb);
    jb_finish(&jb);
    send_json(ctx->client_fd, "200 OK", resp);
    OPENSSL_cleanse(token, sizeof(token));
    OPENSSL_cleanse(resp, sizeof(resp));
}

/* ======================================================================== */
/* Config GET — full config as JSON                                          */
/* ======================================================================== */

void mgmt_api_config_get(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    const pq_server_config_t *cfg = ctx->config;
    /* 256 ACL entries, 16 backends and 64 trusted proxies do not fit in 16 KB */
    size_t cap = 256 * 1024;
    char *buf = malloc(cap);
    char effective_groups[PQ_MAX_GROUPS];
    json_builder_t jb;
    if (!buf) {
        send_error(ctx->client_fd, "503 Service Unavailable", "Out of memory");
        return;
    }
    jb_init(&jb, buf, cap);

    pq_conn_manager_tls_groups(ctx->mgr, effective_groups, sizeof(effective_groups));
    pq_conn_manager_config_rdlock(ctx->mgr);
    jb_object_start(&jb);

    /* listen */
    jb_key(&jb, "listen");
    jb_object_start(&jb);
    jb_key_str(&jb, "address", cfg->bind_address);
    jb_key_int(&jb, "port", cfg->listen_port);
    jb_key(&jb, "trusted_proxies");
    jb_array_start(&jb);
    for (int i = 0; i < cfg->forwarding_proxy_count; i++)
        jb_val_str(&jb, cfg->forwarding_proxies[i]);
    jb_array_end(&jb);
    jb_object_end(&jb);

    /* tls */
    jb_key(&jb, "tls");
    jb_object_start(&jb);
    jb_key_str(&jb, "cert", cfg->cert_file);
    jb_key_str(&jb, "key", cfg->key_file);
    jb_key_str(&jb, "ca", cfg->ca_file);
    jb_key_str(&jb, "ocsp_response", cfg->ocsp_response_file);
    jb_key_bool(&jb, "client_auth", cfg->require_client_auth);
    jb_key_str(&jb, "groups", cfg->tls_groups);
    jb_key_str(&jb, "effective_groups", effective_groups);
    jb_key_bool(&jb, "require_pq", cfg->require_pq);
    jb_key_bool(&jb, "pq_available", atomic_load(&ctx->mgr->pq_available));
    jb_key_str(&jb, "min_version", cfg->tls_min_version == 0x0303 ? "1.2" : "1.3");
    jb_key_int(&jb, "session_cache_size", cfg->session_cache_size);
    jb_key_int(&jb, "handshake_timeout_ms", cfg->handshake_timeout_ms);
    jb_object_end(&jb);

    /* upstreams */
    jb_key(&jb, "upstreams");
    jb_object_start(&jb);
    jb_key(&jb, "backends");
    jb_array_start(&jb);
    for (int i = 0; i < cfg->upstream_count; i++) {
        const pq_upstream_t *u = &cfg->upstreams[i];
        jb_object_start(&jb);
        jb_key_str(&jb, "host", u->host);
        jb_key_int(&jb, "port", u->port);
        jb_key_int(&jb, "weight", u->weight);
        jb_key_bool(&jb, "use_tls", u->use_tls);
        jb_key_str(&jb, "sni", u->sni);
        jb_key_bool(&jb, "healthy", atomic_load(&ctx->mgr->upstream_healthy[i]));
        jb_object_end(&jb);
    }
    jb_array_end(&jb);
    jb_key_int(&jb, "timeout_ms", cfg->upstream_timeout_ms);
    jb_key_int(&jb, "connect_timeout_ms", cfg->upstream_connect_timeout_ms);
    jb_key_str(&jb, "mode", cfg->proxy_mode == PQ_PROXY_MODE_TCP ? "tcp" : "http");
    jb_object_end(&jb);

    /* server */
    jb_key(&jb, "server");
    jb_object_start(&jb);
    jb_key_int(&jb, "workers", cfg->worker_threads);
    jb_key_int(&jb, "max_connections", cfg->max_connections);
    jb_key_int(&jb, "drain_timeout_ms", cfg->drain_timeout_ms);
    jb_key_bool(&jb, "daemonize", cfg->daemonize);
    jb_key_str(&jb, "pid_file", cfg->pid_file);
    jb_object_end(&jb);

    /* logging */
    jb_key(&jb, "logging");
    jb_object_start(&jb);
    jb_key_str(&jb, "file", cfg->log_file);
    {
        const char *levels[] = {"debug", "info", "warn", "error"};
        int lvl = cfg->log_level;
        if (lvl < 0) lvl = 0;
        if (lvl > 3) lvl = 3;
        jb_key_str(&jb, "level", levels[lvl]);
    }
    jb_key_bool(&jb, "access_log", cfg->access_log);
    jb_key_bool(&jb, "json", cfg->json_logging);
    jb_object_end(&jb);

    /* rate_limit */
    jb_key(&jb, "rate_limit");
    jb_object_start(&jb);
    jb_key_int(&jb, "per_ip", cfg->rate_limit_per_ip);
    jb_key_int(&jb, "burst", cfg->rate_limit_burst);
    jb_object_end(&jb);

    /* acl */
    jb_key(&jb, "acl");
    jb_object_start(&jb);
    {
        const char *mode = "disabled";
        if (cfg->acl_mode == PQ_ACL_MODE_ALLOWLIST) mode = "allowlist";
        else if (cfg->acl_mode == PQ_ACL_MODE_BLOCKLIST) mode = "blocklist";
        jb_key_str(&jb, "mode", mode);
    }
    jb_key(&jb, "entries");
    jb_array_start(&jb);
    for (int i = 0; i < cfg->acl_count; i++) {
        jb_val_str(&jb, cfg->acl_entries[i]);
    }
    jb_array_end(&jb);
    jb_object_end(&jb);

    /* health */
    jb_key(&jb, "health");
    jb_object_start(&jb);
    jb_key_int(&jb, "port", cfg->health_port);
    jb_object_end(&jb);

    /* restart_pending */
    jb_key_bool(&jb, "restart_pending", atomic_load(&ctx->mgr->restart_pending));

    /* where changes are saved, and whether that can work */
    jb_key_str(&jb, "config_file", has_config_file(ctx) ? ctx->config_path : "");
    jb_key_bool(&jb, "config_writable", config_writable(ctx));

    jb_object_end(&jb);
    pq_conn_manager_config_unlock(ctx->mgr);
    if (jb_finish(&jb) == 0) {
        free(buf);
        send_error(ctx->client_fd, "500 Internal Server Error", "Config too large");
        return;
    }

    send_json(ctx->client_fd, "200 OK", buf);
    free(buf);
}

/* ======================================================================== */
/* Config PUT handlers                                                       */
/* ======================================================================== */

/* Answer a change after persist_config() returned rc (err: its reason).
 * restart_required: the change takes effect only after a restart; one that
 * could not be saved has been undone by the caller (the restart would
 * discard it). Other changes are live and stay so until the next restart.
 * not_saved: why part of a change stays out of the file (NULL: none). */
static void respond_save(mgmt_api_ctx_t *ctx, int rc, int restart_required,
                         const char *err, const char *not_saved) {
    const char *status = "200 OK";
    char msg[2048], buf[4096];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);
    if (rc == SAVE_FAILED || (rc == SAVE_NO_FILE && restart_required)) {
        if (rc == SAVE_NO_FILE) {
            status = "409 Conflict";
            snprintf(msg, sizeof(msg), "Not changed: the server runs without a configuration "
                     "file, and this setting takes effect only after a restart, which starts "
                     "from the command line again. To change it, " NO_FILE_HINT ".");
        } else if (restart_required) {
            status = "500 Internal Server Error";
            snprintf(msg, sizeof(msg), "Not saved: %s. This setting takes effect only after "
                     "a restart, which would discard it, so nothing was changed.", err);
        } else {
            status = "500 Internal Server Error";
            snprintf(msg, sizeof(msg), "Applied to the running server, but not saved: %s. "
                     "The change will be lost at the next restart.", err);
        }
        jb_key_str(&jb, "error", msg);
        jb_key_bool(&jb, "applied", !restart_required);
        jb_key_bool(&jb, "saved", 0);
    } else {
        if (restart_required) atomic_store(&ctx->mgr->restart_pending, 1);
        jb_key_str(&jb, "status", restart_required ? "saved" : "applied");
        jb_key_bool(&jb, "restart_required", restart_required);
        jb_key_bool(&jb, "saved", rc == SAVE_OK && !not_saved);
        if (rc == SAVE_NO_FILE)
            jb_key_str(&jb, "warning", "The server runs without a configuration file: this "
                       "change is live but is lost at the next restart. To keep it, "
                       NO_FILE_HINT ".");
        else if (not_saved)
            jb_key_str(&jb, "warning", not_saved);
    }
    jb_key_str(&jb, "config_file", has_config_file(ctx) ? ctx->config_path : "");
    jb_object_end(&jb);
    jb_finish(&jb);
    send_json(ctx->client_fd, status, buf);
}

/* Save a change that is already live, and answer. */
static void save_and_respond(mgmt_api_ctx_t *ctx) {
    char err[1024];
    int rc = persist_config(ctx, err, sizeof(err));
    respond_save(ctx, rc, 0, err, NULL);
}

void mgmt_api_config_put_listen(mgmt_api_ctx_t *ctx) {
    if (!begin_change(ctx)) return;

    char address[64];
    long port;
    int have_addr = json_extract_string(ctx->body, "address", address, sizeof(address)) == 0;
    int have_port = json_extract_int(ctx->body, "port", &port) == 0;

    if (have_addr) {
        unsigned char tmp[16];
        if (inet_pton(AF_INET, address, tmp) != 1 && inet_pton(AF_INET6, address, tmp) != 1) {
            send_error(ctx->client_fd, "400 Bad Request", "address must be an IPv4 or IPv6 address");
            return;
        }
    }
    if (have_port && (port < 1 || port > 65535)) {
        send_error(ctx->client_fd, "400 Bad Request", "port must be 1-65535");
        return;
    }

    pq_server_config_t *c = ctx->config;
    char old_addr[sizeof(c->bind_address)];
    pq_conn_manager_config_wrlock(ctx->mgr);
    memcpy(old_addr, c->bind_address, sizeof(old_addr));
    uint16_t old_port = c->listen_port;
    if (have_addr) snprintf(c->bind_address, sizeof(c->bind_address), "%s", address);
    if (have_port) c->listen_port = (uint16_t)port;
    pq_conn_manager_config_unlock(ctx->mgr);

    /* Takes effect only after a restart: undone if it cannot be saved. */
    char err[1024];
    int rc = persist_config(ctx, err, sizeof(err));
    if (rc != SAVE_OK) {
        pq_conn_manager_config_wrlock(ctx->mgr);
        memcpy(c->bind_address, old_addr, sizeof(old_addr));
        c->listen_port = old_port;
        pq_conn_manager_config_unlock(ctx->mgr);
    }
    respond_save(ctx, rc, 1, err, NULL);
}

void mgmt_api_config_put_tls(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    char groups[PQ_MAX_GROUPS], min_ver[8], cert[PQ_MAX_PATH], key[PQ_MAX_PATH], ca[PQ_MAX_PATH];
    long cache, hs_timeout;
    int client_auth, require_pq;
    int has_groups  = json_extract_string(ctx->body, "groups", groups, sizeof(groups)) == 0;
    int has_minver  = json_extract_string(ctx->body, "min_version", min_ver, sizeof(min_ver)) == 0;
    int has_cert    = json_extract_string(ctx->body, "cert", cert, sizeof(cert)) == 0;
    int has_key     = json_extract_string(ctx->body, "key", key, sizeof(key)) == 0;
    int has_ca      = json_extract_string(ctx->body, "ca", ca, sizeof(ca)) == 0;
    int has_cache   = json_extract_int(ctx->body, "session_cache_size", &cache) == 0;
    int has_hs      = json_extract_int(ctx->body, "handshake_timeout_ms", &hs_timeout) == 0;
    int has_cauth   = json_extract_bool(ctx->body, "client_auth", &client_auth) == 0;
    int has_req_pq  = json_extract_bool(ctx->body, "require_pq", &require_pq) == 0;

    if ((has_groups && !valid_groups(groups)) ||
        (has_minver && strcmp(min_ver, "1.2") != 0 && strcmp(min_ver, "1.3") != 0) ||
        (has_cert && !cert[0]) || (has_key && !key[0]) ||
        (has_cache && (cache < 0 || cache > 10000000)) ||
        (has_hs && (hs_timeout < 100 || hs_timeout > 600000))) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid TLS configuration value");
        return;
    }
    const char *names[] = { "cert", "key", "ca" }, *vals[] = { cert, key, ca };
    const int given[] = { has_cert, has_key, has_ca };
    for (int i = 0; i < 3; i++) {
        const char *why = given[i] ? unstorable(vals[i]) : NULL;
        if (why) {
            send_error_fmt(ctx->client_fd, "400 Bad Request", "Invalid TLS configuration value: "
                           "the configuration file cannot store this %s path (%s)", names[i], why);
            return;
        }
    }

    /* Apply, then rebuild the TLS context from it: the new settings go live
     * immediately, and a configuration that cannot be loaded (bad cert path,
     * no usable group, --require-pq without PQ support, ...) is rolled back
     * instead of being saved and breaking the next restart. A SIGHUP, which
     * re-reads [tls] from the file, waits until the change is saved. */
    pthread_mutex_lock(&ctx->mgr->reload_lock);
    sync_saved_state(ctx);
    pq_server_config_t *c = ctx->config;
    pq_conn_manager_config_wrlock(ctx->mgr);
    char old_groups[PQ_MAX_GROUPS], old_cert[PQ_MAX_PATH], old_key[PQ_MAX_PATH], old_ca[PQ_MAX_PATH];
    int old_min = c->tls_min_version, old_cache = c->session_cache_size;
    int old_hs = c->handshake_timeout_ms, old_cauth = c->require_client_auth;
    int old_req_pq = c->require_pq;
    memcpy(old_groups, c->tls_groups, sizeof(old_groups));
    memcpy(old_cert, c->cert_file, sizeof(old_cert));
    memcpy(old_key, c->key_file, sizeof(old_key));
    memcpy(old_ca, c->ca_file, sizeof(old_ca));

    if (has_groups) snprintf(c->tls_groups, sizeof(c->tls_groups), "%s", groups);
    if (has_minver) c->tls_min_version = strcmp(min_ver, "1.2") == 0 ? 0x0303 : 0x0304;
    if (has_cert)   snprintf(c->cert_file, sizeof(c->cert_file), "%s", cert);
    if (has_key)    snprintf(c->key_file, sizeof(c->key_file), "%s", key);
    if (has_ca)     snprintf(c->ca_file, sizeof(c->ca_file), "%s", ca);
    if (has_cache)  c->session_cache_size = (int)cache;
    if (has_hs)     c->handshake_timeout_ms = (int)hs_timeout;
    if (has_cauth)  c->require_client_auth = client_auth;
    if (has_req_pq) c->require_pq = require_pq;
    int invalid = c->require_client_auth && !c->ca_file[0];
    pq_conn_manager_config_unlock(ctx->mgr);

    if (invalid || pq_conn_manager_reload(ctx->mgr) != 0) {
        pq_conn_manager_config_wrlock(ctx->mgr);
        memcpy(c->tls_groups, old_groups, sizeof(old_groups));
        memcpy(c->cert_file, old_cert, sizeof(old_cert));
        memcpy(c->key_file, old_key, sizeof(old_key));
        memcpy(c->ca_file, old_ca, sizeof(old_ca));
        c->tls_min_version = old_min;
        c->session_cache_size = old_cache;
        c->handshake_timeout_ms = old_hs;
        c->require_client_auth = old_cauth;
        c->require_pq = old_req_pq;
        pq_conn_manager_config_unlock(ctx->mgr);
        pthread_mutex_unlock(&ctx->mgr->reload_lock);
        send_error(ctx->client_fd, "400 Bad Request",
                   invalid ? "client_auth requires a CA file"
                           : "TLS configuration rejected (see server log); previous settings kept");
        return;
    }

    char err[1024];
    int rc = persist_config(ctx, err, sizeof(err));   /* applied live via hot reload */
    pthread_mutex_unlock(&ctx->mgr->reload_lock);
    respond_save(ctx, rc, 0, err, NULL);
}

void mgmt_api_config_tls_reload(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    if (pq_conn_manager_reload(ctx->mgr) == 0) {
        send_json(ctx->client_fd, "200 OK", "{\"status\":\"ok\"}");
    } else {
        send_error(ctx->client_fd, "500 Internal Server Error", "Certificate reload failed");
    }
}

void mgmt_api_config_put_upstreams(mgmt_api_ctx_t *ctx) {
    if (!begin_change(ctx)) return;

    long timeout = 0, connect_timeout = 0;
    int has_timeout = json_extract_int(ctx->body, "timeout_ms", &timeout) == 0;
    int has_connect = json_extract_int(ctx->body, "connect_timeout_ms", &connect_timeout) == 0;
    if ((has_timeout && (timeout < 100 || timeout > 86400000)) ||
        (has_connect && (connect_timeout < 10 || connect_timeout > 600000))) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid timeout value");
        return;
    }

    /* Parse the backends array into a scratch list first; the live list is
     * replaced atomically (under the config lock) only if every entry is valid. */
    pq_upstream_t list[PQ_MAX_UPSTREAMS];
    int count = 0, have_list = 0, bad = 0;
    char bad_host[256] = "";
    json_parser_t jp;
    jp_init(&jp, ctx->body, ctx->body_len);

    if (jp_next(&jp) == JSON_TOK_OBJECT_START) {
        while (!bad) {
            json_tok_type_t t = jp_next(&jp);
            if (t == JSON_TOK_OBJECT_END || t == JSON_TOK_END || t == JSON_TOK_ERROR) break;
            if (t != JSON_TOK_STRING) continue;

            char kbuf[64];
            jp_string_value(&jp, kbuf, sizeof(kbuf));
            jp_next(&jp); /* colon */

            if (strcmp(kbuf, "backends") == 0) {
                t = jp_next(&jp);
                if (t != JSON_TOK_ARRAY_START) { bad = 1; break; }
                have_list = 1;
                while (!bad) {
                    t = jp_next(&jp);
                    if (t == JSON_TOK_ARRAY_END) break;
                    if (t == JSON_TOK_END || t == JSON_TOK_ERROR) { bad = 1; break; }
                    if (t != JSON_TOK_OBJECT_START) continue;
                    if (count >= PQ_MAX_UPSTREAMS) { bad = 1; break; }

                    pq_upstream_t *u = &list[count];
                    memset(u, 0, sizeof(*u));
                    u->weight = 1;
                    long port = 0, weight = 1;

                    while (1) {
                        t = jp_next(&jp);
                        if (t == JSON_TOK_OBJECT_END || t == JSON_TOK_END || t == JSON_TOK_ERROR) break;
                        if (t != JSON_TOK_STRING) continue;

                        char field[64];
                        jp_string_value(&jp, field, sizeof(field));
                        jp_next(&jp); /* colon */
                        t = jp_next(&jp);

                        if (strcmp(field, "host") == 0 && t == JSON_TOK_STRING)
                            jp_string_value(&jp, u->host, sizeof(u->host));
                        else if (strcmp(field, "port") == 0 && t == JSON_TOK_NUMBER)
                            port = jp_int_value(&jp);
                        else if (strcmp(field, "weight") == 0 && t == JSON_TOK_NUMBER)
                            weight = jp_int_value(&jp);
                        else if (strcmp(field, "use_tls") == 0 && t == JSON_TOK_BOOL)
                            u->use_tls = jp_bool_value(&jp);
                        else if (strcmp(field, "sni") == 0 && t == JSON_TOK_STRING)
                            jp_string_value(&jp, u->sni, sizeof(u->sni));
                    }

                    int is_unix = strncmp(u->host, "unix:", 5) == 0;
                    snprintf(bad_host, sizeof(bad_host), "%s", u->host);
                    if (!valid_backend_host(u->host) || (is_unix && u->use_tls) ||
                        !valid_sni(u->sni) || (u->sni[0] && !u->use_tls) ||
                        weight < 1 || weight > 100 ||
                        (!is_unix && (port < 1 || port > 65535))) {
                        bad = 1;
                        break;
                    }
                    u->port = is_unix ? 0 : (uint16_t)port;
                    u->weight = (int)weight;
                    if (!backend_round_trips(u)) {
                        bad = 2;
                        break;
                    }
                    bad_host[0] = '\0';
                    count++;
                }
                break;
            } else {
                /* Skip value — handle nested objects/arrays */
                json_tok_type_t vt = jp_next(&jp);
                if (vt == JSON_TOK_OBJECT_START || vt == JSON_TOK_ARRAY_START) {
                    int depth = 1;
                    while (depth > 0) {
                        vt = jp_next(&jp);
                        if (vt == JSON_TOK_OBJECT_START || vt == JSON_TOK_ARRAY_START) depth++;
                        else if (vt == JSON_TOK_OBJECT_END || vt == JSON_TOK_ARRAY_END) depth--;
                        else if (vt == JSON_TOK_END || vt == JSON_TOK_ERROR) break;
                    }
                }
            }
        }
    }

    if (bad == 2) {
        send_error_fmt(ctx->client_fd, "400 Bad Request",
                       "Invalid backend '%.300s': the configuration file cannot hold it as "
                       "entered (written out it would not read back the same; the backend with "
                       "its options and sni must stay under 512 characters)", bad_host);
        return;
    }
    if (bad || (have_list && count == 0)) {
        send_error_fmt(ctx->client_fd, "400 Bad Request",
                       "Invalid backend%s%s%s: each needs a host (an IP address, a DNS name or "
                       "unix:/path), a port 1-65535 (unless unix:) and weight 1-100; sni must be "
                       "a DNS name and needs use_tls", bad_host[0] ? " '" : "s", bad_host,
                       bad_host[0] ? "'" : "");
        return;
    }

    pq_conn_manager_config_wrlock(ctx->mgr);
    if (has_timeout) ctx->config->upstream_timeout_ms = (int)timeout;
    if (has_connect) ctx->config->upstream_connect_timeout_ms = (int)connect_timeout;
    if (have_list) {
        memcpy(ctx->config->upstreams, list, sizeof(pq_upstream_t) * (size_t)count);
        ctx->config->upstream_count = count;
        for (int i = 0; i < count; i++)
            atomic_store(&ctx->mgr->upstream_healthy[i], 1);
    }
    int from_cli = ctx->config->backends_from_cli;
    pq_conn_manager_config_unlock(ctx->mgr);

    /* New connections use the new backends. A list given with --backend is
     * never saved (persist_config): the next start uses --backend again. */
    char err[1024];
    int rc = persist_config(ctx, err, sizeof(err));
    respond_save(ctx, rc, 0, err, have_list && from_cli ?
                 "The backends are set on the command line (--backend), which replaces the "
                 "configuration file's list at every start: this list is live until the next "
                 "restart and was not saved (the file keeps its own list). Start the server "
                 "without --backend to manage the backends here." : NULL);
}

void mgmt_api_config_put_server(mgmt_api_ctx_t *ctx) {
    if (!begin_change(ctx)) return;

    long workers, max_conns;
    int has_workers = json_extract_int(ctx->body, "workers", &workers) == 0;
    int has_max = json_extract_int(ctx->body, "max_connections", &max_conns) == 0;
    if ((has_workers && (workers < 0 || workers > 1024)) ||
        (has_max && (max_conns < 1 || max_conns > 1000000))) {
        send_error(ctx->client_fd, "400 Bad Request",
                   "workers must be 0-1024 and max_connections 1-1000000");
        return;
    }

    pq_server_config_t *c = ctx->config;
    pq_conn_manager_config_wrlock(ctx->mgr);
    int old_workers = c->worker_threads, old_max = c->max_connections;
    if (has_workers) c->worker_threads = (int)workers;
    if (has_max) c->max_connections = (int)max_conns;
    pq_conn_manager_config_unlock(ctx->mgr);

    /* Takes effect only after a restart: undone if it cannot be saved. */
    char err[1024];
    int rc = persist_config(ctx, err, sizeof(err));
    if (rc != SAVE_OK) {
        pq_conn_manager_config_wrlock(ctx->mgr);
        c->worker_threads = old_workers;
        c->max_connections = old_max;
        pq_conn_manager_config_unlock(ctx->mgr);
    }
    respond_save(ctx, rc, 1, err, NULL);
}

void mgmt_api_config_put_logging(mgmt_api_ctx_t *ctx) {
    if (!begin_change(ctx)) return;

    static const char *const level_names[] = { "debug", "info", "warn", "error" };
    char level[16], file[PQ_MAX_PATH];
    int access_log, json_log, new_level = -1;
    int has_level  = json_extract_string(ctx->body, "level", level, sizeof(level)) == 0;
    int has_file   = json_extract_string(ctx->body, "file", file, sizeof(file)) == 0;
    int has_access = json_extract_bool(ctx->body, "access_log", &access_log) == 0;
    int has_json   = json_extract_bool(ctx->body, "json", &json_log) == 0;

    for (int i = 0; has_level && i < 4; i++)
        if (strcmp(level, level_names[i]) == 0) new_level = i;
    if (has_level && new_level < 0) {
        send_error(ctx->client_fd, "400 Bad Request", "level must be debug, info, warn or error");
        return;
    }
    const char *why = has_file ? unstorable(file) : NULL;
    if (why) {
        send_error_fmt(ctx->client_fd, "400 Bad Request",
                       "Invalid log file path: the configuration file cannot store it (%s)", why);
        return;
    }

    pq_server_config_t *c = ctx->config;
    char old_file[sizeof(c->log_file)];
    pq_conn_manager_config_wrlock(ctx->mgr);
    memcpy(old_file, c->log_file, sizeof(old_file));
    int old_level = c->log_level, old_access = c->access_log, old_json = c->json_logging;
    /* the level and the access log apply at runtime, the rest at a restart */
    int restart_needed = (has_file && strcmp(file, c->log_file) != 0) ||
                         (has_json && json_log != c->json_logging);
    if (has_level)  c->log_level = new_level;
    if (has_file)   snprintf(c->log_file, sizeof(c->log_file), "%s", file);
    if (has_access) c->access_log = access_log;
    if (has_json)   c->json_logging = json_log;
    pq_conn_manager_config_unlock(ctx->mgr);

    char err[1024];
    int rc = persist_config(ctx, err, sizeof(err));
    if (rc != SAVE_OK && restart_needed) {   /* undo the whole request */
        pq_conn_manager_config_wrlock(ctx->mgr);
        memcpy(c->log_file, old_file, sizeof(old_file));
        c->log_level = old_level;
        c->access_log = old_access;
        c->json_logging = old_json;
        pq_conn_manager_config_unlock(ctx->mgr);
    }
    respond_save(ctx, rc, restart_needed, err, NULL);
}

void mgmt_api_config_put_rate_limit(mgmt_api_ctx_t *ctx) {
    if (!begin_change(ctx)) return;

    long per_ip, burst;
    int has_rate = json_extract_int(ctx->body, "per_ip", &per_ip) == 0;
    int has_burst = json_extract_int(ctx->body, "burst", &burst) == 0;
    if ((has_rate && (per_ip < 0 || per_ip > 1000000)) ||
        (has_burst && (burst < 0 || burst > 1000000))) {
        send_error(ctx->client_fd, "400 Bad Request", "per_ip and burst must be 0-1000000");
        return;
    }

    pq_conn_manager_config_wrlock(ctx->mgr);
    if (has_rate) ctx->config->rate_limit_per_ip = (int)per_ip;
    if (has_burst) ctx->config->rate_limit_burst = (int)burst;
    int rate = ctx->config->rate_limit_per_ip;
    int b = ctx->config->rate_limit_burst > 0 ? ctx->config->rate_limit_burst : rate * 2;
    pq_conn_manager_config_unlock(ctx->mgr);

    /* Atomic parameter swap (keeps per-IP state); rate 0 disables. */
    pq_rate_limiter_reinit(rate, b);

    save_and_respond(ctx); /* Runtime reloadable */
}

void mgmt_api_config_put_acl(mgmt_api_ctx_t *ctx) {
    if (!begin_change(ctx)) return;

    char mode_str[32];
    pq_conn_manager_config_rdlock(ctx->mgr);
    pq_acl_mode_t new_mode = ctx->config->acl_mode;
    pq_conn_manager_config_unlock(ctx->mgr);

    if (json_extract_string(ctx->body, "mode", mode_str, sizeof(mode_str)) == 0) {
        if (strcmp(mode_str, "allowlist") == 0) new_mode = PQ_ACL_MODE_ALLOWLIST;
        else if (strcmp(mode_str, "blocklist") == 0) new_mode = PQ_ACL_MODE_BLOCKLIST;
        else if (strcmp(mode_str, "disabled") == 0) new_mode = PQ_ACL_MODE_DISABLED;
        else {
            send_error(ctx->client_fd, "400 Bad Request",
                       "mode must be allowlist, blocklist or disabled");
            return;
        }
    }

    /* Parse entries into a scratch table of this request's own; nothing
     * changes unless the whole list is valid. */
    char entries[PQ_MAX_ACL][64];
    int count = 0, too_many = 0, has_entries = 0, bad_entries = 0;
    json_parser_t jp;
    jp_init(&jp, ctx->body, ctx->body_len);

    if (jp_next(&jp) == JSON_TOK_OBJECT_START) {
        while (1) {
            json_tok_type_t t = jp_next(&jp);
            if (t == JSON_TOK_OBJECT_END || t == JSON_TOK_END || t == JSON_TOK_ERROR) break;
            if (t != JSON_TOK_STRING) continue;

            char kbuf[64];
            jp_string_value(&jp, kbuf, sizeof(kbuf));
            jp_next(&jp); /* colon */

            if (strcmp(kbuf, "entries") == 0) {
                has_entries = 1;
                t = jp_next(&jp);
                if (t != JSON_TOK_ARRAY_START) { bad_entries = 1; break; }

                while (1) {
                    t = jp_next(&jp);
                    if (t == JSON_TOK_ARRAY_END) break;
                    if (t == JSON_TOK_COMMA) continue;
                    if (t != JSON_TOK_STRING || jp.val_len >= 64) { bad_entries = 1; break; }
                    if (count >= PQ_MAX_ACL) { too_many = 1; break; }
                    jp_string_value(&jp, entries[count], 64);
                    count++;
                }
                break;
            } else {
                /* Skip value — handle nested objects/arrays */
                json_tok_type_t vt = jp_next(&jp);
                if (vt == JSON_TOK_OBJECT_START || vt == JSON_TOK_ARRAY_START) {
                    int depth = 1;
                    while (depth > 0) {
                        vt = jp_next(&jp);
                        if (vt == JSON_TOK_OBJECT_START || vt == JSON_TOK_ARRAY_START) depth++;
                        else if (vt == JSON_TOK_OBJECT_END || vt == JSON_TOK_ARRAY_END) depth--;
                        else if (vt == JSON_TOK_END || vt == JSON_TOK_ERROR) break;
                    }
                }
            }
        }
    }

    if (bad_entries) {
        send_error(ctx->client_fd, "400 Bad Request",
                   "entries must be an array of IP addresses or CIDR ranges (strings)");
        return;
    }
    /* Only the mode given: keep the current entries. */
    if (!has_entries) {
        pq_conn_manager_config_rdlock(ctx->mgr);
        count = ctx->config->acl_count;
        memcpy(entries, ctx->config->acl_entries, sizeof(entries[0]) * (size_t)count);
        pq_conn_manager_config_unlock(ctx->mgr);
    }

    /* Swap the live ACL atomically; an invalid entry leaves it untouched. */
    if (too_many || pq_acl_replace(new_mode, (const char (*)[64])entries, count) != 0) {
        send_error(ctx->client_fd, "400 Bad Request",
                   too_many ? "Too many ACL entries"
                            : "Invalid ACL entry (expected IPv4/IPv6 address or CIDR)");
        return;
    }

    pq_conn_manager_config_wrlock(ctx->mgr);
    ctx->config->acl_mode = new_mode;
    memcpy(ctx->config->acl_entries, entries, sizeof(entries[0]) * (size_t)count);
    ctx->config->acl_count = count;
    pq_conn_manager_config_unlock(ctx->mgr);

    save_and_respond(ctx); /* Runtime reloadable */
}

/* ======================================================================== */
/* Certificate endpoints                                                     */
/* ======================================================================== */

static const char *cert_store(const mgmt_api_ctx_t *ctx) {
    /* set from the config file only; never changed at runtime */
    return ctx->config->cert_store_path[0] ? ctx->config->cert_store_path : "certs";
}

/* Files of store entry <name>: <name>.pem (or .crt) and <name>-key.pem
 * (or <name>.key). The first spelling is used when neither exists. */
static void store_entry(const char *store, const char *name,
                        char *cert, size_t clen, char *key, size_t klen) {
    snprintf(cert, clen, "%s/%s.pem", store, name);
    if (access(cert, F_OK) != 0) {
        snprintf(cert, clen, "%s/%s.crt", store, name);
        if (access(cert, F_OK) != 0) snprintf(cert, clen, "%s/%s.pem", store, name);
    }
    snprintf(key, klen, "%s/%s-key.pem", store, name);
    if (access(key, F_OK) != 0) {
        snprintf(key, klen, "%s/%s.key", store, name);
        if (access(key, F_OK) != 0) snprintf(key, klen, "%s/%s-key.pem", store, name);
    }
}

/* Name of a new store entry: a file-name stem (it names <name>.pem and
 * <name>-key.pem) that is not another entry's key file ("x-key" would
 * overwrite the key of entry "x"). */
static int valid_store_name(const char *name) {
    size_t n = strlen(name);
    return n <= 64 && validate_path_name(name) && name[0] != '.' &&
           !(n >= 4 && strcmp(name + n - 4, "-key") == 0);
}

static int same_file(const char *a, const char *b) {
    struct stat sa, sb;
    return a[0] && b[0] && stat(a, &sa) == 0 && stat(b, &sb) == 0 &&
           sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino;
}

/* Would writing these store files overwrite the certificate or key the
 * server uses (when they live inside the store)? */
static int clobbers_active(mgmt_api_ctx_t *ctx, const char *cert, const char *key) {
    pq_conn_manager_config_rdlock(ctx->mgr);
    const char *ac = ctx->config->cert_file, *ak = ctx->config->key_file;
    int r = same_file(cert, ac) || same_file(cert, ak) || same_file(key, ac) || same_file(key, ak);
    pq_conn_manager_config_unlock(ctx->mgr);
    return r;
}

/* Name of a store entry from /api/certs/{name}/<action>; 0 if invalid. */
static int path_cert_name(const mgmt_api_ctx_t *ctx, char *name, size_t cap) {
    const char *p = ctx->path + strlen("/api/certs/");
    const char *slash = strchr(p, '/');
    size_t len = slash ? (size_t)(slash - p) : 0;
    if (!slash || len == 0 || len > 64 || len >= cap) return 0;
    memcpy(name, p, len);
    name[len] = '\0';
    return validate_path_name(name) && name[0] != '.';
}

static int mldsa_available(void) {
    const char *names[] = { "ML-DSA-65", "mldsa65" };
    for (size_t i = 0; i < 2; i++) {
        EVP_KEYMGMT *km = EVP_KEYMGMT_fetch(NULL, names[i], NULL);
        if (km) { EVP_KEYMGMT_free(km); return 1; }
    }
    ERR_clear_error();
    return 0;
}

void mgmt_api_certs_list(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    const char *store = cert_store(ctx);
    size_t cap = (size_t)(CERT_MAX_STORE + 1) * 4096;
    cert_info_t *certs = calloc(CERT_MAX_STORE, sizeof(*certs));
    char *buf = malloc(cap);
    if (!certs || !buf) {
        free(certs);
        free(buf);
        send_error(ctx->client_fd, "503 Service Unavailable", "Out of memory");
        return;
    }
    int count = cert_list_store(store, certs, CERT_MAX_STORE);

    /* Also include the active server cert */
    char cert_file[PQ_MAX_PATH];
    pq_conn_manager_config_rdlock(ctx->mgr);
    snprintf(cert_file, sizeof(cert_file), "%s", ctx->config->cert_file);
    pq_conn_manager_config_unlock(ctx->mgr);
    cert_info_t active;
    int has_active = (cert_parse_pem_file(cert_file, &active) == 0);

    json_builder_t jb;
    jb_init(&jb, buf, cap);
    jb_object_start(&jb);

    if (has_active) {
        jb_key(&jb, "active");
        jb_object_start(&jb);
        jb_key_str(&jb, "file", cert_file);
        jb_key_str(&jb, "subject", active.subject);
        jb_key_str(&jb, "issuer", active.issuer);
        jb_key_str(&jb, "not_after", active.not_after);
        jb_key_str(&jb, "key_type", active.key_type);
        jb_key_str(&jb, "sig_algo", active.sig_algo);
        jb_key_str(&jb, "fingerprint", active.fingerprint);
        jb_key_int(&jb, "days_remaining", active.days_remaining);
        jb_key_bool(&jb, "self_signed", active.is_self_signed);
        jb_object_end(&jb);
    }

    jb_key_str(&jb, "store_dir", store);
    jb_key(&jb, "key_types");          /* accepted by /api/certs/generate */
    jb_array_start(&jb);
    jb_val_str(&jb, "ecdsa");
    jb_val_str(&jb, "rsa");
    if (mldsa_available()) jb_val_str(&jb, "mldsa65");
    jb_array_end(&jb);

    jb_key(&jb, "store");
    jb_array_start(&jb);
    for (int i = 0; i < count; i++) {
        char name[256], cpath[PATH_MAX], kpath[PATH_MAX];
        snprintf(name, sizeof(name), "%s", certs[i].filename);
        char *dot = strrchr(name, '.');
        if (dot) *dot = '\0';
        store_entry(store, name, cpath, sizeof(cpath), kpath, sizeof(kpath));

        jb_object_start(&jb);
        jb_key_str(&jb, "filename", certs[i].filename);
        jb_key_str(&jb, "name", name);
        jb_key_bool(&jb, "has_key", access(kpath, F_OK) == 0);
        jb_key_str(&jb, "subject", certs[i].subject);
        jb_key_str(&jb, "issuer", certs[i].issuer);
        jb_key_str(&jb, "not_after", certs[i].not_after);
        jb_key_str(&jb, "key_type", certs[i].key_type);
        jb_key_str(&jb, "sig_algo", certs[i].sig_algo);
        jb_key_str(&jb, "fingerprint", certs[i].fingerprint);
        jb_key_int(&jb, "days_remaining", certs[i].days_remaining);
        jb_key_bool(&jb, "self_signed", certs[i].is_self_signed);
        jb_object_end(&jb);
    }
    jb_array_end(&jb);

    jb_object_end(&jb);
    if (jb_finish(&jb) == 0)
        send_error(ctx->client_fd, "500 Internal Server Error", "Certificate list too large");
    else
        send_json(ctx->client_fd, "200 OK", buf);
    free(buf);
    free(certs);
}

void mgmt_api_certs_generate(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    char cn[128] = {0}, org[128] = {0}, country[8] = {0};
    char key_type[16] = "ecdsa", sans[1024] = {0};
    long days = 365;

    json_extract_string(ctx->body, "cn", cn, sizeof(cn));
    json_extract_string(ctx->body, "org", org, sizeof(org));
    json_extract_string(ctx->body, "country", country, sizeof(country));
    json_extract_string(ctx->body, "key_type", key_type, sizeof(key_type));
    json_extract_int(ctx->body, "days", &days);
    json_extract_string(ctx->body, "sans", sans, sizeof(sans));

    if (!cn[0]) {
        send_error(ctx->client_fd, "400 Bad Request", "Common Name (cn) is required");
        return;
    }
    /* The CN names the files in the store. */
    if (!valid_store_name(cn)) {
        send_error(ctx->client_fd, "400 Bad Request",
                   "Invalid common name: 1-64 letters, digits, '-', '_' or '.', not ending in "
                   "\"-key\" (it names the files)");
        return;
    }
    if (!valid_text(org) || !valid_text(sans) || days < 1 || days > 3650) {
        send_error(ctx->client_fd, "400 Bad Request",
                   days < 1 || days > 3650 ? "days must be 1-3650" : "Invalid characters");
        return;
    }

    const char *store = cert_store(ctx);
    char cert_path[PATH_MAX], key_path[PATH_MAX], err[1024];
    snprintf(cert_path, sizeof(cert_path), "%s/%s.pem", store, cn);
    snprintf(key_path, sizeof(key_path), "%s/%s-key.pem", store, cn);
    if (clobbers_active(ctx, cert_path, key_path)) {
        send_error(ctx->client_fd, "409 Conflict",
                   "That name is the certificate the server is using; choose another name");
        return;
    }
    if (cert_store_ensure(store, err, sizeof(err)) != CERT_OK) {
        send_error_fmt(ctx->client_fd, "500 Internal Server Error", "Not generated: %s", err);
        return;
    }

    int rc = cert_generate_self_signed(cn, org, country, key_type, (int)days,
                                       sans[0] ? sans : NULL, cert_path, key_path,
                                       err, sizeof(err));
    if (rc != CERT_OK) {
        send_error_fmt(ctx->client_fd, rc == CERT_ERR_INPUT ? "400 Bad Request"
                                                             : "500 Internal Server Error",
                       "Not generated: %s", err);
        return;
    }

    cert_info_t info;
    if (cert_parse_pem_file(cert_path, &info) != 0) memset(&info, 0, sizeof(info));
    char buf[4096];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);
    jb_key_str(&jb, "status", "ok");
    jb_key_str(&jb, "name", cn);
    jb_key_str(&jb, "cert_file", cert_path);
    jb_key_str(&jb, "key_file", key_path);
    jb_key_str(&jb, "key_type", info.key_type);
    jb_key_str(&jb, "sig_algo", info.sig_algo);
    jb_object_end(&jb);
    jb_finish(&jb);
    send_json(ctx->client_fd, "200 OK", buf);
}

void mgmt_api_certs_upload(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    char name[128] = {0};
    json_extract_string(ctx->body, "name", name, sizeof(name));
    if (!name[0]) {
        send_error(ctx->client_fd, "400 Bad Request", "Certificate name is required");
        return;
    }
    if (!valid_store_name(name)) {
        send_error(ctx->client_fd, "400 Bad Request",
                   "Invalid certificate name: 1-64 letters, digits, '-', '_' or '.', not ending "
                   "in \"-key\"");
        return;
    }

    /* A string in the body is never longer than the body, so these buffers
     * cannot truncate a PEM (post-quantum certificates exceed 8 KB). */
    size_t cap = ctx->body_len + 1;
    char *cert_pem = calloc(1, cap), *key_pem = calloc(1, cap);
    if (!cert_pem || !key_pem) {
        free(cert_pem);
        free(key_pem);
        send_error(ctx->client_fd, "503 Service Unavailable", "Out of memory");
        return;
    }
    json_extract_string(ctx->body, "cert_pem", cert_pem, cap);
    json_extract_string(ctx->body, "key_pem", key_pem, cap);
    size_t cert_len = strlen(cert_pem), key_len = strlen(key_pem);

    const char *store = cert_store(ctx);
    char cert_path[PATH_MAX], key_path[PATH_MAX], err[1024];
    snprintf(cert_path, sizeof(cert_path), "%s/%s.pem", store, name);
    snprintf(key_path, sizeof(key_path), "%s/%s-key.pem", store, name);

    if (!cert_len) {
        send_error(ctx->client_fd, "400 Bad Request", "cert_pem is required");
    } else if (cert_check_pem(cert_pem, cert_len, key_len ? key_pem : NULL, key_len,
                              err, sizeof(err)) != CERT_OK) {
        send_error_fmt(ctx->client_fd, "400 Bad Request", "Not uploaded: %s", err);
    } else if (clobbers_active(ctx, cert_path, key_path)) {
        send_error(ctx->client_fd, "409 Conflict",
                   "That name is the certificate the server is using; choose another name");
    } else {
        int rc = cert_save_upload(store, name, cert_pem, cert_len,
                                  key_len ? key_pem : NULL, key_len, err, sizeof(err));
        if (rc != CERT_OK) {
            send_error_fmt(ctx->client_fd, rc == CERT_ERR_INPUT ? "400 Bad Request"
                                                                 : "500 Internal Server Error",
                           "Not uploaded: %s", err);
        } else {
            char buf[4096];
            json_builder_t jb;
            jb_init(&jb, buf, sizeof(buf));
            jb_object_start(&jb);
            jb_key_str(&jb, "status", "ok");
            jb_key_str(&jb, "name", name);
            jb_key_str(&jb, "cert_file", cert_path);
            jb_key_str(&jb, "key_file", key_len ? key_path : "");
            jb_object_end(&jb);
            jb_finish(&jb);
            send_json(ctx->client_fd, "200 OK", buf);
        }
    }
    OPENSSL_cleanse(key_pem, cap);
    free(cert_pem);
    free(key_pem);
}

/* Install a store certificate as the server certificate: validate the pair,
 * back up the files in use, replace them, reload TLS, and put the backups
 * back if the reload fails. The answer says what really happened. */
void mgmt_api_certs_apply(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    char name[256];
    if (!path_cert_name(ctx, name, sizeof(name))) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid certificate name");
        return;
    }

    const char *store = cert_store(ctx);
    char cert_src[PATH_MAX], key_src[PATH_MAX], err[1024];
    char cert_dst[PQ_MAX_PATH], key_dst[PQ_MAX_PATH];
    store_entry(store, name, cert_src, sizeof(cert_src), key_src, sizeof(key_src));
    pq_conn_manager_config_rdlock(ctx->mgr);
    snprintf(cert_dst, sizeof(cert_dst), "%s", ctx->config->cert_file);
    snprintf(key_dst, sizeof(key_dst), "%s", ctx->config->key_file);
    pq_conn_manager_config_unlock(ctx->mgr);

    if (access(cert_src, F_OK) != 0) {
        send_error_fmt(ctx->client_fd, "404 Not Found",
                       "No certificate %s.pem in the certificate store %s", name, store);
        return;
    }
    if (access(key_src, F_OK) != 0) {
        send_error_fmt(ctx->client_fd, "400 Bad Request",
                       "Not applied: no private key %s-key.pem in the certificate store %s "
                       "(upload the key together with the certificate)", name, store);
        return;
    }
    if (strcmp(cert_dst, key_dst) == 0 || same_file(cert_dst, key_dst)) {
        send_error(ctx->client_fd, "409 Conflict",
                   "Not applied: the server's certificate and key are one file; configure "
                   "separate [tls] cert and key files to use this");
        return;
    }
    int rc = cert_check_files(cert_src, key_src, err, sizeof(err));
    if (rc != CERT_OK) {
        send_error_fmt(ctx->client_fd, rc == CERT_ERR_INPUT ? "400 Bad Request"
                                                             : "500 Internal Server Error",
                       "Not applied: %s", err);
        return;
    }
    /* A SIGHUP (which reloads the certificate files) waits until the new
     * files are in use or the previous ones are back. */
    pthread_mutex_lock(&ctx->mgr->reload_lock);
    if (cert_apply(cert_src, key_src, cert_dst, key_dst, err, sizeof(err)) != CERT_OK) {
        pthread_mutex_unlock(&ctx->mgr->reload_lock);
        send_error_fmt(ctx->client_fd, "500 Internal Server Error",
                       "Not applied: %s (the certificate in use was not changed)", err);
        return;
    }

    char buf[8192];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);
    int reloaded = pq_conn_manager_reload(ctx->mgr) == 0;
    int restored = reloaded || cert_restore_backup(cert_dst, key_dst, err, sizeof(err)) == CERT_OK;
    pthread_mutex_unlock(&ctx->mgr->reload_lock);
    if (!reloaded) {
        char msg[6144];
        if (restored)
            snprintf(msg, sizeof(msg), "Not applied: the TLS configuration rejected the new "
                     "certificate (details in the server log); the previous certificate was "
                     "restored and is still in use");
        else
            snprintf(msg, sizeof(msg), "The TLS configuration rejected the new certificate, "
                     "and restoring the previous files failed (%s). The server still uses the "
                     "previous certificate, but %s and %s now hold the new one; the previous "
                     "files are %s.bak and %s.bak", err, cert_dst, key_dst, cert_dst, key_dst);
        jb_key_str(&jb, "error", msg);
        jb_key_bool(&jb, "reloaded", 0);
        jb_key_bool(&jb, "restored", restored);
        jb_object_end(&jb);
        jb_finish(&jb);
        send_json(ctx->client_fd, restored ? "422 Unprocessable Entity"
                                           : "500 Internal Server Error", buf);
        return;
    }

    char bak[PQ_MAX_PATH + 8];
    jb_key_str(&jb, "status", "ok");
    jb_key_bool(&jb, "reloaded", 1);
    jb_key_str(&jb, "cert_file", cert_dst);
    jb_key_str(&jb, "key_file", key_dst);
    snprintf(bak, sizeof(bak), "%s.bak", cert_dst);
    jb_key_str(&jb, "backup_cert", bak);
    snprintf(bak, sizeof(bak), "%s.bak", key_dst);
    jb_key_str(&jb, "backup_key", bak);
    jb_object_end(&jb);
    jb_finish(&jb);
    send_json(ctx->client_fd, "200 OK", buf);
}

void mgmt_api_certs_details(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    char name[256];
    if (!path_cert_name(ctx, name, sizeof(name))) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid certificate name");
        return;
    }

    char cert_path[PATH_MAX], key_path[PATH_MAX];
    store_entry(cert_store(ctx), name, cert_path, sizeof(cert_path), key_path, sizeof(key_path));

    cert_info_t info;
    if (cert_parse_pem_file(cert_path, &info) != 0) {
        send_error(ctx->client_fd, "404 Not Found", "Certificate not found");
        return;
    }

    char buf[4096];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);
    jb_key_str(&jb, "filename", info.filename);
    jb_key_bool(&jb, "has_key", access(key_path, F_OK) == 0);
    jb_key_str(&jb, "subject", info.subject);
    jb_key_str(&jb, "issuer", info.issuer);
    jb_key_str(&jb, "not_before", info.not_before);
    jb_key_str(&jb, "not_after", info.not_after);
    jb_key_str(&jb, "key_type", info.key_type);
    jb_key_str(&jb, "sig_algo", info.sig_algo);
    jb_key_str(&jb, "fingerprint", info.fingerprint);
    jb_key_int(&jb, "days_remaining", info.days_remaining);
    jb_key_bool(&jb, "self_signed", info.is_self_signed);
    jb_object_end(&jb);
    jb_finish(&jb);

    send_json(ctx->client_fd, "200 OK", buf);
}

/* ======================================================================== */
/* Management endpoints                                                      */
/* ======================================================================== */

void mgmt_api_mgmt_status(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    char buf[2048];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);

    jb_key_str(&jb, "version", PQ_TLS_SERVER_VERSION);
    jb_key_int(&jb, "pid", (long)getpid());
    jb_key_bool(&jb, "restart_pending", atomic_load(&ctx->mgr->restart_pending));
    jb_key_int(&jb, "active_connections", atomic_load(&ctx->mgr->active_connections));
    jb_key_int(&jb, "total_connections", atomic_load(&ctx->mgr->total_connections));
    jb_key_int(&jb, "workers", ctx->mgr->worker_count);

    /* Post-quantum key exchange: native in OpenSSL >= 3.5, otherwise (or for
     * groups OpenSSL lacks) from oqs-provider. */
    int pq = atomic_load(&ctx->mgr->pq_available);
    int oqs = ctx->mgr->oqs_provider != NULL;
    int native = OpenSSL_version_num() >= 0x30500000L;
    jb_key_bool(&jb, "pq_available", pq);
    jb_key_str(&jb, "pq_source", !pq ? "none" : !oqs ? "native"
                                 : native ? "native+oqs-provider" : "oqs-provider");
    jb_key_bool(&jb, "oqs_provider_loaded", oqs);
    jb_key_bool(&jb, "oqs_available", pq);   /* deprecated: same as pq_available */
    jb_key_str(&jb, "openssl_version", OpenSSL_version(OPENSSL_VERSION));

    /* Uptime — use server start time */
    jb_key_int(&jb, "uptime_seconds", (long)(time(NULL) - ctx->mgr->start_time));

    jb_object_end(&jb);
    jb_finish(&jb);

    send_json(ctx->client_fd, "200 OK", buf);
}

void mgmt_api_mgmt_restart(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    int confirm = 0;
    json_extract_bool(ctx->body, "confirm", &confirm);
    if (!confirm) {
        send_error(ctx->client_fd, "400 Bad Request", "Confirmation required");
        return;
    }

    send_json(ctx->client_fd, "200 OK", "{\"status\":\"ok\",\"restarting\":true}");

    /* Signal restart */
    atomic_store(&ctx->mgr->restart_pending, 2); /* 2 = restart now */
    pq_conn_manager_stop(ctx->mgr);
}

/* ======================================================================== */
/* Log endpoints                                                             */
/* ======================================================================== */

static void log_stream_fn(int fd, void *arg) {
    (void)arg;
    log_streamer_stream_sse(fd);   /* closes fd */
}

/* The stream runs on its own thread, which then owns the fd; on every
 * other path the management server closes it. */
void mgmt_api_logs_stream(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;
    if (pq_mgmt_spawn_stream(ctx->client_fd, log_stream_fn, NULL) != 0)
        send_error(ctx->client_fd, "503 Service Unavailable", "Too many open streams");
}

void mgmt_api_logs_recent(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    int count = 100;
    /* Parse ?lines=N from path */
    const char *q = strchr(ctx->path, '?');
    if (q) {
        const char *lines_param = strstr(q, "lines=");
        if (lines_param) {
            char *endptr = NULL;
            long ctmp = strtol(lines_param + 6, &endptr, 10);
            if ((*endptr == '\0' || *endptr == '&') && ctmp > 0) {
                count = (int)ctmp;
            }
        }
    }
    if (count <= 0) count = 100;
    if (count > LOG_RING_SIZE) count = LOG_RING_SIZE;

    /* Room for the worst case (every character escaped as \uXXXX), so the
     * whole ring always fits: log_streamer_recent() returns "[]" when the
     * buffer is too small. */
    size_t cap = (size_t)count * (6 * (LOG_LINE_MAX + 48) + 64) + 16;
    char *buf = malloc(cap);
    if (!buf) {
        send_error(ctx->client_fd, "503 Service Unavailable", "Out of memory");
        return;
    }
    int n = log_streamer_recent(buf, cap, count);
    send_http(ctx->client_fd, "200 OK", "application/json", buf, n > 0 ? (size_t)n : 0);
    free(buf);
}

/* ======================================================================== */
/* Crypto-agility endpoints                                                  */
/* ======================================================================== */

/* Split a TLS group list ("a:b/c:?d") into bare group names. */
static size_t split_groups(const char *list, char names[][64], size_t max) {
    size_t n = 0;
    const char *p = list ? list : "";
    while (*p && n < max) {
        while (*p == ':' || *p == '/' || *p == ' ') p++;
        while (*p == '?' || *p == '*') p++;
        size_t len = strcspn(p, ":/ ");
        if (len > 0 && len < 64) {
            memcpy(names[n], p, len);
            names[n][len] = '\0';
            int dup = 0;
            for (size_t i = 0; i < n; i++)
                if (strcasecmp(names[i], names[n]) == 0) dup = 1;
            if (!dup) n++;
        }
        p += len;
    }
    return n;
}

static void group_json(json_builder_t *jb, const pq_registry_t *reg,
                       const char *name, int offered) {
    const pq_hybrid_kem_t *h = pq_registry_describe_group(reg, name);
    jb_object_start(jb);
    jb_key_str(jb, "name", name);
    jb_key_bool(jb, "offered", offered);
    jb_key_bool(jb, "pq", pq_tls_group_is_pq(name));
    jb_key_bool(jb, "hybrid", h ? (h->classical && h->pq) : 0);
    if (h) {
        jb_key_int(jb, "nist_level", h->pq ? h->nist_level : 0);
        jb_key_str(jb, "description", h->label ? h->label : "");
    }
    jb_object_end(jb);
}

void mgmt_api_algorithms(mgmt_api_ctx_t *ctx) {
    /* /api/algorithms — public: the registry catalogue plus what TLS really
     * offers (the TLS key exchange is done by OpenSSL, not the registry).
     * Without a session it tells no more than /metrics does: the configured
     * group list (which may name groups that are not offered) is left out. */
    int authed = ctx->auth_token && mgmt_auth_validate_session(ctx->auth_token);
    pq_registry_t *reg = ctx->mgr ? ctx->mgr->crypto_registry : NULL;
    if (!reg) {
        send_error(ctx->client_fd, "503 Service Unavailable", "crypto registry not initialized");
        return;
    }

    const size_t cap = 65536;
    char *buf = malloc(cap), *extra = malloc(cap);
    if (!buf || !extra) {
        free(buf); free(extra);
        send_error(ctx->client_fd, "500 Internal Server Error", "out of memory");
        return;
    }

    char offered[PQ_MAX_GROUPS], configured[PQ_MAX_GROUPS];
    pq_conn_manager_tls_groups(ctx->mgr, offered, sizeof(offered));
    pq_conn_manager_config_rdlock(ctx->mgr);
    snprintf(configured, sizeof(configured), "%s", ctx->config->tls_groups);
    int require_pq = ctx->config->require_pq;
    pq_conn_manager_config_unlock(ctx->mgr);
    const pq_crypto_policy_t *pol = pq_registry_get_policy(reg);

    const char *kex = ctx->mgr->oqs_provider ? "oqs-provider (liboqs) via OpenSSL"
                    : OpenSSL_version_num() >= 0x30500000L ? "OpenSSL native ML-KEM"
                    : "OpenSSL default provider (no post-quantum groups)";

    json_builder_t jb;
    jb_init(&jb, extra, cap);
    jb_object_start(&jb);
    jb_key(&jb, "tls");
    jb_object_start(&jb);
    jb_key_str(&jb, "key_exchange", kex);   /* no version string: public endpoint */
    if (authed) jb_key_str(&jb, "configured_groups", configured);
    jb_key_str(&jb, "offered_groups", offered);
    jb_key_bool(&jb, "require_pq", require_pq);
    jb_key_bool(&jb, "pq_available", atomic_load(&ctx->mgr->pq_available));
    jb_key(&jb, "groups");
    jb_array_start(&jb);
    char off_names[64][64], cfg_names[64][64];
    size_t n_off = split_groups(offered, off_names, 64);
    size_t n_cfg = authed ? split_groups(configured, cfg_names, 64) : 0;
    for (size_t i = 0; i < n_off; i++) group_json(&jb, reg, off_names[i], 1);
    for (size_t i = 0; i < n_cfg; i++) {
        int seen = 0;
        for (size_t k = 0; k < n_off; k++)
            if (strcasecmp(cfg_names[i], off_names[k]) == 0) seen = 1;
        if (!seen) group_json(&jb, reg, cfg_names[i], 0);   /* configured, not usable */
    }
    jb_array_end(&jb);
    jb_object_end(&jb);

    jb_key(&jb, "policy");
    jb_object_start(&jb);
    jb_key_bool(&jb, "require_pq", require_pq);
    jb_key_bool(&jb, "allow_classical", !require_pq);
    jb_key_bool(&jb, "log_negotiation", pol->log_negotiation);
    jb_object_end(&jb);

    jb_key(&jb, "negotiation_log");
    jb_object_start(&jb);
    jb_key_str(&jb, "endpoint", "/api/algorithms/negotiations");
    jb_key_bool(&jb, "authentication_required", 1);
    jb_key_int(&jb, "capacity", PQ_REGISTRY_NEGOTIATION_LOG_SIZE);
    jb_key_int(&jb, "recorded", (long)pq_registry_negotiation_total(reg));
    jb_object_end(&jb);

    /* Providers that failed their start-up self test (logged at ERROR) */
    const char *bad[PQ_REGISTRY_MAX_KEM_PROVIDERS + PQ_REGISTRY_MAX_SIG_PROVIDERS];
    size_t nbad = pq_registry_unavailable(reg, bad, sizeof(bad) / sizeof(bad[0]));
    jb_key(&jb, "self_test_failures");
    jb_array_start(&jb);
    for (size_t i = 0; i < nbad; i++) jb_val_str(&jb, bad[i]);
    jb_array_end(&jb);

    jb_key_str(&jb, "scope", "kem_providers, sig_providers and hybrid_kems are the "
               "crypto-agility registry: a library used by the benchmarks. TLS key "
               "exchange is performed by OpenSSL; see tls.");
    jb_object_end(&jb);
    jb_finish(&jb);

    buf[0] = '{';
    int len = jb.error ? -1 : pq_registry_catalogue_json(reg, buf + 1, cap - 2);
    size_t elen = strlen(extra);
    if (len <= 0 || (size_t)len + 2 + elen >= cap) {
        free(buf); free(extra);
        send_error(ctx->client_fd, "500 Internal Server Error", "failed to serialize registry");
        return;
    }
    size_t off = 1 + (size_t)len;
    buf[off++] = ',';
    memcpy(buf + off, extra + 1, elen);   /* skip the '{' of the second object */
    off += elen - 1;
    send_http(ctx->client_fd, "200 OK", "application/json", buf, off);
    free(buf); free(extra);
}

/* /api/algorithms/negotiations[?limit=N] — authenticated: the most recent
 * TLS negotiations recorded by the handshake path, oldest first. */
void mgmt_api_algorithms_negotiations(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;
    pq_registry_t *reg = ctx->mgr ? ctx->mgr->crypto_registry : NULL;
    if (!reg) {
        send_error(ctx->client_fd, "503 Service Unavailable", "crypto registry not initialized");
        return;
    }

    long limit = 100;
    const char *q = strchr(ctx->path, '?');
    const char *lp = q ? strstr(q, "limit=") : NULL;
    if (lp) {
        char *end = NULL;
        limit = strtol(lp + 6, &end, 10);
        if (end == lp + 6 || (*end && *end != '&') || limit < 1 ||
            limit > PQ_REGISTRY_NEGOTIATION_LOG_SIZE) {
            send_error(ctx->client_fd, "400 Bad Request", "limit must be 1..1024");
            return;
        }
    }

    pq_negotiation_log_entry_t *e = calloc((size_t)limit, sizeof(*e));
    size_t cap = 512 + (size_t)limit * 1024;
    char *buf = malloc(cap);
    if (!e || !buf) {
        free(e); free(buf);
        send_error(ctx->client_fd, "500 Internal Server Error", "out of memory");
        return;
    }
    size_t n = pq_registry_get_negotiation_log(reg, e, (size_t)limit);

    json_builder_t jb;
    jb_init(&jb, buf, cap);
    jb_object_start(&jb);
    jb_key_int(&jb, "capacity", PQ_REGISTRY_NEGOTIATION_LOG_SIZE);
    jb_key_int(&jb, "recorded", (long)pq_registry_negotiation_total(reg));
    jb_key_int(&jb, "returned", (long)n);
    jb_key(&jb, "entries");
    jb_array_start(&jb);
    for (size_t i = 0; i < n; i++) {
        char when[40];
        time_t secs = (time_t)(e[i].timestamp_us / 1000000ULL);
        struct tm tm;
        gmtime_r(&secs, &tm);
        size_t w = strftime(when, sizeof(when), "%Y-%m-%dT%H:%M:%S", &tm);
        snprintf(when + w, sizeof(when) - w, ".%03uZ",
                 (unsigned)((e[i].timestamp_us / 1000ULL) % 1000ULL));
        jb_object_start(&jb);
        jb_key_str(&jb, "time", when);
        jb_key_str(&jb, "client", e[i].client);
        jb_key_str(&jb, "group", e[i].group);
        jb_key_bool(&jb, "pq", e[i].is_pq);
        jb_key_bool(&jb, "hybrid", e[i].is_hybrid);
        jb_key_int(&jb, "nist_level", e[i].nist_level);
        jb_key_str(&jb, "cipher", e[i].cipher);
        jb_key_str(&jb, "protocol", e[i].protocol);
        jb_key_str(&jb, "client_groups", e[i].client_groups);
        jb_key_bool(&jb, "accepted", e[i].accepted);
        jb_object_end(&jb);
    }
    jb_array_end(&jb);
    jb_object_end(&jb);
    size_t len = jb_finish(&jb);
    if (jb.error) send_error(ctx->client_fd, "500 Internal Server Error", "response too large");
    else send_http(ctx->client_fd, "200 OK", "application/json", buf, len);
    free(e); free(buf);
}

/* ======================================================================== */
/* Request dispatcher                                                        */
/* ======================================================================== */

static int route(mgmt_api_ctx_t *ctx) {
    const char *m = ctx->method;
    char p[2048];                       /* route on the path without "?query" */
    snprintf(p, sizeof(p), "%.*s", (int)strcspn(ctx->path, "?"), ctx->path);

    /* CORS preflight */
    if (strcmp(m, "OPTIONS") == 0) {
        send_http(ctx->client_fd, "204 No Content",
                  "text/plain", NULL, 0);
        return 1;
    }

    /* Auth endpoints (no auth required) */
    if (strcmp(p, "/api/auth/login") == 0 && strcmp(m, "POST") == 0) {
        mgmt_api_auth_login(ctx); return 1;
    }
    if (strcmp(p, "/api/auth/logout") == 0 && strcmp(m, "POST") == 0) {
        mgmt_api_auth_logout(ctx); return 1;
    }
    if (strcmp(p, "/api/auth/status") == 0 && strcmp(m, "GET") == 0) {
        mgmt_api_auth_status(ctx); return 1;
    }
    if (strcmp(p, "/api/auth/setup") == 0 && strcmp(m, "POST") == 0) {
        mgmt_api_auth_setup(ctx); return 1;
    }

    /* Config endpoints */
    if (strcmp(p, "/api/config") == 0 && strcmp(m, "GET") == 0) {
        mgmt_api_config_get(ctx); return 1;
    }
    if (strcmp(p, "/api/config/listen") == 0 && strcmp(m, "PUT") == 0) {
        mgmt_api_config_put_listen(ctx); return 1;
    }
    if (strcmp(p, "/api/config/tls") == 0 && strcmp(m, "PUT") == 0) {
        mgmt_api_config_put_tls(ctx); return 1;
    }
    if (strcmp(p, "/api/config/tls/reload") == 0 && strcmp(m, "POST") == 0) {
        mgmt_api_config_tls_reload(ctx); return 1;
    }
    if (strcmp(p, "/api/config/upstreams") == 0 && strcmp(m, "PUT") == 0) {
        mgmt_api_config_put_upstreams(ctx); return 1;
    }
    if (strcmp(p, "/api/config/server") == 0 && strcmp(m, "PUT") == 0) {
        mgmt_api_config_put_server(ctx); return 1;
    }
    if (strcmp(p, "/api/config/logging") == 0 && strcmp(m, "PUT") == 0) {
        mgmt_api_config_put_logging(ctx); return 1;
    }
    if (strcmp(p, "/api/config/rate_limit") == 0 && strcmp(m, "PUT") == 0) {
        mgmt_api_config_put_rate_limit(ctx); return 1;
    }
    if (strcmp(p, "/api/config/acl") == 0 && strcmp(m, "PUT") == 0) {
        mgmt_api_config_put_acl(ctx); return 1;
    }

    /* Certificate endpoints */
    if (strcmp(p, "/api/certs") == 0 && strcmp(m, "GET") == 0) {
        mgmt_api_certs_list(ctx); return 1;
    }
    if (strcmp(p, "/api/certs/upload") == 0 && strcmp(m, "POST") == 0) {
        mgmt_api_certs_upload(ctx); return 1;
    }
    if (strcmp(p, "/api/certs/generate") == 0 && strcmp(m, "POST") == 0) {
        mgmt_api_certs_generate(ctx); return 1;
    }
    if (strncmp(p, "/api/certs/", 11) == 0 && strcmp(m, "POST") == 0) {
        /* Cert apply: path must end with exactly "/apply" */
        size_t plen = strlen(p);
        if (plen >= 6 && strcmp(p + plen - 6, "/apply") == 0) {
            mgmt_api_certs_apply(ctx); return 1;
        }
    }
    if (strncmp(p, "/api/certs/", 11) == 0 && strcmp(m, "GET") == 0) {
        /* Cert details: path must end with exactly "/details" */
        size_t plen = strlen(p);
        if (plen >= 8 && strcmp(p + plen - 8, "/details") == 0) {
            mgmt_api_certs_details(ctx); return 1;
        }
    }

    /* Management endpoints */
    if (strcmp(p, "/api/mgmt/status") == 0 && strcmp(m, "GET") == 0) {
        mgmt_api_mgmt_status(ctx); return 1;
    }
    if (strcmp(p, "/api/mgmt/restart") == 0 && strcmp(m, "POST") == 0) {
        mgmt_api_mgmt_restart(ctx); return 1;
    }

    /* Log endpoints */
    if (strcmp(p, "/api/logs/stream") == 0 && strcmp(m, "GET") == 0) {
        mgmt_api_logs_stream(ctx); return 1;
    }
    if (strncmp(p, "/api/logs/recent", 16) == 0 && strcmp(m, "GET") == 0) {
        mgmt_api_logs_recent(ctx); return 1;
    }

    /* Crypto-agility endpoints */
    if (strcmp(p, "/api/algorithms") == 0 && strcmp(m, "GET") == 0) {
        mgmt_api_algorithms(ctx); return 1;
    }
    if ((strcmp(p, "/api/algorithms/negotiations") == 0 ||
         strncmp(p, "/api/algorithms/negotiations?", 29) == 0) && strcmp(m, "GET") == 0) {
        mgmt_api_algorithms_negotiations(ctx); return 1;
    }

    return 0; /* Not handled */
}

int mgmt_api_dispatch(mgmt_api_ctx_t *ctx) {
    /* GETs run concurrently; everything else one at a time (see g_mutate). */
    if (strcmp(ctx->method, "GET") == 0) return route(ctx);
    pthread_mutex_lock(&g_mutate);
    int handled = route(ctx);
    pthread_mutex_unlock(&g_mutate);
    return handled;
}
