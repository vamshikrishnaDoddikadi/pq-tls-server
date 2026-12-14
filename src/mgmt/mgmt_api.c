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
#include <openssl/crypto.h>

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

static void send_json_with_cookie(int fd, const char *json, const char *token) {
    char header[1024];
    int hlen = snprintf(header, sizeof(header),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Set-Cookie: mgmt_token=%s; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=%d\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "X-Frame-Options: DENY\r\n"
        "Referrer-Policy: no-referrer\r\n"
        "Connection: close\r\n\r\n",
        strlen(json), token, MGMT_SESSION_TTL_SEC);
    send(fd, header, (size_t)hlen, MSG_NOSIGNAL);
    send(fd, json, strlen(json), MSG_NOSIGNAL);
}

static void send_error(int fd, const char *status, const char *message) {
    char buf[512];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);
    jb_key_str(&jb, "error", message);
    jb_object_end(&jb);
    jb_finish(&jb);
    send_json(fd, status, buf);
}

static int require_auth(mgmt_api_ctx_t *ctx) {
    if (!ctx->auth_token || !mgmt_auth_validate_session(ctx->auth_token)) {
        send_error(ctx->client_fd, "401 Unauthorized", "Authentication required");
        return 0;
    }
    return 1;
}

/* Values that end up in the INI file or in file paths must not contain
 * control characters (config-line injection). */
static int valid_text(const char *s) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c == 0x7f) return 0;
    }
    return 1;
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
    if (!user_valid || !pw_valid) {
        mgmt_auth_audit_log(ctx->client_ip, username, "LOGIN_FAIL");
        send_error(ctx->client_fd, "401 Unauthorized", "Invalid credentials");
        return;
    }

    /* TOTP 2FA — if configured, require a valid TOTP code with replay protection */
    if (mgmt_auth_is_totp_enabled(ctx->config)) {
        char totp_code[8] = {0};
        if (json_extract_string(ctx->body, "totp_code", totp_code, sizeof(totp_code)) != 0
            || !mgmt_auth_totp_verify_nr(totp_code, ctx->config->mgmt_totp_secret)) {
            mgmt_auth_audit_log(ctx->client_ip, username, "TOTP_FAIL");
            send_error(ctx->client_fd, "401 Unauthorized",
                       "Invalid TOTP code — 2FA is required");
            return;
        }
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
    send_json_with_cookie(ctx->client_fd, resp, token);
}

void mgmt_api_auth_logout(mgmt_api_ctx_t *ctx) {
    if (ctx->auth_token) {
        mgmt_auth_destroy_session(ctx->auth_token);
    }
    /* Clear cookie */
    char header[512];
    const char *body = "{\"status\":\"ok\"}";
    int hlen = snprintf(header, sizeof(header),
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: %zu\r\n"
        "Set-Cookie: mgmt_token=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0\r\n"
        "Connection: close\r\n\r\n",
        strlen(body));
    send(ctx->client_fd, header, (size_t)hlen, MSG_NOSIGNAL);
    send(ctx->client_fd, body, strlen(body), MSG_NOSIGNAL);
}

void mgmt_api_auth_status(mgmt_api_ctx_t *ctx) {
    if (ctx->auth_token && mgmt_auth_validate_session(ctx->auth_token)) {
        send_json(ctx->client_fd, "200 OK", "{\"authenticated\":true}");
    } else {
        int needs_setup = mgmt_auth_needs_setup(ctx->config);
        char buf[128];
        snprintf(buf, sizeof(buf),
                 "{\"authenticated\":false,\"needs_setup\":%s}",
                 needs_setup ? "true" : "false");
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

    char hash[128];
    if (mgmt_auth_hash_password(password, hash, sizeof(hash)) != 0) {
        send_error(ctx->client_fd, "500 Internal Server Error", "Password hashing failed");
        return;
    }

    if (!valid_text(username)) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid username");
        return;
    }

    /* Update config */
    pq_conn_manager_config_wrlock(ctx->mgr);
    snprintf(ctx->config->mgmt_admin_user, sizeof(ctx->config->mgmt_admin_user), "%s", username);
    snprintf(ctx->config->mgmt_admin_pass_hash, sizeof(ctx->config->mgmt_admin_pass_hash), "%s", hash);
    ctx->config->mgmt_enabled = 1;
    pq_conn_manager_config_unlock(ctx->mgr);
    mgmt_auth_setup_token_clear();
    mgmt_auth_login_rate_check(ctx->client_ip, 1);
    mgmt_auth_audit_log(ctx->client_ip, username, "SETUP_COMPLETE");

    /* Save config — use default path if none set */
    pq_conn_manager_config_rdlock(ctx->mgr);
    if (ctx->config_path && ctx->config_path[0]) {
        pq_server_config_save(ctx->config, ctx->config_path);
    } else {
        pq_server_config_save(ctx->config, "/etc/pq-tls-server/pq-tls-server.conf");
    }
    pq_conn_manager_config_unlock(ctx->mgr);

    /* Create session */
    char token[MGMT_TOKEN_HEX_LEN + 1];
    if (mgmt_auth_create_session(username, token) != 0) {
        send_error(ctx->client_fd, "500 Internal Server Error", "Session creation failed");
        return;
    }

    char resp[256];
    snprintf(resp, sizeof(resp), "{\"status\":\"ok\",\"token\":\"%s\"}", token);
    send_json_with_cookie(ctx->client_fd, resp, token);
}

/* ======================================================================== */
/* Config GET — full config as JSON                                          */
/* ======================================================================== */

void mgmt_api_config_get(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    const pq_server_config_t *cfg = ctx->config;
    char buf[16384];
    char effective_groups[PQ_MAX_GROUPS];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));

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

    jb_object_end(&jb);
    pq_conn_manager_config_unlock(ctx->mgr);
    if (jb_finish(&jb) == 0) {
        send_error(ctx->client_fd, "500 Internal Server Error", "Config too large");
        return;
    }

    send_json(ctx->client_fd, "200 OK", buf);
}

/* ======================================================================== */
/* Config PUT handlers                                                       */
/* ======================================================================== */

static void save_and_respond(mgmt_api_ctx_t *ctx, int restart_required) {
    if (ctx->config_path && ctx->config_path[0]) {
        pq_conn_manager_config_rdlock(ctx->mgr);
        int rc = pq_server_config_save(ctx->config, ctx->config_path);
        pq_conn_manager_config_unlock(ctx->mgr);
        if (rc != 0) {
            send_error(ctx->client_fd, "500 Internal Server Error",
                       "Applied, but saving the configuration file failed");
            return;
        }
    }

    if (restart_required) {
        atomic_store(&ctx->mgr->restart_pending, 1);
    }

    char buf[128];
    snprintf(buf, sizeof(buf),
             "{\"status\":\"%s\",\"restart_required\":%s}",
             restart_required ? "saved" : "applied",
             restart_required ? "true" : "false");
    send_json(ctx->client_fd, "200 OK", buf);
}

void mgmt_api_config_put_listen(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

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

    pq_conn_manager_config_wrlock(ctx->mgr);
    if (have_addr)
        snprintf(ctx->config->bind_address, sizeof(ctx->config->bind_address), "%s", address);
    if (have_port)
        ctx->config->listen_port = (uint16_t)port;
    pq_conn_manager_config_unlock(ctx->mgr);

    save_and_respond(ctx, 1); /* Always requires restart */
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
        (has_cert && (!cert[0] || !valid_text(cert))) ||
        (has_key && (!key[0] || !valid_text(key))) ||
        (has_ca && !valid_text(ca)) ||
        (has_cache && (cache < 0 || cache > 10000000)) ||
        (has_hs && (hs_timeout < 100 || hs_timeout > 600000))) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid TLS configuration value");
        return;
    }

    /* Apply, then rebuild the TLS context from it: the new settings go live
     * immediately, and a configuration that cannot be loaded (bad cert path,
     * no usable group, --require-pq without PQ support, ...) is rolled back
     * instead of being saved and breaking the next restart. */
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
        send_error(ctx->client_fd, "400 Bad Request",
                   invalid ? "client_auth requires a CA file"
                           : "TLS configuration rejected (see server log); previous settings kept");
        return;
    }

    save_and_respond(ctx, 0); /* applied live via hot reload */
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
    if (!require_auth(ctx)) return;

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
                    if (!u->host[0] || !valid_text(u->host) || (is_unix && u->use_tls) ||
                        !valid_sni(u->sni) || (u->sni[0] && !u->use_tls) ||
                        weight < 1 || weight > 100 ||
                        (!is_unix && (port < 1 || port > 65535))) {
                        bad = 1;
                        break;
                    }
                    u->port = is_unix ? 0 : (uint16_t)port;
                    u->weight = (int)weight;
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

    if (bad || (have_list && count == 0)) {
        send_error(ctx->client_fd, "400 Bad Request",
                   "Invalid backends: each needs a host, a port 1-65535 (unless unix:) "
                   "and weight 1-100; sni must be a DNS name and needs use_tls");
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
    pq_conn_manager_config_unlock(ctx->mgr);

    save_and_respond(ctx, 0); /* new connections use the new backends */
}

void mgmt_api_config_put_server(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    long workers, max_conns;
    int has_workers = json_extract_int(ctx->body, "workers", &workers) == 0;
    int has_max = json_extract_int(ctx->body, "max_connections", &max_conns) == 0;
    if ((has_workers && (workers < 0 || workers > 1024)) ||
        (has_max && (max_conns < 1 || max_conns > 1000000))) {
        send_error(ctx->client_fd, "400 Bad Request",
                   "workers must be 0-1024 and max_connections 1-1000000");
        return;
    }

    pq_conn_manager_config_wrlock(ctx->mgr);
    if (has_workers) ctx->config->worker_threads = (int)workers;
    if (has_max) ctx->config->max_connections = (int)max_conns;
    pq_conn_manager_config_unlock(ctx->mgr);

    save_and_respond(ctx, 1);
}

void mgmt_api_config_put_logging(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    char level[16], file[1024];
    int access_log, json_log;
    int restart_needed = 0;

    if (json_extract_string(ctx->body, "file", file, sizeof(file)) == 0 && !valid_text(file)) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid log file path");
        return;
    }

    pq_conn_manager_config_wrlock(ctx->mgr);
    if (json_extract_string(ctx->body, "level", level, sizeof(level)) == 0) {
        int new_level = -1;
        if (strcmp(level, "debug") == 0) new_level = 0;
        else if (strcmp(level, "info") == 0) new_level = 1;
        else if (strcmp(level, "warn") == 0) new_level = 2;
        else if (strcmp(level, "error") == 0) new_level = 3;

        if (new_level >= 0) {
            ctx->config->log_level = new_level;
            /* Log level can be applied at runtime */
        }
    }

    if (json_extract_string(ctx->body, "file", file, sizeof(file)) == 0) {
        if (strcmp(file, ctx->config->log_file) != 0) {
            snprintf(ctx->config->log_file, sizeof(ctx->config->log_file), "%s", file);
            restart_needed = 1;
        }
    }

    if (json_extract_bool(ctx->body, "access_log", &access_log) == 0)
        ctx->config->access_log = access_log;
    if (json_extract_bool(ctx->body, "json", &json_log) == 0) {
        if (json_log != ctx->config->json_logging) {
            ctx->config->json_logging = json_log;
            restart_needed = 1;
        }
    }
    pq_conn_manager_config_unlock(ctx->mgr);

    save_and_respond(ctx, restart_needed);
}

void mgmt_api_config_put_rate_limit(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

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

    save_and_respond(ctx, 0); /* Runtime reloadable */
}

void mgmt_api_config_put_acl(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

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

    /* Parse entries into a scratch table; nothing changes unless the whole
     * list is valid. */
    static char entries[PQ_MAX_ACL][64];   /* mgmt requests are handled serially */
    int count = 0, too_many = 0;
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
                t = jp_next(&jp);
                if (t != JSON_TOK_ARRAY_START) break;

                while (1) {
                    t = jp_next(&jp);
                    if (t == JSON_TOK_ARRAY_END || t == JSON_TOK_END || t == JSON_TOK_ERROR) break;
                    if (t != JSON_TOK_STRING) continue;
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

    save_and_respond(ctx, 0); /* Runtime reloadable */
}

/* ======================================================================== */
/* Certificate endpoints                                                     */
/* ======================================================================== */

void mgmt_api_certs_list(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    const char *store = ctx->config->cert_store_path;
    if (!store[0]) store = "certs";

    cert_info_t certs[CERT_MAX_STORE];
    int count = cert_list_store(store, certs, CERT_MAX_STORE);

    /* Also include the active server cert */
    cert_info_t active;
    int has_active = (cert_parse_pem_file(ctx->config->cert_file, &active) == 0);

    char buf[16384];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);

    if (has_active) {
        jb_key(&jb, "active");
        jb_object_start(&jb);
        jb_key_str(&jb, "file", ctx->config->cert_file);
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

    jb_key(&jb, "store");
    jb_array_start(&jb);
    for (int i = 0; i < count; i++) {
        jb_object_start(&jb);
        jb_key_str(&jb, "filename", certs[i].filename);
        jb_key_str(&jb, "subject", certs[i].subject);
        jb_key_str(&jb, "issuer", certs[i].issuer);
        jb_key_str(&jb, "not_after", certs[i].not_after);
        jb_key_str(&jb, "key_type", certs[i].key_type);
        jb_key_str(&jb, "fingerprint", certs[i].fingerprint);
        jb_key_int(&jb, "days_remaining", certs[i].days_remaining);
        jb_key_bool(&jb, "self_signed", certs[i].is_self_signed);
        jb_object_end(&jb);
    }
    jb_array_end(&jb);

    jb_object_end(&jb);
    jb_finish(&jb);

    send_json(ctx->client_fd, "200 OK", buf);
}

void mgmt_api_certs_generate(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    char cn[128] = {0}, org[128] = {0}, country[8] = {0};
    char key_type[16] = "rsa", sans[512] = {0};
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
    if (!validate_path_name(cn)) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid common name for filename");
        return;
    }

    const char *store = ctx->config->cert_store_path;
    if (!store[0]) store = "certs";

    char cert_path[2048], key_path[2048];
    snprintf(cert_path, sizeof(cert_path), "%s/%s.pem", store, cn);
    snprintf(key_path, sizeof(key_path), "%s/%s-key.pem", store, cn);

    if (cert_generate_self_signed(cn, org[0] ? org : NULL,
                                   country[0] ? country : NULL,
                                   key_type, (int)days,
                                   sans[0] ? sans : NULL,
                                   cert_path, key_path) != 0) {
        send_error(ctx->client_fd, "500 Internal Server Error", "Certificate generation failed");
        return;
    }

    char buf[512];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);
    jb_key_str(&jb, "status", "ok");
    jb_key_str(&jb, "cert_file", cert_path);
    jb_key_str(&jb, "key_file", key_path);
    jb_object_end(&jb);
    jb_finish(&jb);
    send_json(ctx->client_fd, "200 OK", buf);
}

void mgmt_api_certs_upload(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    /* For simplicity, accept JSON with base64/PEM content */
    char name[128] = {0};
    json_extract_string(ctx->body, "name", name, sizeof(name));
    if (!name[0]) {
        send_error(ctx->client_fd, "400 Bad Request", "Certificate name is required");
        return;
    }
    if (!validate_path_name(name)) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid certificate name");
        return;
    }

    /* Find cert_pem and key_pem in body */
    char cert_pem[8192] = {0}, key_pem[8192] = {0};
    json_extract_string(ctx->body, "cert_pem", cert_pem, sizeof(cert_pem));
    json_extract_string(ctx->body, "key_pem", key_pem, sizeof(key_pem));

    if (!cert_pem[0]) {
        send_error(ctx->client_fd, "400 Bad Request", "cert_pem is required");
        return;
    }

    const char *store = ctx->config->cert_store_path;
    if (!store[0]) store = "certs";

    if (cert_save_upload(store, name, cert_pem, strlen(cert_pem),
                         key_pem[0] ? key_pem : NULL,
                         key_pem[0] ? strlen(key_pem) : 0) != 0) {
        send_error(ctx->client_fd, "500 Internal Server Error", "Upload failed");
        return;
    }

    send_json(ctx->client_fd, "200 OK", "{\"status\":\"ok\"}");
}

void mgmt_api_certs_apply(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    /* Extract cert name from path: /api/certs/{name}/apply */
    const char *p = ctx->path + strlen("/api/certs/");
    char name[256];
    const char *slash = strchr(p, '/');
    if (slash) {
        size_t len = (size_t)(slash - p);
        if (len >= sizeof(name)) len = sizeof(name) - 1;
        memcpy(name, p, len);
        name[len] = '\0';
    } else {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid path");
        return;
    }
    if (!validate_path_name(name)) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid certificate name");
        return;
    }

    const char *store = ctx->config->cert_store_path;
    if (!store[0]) store = "certs";

    char cert_src[2048], key_src[2048];
    snprintf(cert_src, sizeof(cert_src), "%s/%s.pem", store, name);
    snprintf(key_src, sizeof(key_src), "%s/%s-key.pem", store, name);

    if (cert_apply(cert_src, key_src,
                   ctx->config->cert_file, ctx->config->key_file) != 0) {
        send_error(ctx->client_fd, "500 Internal Server Error", "Certificate apply failed");
        return;
    }

    /* Trigger TLS reload */
    pq_conn_manager_reload(ctx->mgr);

    send_json(ctx->client_fd, "200 OK", "{\"status\":\"ok\",\"reloaded\":true}");
}

void mgmt_api_certs_details(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) return;

    /* Extract cert name from path: /api/certs/{name}/details */
    const char *p = ctx->path + strlen("/api/certs/");
    char name[256];
    const char *slash = strchr(p, '/');
    if (slash) {
        size_t len = (size_t)(slash - p);
        if (len >= sizeof(name)) len = sizeof(name) - 1;
        memcpy(name, p, len);
        name[len] = '\0';
    } else {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid path");
        return;
    }
    if (!validate_path_name(name)) {
        send_error(ctx->client_fd, "400 Bad Request", "Invalid certificate name");
        return;
    }

    const char *store = ctx->config->cert_store_path;
    if (!store[0]) store = "certs";

    char cert_path[2048];
    snprintf(cert_path, sizeof(cert_path), "%s/%s.pem", store, name);

    cert_info_t info;
    if (cert_parse_pem_file(cert_path, &info) != 0) {
        send_error(ctx->client_fd, "404 Not Found", "Certificate not found");
        return;
    }

    char buf[2048];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);
    jb_key_str(&jb, "filename", info.filename);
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

    jb_key_str(&jb, "version", "2.0.0");
    jb_key_int(&jb, "pid", (long)getpid());
    jb_key_bool(&jb, "restart_pending", atomic_load(&ctx->mgr->restart_pending));
    jb_key_int(&jb, "active_connections", atomic_load(&ctx->mgr->active_connections));
    jb_key_int(&jb, "total_connections", atomic_load(&ctx->mgr->total_connections));
    jb_key_int(&jb, "workers", ctx->mgr->worker_count);

    /* OQS provider status */
    jb_key_bool(&jb, "oqs_available", ctx->mgr->oqs_provider != NULL);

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

/* The dispatcher leaves this fd open: we own it on every path. The stream
 * runs on its own thread so an open log viewer does not block the (single-
 * threaded) management server. */
void mgmt_api_logs_stream(mgmt_api_ctx_t *ctx) {
    if (!require_auth(ctx)) {
        close(ctx->client_fd);
        return;
    }
    if (pq_mgmt_spawn_stream(ctx->client_fd, log_stream_fn, NULL) != 0) {
        send_error(ctx->client_fd, "503 Service Unavailable", "Too many open streams");
        close(ctx->client_fd);
    }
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
            if (*endptr == '\0' && ctmp > 0) {
                count = (int)ctmp;
            }
        }
    }
    if (count <= 0) count = 100;
    if (count > LOG_RING_SIZE) count = LOG_RING_SIZE;

    char buf[65536];
    int n = log_streamer_recent(buf, sizeof(buf), count);
    (void)n;
    send_http(ctx->client_fd, "200 OK", "application/json", buf, strlen(buf));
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
     * offers (the TLS key exchange is done by OpenSSL, not the registry). */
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
    jb_key_str(&jb, "configured_groups", configured);
    jb_key_str(&jb, "offered_groups", offered);
    jb_key_bool(&jb, "require_pq", require_pq);
    jb_key_bool(&jb, "pq_available", atomic_load(&ctx->mgr->pq_available));
    jb_key(&jb, "groups");
    jb_array_start(&jb);
    char off_names[64][64], cfg_names[64][64];
    size_t n_off = split_groups(offered, off_names, 64);
    size_t n_cfg = split_groups(configured, cfg_names, 64);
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
    jb_key_int(&jb, "min_nist_level", pol->min_nist_level);
    jb_key_bool(&jb, "log_negotiation", pol->log_negotiation);
    jb_object_end(&jb);

    jb_key(&jb, "negotiation_log");
    jb_object_start(&jb);
    jb_key_str(&jb, "endpoint", "/api/algorithms/negotiations");
    jb_key_bool(&jb, "authentication_required", 1);
    jb_key_int(&jb, "capacity", PQ_REGISTRY_NEGOTIATION_LOG_SIZE);
    jb_key_int(&jb, "recorded", (long)pq_registry_negotiation_total(reg));
    jb_object_end(&jb);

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

int mgmt_api_dispatch(mgmt_api_ctx_t *ctx) {
    const char *m = ctx->method;
    const char *p = ctx->path;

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
