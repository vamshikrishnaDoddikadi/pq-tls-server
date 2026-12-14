/**
 * @file server_config.c
 * @brief PQ-TLS Server Configuration Parser
 *
 * Invalid values are reported with file/line context and make loading fail,
 * rather than being silently replaced by defaults: a proxy that starts with
 * a configuration different from the one the operator wrote is worse than
 * one that refuses to start.
 *
 * @author Vamshi Krishna Doddikadi
 */

#include "server_config.h"
#include "../security/cidr.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <unistd.h>
#include <getopt.h>
#include <errno.h>
#include <arpa/inet.h>

/* ======================================================================== */
/* Helpers                                                                  */
/* ======================================================================== */

/* Where messages go (per thread: a reload collects them for the log). */
static _Thread_local FILE *g_err_stream;

static FILE *err_out(void) { return g_err_stream ? g_err_stream : stderr; }

void pq_server_config_set_error_stream(FILE *fp) { g_err_stream = fp; }

static void trim(char *s) {
    if (!s) return;
    char *start = s;
    while (*start && isspace((unsigned char)*start)) start++;
    if (*start == '\0') { s[0] = '\0'; return; }
    char *end = start + strlen(start) - 1;
    while (end > start && isspace((unsigned char)*end)) end--;
    *(end + 1) = '\0';
    if (start != s) memmove(s, start, strlen(start) + 1);
}

static void safe_copy(char *dst, const char *src, size_t size) {
    if (!dst || !src || size == 0) return;
    size_t len = strlen(src);
    if (len >= size) len = size - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* Strict integer parse: whole string must be a base-10 number in [min,max]. */
static int parse_long(const char *s, long min, long max, long *out) {
    if (!s || !*s) return -1;
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s) return -1;
    while (*end && isspace((unsigned char)*end)) end++;
    if (*end != '\0' || v < min || v > max) return -1;
    *out = v;
    return 0;
}

static int parse_bool(const char *s, int *out) {
    if (!strcasecmp(s, "true") || !strcmp(s, "1") || !strcasecmp(s, "yes") || !strcasecmp(s, "on")) {
        *out = 1;
        return 0;
    }
    if (!strcasecmp(s, "false") || !strcmp(s, "0") || !strcasecmp(s, "no") || !strcasecmp(s, "off")) {
        *out = 0;
        return 0;
    }
    return -1;
}

/* DNS name for TLS SNI / certificate verification: letters, digits, '-'
 * and '.', 1-253 characters. */
static int valid_server_name(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n > 253) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!isalnum(c) && c != '-' && c != '.') return 0;
    }
    return 1;
}

/* An Origin as browsers send it: http(s)://host[:port], no path. */
static int valid_origin(const char *s) {
    const char *h = strncmp(s, "https://", 8) == 0 ? s + 8
                  : strncmp(s, "http://", 7) == 0 ? s + 7 : NULL;
    if (!h || !*h) return 0;
    for (; *h; h++)
        if (!isalnum((unsigned char)*h) && !strchr("-.:[]", *h)) return 0;
    return 1;
}

/**
 * Parse "host:port" into an upstream.  weight defaults to 1.
 * Supports "unix:/path/to/sock", "[v6addr]:port", "tls://" and "http://"
 * prefixes and ";weight=N" / ";sni=NAME" (tls:// only) suffixes.
 * @return 0 on success, -1 on a malformed specification.
 */
static int parse_upstream(const char *str, pq_upstream_t *u) {
    memset(u, 0, sizeof(*u));
    u->weight = 1;

    const char *p = str;
    int is_unix = strncmp(p, "unix:", 5) == 0;
    if (strncmp(p, "tls://", 6) == 0) {
        u->use_tls = 1;
        p += 6;
    } else if (strncmp(p, "http://", 7) == 0) {
        p += 7;
    }

    char buf[512];
    if (strlen(p) >= sizeof(buf)) return -1;
    safe_copy(buf, p, sizeof(buf));

    /* ";weight=N" for every form, ";sni=NAME" for tls:// only */
    char *semi = strchr(buf, ';');
    if (semi) {
        *semi = '\0';
        char *save = NULL;
        for (char *opt = strtok_r(semi + 1, ";", &save); opt; opt = strtok_r(NULL, ";", &save)) {
            if (strncmp(opt, "weight=", 7) == 0) {
                long w;
                if (parse_long(opt + 7, 1, 100, &w) != 0) return -1;
                u->weight = (int)w;
            } else if (strncmp(opt, "sni=", 4) == 0 && u->use_tls) {
                if (!valid_server_name(opt + 4)) return -1;
                safe_copy(u->sni, opt + 4, sizeof(u->sni));
            } else {
                return -1;
            }
        }
    }

    if (is_unix) {                               /* "unix:/path/to/sock" */
        if (buf[5] == '\0' || strlen(buf) >= sizeof(u->host)) return -1;
        safe_copy(u->host, buf, sizeof(u->host));
        return 0;
    }

    const char *host = buf;
    const char *port_str = NULL;
    if (buf[0] == '[') {                        /* [IPv6]:port */
        char *rb = strchr(buf, ']');
        if (!rb) return -1;
        *rb = '\0';
        host = buf + 1;
        if (rb[1] == ':') port_str = rb + 2;
        else if (rb[1] != '\0') return -1;
    } else {
        char *colon = strrchr(buf, ':');
        if (colon) {
            *colon = '\0';
            port_str = colon + 1;
        }
    }
    if (!host[0] || strlen(host) >= sizeof(u->host)) return -1;
    safe_copy(u->host, host, sizeof(u->host));

    if (port_str) {
        long v;
        if (parse_long(port_str, 1, 65535, &v) != 0) return -1;
        u->port = (uint16_t)v;
    } else {
        u->port = u->use_tls ? 443 : 80;
    }
    return 0;
}

int pq_server_config_parse_backend(const char *spec, pq_upstream_t *u) {
    return parse_upstream(spec, u);
}

/* Append one trusted-proxy range ("10.0.0.0/8", "2001:db8::1"). */
static int add_trusted_proxy(pq_server_config_t *cfg, const char *val) {
    pq_cidr_t c;
    if (cfg->forwarding_proxy_count >= PQ_MAX_TRUSTED_PROXIES ||
        strlen(val) >= sizeof(cfg->forwarding_proxies[0]) || pq_cidr_parse(val, &c) != 0)
        return -1;
    safe_copy(cfg->forwarding_proxies[cfg->forwarding_proxy_count++], val,
              sizeof(cfg->forwarding_proxies[0]));
    return 0;
}

/* Comma-separated list form used on the command line. */
static int add_trusted_proxy_list(pq_server_config_t *cfg, const char *list) {
    char buf[1024];
    if (strlen(list) >= sizeof(buf)) return -1;
    safe_copy(buf, list, sizeof(buf));
    char *save = NULL;
    int added = 0;
    for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        trim(tok);
        if (add_trusted_proxy(cfg, tok) != 0) return -1;
        added++;
    }
    return added ? 0 : -1;
}

/* ======================================================================== */
/* Defaults                                                                 */
/* ======================================================================== */

void pq_server_config_defaults(pq_server_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    safe_copy(cfg->bind_address, "0.0.0.0", sizeof(cfg->bind_address));
    cfg->listen_port = 8443;
    /* Groups the loaded providers do not support are skipped at startup. */
    safe_copy(cfg->tls_groups, PQ_DEFAULT_TLS_GROUPS, sizeof(cfg->tls_groups));
    cfg->require_pq = 0;
    cfg->tls_min_version = 0x0304; /* TLS 1.3 */
    cfg->session_cache_size = 20000;
    cfg->handshake_timeout_ms = 10000;
    cfg->upstream_timeout_ms = 30000;
    cfg->upstream_connect_timeout_ms = 5000;
    cfg->proxy_mode = PQ_PROXY_MODE_HTTP;
    cfg->backend_tls_verify = 1;
    cfg->worker_threads = 0; /* auto */
    cfg->max_connections = 1024;
    cfg->drain_timeout_ms = 10000;
    cfg->log_level = 1; /* INFO */
    cfg->access_log = 1;
    cfg->health_port = 0; /* disabled */
    cfg->mgmt_enabled = 1;
    safe_copy(cfg->mgmt_bind, "127.0.0.1", sizeof(cfg->mgmt_bind));
    cfg->rate_limit_per_ip = 0; /* disabled */
    cfg->rate_limit_burst = 0;
    cfg->acl_mode = PQ_ACL_MODE_DISABLED;
    cfg->json_logging = 0;
}

/* ======================================================================== */
/* INI Parser                                                               */
/* ======================================================================== */

typedef enum { KEY_OK = 0, KEY_UNKNOWN = 1, KEY_INVALID = -1 } key_result_t;

#define INT_KEY(name, field, min, max) \
    if (strcmp(key, name) == 0) { \
        long _v; \
        if (parse_long(val, (min), (max), &_v) != 0) return KEY_INVALID; \
        cfg->field = (int)_v; \
        return KEY_OK; \
    }
#define BOOL_KEY(name, field) \
    if (strcmp(key, name) == 0) { \
        int _b; \
        if (parse_bool(val, &_b) != 0) return KEY_INVALID; \
        cfg->field = _b; \
        return KEY_OK; \
    }
#define STR_KEY(name, field) \
    if (strcmp(key, name) == 0) { \
        if (strlen(val) >= sizeof(cfg->field)) return KEY_INVALID; \
        safe_copy(cfg->field, val, sizeof(cfg->field)); \
        return KEY_OK; \
    }

static key_result_t apply_key(pq_server_config_t *cfg, const char *section,
                              const char *key, const char *val) {
    if (strcmp(section, "listen") == 0) {
        STR_KEY("address", bind_address);
        if (strcmp(key, "trusted_proxy") == 0)
            return add_trusted_proxy(cfg, val) == 0 ? KEY_OK : KEY_INVALID;
        if (strcmp(key, "port") == 0) {
            long v;
            if (parse_long(val, 1, 65535, &v) != 0) return KEY_INVALID;
            cfg->listen_port = (uint16_t)v;
            return KEY_OK;
        }
    } else if (strcmp(section, "tls") == 0) {
        STR_KEY("cert", cert_file);
        STR_KEY("key", key_file);
        STR_KEY("ca", ca_file);
        STR_KEY("ocsp_response", ocsp_response_file);
        BOOL_KEY("client_auth", require_client_auth);
        STR_KEY("groups", tls_groups);
        BOOL_KEY("require_pq", require_pq);
        INT_KEY("session_cache_size", session_cache_size, 0, 10000000);
        INT_KEY("handshake_timeout", handshake_timeout_ms, 100, 600000);
        if (strcmp(key, "min_version") == 0) {
            if (strcmp(val, "1.2") == 0)      cfg->tls_min_version = 0x0303;
            else if (strcmp(val, "1.3") == 0) cfg->tls_min_version = 0x0304;
            else return KEY_INVALID;
            return KEY_OK;
        }
    } else if (strcmp(section, "upstream") == 0) {
        if (strcmp(key, "backend") == 0) {
            if (cfg->upstream_count >= PQ_MAX_UPSTREAMS) return KEY_INVALID;
            if (parse_upstream(val, &cfg->upstreams[cfg->upstream_count]) != 0)
                return KEY_INVALID;
            cfg->upstream_count++;
            return KEY_OK;
        }
        STR_KEY("tls_ca", backend_tls_ca);
        STR_KEY("tls_cert", backend_tls_cert);
        STR_KEY("tls_key", backend_tls_key);
        BOOL_KEY("tls_verify", backend_tls_verify);
        INT_KEY("timeout", upstream_timeout_ms, 100, 86400000);
        INT_KEY("connect_timeout", upstream_connect_timeout_ms, 10, 600000);
        if (strcmp(key, "mode") == 0) {
            if (strcmp(val, "http") == 0)     cfg->proxy_mode = PQ_PROXY_MODE_HTTP;
            else if (strcmp(val, "tcp") == 0) cfg->proxy_mode = PQ_PROXY_MODE_TCP;
            else return KEY_INVALID;
            return KEY_OK;
        }
    } else if (strcmp(section, "server") == 0) {
        INT_KEY("workers", worker_threads, 0, 1024);
        INT_KEY("max_connections", max_connections, 1, 1000000);
        INT_KEY("drain_timeout", drain_timeout_ms, 0, 3600000);
        BOOL_KEY("daemonize", daemonize);
        STR_KEY("pid_file", pid_file);
    } else if (strcmp(section, "logging") == 0) {
        STR_KEY("file", log_file);
        BOOL_KEY("access_log", access_log);
        BOOL_KEY("json", json_logging);
        if (strcmp(key, "level") == 0) {
            if (strcmp(val, "debug") == 0)      cfg->log_level = 0;
            else if (strcmp(val, "info") == 0)  cfg->log_level = 1;
            else if (strcmp(val, "warn") == 0)  cfg->log_level = 2;
            else if (strcmp(val, "error") == 0) cfg->log_level = 3;
            else return KEY_INVALID;
            return KEY_OK;
        }
    } else if (strcmp(section, "health") == 0) {
        INT_KEY("port", health_port, 0, 65535);
    } else if (strcmp(section, "rate_limit") == 0) {
        INT_KEY("per_ip", rate_limit_per_ip, 0, 1000000);
        INT_KEY("burst", rate_limit_burst, 0, 1000000);
    } else if (strcmp(section, "acl") == 0) {
        if (strcmp(key, "mode") == 0) {
            if (strcmp(val, "allowlist") == 0)      cfg->acl_mode = PQ_ACL_MODE_ALLOWLIST;
            else if (strcmp(val, "blocklist") == 0) cfg->acl_mode = PQ_ACL_MODE_BLOCKLIST;
            else if (strcmp(val, "disabled") == 0)  cfg->acl_mode = PQ_ACL_MODE_DISABLED;
            else return KEY_INVALID;
            return KEY_OK;
        }
        if (strcmp(key, "entry") == 0) {
            pq_cidr_t c;
            if (cfg->acl_count >= PQ_MAX_ACL || strlen(val) >= 64 || pq_cidr_parse(val, &c) != 0)
                return KEY_INVALID;
            safe_copy(cfg->acl_entries[cfg->acl_count], val, 64);
            cfg->acl_count++;
            return KEY_OK;
        }
    } else if (strcmp(section, "mgmt") == 0) {
        STR_KEY("admin_user", mgmt_admin_user);
        STR_KEY("admin_pass_hash", mgmt_admin_pass_hash);
        STR_KEY("totp_secret", mgmt_totp_secret);
        STR_KEY("cert_store", cert_store_path);
        BOOL_KEY("enabled", mgmt_enabled);
        if (strcmp(key, "bind") == 0) {
            unsigned char a[sizeof(struct in6_addr)];
            if (strlen(val) >= sizeof(cfg->mgmt_bind) ||
                (inet_pton(AF_INET, val, a) != 1 && inet_pton(AF_INET6, val, a) != 1))
                return KEY_INVALID;
            safe_copy(cfg->mgmt_bind, val, sizeof(cfg->mgmt_bind));
            cfg->mgmt_bind_by_alias = -1;            /* explicit */
            return KEY_OK;
        }
        if (strcmp(key, "origin") == 0) {            /* scheme://host[:port] */
            size_t n = strlen(val);
            const char *h = strncmp(val, "http://", 7) == 0 ? val + 7
                          : strncmp(val, "https://", 8) == 0 ? val + 8 : NULL;
            if (n && val[n - 1] == '/') n--;
            if (cfg->mgmt_origin_count >= PQ_MAX_MGMT_ORIGIN || !h || n >= sizeof(cfg->mgmt_origin[0]) ||
                h >= val + n || memchr(h, '/', (size_t)(val + n - h)) || strpbrk(val, " \t?#@"))
                return KEY_INVALID;
            memcpy(cfg->mgmt_origin[cfg->mgmt_origin_count], val, n);
            cfg->mgmt_origin[cfg->mgmt_origin_count][n] = '\0';
            if (!valid_origin(cfg->mgmt_origin[cfg->mgmt_origin_count])) return KEY_INVALID;
            cfg->mgmt_origin_count++;
            return KEY_OK;
        }
        if (strcmp(key, "allow") == 0) {
            pq_cidr_t c;
            if (cfg->mgmt_allow_count >= PQ_MAX_MGMT_ALLOW ||
                strlen(val) >= sizeof(cfg->mgmt_allow[0]) || pq_cidr_parse(val, &c) != 0)
                return KEY_INVALID;
            safe_copy(cfg->mgmt_allow[cfg->mgmt_allow_count++], val, sizeof(cfg->mgmt_allow[0]));
            return KEY_OK;
        }
        if (strcmp(key, "localhost_only") == 0) {   /* deprecated alias of bind */
            int b;
            if (parse_bool(val, &b) != 0) return KEY_INVALID;
            safe_copy(cfg->mgmt_bind, b ? "127.0.0.1" : "0.0.0.0", sizeof(cfg->mgmt_bind));
            cfg->mgmt_bind_by_alias = cfg->mgmt_bind_by_alias < 0 ? 2 : 1;  /* warned at startup */
            return KEY_OK;
        }
    }
    return KEY_UNKNOWN;
}

#undef INT_KEY
#undef BOOL_KEY
#undef STR_KEY

static int known_section(const char *section) {
    static const char *const names[] = {
        "listen", "tls", "upstream", "server", "logging", "health", "rate_limit", "acl", "mgmt",
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
        if (strcmp(section, names[i]) == 0) return 1;
    return 0;
}

/* "key = value   # note": a '#' preceded by whitespace starts a comment. */
static void strip_inline_comment(char *line) {
    for (char *p = line + 1; *p; p++) {
        if (*p == '#' && isspace((unsigned char)p[-1])) {
            *p = '\0';
            trim(line);
            return;
        }
    }
}

int pq_server_config_load(pq_server_config_t *cfg, const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(err_out(), "config: cannot open '%s': %s\n", path, strerror(errno));
        return -1;
    }

    char line[1024], section[64] = "";
    int lineno = 0, errors = 0;
    while (fgets(line, sizeof(line), fp)) {
        lineno++;
        if (!strchr(line, '\n') && !feof(fp)) {
            fprintf(err_out(), "config: %s:%d: line too long\n", path, lineno);
            errors++;
            int c;
            while ((c = fgetc(fp)) != EOF && c != '\n') {}
            continue;
        }
        trim(line);
        if (line[0] == '\0' || line[0] == '#' || line[0] == ';') continue;

        strip_inline_comment(line);
        if (line[0] == '[') {
            char *end = strchr(line, ']');
            if (!end || end[1] != '\0') {
                fprintf(err_out(), "config: %s:%d: malformed section header\n", path, lineno);
                errors++;
                continue;
            }
            *end = '\0';
            safe_copy(section, line + 1, sizeof(section));
            trim(section);
            if (!known_section(section)) {
                /* e.g. "[TLS]": its keys (require_pq ...) would be ignored */
                fprintf(err_out(), "config: %s:%d: unknown section [%s] (section names are "
                        "lower-case)\n", path, lineno, section);
                errors++;
            }
            continue;
        }

        char *eq = strchr(line, '=');
        if (!eq) {
            fprintf(err_out(), "config: %s:%d: expected 'key = value'\n", path, lineno);
            errors++;
            continue;
        }
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim(key);
        trim(val);

        if (!section[0]) {
            /* e.g. "require_pq = true" above [tls]: it would be ignored */
            fprintf(err_out(), "config: %s:%d: key '%s' outside any [section]\n",
                    path, lineno, key);
            errors++;
            continue;
        }
        if (!known_section(section)) continue;    /* already reported */
        key_result_t r = apply_key(cfg, section, key, val);
        if (r == KEY_INVALID) {
            fprintf(err_out(), "config: %s:%d: invalid value '%s' for [%s] %s\n",
                    path, lineno, val, section, key);
            errors++;
        } else if (r == KEY_UNKNOWN) {
            /* A mistyped key ("require-pq") must not silently leave a
             * security setting at its default. */
            fprintf(err_out(), "config: %s:%d: unknown key '%s' in [%s]\n",
                    path, lineno, key, section);
            errors++;
        }
    }

    fclose(fp);
    return errors ? -1 : 0;
}

/* ======================================================================== */
/* CLI Parser                                                               */
/* ======================================================================== */

static int cli_int(const char *opt, const char *arg, long min, long max, long *out) {
    if (parse_long(arg, min, max, out) != 0) {
        fprintf(err_out(), "invalid value '%s' for %s (expected %ld-%ld)\n", arg, opt, min, max);
        return -1;
    }
    return 0;
}

/* A string option: rejected (like the same value in the file) when it does
 * not fit, instead of being silently cut short. */
static int cli_str(const char *opt, const char *arg, char *dst, size_t size) {
    if (strlen(arg) >= size) {
        fprintf(err_out(), "value for %s is too long (max %zu characters)\n", opt, size - 1);
        return -1;
    }
    memcpy(dst, arg, strlen(arg) + 1);
    return 0;
}

/* Long-only options */
enum {
    OPT_BACKEND_CA = 1000,
    OPT_BACKEND_CERT,
    OPT_BACKEND_KEY,
    OPT_BACKEND_NO_VERIFY,
    OPT_MGMT_BIND,
};

static const struct option g_long_opts[] = {
    {"port",           required_argument, NULL, 'p'},
    {"cert",           required_argument, NULL, 'c'},
    {"key",            required_argument, NULL, 'k'},
    {"ca",             required_argument, NULL, 'a'},
    {"backend",        required_argument, NULL, 'b'},
    {"workers",        required_argument, NULL, 'w'},
    {"log",            required_argument, NULL, 'l'},
    {"verbose",        no_argument,       NULL, 'v'},
    {"daemon",         no_argument,       NULL, 'd'},
    {"pid-file",       required_argument, NULL, 'P'},
    {"config",         required_argument, NULL, 'f'},
    {"health-port",    required_argument, NULL, 'H'},
    {"groups",         required_argument, NULL, 'g'},
    {"require-pq",     no_argument,       NULL, 'Q'},
    {"rate-limit",     required_argument, NULL, 'R'},
    {"json-log",       no_argument,       NULL, 'j'},
    {"session-cache",  required_argument, NULL, 'S'},
    {"mode",           required_argument, NULL, 'm'},
    {"trusted-proxy",  required_argument, NULL, 'T'},
    {"ocsp-response",  required_argument, NULL, 'O'},
    {"backend-ca",     required_argument, NULL, OPT_BACKEND_CA},
    {"backend-cert",   required_argument, NULL, OPT_BACKEND_CERT},
    {"backend-key",    required_argument, NULL, OPT_BACKEND_KEY},
    {"backend-no-verify", no_argument,    NULL, OPT_BACKEND_NO_VERIFY},
    {"mgmt-bind",      required_argument, NULL, OPT_MGMT_BIND},
    {"help",           no_argument,       NULL, 'h'},
    {"version",        no_argument,       NULL, 'V'},
    {NULL, 0, NULL, 0}
};
static const char g_short_opts[] = "p:c:k:a:b:w:l:vdP:f:H:g:R:jS:m:hVQT:O:";

int pq_server_config_prescan(int argc, char **argv, const char **config_path) {
    int saved_opterr = opterr, opt, result = 0;
    opterr = 0;                                   /* the full pass reports errors */
    optind = 0;                                   /* restart getopt from scratch  */
    *config_path = NULL;
    while ((opt = getopt_long(argc, argv, g_short_opts, g_long_opts, NULL)) != -1) {
        if (opt == 'f') *config_path = optarg;
        else if (opt == 'h') result = 1;
        else if (opt == 'V' && result == 0) result = 2;
    }
    opterr = saved_opterr;
    return result;
}

int pq_server_config_parse_args(pq_server_config_t *cfg, int argc, char **argv) {
    /* The first -b / -T replaces the file's list, later ones add to it. */
    int cli_backends = 0, cli_proxies = 0;

    optind = 0;
    int opt;
    long v;
    while ((opt = getopt_long(argc, argv, g_short_opts, g_long_opts, NULL)) != -1) {
        switch (opt) {
        case 'p':
            if (cli_int("--port", optarg, 1, 65535, &v) != 0) return -1;
            cfg->listen_port = (uint16_t)v;
            break;
        case 'c': if (cli_str("--cert", optarg, cfg->cert_file, sizeof(cfg->cert_file))) return -1; break;
        case 'k': if (cli_str("--key", optarg, cfg->key_file, sizeof(cfg->key_file))) return -1; break;
        case 'a': if (cli_str("--ca", optarg, cfg->ca_file, sizeof(cfg->ca_file))) return -1; break;
        case 'O':
            if (cli_str("--ocsp-response", optarg, cfg->ocsp_response_file,
                        sizeof(cfg->ocsp_response_file))) return -1;
            break;
        case 'b':
            if (!cli_backends++) {
                cfg->upstream_count = 0;
                cfg->backends_from_cli = 1;
            }
            if (cfg->upstream_count >= PQ_MAX_UPSTREAMS) {
                fprintf(err_out(), "too many backends (max %d)\n", PQ_MAX_UPSTREAMS);
                return -1;
            }
            if (parse_upstream(optarg, &cfg->upstreams[cfg->upstream_count]) != 0) {
                fprintf(err_out(), "invalid backend '%s' (expected host:port, [v6]:port, "
                        "unix:/path, tls://host:port, with optional ;weight=N "
                        "and ;sni=NAME for tls://)\n", optarg);
                return -1;
            }
            cfg->upstream_count++;
            break;
        case 'w':
            if (cli_int("--workers", optarg, 0, 1024, &v) != 0) return -1;
            cfg->worker_threads = (int)v;
            break;
        case 'l': if (cli_str("--log", optarg, cfg->log_file, sizeof(cfg->log_file))) return -1; break;
        case 'v': cfg->verbose = 1; cfg->log_level = 0; break;
        case 'd': cfg->daemonize = 1; break;
        case 'P': if (cli_str("--pid-file", optarg, cfg->pid_file, sizeof(cfg->pid_file))) return -1; break;
        case 'f':
            /* config file — found by pq_server_config_prescan() and loaded first */
            break;
        case 'H':
            if (cli_int("--health-port", optarg, 0, 65535, &v) != 0) return -1;
            cfg->health_port = (int)v;
            break;
        case 'g': if (cli_str("--groups", optarg, cfg->tls_groups, sizeof(cfg->tls_groups))) return -1; break;
        case 'Q': cfg->require_pq = 1; break;
        case 'R':
            if (cli_int("--rate-limit", optarg, 0, 1000000, &v) != 0) return -1;
            cfg->rate_limit_per_ip = (int)v;
            if (cfg->rate_limit_burst == 0)
                cfg->rate_limit_burst = cfg->rate_limit_per_ip * 2;
            break;
        case 'j': cfg->json_logging = 1; break;
        case 'S':
            if (cli_int("--session-cache", optarg, 0, 10000000, &v) != 0) return -1;
            cfg->session_cache_size = (int)v;
            break;
        case 'm':
            if (strcmp(optarg, "http") == 0)     cfg->proxy_mode = PQ_PROXY_MODE_HTTP;
            else if (strcmp(optarg, "tcp") == 0) cfg->proxy_mode = PQ_PROXY_MODE_TCP;
            else {
                fprintf(err_out(), "invalid value '%s' for --mode (expected http or tcp)\n", optarg);
                return -1;
            }
            break;
        case 'T':
            if (!cli_proxies++) cfg->forwarding_proxy_count = 0;
            if (add_trusted_proxy_list(cfg, optarg) != 0) {
                fprintf(err_out(), "invalid value '%s' for --trusted-proxy (expected a "
                        "comma-separated list of IP addresses or CIDR ranges, max %d)\n",
                        optarg, PQ_MAX_TRUSTED_PROXIES);
                return -1;
            }
            break;
        case OPT_BACKEND_CA:
            if (cli_str("--backend-ca", optarg, cfg->backend_tls_ca, sizeof(cfg->backend_tls_ca)))
                return -1;
            break;
        case OPT_BACKEND_CERT:
            if (cli_str("--backend-cert", optarg, cfg->backend_tls_cert,
                        sizeof(cfg->backend_tls_cert))) return -1;
            break;
        case OPT_BACKEND_KEY:
            if (cli_str("--backend-key", optarg, cfg->backend_tls_key,
                        sizeof(cfg->backend_tls_key))) return -1;
            break;
        case OPT_BACKEND_NO_VERIFY:
            cfg->backend_tls_verify = 0;
            break;
        case OPT_MGMT_BIND: {
            unsigned char a[sizeof(struct in6_addr)];
            if (strlen(optarg) >= sizeof(cfg->mgmt_bind) ||
                (inet_pton(AF_INET, optarg, a) != 1 && inet_pton(AF_INET6, optarg, a) != 1)) {
                fprintf(err_out(), "invalid value '%s' for --mgmt-bind (expected an IPv4 or "
                        "IPv6 address)\n", optarg);
                return -1;
            }
            safe_copy(cfg->mgmt_bind, optarg, sizeof(cfg->mgmt_bind));
            cfg->mgmt_bind_by_alias = -1;
            break;
        }
        case 'h':
            return 1; /* signal caller to print help */
        case 'V':
            return 2; /* signal caller to print the version */
        default:
            return -1;
        }
    }
    if (optind < argc) {
        fprintf(err_out(), "unexpected argument '%s'\n", argv[optind]);
        return -1;
    }
    return 0;
}

/* ======================================================================== */
/* Relative paths                                                           */
/* ======================================================================== */

/* Prefix a relative path with base/; @p skip leading characters are kept
 * as they are (the "unix:" of a backend). */
static int absolute_path(char *path, size_t size, size_t skip, const char *base, const char *what) {
    if (strlen(path) <= skip || path[skip] == '/') return 0;
    char buf[PQ_MAX_PATH + 512];
    int n = snprintf(buf, sizeof(buf), "%.*s%s/%s", (int)skip, path, base, path + skip);
    if (n < 0 || (size_t)n >= size) {
        fprintf(err_out(), "config: %s path too long once made absolute: %s/%s\n",
                what, base, path + skip);
        return -1;
    }
    memcpy(path, buf, (size_t)n + 1);
    return 0;
}

int pq_server_config_absolute_paths(pq_server_config_t *cfg, const char *base) {
    /* The API's default store is relative to the start directory as well. */
    if (!cfg->cert_store_path[0]) safe_copy(cfg->cert_store_path, "certs", sizeof(cfg->cert_store_path));
    struct { char *p; size_t size; const char *what; } paths[] = {
        { cfg->cert_file, sizeof(cfg->cert_file), "certificate" },
        { cfg->key_file, sizeof(cfg->key_file), "key" },
        { cfg->ca_file, sizeof(cfg->ca_file), "CA" },
        { cfg->ocsp_response_file, sizeof(cfg->ocsp_response_file), "OCSP response" },
        { cfg->backend_tls_ca, sizeof(cfg->backend_tls_ca), "backend CA" },
        { cfg->backend_tls_cert, sizeof(cfg->backend_tls_cert), "backend certificate" },
        { cfg->backend_tls_key, sizeof(cfg->backend_tls_key), "backend key" },
        { cfg->log_file, sizeof(cfg->log_file), "log file" },
        { cfg->pid_file, sizeof(cfg->pid_file), "pid file" },
        { cfg->config_file_path, sizeof(cfg->config_file_path), "config file" },
        { cfg->cert_store_path, sizeof(cfg->cert_store_path), "certificate store" },
    };
    for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++)
        if (absolute_path(paths[i].p, paths[i].size, 0, base, paths[i].what) != 0) return -1;
    for (int i = 0; i < cfg->upstream_count && i < PQ_MAX_UPSTREAMS; i++) {
        pq_upstream_t *u = &cfg->upstreams[i];
        if (strncmp(u->host, "unix:", 5) == 0 &&
            absolute_path(u->host, sizeof(u->host), 5, base, "backend socket") != 0)
            return -1;
    }
    return 0;
}

/* ======================================================================== */
/* Validate                                                                 */
/* ======================================================================== */

int pq_server_config_validate(const pq_server_config_t *cfg) {
    unsigned char addr[sizeof(struct in6_addr)];
    if (inet_pton(AF_INET, cfg->bind_address, addr) != 1 &&
        inet_pton(AF_INET6, cfg->bind_address, addr) != 1) {
        fprintf(err_out(), "config: listen address '%s' is not a valid IPv4/IPv6 address\n",
                cfg->bind_address);
        return -1;
    }
    if (cfg->listen_port == 0) {
        fprintf(err_out(), "config: listen port must be > 0\n");
        return -1;
    }
    if (cfg->cert_file[0] == '\0') {
        fprintf(err_out(), "config: TLS certificate file is required (--cert or [tls] cert=)\n");
        return -1;
    }
    if (cfg->key_file[0] == '\0') {
        fprintf(err_out(), "config: TLS private key file is required (--key or [tls] key=)\n");
        return -1;
    }
    if (access(cfg->cert_file, R_OK) != 0) {
        fprintf(err_out(), "config: certificate file not readable: %s\n", cfg->cert_file);
        return -1;
    }
    if (access(cfg->key_file, R_OK) != 0) {
        fprintf(err_out(), "config: key file not readable: %s\n", cfg->key_file);
        return -1;
    }
    if (cfg->ocsp_response_file[0] && access(cfg->ocsp_response_file, R_OK) != 0) {
        fprintf(err_out(), "config: OCSP response file not readable: %s\n", cfg->ocsp_response_file);
        return -1;
    }
    if (cfg->upstream_count == 0) {
        fprintf(err_out(), "config: at least one upstream backend is required (--backend or [upstream] backend=)\n");
        return -1;
    }
    for (int i = 0; i < cfg->upstream_count; i++) {
        const pq_upstream_t *u = &cfg->upstreams[i];
        if (strncmp(u->host, "unix:", 5) != 0 && u->port == 0) {
            fprintf(err_out(), "config: backend '%s' has no valid port\n", u->host);
            return -1;
        }
    }
    if (!cfg->backend_tls_cert[0] != !cfg->backend_tls_key[0]) {
        fprintf(err_out(), "config: [upstream] tls_cert and tls_key must be set together\n");
        return -1;
    }
    const char *backend_files[] = { cfg->backend_tls_ca, cfg->backend_tls_cert,
                                    cfg->backend_tls_key };
    for (size_t i = 0; i < sizeof(backend_files) / sizeof(backend_files[0]); i++) {
        if (backend_files[i][0] && access(backend_files[i], R_OK) != 0) {
            fprintf(err_out(), "config: backend TLS file not readable: %s\n", backend_files[i]);
            return -1;
        }
    }
    if (cfg->require_client_auth && cfg->ca_file[0] == '\0') {
        fprintf(err_out(), "config: CA file required when client auth is enabled\n");
        return -1;
    }
    if (cfg->max_connections < 1) {
        fprintf(err_out(), "config: max_connections must be >= 1\n");
        return -1;
    }
    return 0;
}

/* ======================================================================== */
/* Print                                                                    */
/* ======================================================================== */

void pq_server_config_print(const pq_server_config_t *cfg) {
    printf("PQ-TLS Server Configuration:\n");
    printf("  Listen:       %s:%u\n", cfg->bind_address, cfg->listen_port);
    if (cfg->forwarding_proxy_count > 0) {
        printf("  Trusted proxies:");
        for (int i = 0; i < cfg->forwarding_proxy_count; i++)
            printf(" %s", cfg->forwarding_proxies[i]);
        printf("\n");
    }
    printf("  TLS cert:     %s\n", cfg->cert_file);
    printf("  TLS key:      %s\n", cfg->key_file);
    if (cfg->ca_file[0])
        printf("  CA file:      %s\n", cfg->ca_file);
    if (cfg->ocsp_response_file[0])
        printf("  OCSP staple:  %s\n", cfg->ocsp_response_file);
    printf("  Client auth:  %s\n", cfg->require_client_auth ? "required" : "off");
    printf("  TLS groups:   %s\n", cfg->tls_groups[0] ? cfg->tls_groups : PQ_DEFAULT_TLS_GROUPS " (default)");
    printf("  Require PQ:   %s\n", cfg->require_pq ? "yes" : "no");
    printf("  Min TLS ver:  %s\n", cfg->tls_min_version == 0x0304 ? "1.3" : "1.2");
    printf("  Session cache: %d\n", cfg->session_cache_size);
    printf("  Proxy mode:   %s\n", cfg->proxy_mode == PQ_PROXY_MODE_TCP ? "tcp" : "http");
    printf("  Upstreams:    %d\n", cfg->upstream_count);
    for (int i = 0; i < cfg->upstream_count; i++) {
        printf("    [%d] %s%s:%u (weight %d)%s%s\n", i,
               cfg->upstreams[i].use_tls ? "tls://" : "",
               cfg->upstreams[i].host, cfg->upstreams[i].port,
               cfg->upstreams[i].weight,
               cfg->upstreams[i].sni[0] ? " sni=" : "", cfg->upstreams[i].sni);
    }
    if (cfg->backend_tls_ca[0] || cfg->backend_tls_cert[0] || !cfg->backend_tls_verify)
        printf("  Backend TLS:  verify %s, CA %s%s%s\n",
               cfg->backend_tls_verify ? "on" : "OFF",
               cfg->backend_tls_ca[0] ? cfg->backend_tls_ca : "(system store)",
               cfg->backend_tls_cert[0] ? ", client cert " : "", cfg->backend_tls_cert);
    printf("  Timeouts:     handshake %dms, idle %dms, connect %dms, drain %dms\n",
           cfg->handshake_timeout_ms, cfg->upstream_timeout_ms,
           cfg->upstream_connect_timeout_ms, cfg->drain_timeout_ms);
    printf("  Acceptors:    %d%s\n", cfg->worker_threads,
           cfg->worker_threads == 0 ? " (auto)" : "");
    printf("  Max conns:    %d\n", cfg->max_connections);
    printf("  Log level:    %d\n", cfg->log_level);
    printf("  JSON logging: %s\n", cfg->json_logging ? "yes" : "no");
    if (cfg->rate_limit_per_ip > 0)
        printf("  Rate limit:   %d/s per IPv4 address or IPv6 /64 (burst %d)\n",
               cfg->rate_limit_per_ip, cfg->rate_limit_burst);
    if (cfg->acl_mode != PQ_ACL_MODE_DISABLED)
        printf("  ACL:          %s (%d entries)\n",
               cfg->acl_mode == PQ_ACL_MODE_ALLOWLIST ? "allowlist" : "blocklist",
               cfg->acl_count);
    if (cfg->health_port)
        printf("  Dashboard:    %s:%d%s\n", cfg->mgmt_bind, cfg->health_port,
               cfg->mgmt_enabled ? "" : " (health and metrics only)");
    if (cfg->daemonize)
        printf("  Daemonize:    yes\n");
    printf("\n");
}
