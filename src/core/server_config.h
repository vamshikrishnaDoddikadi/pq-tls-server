/**
 * @file server_config.h
 * @brief PQ-TLS Server Configuration
 *
 * INI-style configuration for the all-in-one PQ-TLS reverse proxy server.
 *
 * @author Vamshi Krishna Doddikadi
 */

#ifndef PQ_SERVER_CONFIG_H
#define PQ_SERVER_CONFIG_H

#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

#define PQ_MAX_PATH       1024
#define PQ_MAX_UPSTREAMS  16
#define PQ_MAX_GROUPS     512
#define PQ_MAX_ACL        256
#define PQ_MAX_TRUSTED_PROXIES 64
#define PQ_MAX_MGMT_ALLOW      32
#define PQ_MAX_MGMT_ORIGIN     8

/* Default TLS key exchange groups: the hybrid post-quantum groups (IETF
 * draft-ietf-tls-ecdhe-mlkem) in their own preference tuple, then classical
 * fallbacks. With OpenSSL >= 3.5 a client that supports a PQ group but sends
 * only a classical key share gets a HelloRetryRequest and ends on PQ; older
 * versions do not know the '/' tuple separator and get a plain list. */
#define PQ_DEFAULT_TLS_GROUPS "X25519MLKEM768:SecP256r1MLKEM768/X25519:P-256"

/* ======================================================================== */
/* ACL mode (mirrors acl.h but avoids circular include)                     */
/* ======================================================================== */

typedef enum {
    PQ_ACL_MODE_DISABLED  = 0,
    PQ_ACL_MODE_ALLOWLIST = 1,
    PQ_ACL_MODE_BLOCKLIST = 2
} pq_acl_mode_t;

/* ======================================================================== */
/* Proxy mode                                                               */
/* ======================================================================== */

typedef enum {
    PQ_PROXY_MODE_HTTP = 0,   /* HTTP/1.x aware: rewrite forwarding headers   */
    PQ_PROXY_MODE_TCP  = 1    /* opaque byte stream (any protocol)             */
} pq_proxy_mode_t;

/* ======================================================================== */
/* Upstream backend definition                                              */
/* ======================================================================== */

typedef struct {
    char host[256];       /* hostname/IP, or "unix:/path/to/sock" */
    uint16_t port;
    int weight;           /* load-balancing weight (1-100)  */
    int use_tls;          /* connect to backend via TLS?    */
    char sni[256];        /* TLS server name to send and verify (default: host) */
} pq_upstream_t;

/* ======================================================================== */
/* Full server configuration                                                */
/* ======================================================================== */

typedef struct {
    /* --- Listen --- */
    char      bind_address[64];
    uint16_t  listen_port;
    /* [listen] trusted_proxy: proxies (IP or CIDR) whose X-Forwarded-* headers
     * are kept. Not named "trusted_*": CodeQL treats such names as secrets. */
    char      forwarding_proxies[PQ_MAX_TRUSTED_PROXIES][64];
    int       forwarding_proxy_count;

    /* --- TLS --- */
    char      cert_file[PQ_MAX_PATH];
    char      key_file[PQ_MAX_PATH];
    char      ca_file[PQ_MAX_PATH];
    char      ocsp_response_file[PQ_MAX_PATH]; /* DER OCSP response to staple */
    int       require_client_auth;
    char      tls_groups[PQ_MAX_GROUPS];  /* e.g. "X25519MLKEM768:X25519" */
    int       require_pq;                 /* Fail if PQ unavailable (C-2/H-3) */
    int       tls_min_version;            /* 0x0303=TLS1.2, 0x0304=TLS1.3 */
    int       session_cache_size;         /* 0 = disabled, >0 = cache size */
    int       handshake_timeout_ms;       /* TLS handshake / request-head deadline */

    /* --- Upstream backends --- */
    pq_upstream_t upstreams[PQ_MAX_UPSTREAMS];
    int           upstream_count;
    int           backends_from_cli;            /* --backend replaced the file's list */
    int           upstream_timeout_ms;          /* idle timeout while relaying */
    int           upstream_connect_timeout_ms;
    pq_proxy_mode_t proxy_mode;                 /* http (default) or tcp       */
    /* TLS to tls:// backends */
    char      backend_tls_ca[PQ_MAX_PATH];      /* CA bundle (empty = system store) */
    char      backend_tls_cert[PQ_MAX_PATH];    /* client certificate (optional)    */
    char      backend_tls_key[PQ_MAX_PATH];
    int       backend_tls_verify;               /* verify backend certificates (1)  */

    /* --- Worker threads --- */
    int       worker_threads;             /* acceptor threads, 0 = auto   */
    int       max_connections;            /* concurrent client connections */
    int       drain_timeout_ms;           /* graceful shutdown drain window */

    /* --- Logging --- */
    char      log_file[PQ_MAX_PATH];      /* empty = stderr               */
    int       log_level;                  /* 0=DEBUG 1=INFO 2=WARN 3=ERR  */
    int       access_log;                 /* enable per-request access log */
    int       json_logging;               /* structured JSON log output    */

    /* --- Health / metrics / dashboard --- */
    int       health_port;                /* 0 = disabled                  */

    /* --- Rate limiting --- */
    int       rate_limit_per_ip;          /* 0 = disabled, conns/sec/IP   */
    int       rate_limit_burst;           /* token bucket burst capacity   */

    /* --- Access control --- */
    pq_acl_mode_t acl_mode;
    char      acl_entries[PQ_MAX_ACL][64]; /* IP or CIDR entries          */
    int       acl_count;

    /* --- Process --- */
    int       daemonize;
    char      pid_file[PQ_MAX_PATH];

    /* --- Management UI --- */
    char      config_file_path[PQ_MAX_PATH]; /* Path to INI file (for save-back) */
    char      mgmt_admin_user[64];           /* Admin username                   */
    char      mgmt_admin_pass_hash[128];     /* PBKDF2 hash                      */
    char      mgmt_totp_secret[64];          /* TOTP base32 secret (RFC 6238)    */
    char      cert_store_path[PQ_MAX_PATH];  /* Certificate store directory       */
    int       mgmt_enabled;                  /* UI + API on (off: /health, /metrics only) */
    char      mgmt_bind[64];                 /* Management listen address (127.0.0.1) */
    char      mgmt_allow[PQ_MAX_MGMT_ALLOW][64]; /* Clients allowed on the mgmt port */
    int       mgmt_allow_count;              /* 0 = any client                    */
    char      mgmt_origin[PQ_MAX_MGMT_ORIGIN][128]; /* [mgmt] origin: further Origins
                                                       allowed for login and setup */
    int       mgmt_origin_count;
    int       mgmt_bind_by_alias;            /* bind set by localhost_only: 1, over a bind line: 2 */

    /* --- Misc --- */
    int       verbose;
} pq_server_config_t;

/**
 * Initialize configuration with sane defaults.
 */
void pq_server_config_defaults(pq_server_config_t *cfg);

/**
 * Load configuration from an INI file.  Values not present in the file
 * keep their defaults.
 *
 * @return 0 on success, -1 on error.
 */
int pq_server_config_load(pq_server_config_t *cfg, const char *path);

/**
 * First pass over the command line, before the configuration file is read:
 * finds -f/--config in every form getopt accepts ("-fFILE", "--conf FILE",
 * "-vf FILE", ...; the last one wins) and whether help or the version was
 * asked for. Prints nothing (errors are reported by the full pass).
 *
 * @param config_path receives the file named on the command line, or NULL
 * @return 0, 1 for -h/--help, 2 for -V/--version
 */
int pq_server_config_prescan(int argc, char **argv, const char **config_path);

/**
 * Override configuration from CLI arguments (see --help). The first
 * -b/--backend and -T/--trusted-proxy replace the lists from the
 * configuration file; further ones add to them. String values that do not
 * fit are rejected.
 *
 * @return 0 on success, -1 on error, 1 for --help, 2 for --version.
 */
int pq_server_config_parse_args(pq_server_config_t *cfg, int argc, char **argv);

/**
 * Parse one backend specification exactly as [upstream] backend and
 * --backend do (used by the management API to validate its input).
 * @return 0 on success, -1 on a malformed specification.
 */
int pq_server_config_parse_backend(const char *spec, pq_upstream_t *u);

/**
 * Validate configuration (cert/key exist, port > 0, at least one upstream, etc.).
 *
 * @return 0 on success, -1 on validation error (message printed to stderr).
 */
int pq_server_config_validate(const pq_server_config_t *cfg);

/**
 * Make every relative file path (certificates, keys, OCSP, log, pid, config
 * file, certificate store, unix: backends) absolute by prefixing @p base,
 * so they keep working after daemon mode's chdir("/") and on reload. An
 * unset certificate store becomes @p base/certs (the API's default).
 *
 * @return 0 on success, -1 if a path would become too long.
 */
int pq_server_config_absolute_paths(pq_server_config_t *cfg, const char *base);

/**
 * Send this thread's configuration messages (parse and validation errors)
 * to @p fp instead of stderr; NULL restores stderr.
 */
void pq_server_config_set_error_stream(FILE *fp);

/**
 * Print configuration summary to stdout.
 */
void pq_server_config_print(const pq_server_config_t *cfg);

/* pq_server_config_save() is declared in mgmt/config_writer.h */

#endif /* PQ_SERVER_CONFIG_H */
