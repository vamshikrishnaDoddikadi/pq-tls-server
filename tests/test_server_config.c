/*
 * test_server_config.c - Tests for configuration parsing (CLI and INI)
 *
 * Focuses on the options whose values are validated while parsing:
 * backend specifications (tls://, ;weight=, ;sni=), trusted proxies,
 * OCSP stapling and backend TLS settings.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/core/server_config.h"

#define TEST(name) static void name(void)
#define ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)
#define PASS(name) printf("PASS: %s\n", name)

static pq_server_config_t g_cfg;

/* Parse "prog <args...>" into a fresh default configuration. */
static int parse(int argc, const char *const *args) {
    char *argv[16];
    ASSERT(argc < 15);
    argv[0] = (char *)"pq-tls-server";
    for (int i = 0; i < argc; i++) argv[i + 1] = (char *)args[i];
    argv[argc + 1] = NULL;
    pq_server_config_defaults(&g_cfg);
    return pq_server_config_parse_args(&g_cfg, argc + 1, argv);
}

#define PARSE(...) parse((int)(sizeof((const char *[]){__VA_ARGS__}) / sizeof(const char *)), \
                         (const char *[]){__VA_ARGS__})

TEST(test_backend_specs) {
    ASSERT(PARSE("--backend", "tls://app.internal:8443;weight=3;sni=api.internal") == 0);
    const pq_upstream_t *u = &g_cfg.upstreams[0];
    ASSERT(g_cfg.upstream_count == 1);
    ASSERT(u->use_tls && u->port == 8443 && u->weight == 3);
    ASSERT(strcmp(u->host, "app.internal") == 0);
    ASSERT(strcmp(u->sni, "api.internal") == 0);

    ASSERT(PARSE("--backend", "tls://10.0.0.5") == 0);
    ASSERT(g_cfg.upstreams[0].port == 443 && g_cfg.upstreams[0].sni[0] == '\0');
    ASSERT(PARSE("--backend", "tls://[2001:db8::5]:9443;sni=b.example") == 0);
    ASSERT(strcmp(g_cfg.upstreams[0].host, "2001:db8::5") == 0);
    ASSERT(g_cfg.upstreams[0].port == 9443);
    ASSERT(PARSE("--backend", "127.0.0.1:8080;weight=2") == 0);
    ASSERT(!g_cfg.upstreams[0].use_tls && g_cfg.upstreams[0].weight == 2);

    /* sni only for tls://, must be a DNS name; unknown options rejected */
    ASSERT(PARSE("--backend", "127.0.0.1:80;sni=x.example") == -1);
    ASSERT(PARSE("--backend", "tls://h:1;sni=") == -1);
    ASSERT(PARSE("--backend", "tls://h:1;sni=bad name") == -1);
    ASSERT(PARSE("--backend", "tls://h:1;sni=a\r\nb") == -1);
    ASSERT(PARSE("--backend", "tls://h:1;foo=1") == -1);
    ASSERT(PARSE("--backend", "h:1;weight=0") == -1);
    PASS("test_backend_specs");
}

TEST(test_trusted_proxies) {
    ASSERT(PARSE("--trusted-proxy", "10.0.0.0/8, 2001:db8::/32", "-T", "192.0.2.7") == 0);
    ASSERT(g_cfg.forwarding_proxy_count == 3);
    ASSERT(strcmp(g_cfg.forwarding_proxies[0], "10.0.0.0/8") == 0);
    ASSERT(strcmp(g_cfg.forwarding_proxies[1], "2001:db8::/32") == 0);
    ASSERT(strcmp(g_cfg.forwarding_proxies[2], "192.0.2.7") == 0);

    ASSERT(PARSE("--trusted-proxy", "10.0.0.0/33") == -1);
    ASSERT(PARSE("--trusted-proxy", "proxy.example") == -1);
    ASSERT(PARSE("--trusted-proxy", ",") == -1);

    char many[PQ_MAX_TRUSTED_PROXIES * 16 + 64] = "";
    for (int i = 0; i <= PQ_MAX_TRUSTED_PROXIES; i++) {
        char one[24];
        snprintf(one, sizeof(one), "%s10.0.%d.1", i ? "," : "", i);
        strcat(many, one);
    }
    ASSERT(PARSE("--trusted-proxy", many) == -1);          /* one too many */
    PASS("test_trusted_proxies");
}

TEST(test_tls_options) {
    ASSERT(PARSE("--backend-ca", "/etc/ca.pem", "--backend-cert", "/c.pem",
                  "--backend-key", "/k.pem", "--ocsp-response", "/r.der") == 0);
    ASSERT(g_cfg.backend_tls_verify == 1);
    ASSERT(strcmp(g_cfg.backend_tls_ca, "/etc/ca.pem") == 0);
    ASSERT(strcmp(g_cfg.backend_tls_cert, "/c.pem") == 0);
    ASSERT(strcmp(g_cfg.backend_tls_key, "/k.pem") == 0);
    ASSERT(strcmp(g_cfg.ocsp_response_file, "/r.der") == 0);
    ASSERT(PARSE("--backend-no-verify") == 0);
    ASSERT(g_cfg.backend_tls_verify == 0);
    PASS("test_tls_options");
}

static void write_file(const char *path, const char *text) {
    FILE *fp = fopen(path, "w");
    ASSERT(fp);
    fputs(text, fp);
    fclose(fp);
}

TEST(test_ini_and_validate) {
    char dir[] = "/tmp/pqcfgXXXXXX";
    ASSERT(mkdtemp(dir));
    char conf[64], pem[64], ini[1024];
    snprintf(conf, sizeof(conf), "%s/s.conf", dir);
    snprintf(pem, sizeof(pem), "%s/x.pem", dir);
    write_file(pem, "placeholder\n");

    snprintf(ini, sizeof(ini),
             "[listen]\ntrusted_proxy = 10.0.0.0/8\ntrusted_proxy = ::1\n"
             "[tls]\ncert = %s\nkey = %s\nocsp_response = %s\n"
             "[upstream]\nbackend = tls://app:8443;sni=app.internal\n"
             "tls_ca = %s\ntls_verify = no\n", pem, pem, pem, pem);
    write_file(conf, ini);
    pq_server_config_defaults(&g_cfg);
    ASSERT(pq_server_config_load(&g_cfg, conf) == 0);
    ASSERT(g_cfg.forwarding_proxy_count == 2);
    ASSERT(strcmp(g_cfg.ocsp_response_file, pem) == 0);
    ASSERT(strcmp(g_cfg.backend_tls_ca, pem) == 0);
    ASSERT(g_cfg.backend_tls_verify == 0);
    ASSERT(g_cfg.upstreams[0].use_tls && strcmp(g_cfg.upstreams[0].sni, "app.internal") == 0);
    ASSERT(pq_server_config_validate(&g_cfg) == 0);

    /* A client certificate needs its key, and every file must be readable. */
    snprintf(g_cfg.backend_tls_cert, sizeof(g_cfg.backend_tls_cert), "%s", pem);
    ASSERT(pq_server_config_validate(&g_cfg) == -1);
    snprintf(g_cfg.backend_tls_key, sizeof(g_cfg.backend_tls_key), "%s", pem);
    ASSERT(pq_server_config_validate(&g_cfg) == 0);
    snprintf(g_cfg.backend_tls_ca, sizeof(g_cfg.backend_tls_ca), "%s/missing", dir);
    ASSERT(pq_server_config_validate(&g_cfg) == -1);
    g_cfg.backend_tls_ca[0] = '\0';
    snprintf(g_cfg.ocsp_response_file, sizeof(g_cfg.ocsp_response_file), "%s/missing", dir);
    ASSERT(pq_server_config_validate(&g_cfg) == -1);

    /* Invalid values fail the whole load. */
    const char *bad[] = {
        "[listen]\ntrusted_proxy = 10.0.0.0/40\n",
        "[upstream]\ntls_verify = maybe\n",
        "[upstream]\nbackend = 10.0.0.1:80;sni=a.example\n",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        write_file(conf, bad[i]);
        pq_server_config_defaults(&g_cfg);
        ASSERT(pq_server_config_load(&g_cfg, conf) == -1);
    }

    unlink(conf);
    unlink(pem);
    rmdir(dir);
    PASS("test_ini_and_validate");
}

int run_server_config_tests(void) {
    test_backend_specs();
    test_trusted_proxies();
    test_tls_options();
    test_ini_and_validate();
    return 0;
}
