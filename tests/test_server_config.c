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

    /* Invalid values, and unknown sections or keys (a mistyped security
     * setting must not silently keep its default), fail the whole load. */
    const char *bad[] = {
        "[listen]\ntrusted_proxy = 10.0.0.0/40\n",
        "[upstream]\ntls_verify = maybe\n",
        "[upstream]\nbackend = 10.0.0.1:80;sni=a.example\n",
        "[upstream]\nbackend = unix:/run/a.sock;sni=a.example\n",
        "[TLS]\nrequire_pq = true\n",
        "[tls]\nrequire-pq = true\n",
        "[tlss]\n",
        "[tls] x\n",
        "[acl]\nentry = 10.0.0.0/33\n",
        "[acl]\nentry = bogus\n",
        "require_pq = true\n[tls]\n",                 /* key before any section */
        "[mgmt]\norigin = admin.example.com\n",       /* no scheme */
        "[mgmt]\norigin = https://a.example/path\n",  /* not an Origin */
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        write_file(conf, bad[i]);
        pq_server_config_defaults(&g_cfg);
        ASSERT(pq_server_config_load(&g_cfg, conf) == -1);
    }

    /* Inline comments, a weighted unix: backend, a valid ACL entry. */
    write_file(conf, "[tls]\ngroups = X25519MLKEM768:X25519   # hybrid first\n"
                     "[upstream]\nbackend = unix:/run/app.sock;weight=2  # local app\n"
                     "[acl]\nentry = 10.0.0.1 # office\n");
    pq_server_config_defaults(&g_cfg);
    ASSERT(pq_server_config_load(&g_cfg, conf) == 0);
    ASSERT(strcmp(g_cfg.tls_groups, "X25519MLKEM768:X25519") == 0);
    ASSERT(strcmp(g_cfg.upstreams[0].host, "unix:/run/app.sock") == 0);
    ASSERT(g_cfg.upstreams[0].weight == 2);
    ASSERT(g_cfg.acl_count == 1 && strcmp(g_cfg.acl_entries[0], "10.0.0.1") == 0);

    /* Errors name file:line. */
    char *msg = NULL;
    size_t msg_len = 0;
    FILE *es = open_memstream(&msg, &msg_len);
    ASSERT(es);
    write_file(conf, "[acl]\nmode = allowlist\nentry = 10.0.0.1/33\n");
    pq_server_config_set_error_stream(es);
    ASSERT(pq_server_config_load(&g_cfg, conf) == -1);
    pq_server_config_set_error_stream(NULL);
    fclose(es);
    ASSERT(strstr(msg, "s.conf:3: invalid value '10.0.0.1/33' for [acl] entry"));
    free(msg);

    msg = NULL;
    es = open_memstream(&msg, &msg_len);
    ASSERT(es);
    write_file(conf, "# comment\nrequire_pq = true\n[tls]\n");
    pq_server_config_set_error_stream(es);
    ASSERT(pq_server_config_load(&g_cfg, conf) == -1);
    pq_server_config_set_error_stream(NULL);
    fclose(es);
    ASSERT(strstr(msg, "s.conf:2: key 'require_pq' outside any [section]"));
    free(msg);

    /* [mgmt] origin: repeatable, at most PQ_MAX_MGMT_ORIGIN */
    write_file(conf, "[mgmt]\norigin = https://admin.example.com\n"
                     "origin = http://[::1]:9090\n");
    pq_server_config_defaults(&g_cfg);
    ASSERT(pq_server_config_load(&g_cfg, conf) == 0);
    ASSERT(g_cfg.mgmt_origin_count == 2);
    ASSERT(!strcmp(g_cfg.mgmt_origin[0], "https://admin.example.com"));
    ASSERT(!strcmp(g_cfg.mgmt_origin[1], "http://[::1]:9090"));
    char many[1024] = "[mgmt]\n";
    for (int i = 0; i <= PQ_MAX_MGMT_ORIGIN; i++)
        snprintf(many + strlen(many), sizeof(many) - strlen(many), "origin = http://h%d:1\n", i);
    write_file(conf, many);
    pq_server_config_defaults(&g_cfg);
    ASSERT(pq_server_config_load(&g_cfg, conf) == -1);

    unlink(conf);
    unlink(pem);
    rmdir(dir);
    PASS("test_ini_and_validate");
}

/* prescan "prog <args...>": the config file it finds (or NULL) */
static const char *prescan(int *rc, int argc, const char *const *args) {
    static char *argv[16];
    ASSERT(argc < 15);
    argv[0] = (char *)"pq-tls-server";
    for (int i = 0; i < argc; i++) argv[i + 1] = (char *)args[i];
    argv[argc + 1] = NULL;
    const char *path = NULL;
    *rc = pq_server_config_prescan(argc + 1, argv, &path);
    return path;
}
#define PRESCAN(rc, ...) prescan(rc, (int)(sizeof((const char *[]){__VA_ARGS__}) / sizeof(const char *)), \
                                 (const char *[]){__VA_ARGS__})

TEST(test_cli_config_file_and_lists) {
    int rc;
    const char *p;
    /* every spelling getopt accepts finds the file */
    p = PRESCAN(&rc, "-fa.conf");                  ASSERT(rc == 0 && p && !strcmp(p, "a.conf"));
    p = PRESCAN(&rc, "--conf", "b.conf");          ASSERT(p && !strcmp(p, "b.conf"));
    p = PRESCAN(&rc, "--confi=c.conf");            ASSERT(p && !strcmp(p, "c.conf"));
    p = PRESCAN(&rc, "-vf", "d.conf", "-p", "1");  ASSERT(p && !strcmp(p, "d.conf"));
    p = PRESCAN(&rc, "-p", "1");                   ASSERT(rc == 0 && p == NULL);
    p = PRESCAN(&rc, "--bogus", "-V");             ASSERT(rc == 2);
    p = PRESCAN(&rc, "-V", "--help");              ASSERT(rc == 1);
    ASSERT(PARSE("--version") == 2);

    /* the first -b / -T replaces the file's list, later ones add */
    pq_server_config_defaults(&g_cfg);
    char *argv[] = { (char *)"pq", (char *)"-b", (char *)"10.0.0.2:81", (char *)"-b",
                     (char *)"10.0.0.3:82", (char *)"-T", (char *)"10.9.9.9", NULL };
    g_cfg.upstream_count = 1;                      /* as if loaded from the file */
    snprintf(g_cfg.upstreams[0].host, sizeof(g_cfg.upstreams[0].host), "file-backend");
    g_cfg.forwarding_proxy_count = 1;
    snprintf(g_cfg.forwarding_proxies[0], sizeof(g_cfg.forwarding_proxies[0]), "10.1.1.1");
    ASSERT(pq_server_config_parse_args(&g_cfg, 7, argv) == 0);
    ASSERT(g_cfg.upstream_count == 2);
    ASSERT(!strcmp(g_cfg.upstreams[0].host, "10.0.0.2") && g_cfg.upstreams[1].port == 82);
    ASSERT(g_cfg.forwarding_proxy_count == 1 && !strcmp(g_cfg.forwarding_proxies[0], "10.9.9.9"));

    /* string values that do not fit are rejected, not cut short */
    static char longv[PQ_MAX_GROUPS + 8];
    memset(longv, 'A', sizeof(longv) - 1);
    longv[sizeof(longv) - 1] = '\0';
    ASSERT(PARSE("-g", longv) == -1);
    ASSERT(PARSE("--pid-file", "/run/x.pid") == 0 && !strcmp(g_cfg.pid_file, "/run/x.pid"));

    /* CLI errors go where the caller collects them (SIGHUP: the log) */
    char *msg = NULL;
    size_t msg_len = 0;
    FILE *es = open_memstream(&msg, &msg_len);
    ASSERT(es);
    pq_server_config_set_error_stream(es);
    ASSERT(PARSE("--mgmt-bind", "localhost") == -1);
    pq_server_config_set_error_stream(NULL);
    fclose(es);
    ASSERT(strstr(msg, "invalid value 'localhost' for --mgmt-bind"));
    free(msg);
    PASS("test_cli_config_file_and_lists");
}

TEST(test_absolute_paths) {
    pq_server_config_defaults(&g_cfg);
    snprintf(g_cfg.cert_file, sizeof(g_cfg.cert_file), "certs/c.pem");
    snprintf(g_cfg.key_file, sizeof(g_cfg.key_file), "/etc/k.pem");
    snprintf(g_cfg.log_file, sizeof(g_cfg.log_file), "x.log");
    g_cfg.upstream_count = 2;
    snprintf(g_cfg.upstreams[0].host, sizeof(g_cfg.upstreams[0].host), "unix:run/app.sock");
    snprintf(g_cfg.upstreams[1].host, sizeof(g_cfg.upstreams[1].host), "10.0.0.1");
    ASSERT(pq_server_config_absolute_paths(&g_cfg, "/srv/pq") == 0);
    ASSERT(!strcmp(g_cfg.cert_file, "/srv/pq/certs/c.pem"));
    ASSERT(!strcmp(g_cfg.key_file, "/etc/k.pem"));
    ASSERT(!strcmp(g_cfg.log_file, "/srv/pq/x.log"));
    ASSERT(!strcmp(g_cfg.upstreams[0].host, "unix:/srv/pq/run/app.sock"));
    ASSERT(!strcmp(g_cfg.upstreams[1].host, "10.0.0.1"));
    ASSERT(g_cfg.ca_file[0] == '\0');             /* empty stays empty */
    ASSERT(!strcmp(g_cfg.cert_store_path, "/srv/pq/certs"));   /* the API's default */
    snprintf(g_cfg.cert_store_path, sizeof(g_cfg.cert_store_path), "/var/lib/store");
    ASSERT(pq_server_config_absolute_paths(&g_cfg, "/srv/pq") == 0);
    ASSERT(!strcmp(g_cfg.cert_store_path, "/var/lib/store"));
    PASS("test_absolute_paths");
}

int run_server_config_tests(void) {
    test_backend_specs();
    test_trusted_proxies();
    test_tls_options();
    test_ini_and_validate();
    test_cli_config_file_and_lists();
    test_absolute_paths();
    return 0;
}
