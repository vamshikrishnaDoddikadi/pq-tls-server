/*
 * test_config_writer.c - Saving management API changes into the INI file
 *
 * Only changed keys are written, everything else in the file is kept,
 * command-line backends never reach the file, and a file that would not
 * load back is never installed.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include "../src/core/server_config.h"
#include "../src/mgmt/config_writer.h"

#define TEST(name) static void name(void)
#define ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)
#define PASS(name) printf("PASS: %s\n", name)

static char g_dir[256], g_conf[512];
static pq_server_config_t g_live, g_base;

static void write_file(const char *path, const char *text) {
    FILE *fp = fopen(path, "w");
    ASSERT(fp);
    fputs(text, fp);
    fclose(fp);
}

static char *read_all(const char *path) {
    static char buf[65536];
    FILE *fp = fopen(path, "r");
    ASSERT(fp);
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return buf;
}

static int count_of(const char *hay, const char *needle) {
    int n = 0;
    for (const char *p = strstr(hay, needle); p; p = strstr(p + 1, needle)) n++;
    return n;
}

static const char *BASE_CONF =
    "# operator comment, must survive\n"
    "[listen]\n"
    "address = 127.0.0.1\n"
    "port = 9443\n"
    "\n"
    "[tls]\n"
    "cert = /etc/x/cert.pem\n"
    "key = /etc/x/key.pem\n"
    "\n"
    "[upstream]\n"
    "# backends\n"
    "backend = 10.0.0.1:80\n"
    "backend = 10.0.0.2:80\n"
    "\n"
    "[logging]\n"
    "level = info\n";

/* Load BASE_CONF, then the "command line": one more backend, a trusted proxy,
 * -d and -v. live == base == what the server started with. */
static void start_server_state(void) {
    write_file(g_conf, BASE_CONF);
    pq_server_config_defaults(&g_live);
    ASSERT(pq_server_config_load(&g_live, g_conf) == 0);
    ASSERT(pq_server_config_parse_backend("10.0.0.9:8080", &g_live.upstreams[g_live.upstream_count]) == 0);
    g_live.upstream_count++;
    snprintf(g_live.forwarding_proxies[0], 64, "10.9.0.0/16");
    g_live.forwarding_proxy_count = 1;
    g_live.daemonize = 1;
    g_live.log_level = 0;
    g_base = g_live;
}

TEST(test_format_backend) {
    pq_upstream_t u;
    char buf[1024];
    ASSERT(pq_server_config_parse_backend("tls://[2001:db8::5]:9443;weight=3;sni=b.example", &u) == 0);
    ASSERT(pq_config_format_backend(&u, buf, sizeof(buf)) == 0);
    ASSERT(strcmp(buf, "tls://[2001:db8::5]:9443;weight=3;sni=b.example") == 0);
    ASSERT(pq_server_config_parse_backend("127.0.0.1:8080", &u) == 0);
    ASSERT(pq_config_format_backend(&u, buf, sizeof(buf)) == 0 && strcmp(buf, "127.0.0.1:8080") == 0);
    ASSERT(pq_server_config_parse_backend("unix:/run/app.sock", &u) == 0);
    ASSERT(pq_config_format_backend(&u, buf, sizeof(buf)) == 0 && strcmp(buf, "unix:/run/app.sock") == 0);
    ASSERT(pq_config_format_backend(&u, buf, 4) == -1);
    PASS("test_format_backend");
}

TEST(test_cli_backends) {
    start_server_state();
    pq_server_config_t file;
    pq_upstream_t cli[PQ_MAX_UPSTREAMS];
    pq_server_config_defaults(&file);
    ASSERT(pq_server_config_load(&file, g_conf) == 0);
    ASSERT(pq_config_cli_backends(&g_live, &file, cli) == 1);
    ASSERT(strcmp(cli[0].host, "10.0.0.9") == 0 && cli[0].port == 8080);
    /* the same backend in the file and on the command line: one of each */
    g_live.upstreams[g_live.upstream_count++] = g_live.upstreams[0];
    ASSERT(pq_config_cli_backends(&g_live, &file, cli) == 2);
    pq_server_config_defaults(&file);
    ASSERT(pq_config_cli_backends(&g_live, &file, cli) == g_live.upstream_count);
    PASS("test_cli_backends");
}

TEST(test_only_changes_written) {
    char err[512] = "";
    start_server_state();
    /* nothing changed: the file is not touched */
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, NULL, 0, g_conf, err, sizeof(err)) == 0);
    ASSERT(strcmp(read_all(g_conf), BASE_CONF) == 0);

    pq_upstream_t cli[PQ_MAX_UPSTREAMS];
    pq_server_config_t file;
    pq_server_config_defaults(&file);
    ASSERT(pq_server_config_load(&file, g_conf) == 0);
    int ncli = pq_config_cli_backends(&g_live, &file, cli);

    g_live.rate_limit_per_ip = 25;                       /* new section */
    g_live.listen_port = 9444;                           /* in place    */
    snprintf(g_live.mgmt_admin_user, sizeof(g_live.mgmt_admin_user), "admin");
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, cli, ncli, g_conf, err, sizeof(err)) == 0);
    const char *t = read_all(g_conf);
    ASSERT(strstr(t, "# operator comment, must survive\n"));
    ASSERT(strstr(t, "# backends\n"));
    ASSERT(strstr(t, "port = 9444\n") && !strstr(t, "port = 9443"));
    ASSERT(strstr(t, "[rate_limit]\nper_ip = 25\n"));
    ASSERT(strstr(t, "[mgmt]\nadmin_user = admin\n"));
    /* command-line values are not written */
    ASSERT(!strstr(t, "10.0.0.9") && !strstr(t, "trusted_proxy") && !strstr(t, "daemonize") &&
           !strstr(t, "debug"));
    ASSERT(strstr(t, "level = info\n"));
    struct stat st;
    ASSERT(stat(g_conf, &st) == 0 && (st.st_mode & 0777) == 0600);

    /* backends changed through the API: the command-line one stays out */
    g_base = g_live;
    g_live.upstreams[0].weight = 4;
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, cli, ncli, g_conf, err, sizeof(err)) == 0);
    t = read_all(g_conf);
    ASSERT(count_of(t, "backend =") == 2);
    ASSERT(strstr(t, "# backends\nbackend = 10.0.0.1:80;weight=4\nbackend = 10.0.0.2:80\n"));
    ASSERT(!strstr(t, "10.0.0.9"));

    /* the saved file loads and, with the command line again, gives 3 backends */
    pq_server_config_defaults(&file);
    ASSERT(pq_server_config_load(&file, g_conf) == 0);
    ASSERT(file.upstream_count == 2 && file.listen_port == 9444 && file.rate_limit_per_ip == 25);
    PASS("test_only_changes_written");
}

TEST(test_repeated_and_removed_keys) {
    char err[512] = "";
    write_file(g_conf, "[acl]\nmode = blocklist\nentry = 10.0.0.1\n[tls]\ncert = c\n"
                       "[acl]\nentry = 10.0.0.2\nentry = 10.0.0.3\n");
    pq_server_config_defaults(&g_live);
    ASSERT(pq_server_config_load(&g_live, g_conf) == 0);
    g_base = g_live;
    g_live.acl_count = 1;
    snprintf(g_live.acl_entries[0], 64, "192.0.2.0/24");
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, NULL, 0, g_conf, err, sizeof(err)) == 0);
    const char *t = read_all(g_conf);
    ASSERT(count_of(t, "entry =") == 1 && strstr(t, "mode = blocklist\nentry = 192.0.2.0/24\n"));
    ASSERT(strstr(t, "[tls]\ncert = c\n[acl]\n"));

    g_base = g_live;
    g_live.acl_count = 0;
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, NULL, 0, g_conf, err, sizeof(err)) == 0);
    ASSERT(count_of(read_all(g_conf), "entry") == 0);
    PASS("test_repeated_and_removed_keys");
}

TEST(test_refuses_unloadable_or_unsafe) {
    char err[512] = "";
    start_server_state();
    /* a host the loader reads differently is never installed */
    snprintf(g_live.upstreams[0].host, sizeof(g_live.upstreams[0].host), "10.0.0.1;weight=1");
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, NULL, 0, g_conf, err, sizeof(err)) == -1);
    ASSERT(err[0]);
    ASSERT(strcmp(read_all(g_conf), BASE_CONF) == 0);

    /* line injection */
    start_server_state();
    snprintf(g_live.cert_file, sizeof(g_live.cert_file), "/x\n[mgmt]\nadmin_pass_hash = 1$2$3");
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, NULL, 0, g_conf, err, sizeof(err)) == -1);
    ASSERT(strcmp(read_all(g_conf), BASE_CONF) == 0);

    /* no temporary file left behind */
    char tmp[600];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", g_conf, (long)getpid());
    ASSERT(access(tmp, F_OK) != 0);
    PASS("test_refuses_unloadable_or_unsafe");
}

TEST(test_write_failures_reported) {
    char err[512] = "", path[600];
    pq_server_config_defaults(&g_base);
    g_live = g_base;
    g_live.rate_limit_per_ip = 5;

    /* missing directory */
    snprintf(path, sizeof(path), "%s/missing/server.conf", g_dir);
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, NULL, 0, path, err, sizeof(err)) == -1);
    ASSERT(strstr(err, path));

    /* new file in a writable directory: created with only the change */
    snprintf(path, sizeof(path), "%s/new.conf", g_dir);
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, NULL, 0, path, err, sizeof(err)) == 0);
    ASSERT(strstr(read_all(path), "[rate_limit]\nper_ip = 5\n"));
    unlink(path);

    /* read-only directory (root ignores permissions: skip) */
    if (geteuid() != 0) {
        char ro[300];
        snprintf(ro, sizeof(ro), "%s/ro", g_dir);
        ASSERT(mkdir(ro, 0500) == 0);
        snprintf(path, sizeof(path), "%s/server.conf", ro);
        err[0] = '\0';
        ASSERT(pq_server_config_save_changes(&g_live, &g_base, NULL, 0, path, err, sizeof(err)) == -1);
        ASSERT(strstr(err, path) && strstr(err, "ermission"));
        rmdir(ro);
    }
    PASS("test_write_failures_reported");
}

int run_config_writer_tests(void) {
    snprintf(g_dir, sizeof(g_dir), "/tmp/pq-cw-test-XXXXXX");
    ASSERT(mkdtemp(g_dir));
    snprintf(g_conf, sizeof(g_conf), "%s/server.conf", g_dir);

    test_format_backend();
    test_cli_backends();
    test_only_changes_written();
    test_repeated_and_removed_keys();
    test_refuses_unloadable_or_unsafe();
    test_write_failures_reported();

    unlink(g_conf);
    rmdir(g_dir);
    return 0;
}
