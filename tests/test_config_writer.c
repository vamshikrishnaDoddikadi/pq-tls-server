/*
 * test_config_writer.c - Saving management API changes into the INI file
 *
 * Only changed keys are written, everything else in the file is kept
 * (inline comments of replaced lines too), command-line values never reach
 * the file, a file that would not load back as written is never installed
 * (the loader's reason is reported), and concurrent saves do not share a
 * temporary file.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <pthread.h>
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

/* Files in g_dir other than the configuration (left-over temporary files). */
static int stray_files(void) {
    int n = 0;
    DIR *d = opendir(g_dir);
    ASSERT(d);
    for (struct dirent *e; (e = readdir(d)) != NULL; )
        if (strncmp(e->d_name, "server.conf.", 12) == 0) n++;
    closedir(d);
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

/* Load BASE_CONF, then the "command line": a trusted proxy, -d and -v.
 * live == base == what the server started with. */
static void start_server_state(void) {
    write_file(g_conf, BASE_CONF);
    pq_server_config_defaults(&g_live);
    ASSERT(pq_server_config_load(&g_live, g_conf) == 0);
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

TEST(test_only_changes_written) {
    char err[512] = "";
    start_server_state();
    /* nothing changed: the file is not touched */
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, g_conf, err, sizeof(err)) == 0);
    ASSERT(strcmp(read_all(g_conf), BASE_CONF) == 0);

    g_live.rate_limit_per_ip = 25;                       /* new section */
    g_live.listen_port = 9444;                           /* in place    */
    snprintf(g_live.mgmt_admin_user, sizeof(g_live.mgmt_admin_user), "admin");
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, g_conf, err, sizeof(err)) == 0);
    const char *t = read_all(g_conf);
    ASSERT(strstr(t, "# operator comment, must survive\n"));
    ASSERT(strstr(t, "# backends\n"));
    ASSERT(strstr(t, "port = 9444\n") && !strstr(t, "port = 9443"));
    ASSERT(strstr(t, "[rate_limit]\nper_ip = 25\n"));
    ASSERT(strstr(t, "[mgmt]\nadmin_user = admin\n"));
    /* command-line values are not written */
    ASSERT(!strstr(t, "trusted_proxy") && !strstr(t, "daemonize") && !strstr(t, "debug"));
    ASSERT(strstr(t, "level = info\n"));
    struct stat st;
    ASSERT(stat(g_conf, &st) == 0 && (st.st_mode & 0777) == 0600);

    /* backends changed through the API: the list replaces the file's */
    g_base = g_live;
    g_live.upstreams[0].weight = 4;
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, g_conf, err, sizeof(err)) == 0);
    t = read_all(g_conf);
    ASSERT(count_of(t, "backend =") == 2);
    ASSERT(strstr(t, "# backends\nbackend = 10.0.0.1:80;weight=4\nbackend = 10.0.0.2:80\n"));

    /* the saved file loads with the saved values */
    pq_server_config_t file;
    pq_server_config_defaults(&file);
    ASSERT(pq_server_config_load(&file, g_conf) == 0);
    ASSERT(file.upstream_count == 2 && file.listen_port == 9444 && file.rate_limit_per_ip == 25);
    PASS("test_only_changes_written");
}

/* A replaced line keeps its inline comment; a repeatable key keeps the
 * comment of each value that stays. */
TEST(test_inline_comments_kept) {
    char err[512] = "";
    write_file(g_conf, "[listen]\nport = 9443   # inline note on port\n"
                       "[upstream]\nbackend = 10.0.0.1:80\nbackend = 10.0.0.2:80   # standby\n");
    pq_server_config_defaults(&g_live);
    ASSERT(pq_server_config_load(&g_live, g_conf) == 0);
    g_base = g_live;
    g_live.listen_port = 9444;
    g_live.upstreams[0].weight = 3;
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, g_conf, err, sizeof(err)) == 0);
    const char *t = read_all(g_conf);
    ASSERT(strstr(t, "port = 9444   # inline note on port\n"));
    ASSERT(strstr(t, "backend = 10.0.0.1:80;weight=3\nbackend = 10.0.0.2:80   # standby\n"));
    PASS("test_inline_comments_kept");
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
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, g_conf, err, sizeof(err)) == 0);
    const char *t = read_all(g_conf);
    ASSERT(count_of(t, "entry =") == 1 && strstr(t, "mode = blocklist\nentry = 192.0.2.0/24\n"));
    ASSERT(strstr(t, "[tls]\ncert = c\n[acl]\n"));

    g_base = g_live;
    g_live.acl_count = 0;
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, g_conf, err, sizeof(err)) == 0);
    ASSERT(count_of(read_all(g_conf), "entry") == 0);
    PASS("test_repeated_and_removed_keys");
}

/* Save cert = value; it must be refused with a message containing want,
 * the file unchanged and no temporary file left. */
static void refused_cert(const char *value, const char *want) {
    char err[512] = "";
    start_server_state();
    snprintf(g_live.cert_file, sizeof(g_live.cert_file), "%s", value);
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, g_conf, err, sizeof(err)) == -1);
    if (!strstr(err, want)) fprintf(stderr, "error was: %s\n", err);
    ASSERT(strstr(err, want));
    ASSERT(strcmp(read_all(g_conf), BASE_CONF) == 0);
    ASSERT(stray_files() == 0);
}

TEST(test_refuses_unloadable_or_unsafe) {
    char err[512] = "";
    start_server_state();
    /* a host the loader reads differently is never installed */
    snprintf(g_live.upstreams[0].host, sizeof(g_live.upstreams[0].host), "10.0.0.1;weight=1");
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, g_conf, err, sizeof(err)) == -1);
    ASSERT(err[0]);
    ASSERT(strcmp(read_all(g_conf), BASE_CONF) == 0);

    /* line injection: refused by the value check, before any file is written */
    refused_cert("/x\n[mgmt]\nadmin_pass_hash = 1$2$3", "invalid value for [tls] cert");

    /* values the loader parses, but differently: the read-back comparison
     * (an inline comment, trailing whitespace) */
    refused_cert("/x/a #b/c.pem", "[tls] cert would not read back as written");
    refused_cert("/x/a.pem ", "[tls] cert would not read back as written");

    /* a file that does not load: the loader's own reason is in the error */
    char longpath[1021];
    memset(longpath, 'a', sizeof(longpath) - 1);
    longpath[0] = '/';
    longpath[sizeof(longpath) - 1] = '\0';
    refused_cert(longpath, "would not load (line 7: line too long)");
    PASS("test_refuses_unloadable_or_unsafe");
}

/* Saves running at the same time each use a temporary file of their own. */
static void *save_loop(void *arg) {
    int id = (int)(long)arg, fails = 0;
    pq_server_config_t *live = malloc(sizeof(*live));
    ASSERT(live);
    for (int i = 0; i < 40; i++) {
        char err[512];
        *live = g_base;
        live->rate_limit_per_ip = 1000 + id * 100 + i;
        if (pq_server_config_save_changes(live, &g_base, g_conf, err, sizeof(err)) != 0) fails++;
    }
    free(live);
    return (void *)(long)fails;
}

TEST(test_concurrent_saves) {
    start_server_state();
    pthread_t t[4];
    for (long i = 0; i < 4; i++) ASSERT(pthread_create(&t[i], NULL, save_loop, (void *)i) == 0);
    long fails = 0;
    for (int i = 0; i < 4; i++) {
        void *r;
        pthread_join(t[i], &r);
        fails += (long)r;
    }
    ASSERT(fails == 0);
    ASSERT(stray_files() == 0);
    pq_server_config_t file;
    pq_server_config_defaults(&file);
    ASSERT(pq_server_config_load(&file, g_conf) == 0 && file.rate_limit_per_ip >= 1000);
    PASS("test_concurrent_saves");
}

TEST(test_write_failures_reported) {
    char err[512] = "", path[600];
    pq_server_config_defaults(&g_base);
    g_live = g_base;
    g_live.rate_limit_per_ip = 5;

    /* missing directory */
    snprintf(path, sizeof(path), "%s/missing/server.conf", g_dir);
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, path, err, sizeof(err)) == -1);
    ASSERT(strstr(err, path));

    /* new file in a writable directory: created with only the change */
    snprintf(path, sizeof(path), "%s/new.conf", g_dir);
    ASSERT(pq_server_config_save_changes(&g_live, &g_base, path, err, sizeof(err)) == 0);
    ASSERT(strstr(read_all(path), "[rate_limit]\nper_ip = 5\n"));
    unlink(path);

    /* read-only directory (root ignores permissions: skip): the file and the
     * directory are named */
    if (geteuid() != 0) {
        char ro[300];
        snprintf(ro, sizeof(ro), "%s/ro", g_dir);
        ASSERT(mkdir(ro, 0500) == 0);
        snprintf(path, sizeof(path), "%s/server.conf", ro);
        err[0] = '\0';
        ASSERT(pq_server_config_save_changes(&g_live, &g_base, path, err, sizeof(err)) == -1);
        ASSERT(strstr(err, path) && strstr(err, "ermission"));
        ASSERT(strstr(err, "cannot create a file in "));
        rmdir(ro);
    }
    PASS("test_write_failures_reported");
}

int run_config_writer_tests(void) {
    snprintf(g_dir, sizeof(g_dir), "/tmp/pq-cw-test-XXXXXX");
    ASSERT(mkdtemp(g_dir));
    snprintf(g_conf, sizeof(g_conf), "%s/server.conf", g_dir);

    test_format_backend();
    test_only_changes_written();
    test_inline_comments_kept();
    test_repeated_and_removed_keys();
    test_refuses_unloadable_or_unsafe();
    test_concurrent_saves();
    test_write_failures_reported();

    unlink(g_conf);
    rmdir(g_dir);
    return 0;
}
