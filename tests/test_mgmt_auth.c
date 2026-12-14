/*
 * test_mgmt_auth.c - Management authentication and JSON helpers
 *
 * Includes src/mgmt/mgmt_auth.c (with time() replaced by a controllable
 * clock) and src/mgmt/json_helpers.c directly. Do NOT also add those files
 * to the test executable's sources (every symbol would be defined twice).
 *
 * Regressions covered:
 *  - TOTP replay: a code was accepted again 61-89 s after its first use,
 *    while still inside the +-1 step window (MGMT-12).
 *  - Login limiter: more than 64 rotating source addresses got fresh
 *    counters, and the escalated 900 s lockout never engaged (MGMT-11);
 *    a full table sent every other address into one shared bucket that
 *    an attacker kept blocked, locking the admin out (MS-2); each IPv6
 *    address counted alone, so one /64 had unlimited budgets.
 *  - Audit log: a newline in the username forged a separate log line
 *    (MGMT-15).
 *  - JSON: a string ending in a lone backslash produced a token one byte
 *    past the buffer (HTTP-09); keys were not fully escaped.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <stdint.h>
#include <ctype.h>
#include <errno.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/params.h>
#include <openssl/core_names.h>

static time_t g_now = 1000000000;
static time_t fake_time(time_t *t) { if (t) *t = g_now; return g_now; }
#define time(t) fake_time(t)
#include "../src/mgmt/mgmt_auth.c"
#undef time
#include "../src/mgmt/json_helpers.c"
#include "../src/core/server_config.h"

#define TEST(name) static void name(void)
#define ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)
#define PASS(name) printf("PASS: %s\n", name)

/* The server's logger lives in connection_manager.c: capture instead. */
static char g_log[2048];
static int g_log_lvl = -1;
void pq_server_log(int lvl, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_log, sizeof(g_log), fmt, ap);
    va_end(ap);
    g_log_lvl = lvl;
}

static const char *B32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";   /* "12345678901234567890" */

/* Reference TOTP (RFC 6238, HMAC-SHA1, 6 digits), independent of the code. */
static unsigned ref_totp(uint64_t counter) {
    unsigned char msg[8], md[20];
    unsigned int mdlen = sizeof(md);
    for (int i = 7; i >= 0; i--) { msg[i] = (unsigned char)(counter & 0xff); counter >>= 8; }
    HMAC(EVP_sha1(), "12345678901234567890", 20, msg, 8, md, &mdlen);
    int o = md[19] & 0x0f;
    unsigned bin = ((unsigned)(md[o] & 0x7f) << 24) | ((unsigned)md[o + 1] << 16) |
                   ((unsigned)md[o + 2] << 8) | md[o + 3];
    return bin % 1000000;
}

static const char *code_for(uint64_t step) {
    static char buf[16];
    snprintf(buf, sizeof(buf), "%06u", ref_totp(step));
    return buf;
}

TEST(test_totp_vectors) {
    struct { long long t; const char *code; } vec[] = {
        {59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"},
        {1234567890, "005924"}, {2000000000, "279037"}, {20000000000LL, "353130"},
    };
    for (size_t i = 0; i < sizeof(vec) / sizeof(vec[0]); i++) {
        g_now = (time_t)vec[i].t;
        ASSERT(mgmt_auth_totp_verify(vec[i].code, B32) == 1);
    }

    g_now = 1700000010;
    uint64_t c = (uint64_t)g_now / 30;
    ASSERT(mgmt_auth_totp_verify(code_for(c - 1), B32) == 1);
    ASSERT(mgmt_auth_totp_verify(code_for(c + 1), B32) == 1);
    ASSERT(mgmt_auth_totp_verify(code_for(c - 2), B32) == 0);
    ASSERT(mgmt_auth_totp_verify(code_for(c + 2), B32) == 0);

    /* only six digits */
    char bad[16];
    snprintf(bad, sizeof(bad), "%.5sx", code_for(c));
    ASSERT(mgmt_auth_totp_verify(bad, B32) == 0);
    ASSERT(mgmt_auth_totp_verify("", B32) == 0);

    /* lower-case and grouped secrets, as authenticator apps show them */
    ASSERT(mgmt_auth_totp_verify(code_for(c), "gezd gnbv gy3t qojq gezd gnbv gy3t qojq") == 1);
    ASSERT(mgmt_auth_totp_verify(code_for(c), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ====") == 1);
    PASS("test_totp_vectors");
}

TEST(test_totp_replay_whole_window) {
    /* A code for step C is valid from the start of C-1 to the end of C+1. */
    uint64_t C = 1800000000ULL / 30;
    char code[16];
    snprintf(code, sizeof(code), "%s", code_for(C));
    g_now = (time_t)((C - 1) * 30);
    ASSERT(mgmt_auth_totp_verify_nr(code, B32) == 1);
    g_now += 5;
    ASSERT(mgmt_auth_totp_verify_nr(code, B32) == 0);
    g_now = (time_t)((C - 1) * 30) + 61;          /* step C+1: code still valid */
    ASSERT(mgmt_auth_totp_verify(code, B32) == 1);
    ASSERT(mgmt_auth_totp_verify_nr(code, B32) == 0);
    /* an older step's code is refused too, a newer one works */
    ASSERT(mgmt_auth_totp_verify_nr(code_for(C), B32) == 0);
    ASSERT(mgmt_auth_totp_verify_nr(code_for(C + 1), B32) == 1);
    ASSERT(mgmt_auth_totp_verify_nr(code_for(C + 1), B32) == 0);
    PASS("test_totp_replay_whole_window");
}

static int attempts(const char *ip, int n) {
    int ok = 0;
    for (int i = 0; i < n; i++) ok += mgmt_auth_login_rate_check(ip, 0);
    return ok;
}

TEST(test_login_limiter_escalates) {
    g_now = 1900000000;
    ASSERT(attempts("10.0.0.1", 20) == MGMT_LOGIN_MAX_ATTEMPTS - 1);   /* then 300 s */
    g_now += MGMT_LOGIN_LOCKOUT_SEC - 1;
    ASSERT(attempts("10.0.0.1", 1) == 0);
    g_now += 2;
    ASSERT(attempts("10.0.0.1", 20) == MGMT_LOGIN_MAX_ATTEMPTS - 1);   /* now 900 s */
    g_now += MGMT_LOGIN_LOCKOUT_SEC + 1;
    ASSERT(attempts("10.0.0.1", 1) == 0);                             /* still locked */
    g_now += MGMT_LOGIN_ESCALATED_SEC - MGMT_LOGIN_LOCKOUT_SEC;
    ASSERT(attempts("10.0.0.1", 1) == 1);

    /* about one hour of continuous guessing */
    g_now = 1910000000;
    int total = attempts("10.0.0.2", 20);
    for (int round = 0; round < 12; round++) {
        g_now += 301;
        total += attempts("10.0.0.2", 20);
    }
    ASSERT(total <= 24);

    /* a success clears the address; other addresses are independent */
    g_now = 1920000000;
    ASSERT(attempts("10.0.0.3", 3) == 3);
    ASSERT(mgmt_auth_login_rate_check("10.0.0.3", 1) == 1);
    ASSERT(attempts("10.0.0.3", 4) == 4);
    ASSERT(attempts("10.0.0.4", 4) == 4);

    /* occasional typos spread over time never lock anyone out */
    g_now = 1930000000;
    for (int i = 0; i < 20; i++) {
        ASSERT(attempts("10.0.0.5", 1) == 1);
        g_now += MGMT_LOGIN_WINDOW_SEC + 1;
    }
    PASS("test_login_limiter_escalates");
}

/* Rotating source addresses must not get fresh counters. */
static int rotate(const char *prefix, int nips, int rounds) {
    int ok = 0;
    for (int round = 0; round < rounds; round++) {
        for (int ip = 0; ip < nips; ip++) {
            char a[64];
            snprintf(a, sizeof(a), "%s%d.%d", prefix, ip / 250, ip % 250 + 1);
            ok += attempts(a, 4);
        }
        g_now += 1;
    }
    return ok;
}

TEST(test_login_limiter_rotation) {
    memset(login_rl.entries, 0, sizeof(login_rl.entries));
    g_now = 1950000000;
    ASSERT(rotate("192.0.2.", 65, 20) <= 65 * 4);
    g_now = 1960000000;
    ASSERT(rotate("198.51.", 128, 20) <= 128 * 4);
    PASS("test_login_limiter_rotation");
}

/* A full table must not lock out sources that have not failed (MS-2):
 * 300 addresses with live failures (all blocked) used to send every
 * further address into one shared bucket, which they kept blocked. */
TEST(test_login_limiter_full_table) {
    memset(login_rl.entries, 0, sizeof(login_rl.entries));
    g_now = 1980000000;
    char a[64];
    for (int i = 0; i < 300; i++) {
        snprintf(a, sizeof(a), "203.0.%d.%d", i / 250, i % 250 + 1);
        ASSERT(attempts(a, 6) == MGMT_LOGIN_MAX_ATTEMPTS - 1);
    }
    for (int i = 0; i < 20; i++) {          /* fresh addresses: first try always allowed */
        snprintf(a, sizeof(a), "198.18.0.%d", i + 1);
        ASSERT(mgmt_auth_login_rate_check(a, 0) == 1);
    }
    ASSERT(mgmt_auth_login_rate_check("198.18.1.1", 0) == 1);
    ASSERT(mgmt_auth_login_rate_check("198.18.1.1", 1) == 1);   /* right password */

    /* a blocked source keeps its lockout and escalation while it is among
     * the 256 most recent: fill the rest of the table, then come back */
    memset(login_rl.entries, 0, sizeof(login_rl.entries));
    g_now = 1990000000;
    ASSERT(attempts("10.9.9.9", 6) == MGMT_LOGIN_MAX_ATTEMPTS - 1);
    for (int i = 0; i < MGMT_LOGIN_MAX_TRACKED - 1; i++) {
        snprintf(a, sizeof(a), "203.1.%d.%d", i / 250, i % 250 + 1);
        attempts(a, 1);
    }
    ASSERT(attempts("10.9.9.9", 1) == 0);
    g_now += MGMT_LOGIN_LOCKOUT_SEC + 1;
    ASSERT(attempts("10.9.9.9", 20) == MGMT_LOGIN_MAX_ATTEMPTS - 1);
    g_now += MGMT_LOGIN_LOCKOUT_SEC + 1;
    ASSERT(attempts("10.9.9.9", 1) == 0);                  /* escalated to 900 s */

    /* unblocked sources make room first: a blocked one survives churn */
    for (int i = 0; i < 2000; i++) {
        snprintf(a, sizeof(a), "203.2.%d.%d", i / 250, i % 250 + 1);
        attempts(a, 1);
    }
    ASSERT(attempts("10.9.9.9", 1) == 0);
    PASS("test_login_limiter_full_table");
}

/* IPv6: one /64 is one source; other /64s are independent. */
TEST(test_login_limiter_ipv6_prefix) {
    memset(login_rl.entries, 0, sizeof(login_rl.entries));
    g_now = 2000000000;
    char a[64];
    int ok = 0;
    for (int i = 0; i < 50; i++) {
        snprintf(a, sizeof(a), "2001:db8:1:2::%x", i + 1);
        ok += attempts(a, 1);
    }
    ASSERT(ok == MGMT_LOGIN_MAX_ATTEMPTS - 1);
    ASSERT(attempts("2001:db8:1:2:ffff:1:2:3", 1) == 0);
    ASSERT(attempts("2001:db8:1:3::1", 1) == 1);
    ASSERT(attempts("10.0.0.77", 1) == 1);
    PASS("test_login_limiter_ipv6_prefix");
}

TEST(test_audit_log_escaped) {
    g_log[0] = '\0';
    mgmt_auth_audit_log("127.0.0.1",
                        "x\n[AUDIT 2001-01-01T00:00:00] ip=203.0.113.9 user=admin "
                        "event=LOGIN_SUCCESS\" \\ \xc3\xa9", "LOGIN_FAIL");
    ASSERT(strchr(g_log, '\n') == NULL && strchr(g_log, '\r') == NULL);
    ASSERT(strncmp(g_log, "AUDIT event=LOGIN_FAIL ip=127.0.0.1 user=\"", 42) == 0);
    ASSERT(strstr(g_log, "x\\x0a[AUDIT") != NULL);
    ASSERT(strstr(g_log, "\\x22 \\x5c \\xc3\\xa9\"") != NULL);
    /* exactly the two quotes around the field */
    int quotes = 0;
    for (const char *p = g_log; *p; p++) quotes += *p == '"';
    ASSERT(quotes == 2);
    /* failures are warnings and bypass the configured level */
    ASSERT(g_log_lvl == (PQ_LOG_WARN | PQ_LOG_ALWAYS));
    mgmt_auth_audit_log("::1", "admin", "LOGIN_SUCCESS");
    ASSERT(g_log_lvl == (PQ_LOG_INFO | PQ_LOG_ALWAYS));
    ASSERT(strcmp(g_log, "AUDIT event=LOGIN_SUCCESS ip=::1 user=\"admin\"") == 0);
    PASS("test_audit_log_escaped");
}

TEST(test_setup_token_single_use) {
    const char *st = mgmt_auth_setup_token_init();
    char copy[40];
    snprintf(copy, sizeof(copy), "%s", st);
    ASSERT(strlen(copy) == 32);
    ASSERT(mgmt_auth_setup_token_check(copy) == 1);
    mgmt_auth_setup_token_clear();
    ASSERT(mgmt_auth_setup_token_check(copy) == 0);
    ASSERT(mgmt_auth_setup_token_check("") == 0);
    PASS("test_setup_token_single_use");
}

TEST(test_json_lone_backslash) {
    /* exact-size heap buffer, no terminator: ASan reports any over-read */
    const char src[] = "{\"k\":\"\\";
    size_t n = sizeof(src) - 1;
    char *buf = malloc(n);
    ASSERT(buf);
    memcpy(buf, src, n);
    json_parser_t jp;
    jp_init(&jp, buf, n);
    ASSERT(jp_next(&jp) == JSON_TOK_OBJECT_START);
    ASSERT(jp_next(&jp) == JSON_TOK_STRING);
    ASSERT(jp_next(&jp) == JSON_TOK_COLON);
    ASSERT(jp_next(&jp) == JSON_TOK_ERROR);
    ASSERT(jp.pos <= n);
    free(buf);

    char out[64];
    ASSERT(json_extract_string("{\"k\":\"abc", "k", out, sizeof(out)) == -1);
    ASSERT(json_extract_string("{\"k\":\"a\\\"b\"}", "k", out, sizeof(out)) == 0);
    ASSERT(strcmp(out, "a\"b") == 0);
    PASS("test_json_lone_backslash");
}

TEST(test_json_escapes) {
    char out[64];
    ASSERT(json_extract_string("{\"k\":\"\\b\\f\\n\\r\\t\\/\\\\\"}", "k", out, sizeof(out)) == 0);
    ASSERT(strcmp(out, "\b\f\n\r\t/\\") == 0);
    ASSERT(json_extract_string("{\"k\":\"caf\\u00e9 \\ud83d\\ude00\"}", "k", out, sizeof(out)) == 0);
    ASSERT(strcmp(out, "caf\xc3\xa9 \xf0\x9f\x98\x80") == 0);
    ASSERT(json_extract_string("{\"k\":\"a\\u0000b\\udc00\"}", "k", out, sizeof(out)) == 0);
    ASSERT(strcmp(out, "a\xef\xbf\xbd" "b\xef\xbf\xbd") == 0);

    char buf[128];
    json_builder_t jb;
    jb_init(&jb, buf, sizeof(buf));
    jb_object_start(&jb);
    jb_key_str(&jb, "a\x01\"", "v\x1f\x7f");
    jb_object_end(&jb);
    ASSERT(jb_finish(&jb) > 0);
    ASSERT(strcmp(buf, "{\"a\\u0001\\\"\":\"v\\u001f\\u007f\"}") == 0);
    PASS("test_json_escapes");
}

/* [mgmt] bind / allow / enabled, the localhost_only alias, --mgmt-bind */
static int load_ini(pq_server_config_t *cfg, const char *text) {
    char path[] = "/tmp/pq-mgmt-ini-XXXXXX";
    int fd = mkstemp(path);
    ASSERT(fd >= 0);
    ASSERT(write(fd, text, strlen(text)) == (ssize_t)strlen(text));
    close(fd);
    pq_server_config_defaults(cfg);
    int rc = pq_server_config_load(cfg, path);
    unlink(path);
    return rc;
}

TEST(test_mgmt_config) {
    static pq_server_config_t cfg;
    pq_server_config_defaults(&cfg);
    ASSERT(strcmp(cfg.mgmt_bind, "127.0.0.1") == 0);      /* D1: loopback by default */
    ASSERT(cfg.mgmt_enabled == 1 && cfg.mgmt_allow_count == 0);

    ASSERT(load_ini(&cfg, "[mgmt]\nbind = ::1\nallow = 10.0.0.0/8\nallow = 2001:db8::/32\n"
                          "enabled = false\n") == 0);
    ASSERT(strcmp(cfg.mgmt_bind, "::1") == 0 && cfg.mgmt_enabled == 0);
    ASSERT(cfg.mgmt_allow_count == 2 && strcmp(cfg.mgmt_allow[1], "2001:db8::/32") == 0);
    ASSERT(load_ini(&cfg, "[mgmt]\nlocalhost_only = false\n") == 0);
    ASSERT(strcmp(cfg.mgmt_bind, "0.0.0.0") == 0);         /* deprecated alias */
    ASSERT(load_ini(&cfg, "[mgmt]\nlocalhost_only = true\n") == 0);
    ASSERT(strcmp(cfg.mgmt_bind, "127.0.0.1") == 0);
    /* MS-7: the alias still decides, but the server can tell (and warn) */
    ASSERT(load_ini(&cfg, "[mgmt]\nbind = 127.0.0.1\nlocalhost_only = false\n") == 0);
    ASSERT(strcmp(cfg.mgmt_bind, "0.0.0.0") == 0 && cfg.mgmt_bind_by_alias == 2);
    ASSERT(load_ini(&cfg, "[mgmt]\nlocalhost_only = false\n") == 0 && cfg.mgmt_bind_by_alias == 1);
    ASSERT(load_ini(&cfg, "[mgmt]\nlocalhost_only = false\nbind = 127.0.0.1\n") == 0);
    ASSERT(strcmp(cfg.mgmt_bind, "127.0.0.1") == 0 && cfg.mgmt_bind_by_alias == -1);
    /* [mgmt] origin = scheme://host[:port], repeatable */
    ASSERT(load_ini(&cfg, "[mgmt]\norigin = https://admin.example.com/\n"
                          "origin = http://[2001:db8::1]:8080\n") == 0);
    ASSERT(cfg.mgmt_origin_count == 2 && strcmp(cfg.mgmt_origin[0], "https://admin.example.com") == 0);
    ASSERT(strcmp(cfg.mgmt_origin[1], "http://[2001:db8::1]:8080") == 0);
    ASSERT(load_ini(&cfg, "[mgmt]\norigin = admin.example.com\n") != 0);
    ASSERT(load_ini(&cfg, "[mgmt]\norigin = https://admin.example.com/ui\n") != 0);
    ASSERT(load_ini(&cfg, "[mgmt]\norigin = https://\n") != 0);
    ASSERT(load_ini(&cfg, "[mgmt]\norigin = https://user@host\n") != 0);
    ASSERT(load_ini(&cfg, "[mgmt]\nbind = localhost\n") != 0);
    ASSERT(load_ini(&cfg, "[mgmt]\nallow = 10.0.0.0/33\n") != 0);

    char *argv[] = { "pq-tls-server", "--mgmt-bind", "0.0.0.0", NULL };
    pq_server_config_defaults(&cfg);
    ASSERT(pq_server_config_parse_args(&cfg, 3, argv) == 0);
    ASSERT(strcmp(cfg.mgmt_bind, "0.0.0.0") == 0);
    char *bad[] = { "pq-tls-server", "--mgmt-bind", "nope", NULL };
    ASSERT(pq_server_config_parse_args(&cfg, 3, bad) != 0);
    PASS("test_mgmt_config");
}

int run_mgmt_auth_tests(void) {
    test_totp_vectors();
    test_totp_replay_whole_window();
    test_login_limiter_escalates();
    test_login_limiter_rotation();
    test_login_limiter_full_table();
    test_login_limiter_ipv6_prefix();
    test_audit_log_escaped();
    test_setup_token_single_use();
    test_json_lone_backslash();
    test_json_escapes();
    test_mgmt_config();
    return 0;
}
