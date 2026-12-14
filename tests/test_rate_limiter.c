/*
 * test_rate_limiter.c - Comprehensive tests for per-IP rate limiter
 *
 * Tests token bucket rate limiting with burst allowance, per-IP tracking,
 * and token refill behavior.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>
#include <time.h>
#include <stdint.h>
#include <pthread.h>
#include <stdatomic.h>

/* Include the rate limiter header */
#include "../src/security/rate_limiter.h"

/* Simple test framework macros */
#define TEST(name) static void name(void)
#define ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while(0)

#define PASS(name) printf("PASS: %s\n", name)

/* Test: Initialize and allow first request */
TEST(test_init_and_allow) {
    pq_rate_limiter_init(10, 5);  /* 10 per sec, burst of 5 */

    int allowed = pq_rate_limiter_allow("192.168.1.1");

    ASSERT(allowed == 1);  /* First request should be allowed */

    pq_rate_limiter_destroy();

    PASS("test_init_and_allow");
}

/* Test: Burst limit enforcement */
TEST(test_burst_limit) {
    int burst = 3;
    pq_rate_limiter_init(100, burst);  /* High rate, small burst */

    /* Allow burst requests */
    for (int i = 0; i < burst; i++) {
        int allowed = pq_rate_limiter_allow("192.168.1.5");
        ASSERT(allowed == 1);
    }

    /* Next request should be denied (burst exhausted) */
    int denied = pq_rate_limiter_allow("192.168.1.5");
    ASSERT(denied == 0);

    pq_rate_limiter_destroy();

    PASS("test_burst_limit");
}

/* Test: Different IPs have independent limits */
TEST(test_different_ips) {
    int burst = 2;
    pq_rate_limiter_init(100, burst);

    /* Exhaust tokens for IP1 */
    pq_rate_limiter_allow("10.0.0.1");
    pq_rate_limiter_allow("10.0.0.1");

    int ip1_denied = pq_rate_limiter_allow("10.0.0.1");
    ASSERT(ip1_denied == 0);

    /* IP2 should still be allowed */
    int ip2_allowed = pq_rate_limiter_allow("10.0.0.2");
    ASSERT(ip2_allowed == 1);

    pq_rate_limiter_destroy();

    PASS("test_different_ips");
}

/* Test: Token refill over time */
TEST(test_token_refill) {
    int max_per_sec = 1;
    int burst = 1;
    pq_rate_limiter_init(max_per_sec, burst);

    const char *ip = "192.168.1.100";

    /* Use the single token */
    int allowed1 = pq_rate_limiter_allow(ip);
    ASSERT(allowed1 == 1);

    /* Next request denied (no tokens) */
    int denied = pq_rate_limiter_allow(ip);
    ASSERT(denied == 0);

    /* Wait for token refill (1+ seconds) */
    struct timespec ts;
    ts.tv_sec = 1;
    ts.tv_nsec = 100000000;  /* 1.1 seconds */
    nanosleep(&ts, NULL);

    /* Request should now be allowed after refill */
    int allowed2 = pq_rate_limiter_allow(ip);
    ASSERT(allowed2 == 1);

    pq_rate_limiter_destroy();

    PASS("test_token_refill");
}

/* Test: Cleanup removes stale entries */
TEST(test_cleanup) {
    pq_rate_limiter_init(10, 5);

    /* Add some entries */
    pq_rate_limiter_allow("192.168.1.1");
    pq_rate_limiter_allow("192.168.1.2");
    pq_rate_limiter_allow("192.168.1.3");

    /* Cleanup should not crash */
    pq_rate_limiter_cleanup();

    /* Limiter should still be functional */
    int allowed = pq_rate_limiter_allow("192.168.1.4");
    ASSERT(allowed == 1);

    pq_rate_limiter_destroy();

    PASS("test_cleanup");
}

/* Test: Same IP exhausts and refills burst independently */
TEST(test_burst_independence) {
    int burst = 2;
    pq_rate_limiter_init(50, burst);

    /* IP1 uses one token */
    pq_rate_limiter_allow("172.16.0.1");

    /* IP1 uses second token */
    pq_rate_limiter_allow("172.16.0.1");

    /* IP1 should now be rate-limited */
    int ip1_limited = pq_rate_limiter_allow("172.16.0.1");
    ASSERT(ip1_limited == 0);

    /* But IP2 should have full burst available */
    int ip2_t1 = pq_rate_limiter_allow("172.16.0.2");
    int ip2_t2 = pq_rate_limiter_allow("172.16.0.2");
    ASSERT(ip2_t1 == 1);
    ASSERT(ip2_t2 == 1);

    pq_rate_limiter_destroy();

    PASS("test_burst_independence");
}

/* Test: High request rate stays limited */
TEST(test_sustained_rate_limit) {
    int max_per_sec = 5;
    int burst = 2;
    pq_rate_limiter_init(max_per_sec, burst);

    const char *ip = "203.0.113.1";

    /* Rapid requests should hit the limit */
    int allowed_count = 0;
    for (int i = 0; i < 20; i++) {
        if (pq_rate_limiter_allow(ip)) {
            allowed_count++;
        }
    }

    /* Should allow burst + maybe a few, but not all 20 */
    ASSERT(allowed_count < 20);
    ASSERT(allowed_count >= burst);  /* At least burst should be allowed */

    pq_rate_limiter_destroy();

    PASS("test_sustained_rate_limit");
}

/* ---- Regression tests ------------------------------------------------ */

static double now_sec(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

/* Test: IPv6 clients are limited per /64, IPv4 per address (SEC-03) */
TEST(test_ipv6_prefix_keying) {
    char ip[64];
    pq_rate_limiter_init(1, 2);

    /* One host rotating through its /64 is one client */
    int ok = 0;
    for (int i = 0; i < 1000; i++) {
        snprintf(ip, sizeof(ip), "2001:db8:1:2::%x", i + 1);
        ok += pq_rate_limiter_allow(ip);
    }
    ASSERT(ok == 2);
    ASSERT(pq_rate_limiter_allow("2001:db8:1:2:ffff:ffff:ffff:ffff") == 0);
    ASSERT(pq_rate_limiter_allow("2001:db8:1:3::1") == 1);   /* next /64 */

    /* IPv4 per address; the IPv4-mapped form is the same client */
    ASSERT(pq_rate_limiter_allow("192.0.2.1") == 1);
    ASSERT(pq_rate_limiter_allow("::ffff:192.0.2.1") == 1);
    ASSERT(pq_rate_limiter_allow("192.0.2.1") == 0);
    ASSERT(pq_rate_limiter_allow("192.0.2.2") == 1);

    /* Not an address: cannot be keyed, refused */
    ASSERT(pq_rate_limiter_allow("unknown") == 0);
    ASSERT(pq_rate_limiter_allow(NULL) == 0);
    ASSERT(pq_rate_limiter_tracked_ips() == 4);

    pq_rate_limiter_destroy();
    ASSERT(pq_rate_limiter_allow("unknown") == 1);           /* disabled */
    PASS("test_ipv6_prefix_keying");
}

/* Test: a full table forgets its oldest client instead of refusing new
 * ones, and a client that is being limited stays limited (SEC-03) */
TEST(test_table_full_evicts_oldest) {
    const int max_tracked = 65536;
    char ip[64];

    pq_rate_limiter_init(1, 1);            /* a used token takes 1 s to refill */
    uint64_t ev0 = pq_rate_limiter_evictions();
    ASSERT(pq_rate_limiter_allow("198.51.100.7") == 1);
    ASSERT(pq_rate_limiter_allow("198.51.100.7") == 0);

    double start = now_sec();
    int limited_got_in = 0;
    for (int i = 0; i < max_tracked + 1000; i++) {
        snprintf(ip, sizeof(ip), "2001:db8:%x:%x::1", i >> 16, i & 0xffff);
        ASSERT(pq_rate_limiter_allow(ip) == 1);   /* never locked out */
        if (i % 1000 == 0)
            limited_got_in += pq_rate_limiter_allow("198.51.100.7");
    }
    double took = now_sec() - start;

    ASSERT(pq_rate_limiter_tracked_ips() == max_tracked);
    ASSERT(pq_rate_limiter_evictions() - ev0 == 1001);
    /* at most the tokens that refilled meanwhile (none if it took < 1 s) */
    ASSERT(limited_got_in <= (int)took);

    /* Once buckets have refilled, cleanup forgets everything */
    struct timespec ts = { 1, 200 * 1000 * 1000 };
    nanosleep(&ts, NULL);
    pq_rate_limiter_cleanup();
    ASSERT(pq_rate_limiter_tracked_ips() == 0);

    pq_rate_limiter_destroy();
    PASS("test_table_full_evicts_oldest");
}

/* Test: re-init reconfigures in place and keeps per-IP state */
TEST(test_reinit_keeps_state) {
    pq_rate_limiter_init(1, 2);
    ASSERT(pq_rate_limiter_allow("198.51.100.1") == 1);
    ASSERT(pq_rate_limiter_allow("198.51.100.1") == 1);
    ASSERT(pq_rate_limiter_allow("198.51.100.1") == 0);

    /* Reconfiguring must not hand an exhausted client a fresh burst */
    pq_rate_limiter_init(1, 2);
    ASSERT(pq_rate_limiter_allow("198.51.100.1") == 0);

    /* Smaller burst clamps existing buckets */
    ASSERT(pq_rate_limiter_allow("198.51.100.2") == 1);   /* 1 token left */
    pq_rate_limiter_reinit(1, 1);
    ASSERT(pq_rate_limiter_allow("198.51.100.2") == 1);
    ASSERT(pq_rate_limiter_allow("198.51.100.2") == 0);

    /* reinit(0) disables: everything allowed */
    pq_rate_limiter_reinit(0, 0);
    ASSERT(pq_rate_limiter_allow("198.51.100.1") == 1);
    ASSERT(pq_rate_limiter_tracked_ips() == 0);

    /* burst <= 0 defaults to 2x rate (was computed from the raw argument) */
    pq_rate_limiter_init(0, 0);            /* rate 100, burst 200 */
    int ok = 0;
    for (int i = 0; i < 150; i++)
        ok += pq_rate_limiter_allow("198.51.100.3");
    ASSERT(ok == 150);

    /* Over-long keys are not IPs */
    char longip[128];
    memset(longip, '1', sizeof(longip) - 1);
    longip[sizeof(longip) - 1] = '\0';
    ASSERT(pq_rate_limiter_allow(longip) == 0);

    pq_rate_limiter_destroy();
    PASS("test_reinit_keeps_state");
}

/* Test: init/reinit/destroy/cleanup while workers call allow() */
#define RL_WORKERS 4
static atomic_int rl_stop;

static void *rl_worker(void *arg)
{
    int id = *(const int *)arg;
    char ip[32];
    unsigned n = 0;
    while (!atomic_load(&rl_stop)) {
        snprintf(ip, sizeof(ip), "172.16.%d.%u", id, n++ % 200);
        (void)pq_rate_limiter_allow(ip);
    }
    return NULL;
}

TEST(test_concurrent_reconfigure) {
    pq_rate_limiter_init(1000, 2000);
    atomic_store(&rl_stop, 0);

    pthread_t th[RL_WORKERS];
    int ids[RL_WORKERS];
    for (int i = 0; i < RL_WORKERS; i++) {
        ids[i] = i;
        ASSERT(pthread_create(&th[i], NULL, rl_worker, &ids[i]) == 0);
    }

    for (int i = 0; i < 300; i++) {
        switch (i % 4) {
        case 0: pq_rate_limiter_init(100 + i, 0); break;
        case 1: pq_rate_limiter_cleanup(); break;
        case 2: pq_rate_limiter_destroy(); break;
        default: pq_rate_limiter_reinit(50, 60); break;
        }
    }

    atomic_store(&rl_stop, 1);
    for (int i = 0; i < RL_WORKERS; i++)
        pthread_join(th[i], NULL);

    pq_rate_limiter_destroy();
    PASS("test_concurrent_reconfigure");
}

/* Run all rate limiter tests */
int run_rate_limiter_tests(void) {
    test_init_and_allow();
    test_burst_limit();
    test_different_ips();
    test_token_refill();
    test_cleanup();
    test_burst_independence();
    test_sustained_rate_limit();
    test_ipv6_prefix_keying();
    test_table_full_evicts_oldest();
    test_reinit_keeps_state();
    test_concurrent_reconfigure();

    return 0;
}
