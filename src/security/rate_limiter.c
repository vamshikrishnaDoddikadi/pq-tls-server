/**
 * @file rate_limiter.c
 * @brief Token bucket rate limiter with per-client tracking
 * @author Vamshi Krishna Doddikadi
 *
 * Concurrency: all state is protected by one statically initialized mutex
 * that is never destroyed, so init/reinit/destroy may be called while
 * worker threads are inside pq_rate_limiter_allow().
 *
 * Keys are 16 raw address bytes: IPv4 (and IPv4-mapped IPv6) per address,
 * other IPv6 per /64, since one IPv6 host usually controls a whole /64.
 * The hash is seeded at random so clients cannot pick colliding keys.
 *
 * Memory is bounded by MAX_TRACKED_IPS. When the table is full, the least
 * recently seen entry makes room for the new client and is counted in
 * pq_rate_limiter_evictions(); filling the table therefore neither locks
 * new clients out nor frees a client that is still being limited (that one
 * is recently seen). pq_rate_limiter_cleanup() (the health check thread
 * calls it every 10 s) removes entries that no longer carry state.
 */

#include "rate_limiter.h"
#include "cidr.h"
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <limits.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/random.h>

#define MAX_TRACKED_IPS 65536
#define HASH_BUCKETS    16384
#define STALE_SECONDS   300  /* Remove clients not seen for 5 minutes */
#define IPV6_KEY_BYTES  8    /* IPv6 clients are limited per /64 */

typedef struct ip_entry {
    uint8_t           key[16];
    double            tokens;
    struct timespec   last_seen;
    struct ip_entry  *next;            /* hash chain */
    struct ip_entry  *newer, *older;   /* recency list */
} ip_entry_t;

static pthread_mutex_t rl_lock = PTHREAD_MUTEX_INITIALIZER;

static struct {
    ip_entry_t      *buckets[HASH_BUCKETS];
    ip_entry_t      *newest, *oldest;
    uint64_t         seed[2];
    int              max_per_sec;
    int              burst;
    int              initialized;
    int              tracked;              /* entries in buckets[] */
    uint64_t         evictions;            /* entries dropped for room */
} rl;

static const uint8_t v4mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff };

/* 16-byte key for a client address; -1 if it is not an IP address. */
static int client_key(const char *ip, uint8_t key[16]) {
    if (!ip || strnlen(ip, 64) >= 64 || pq_cidr_parse_addr(ip, key) < 0)
        return -1;
    if (memcmp(key, v4mapped, sizeof(v4mapped)) != 0)
        memset(key + IPV6_KEY_BYTES, 0, 16 - IPV6_KEY_BYTES);
    return 0;
}

static inline uint64_t mix64(uint64_t x) {
    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static inline unsigned int hash_key(const uint8_t key[16]) {
    uint64_t a, b;
    memcpy(&a, key, 8);
    memcpy(&b, key + 8, 8);
    return (unsigned int)(mix64(mix64(a ^ rl.seed[0]) ^ b ^ rl.seed[1]) & (HASH_BUCKETS - 1));
}

static double time_diff_sec(const struct timespec *a, const struct timespec *b) {
    double d = (double)(b->tv_sec - a->tv_sec) + (double)(b->tv_nsec - a->tv_nsec) / 1e9;
    return (d < 0.0) ? 0.0 : d; /* Clamp to non-negative */
}

/* Recency list and hash chain maintenance. Caller holds rl_lock. */
static void lru_unlink(ip_entry_t *e) {
    if (e->newer) e->newer->older = e->older; else rl.newest = e->older;
    if (e->older) e->older->newer = e->newer; else rl.oldest = e->newer;
}

static void lru_push(ip_entry_t *e) {
    e->newer = NULL;
    e->older = rl.newest;
    if (rl.newest) rl.newest->newer = e; else rl.oldest = e;
    rl.newest = e;
}

static void remove_entry(ip_entry_t *e) {
    ip_entry_t **pp = &rl.buckets[hash_key(e->key)];
    while (*pp != e) pp = &(*pp)->next;
    *pp = e->next;
    lru_unlink(e);
    rl.tracked--;
}

/*
 * An entry can be dropped without losing information once its bucket has
 * refilled to the burst size (a fresh entry would look identical), or when
 * it has not been seen for STALE_SECONDS. Caller holds rl_lock.
 */
static int entry_evictable(const ip_entry_t *e, const struct timespec *now) {
    double idle = time_diff_sec(&e->last_seen, now);
    if (idle > STALE_SECONDS)
        return 1;
    return e->tokens + idle * (double)rl.max_per_sec >= (double)rl.burst;
}

static void free_all_locked(void) {
    ip_entry_t *e = rl.newest;
    while (e) {
        ip_entry_t *older = e->older;
        free(e);
        e = older;
    }
    memset(rl.buckets, 0, sizeof(rl.buckets));
    rl.newest = rl.oldest = NULL;
    rl.tracked = 0;
}

void pq_rate_limiter_init(int max_per_sec, int burst) {
    int mps = max_per_sec > 0 ? max_per_sec : 100;
    int b = burst > 0 ? burst : (mps > INT_MAX / 2 ? INT_MAX : mps * 2);

    pthread_mutex_lock(&rl_lock);
    rl.max_per_sec = mps;
    rl.burst = b;

    if (rl.initialized) {
        /* Reconfiguration keeps per-client state; clamp to the new burst */
        for (ip_entry_t *e = rl.newest; e; e = e->older) {
            if (e->tokens > (double)b)
                e->tokens = (double)b;
        }
    } else if (getrandom(rl.seed, sizeof(rl.seed), GRND_NONBLOCK) != (ssize_t)sizeof(rl.seed)) {
        /* The table is empty, so a new hash seed is safe. Without entropy
         * (early boot) any per-process value beats a fixed one. */
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        rl.seed[0] = mix64((uint64_t)ts.tv_nsec ^ (uint64_t)(uintptr_t)&ts);
        rl.seed[1] = mix64(rl.seed[0] ^ (uint64_t)ts.tv_sec);
    }
    rl.initialized = 1;
    pthread_mutex_unlock(&rl_lock);
}

__attribute__((hot))
int pq_rate_limiter_allow(const char *ip) {
    uint8_t key[16];
    int keyed = client_key(ip, key) == 0;

    pthread_mutex_lock(&rl_lock);

    if (__builtin_expect(!rl.initialized, 0)) {
        pthread_mutex_unlock(&rl_lock);
        return 1;
    }
    if (__builtin_expect(!keyed, 0)) {
        pthread_mutex_unlock(&rl_lock);
        return 0;               /* not an IP address: cannot be limited */
    }

    unsigned int idx = hash_key(key);
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);

    ip_entry_t *entry = rl.buckets[idx];
    while (entry && memcmp(entry->key, key, sizeof(key)) != 0)
        entry = entry->next;

    if (entry) {
        lru_unlink(entry);
    } else {
        if (rl.tracked >= MAX_TRACKED_IPS) {
            /* Table full: reuse the least recently seen entry */
            entry = rl.oldest;
            remove_entry(entry);
            rl.evictions++;
        } else {
            entry = malloc(sizeof(*entry));
            if (__builtin_expect(!entry, 0)) {
                pthread_mutex_unlock(&rl_lock);
                return 0;       /* fail closed */
            }
        }
        memcpy(entry->key, key, sizeof(key));
        entry->tokens = (double)rl.burst;
        entry->last_seen = now;
        entry->next = rl.buckets[idx];
        rl.buckets[idx] = entry;
        rl.tracked++;
    }
    lru_push(entry);

    /* Refill tokens based on elapsed time */
    double elapsed = time_diff_sec(&entry->last_seen, &now);
    entry->tokens += elapsed * rl.max_per_sec;
    if (__builtin_expect(entry->tokens > rl.burst, 0)) entry->tokens = rl.burst;
    entry->last_seen = now;

    /* Check if we have a token */
    int allowed = 0;
    if (__builtin_expect(entry->tokens >= 1.0, 1)) {
        entry->tokens -= 1.0;
        allowed = 1;
    }

    pthread_mutex_unlock(&rl_lock);
    return allowed;
}

void pq_rate_limiter_cleanup(void) {
    pthread_mutex_lock(&rl_lock);
    if (rl.initialized) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        ip_entry_t *e = rl.oldest;
        while (e) {
            ip_entry_t *newer = e->newer;
            if (entry_evictable(e, &now)) {
                remove_entry(e);
                free(e);
            }
            e = newer;
        }
    }
    pthread_mutex_unlock(&rl_lock);
}

void pq_rate_limiter_destroy(void) {
    pthread_mutex_lock(&rl_lock);
    free_all_locked();
    rl.initialized = 0;
    pthread_mutex_unlock(&rl_lock);
}

void pq_rate_limiter_reinit(int max_per_sec, int burst) {
    if (max_per_sec > 0)
        pq_rate_limiter_init(max_per_sec, burst > 0 ? burst : 0);
    else
        pq_rate_limiter_destroy();
}

int pq_rate_limiter_tracked_ips(void) {
    pthread_mutex_lock(&rl_lock);
    int n = rl.tracked;
    pthread_mutex_unlock(&rl_lock);
    return n;
}

uint64_t pq_rate_limiter_evictions(void) {
    pthread_mutex_lock(&rl_lock);
    uint64_t n = rl.evictions;
    pthread_mutex_unlock(&rl_lock);
    return n;
}
