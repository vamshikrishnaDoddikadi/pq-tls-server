/**
 * @file acl.c
 * @brief IP-based access control with CIDR support (IPv4 and IPv6)
 * @author Vamshi Krishna Doddikadi
 */

#include "acl.h"
#include "cidr.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <pthread.h>

/*
 * Every entry is a pq_cidr_t (see cidr.h): IPv4 ranges are stored
 * IPv4-mapped, which makes "10.0.0.0/8" match both "10.1.2.3" and
 * "::ffff:10.1.2.3".
 */
typedef pq_cidr_t acl_entry_t;

static struct {
    acl_entry_t     entries[PQ_ACL_MAX_ENTRIES];
    int             count;
    pq_acl_mode_t   mode;
    int             initialized;
} acl;

/* Initialized once, never destroyed: safe against concurrent checks */
static pthread_mutex_t acl_lock = PTHREAD_MUTEX_INITIALIZER;

void pq_acl_init(pq_acl_mode_t mode) {
    pthread_mutex_lock(&acl_lock);
    acl.count = 0;
    acl.mode = mode;
    acl.initialized = 1;
    pthread_mutex_unlock(&acl_lock);
}

int pq_acl_add(const char *ip_or_cidr) {
    acl_entry_t e;
    if (pq_cidr_parse(ip_or_cidr, &e) < 0) {
        fprintf(stderr, "acl: invalid entry '%s', skipping\n",
                ip_or_cidr ? ip_or_cidr : "(null)");
        return -1;
    }

    pthread_mutex_lock(&acl_lock);
    if (!acl.initialized || acl.count >= PQ_ACL_MAX_ENTRIES) {
        pthread_mutex_unlock(&acl_lock);
        return -1;
    }
    acl.entries[acl.count++] = e;
    pthread_mutex_unlock(&acl_lock);
    return 0;
}

int pq_acl_replace(pq_acl_mode_t mode, const char entries[][64], int count) {
    if (count < 0 || count > PQ_ACL_MAX_ENTRIES || (count > 0 && !entries))
        return -1;

    acl_entry_t *tmp = NULL;
    if (count > 0) {
        tmp = malloc((size_t)count * sizeof(*tmp));
        if (!tmp)
            return -1;
    }

    for (int i = 0; i < count; i++) {
        /* entries[i] is a char[64]; require termination within it */
        if (memchr(entries[i], '\0', 64) == NULL ||
            pq_cidr_parse(entries[i], &tmp[i]) < 0) {
            fprintf(stderr, "acl: invalid entry #%d, ACL not changed\n", i);
            free(tmp);
            return -1;
        }
    }

    pthread_mutex_lock(&acl_lock);
    if (count > 0)
        memcpy(acl.entries, tmp, (size_t)count * sizeof(*tmp));
    acl.count = count;
    acl.mode = mode;
    acl.initialized = 1;
    pthread_mutex_unlock(&acl_lock);

    free(tmp);
    return 0;
}

int pq_acl_check(const char *client_ip) {
    uint8_t addr[16];
    int parsed = client_ip ? pq_cidr_parse_addr(client_ip, addr) : -1;

    pthread_mutex_lock(&acl_lock);

    pq_acl_mode_t mode = acl.initialized ? acl.mode : PQ_ACL_MODE_DISABLED;
    if (mode != PQ_ACL_MODE_ALLOWLIST && mode != PQ_ACL_MODE_BLOCKLIST) {
        pthread_mutex_unlock(&acl_lock);
        return 1;
    }

    if (parsed < 0) {
        pthread_mutex_unlock(&acl_lock);
        /* Unparseable: fail closed for allowlists, cannot match a blocklist */
        return mode == PQ_ACL_MODE_BLOCKLIST;
    }

    int matched = pq_cidr_list_match(acl.entries, acl.count, addr);

    pthread_mutex_unlock(&acl_lock);

    return (mode == PQ_ACL_MODE_ALLOWLIST) ? matched : !matched;
}

void pq_acl_destroy(void) {
    pthread_mutex_lock(&acl_lock);
    acl.count = 0;
    acl.mode = PQ_ACL_MODE_DISABLED;
    acl.initialized = 0;
    pthread_mutex_unlock(&acl_lock);
}

void pq_acl_clear(void) {
    pthread_mutex_lock(&acl_lock);
    acl.count = 0;
    pthread_mutex_unlock(&acl_lock);
}

void pq_acl_reinit(pq_acl_mode_t mode) {
    pq_acl_init(mode);
}
