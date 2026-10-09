/**
 * @file cidr.c
 * @brief IPv4/IPv6 address and CIDR range parsing and matching
 * @author Vamshi Krishna Doddikadi
 */

#include "cidr.h"

#include <string.h>
#include <arpa/inet.h>

static const uint8_t v4mapped_prefix[12] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
};

int pq_cidr_parse_addr(const char *s, uint8_t out[16]) {
    struct in_addr a4;
    struct in6_addr a6;

    if (!s) return -1;
    if (inet_pton(AF_INET, s, &a4) == 1) {
        memcpy(out, v4mapped_prefix, sizeof(v4mapped_prefix));
        memcpy(out + 12, &a4.s_addr, 4);        /* network byte order */
        return 32;
    }
    if (inet_pton(AF_INET6, s, &a6) == 1) {
        memcpy(out, a6.s6_addr, 16);
        return 128;
    }
    return -1;
}

static void apply_prefix(uint8_t addr[16], int prefix) {
    for (int i = 0; i < 16; i++) {
        int bits = prefix - i * 8;
        if (bits >= 8) continue;
        if (bits <= 0) addr[i] = 0;
        else addr[i] &= (uint8_t)(0xFFu << (8 - bits));
    }
}

int pq_cidr_parse(const char *s, pq_cidr_t *out) {
    if (!s || !out) return -1;

    char ip_buf[64];
    size_t len = strnlen(s, sizeof(ip_buf));
    if (len == 0 || len >= sizeof(ip_buf)) return -1;   /* empty or too long */
    memcpy(ip_buf, s, len + 1);

    int prefix_len = -1;
    char *slash = strchr(ip_buf, '/');
    if (slash) {
        *slash = '\0';
        const char *p = slash + 1;
        size_t digits = strlen(p);
        if (digits == 0 || digits > 3) return -1;
        prefix_len = 0;
        for (; *p; p++) {
            if (*p < '0' || *p > '9') return -1;
            prefix_len = prefix_len * 10 + (*p - '0');
        }
    }

    uint8_t addr[16];
    int max_prefix = pq_cidr_parse_addr(ip_buf, addr);
    if (max_prefix < 0) return -1;
    if (prefix_len < 0) prefix_len = max_prefix;
    if (prefix_len > max_prefix) return -1;

    /* IPv4 prefixes apply to the low 32 bits of the mapped address */
    int prefix = (max_prefix == 32) ? 96 + prefix_len : prefix_len;
    apply_prefix(addr, prefix);
    memcpy(out->net, addr, 16);
    out->prefix = (uint8_t)prefix;
    return 0;
}

int pq_cidr_match(const pq_cidr_t *c, const uint8_t addr[16]) {
    int full = c->prefix / 8;
    int rem = c->prefix % 8;

    if (full > 0 && memcmp(addr, c->net, (size_t)full) != 0) return 0;
    if (rem) {
        uint8_t mask = (uint8_t)(0xFFu << (8 - rem));
        if ((addr[full] & mask) != c->net[full]) return 0;
    }
    return 1;
}

int pq_cidr_list_match(const pq_cidr_t *list, int n, const uint8_t addr[16]) {
    for (int i = 0; i < n; i++) {
        if (pq_cidr_match(&list[i], addr)) return 1;
    }
    return 0;
}

int pq_cidr_format_addr(const uint8_t addr[16], char *out, size_t out_len) {
    const char *r;
    if (memcmp(addr, v4mapped_prefix, sizeof(v4mapped_prefix)) == 0)
        r = inet_ntop(AF_INET, addr + 12, out, (socklen_t)out_len);
    else
        r = inet_ntop(AF_INET6, addr, out, (socklen_t)out_len);
    return r ? 0 : -1;
}
