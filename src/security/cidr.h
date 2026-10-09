/**
 * @file cidr.h
 * @brief IPv4/IPv6 address and CIDR range parsing and matching
 * @author Vamshi Krishna Doddikadi
 *
 * Addresses are held as 16 bytes. IPv4 is stored IPv4-mapped
 * (::ffff:a.b.c.d) with the prefix shifted by 96, so "10.0.0.0/8" matches
 * both "10.1.2.3" and the dual-stack form "::ffff:10.1.2.3".
 */

#ifndef PQ_CIDR_H
#define PQ_CIDR_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t net[16];    /* network address, host bits cleared */
    uint8_t prefix;     /* 0..128 (IPv4: 96 + n) */
} pq_cidr_t;

/**
 * Parse an IPv4 or IPv6 address (no prefix) into 16 bytes.
 * @return 32 for IPv4, 128 for IPv6, -1 if not an address.
 */
int pq_cidr_parse_addr(const char *ip, uint8_t out[16]);

/**
 * Parse "addr" or "addr/prefix". The prefix must be 1-3 decimal digits in
 * range for the family (0-32 for IPv4, 0-128 for IPv6).
 * @return 0 on success, -1 if invalid.
 */
int pq_cidr_parse(const char *s, pq_cidr_t *out);

/** 1 if @p addr lies inside @p c. */
int pq_cidr_match(const pq_cidr_t *c, const uint8_t addr[16]);

/** 1 if @p addr lies inside any of the @p n ranges. */
int pq_cidr_list_match(const pq_cidr_t *list, int n, const uint8_t addr[16]);

/**
 * Format @p addr as text: dotted quad for IPv4-mapped addresses, RFC 5952
 * form otherwise. @p out should hold at least 46 bytes.
 * @return 0 on success, -1 if @p out is too small.
 */
int pq_cidr_format_addr(const uint8_t addr[16], char *out, size_t out_len);

#endif /* PQ_CIDR_H */
