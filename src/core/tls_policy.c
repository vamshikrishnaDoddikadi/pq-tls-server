/**
 * @file tls_policy.c
 * @brief TLS key-exchange group policy: probing, filtering and PQ detection
 * @author Vamshi Krishna Doddikadi
 */

#include "tls_policy.h"

#include <openssl/err.h>
#include <openssl/ssl.h>

#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* Substrings (lower-case) that identify post-quantum KEM groups as named by
 * OpenSSL >= 3.5 and by oqs-provider. */
static const char *const pq_markers[] = {
    "mlkem", "kyber", "frodo", "bike", "hqc", "mceliece", NULL
};

static int contains_ci(const char *haystack, const char *needle) {
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        if (strncasecmp(p, needle, nlen) == 0) return 1;
    }
    return 0;
}

int pq_tls_group_is_pq(const char *group_name) {
    if (!group_name || !group_name[0]) return 0;
    for (int i = 0; pq_markers[i]; i++) {
        if (contains_ci(group_name, pq_markers[i])) return 1;
    }
    return 0;
}

/* Copy the next group token from *p into tok, advancing *p past it.
 * Tokens are separated by ':' (and '/' for OpenSSL 3.5 tuples); leading
 * '?' (optional) and '*' (key-share) markers are stripped and reported in
 * *prefix (may be NULL), and *tuple (may be NULL) is set to 1 when a '/'
 * precedes the token. Returns 0 when the list is exhausted. */
static int next_token_ex(const char **p, char *tok, size_t tok_len,
                         char *prefix, size_t prefix_len, int *tuple) {
    const char *s = *p;
    int slash = 0;
    while (*s == ':' || *s == '/' || isspace((unsigned char)*s)) {
        if (*s == '/') slash = 1;
        s++;
    }
    if (!*s) { *p = s; return 0; }

    const char *start = s;
    while (*s && *s != ':' && *s != '/') s++;
    const char *end = s;
    while (end > start && isspace((unsigned char)end[-1])) end--;
    const char *name = start;
    while (name < end && (*name == '?' || *name == '*')) name++;

    if (prefix && prefix_len) {
        size_t plen = (size_t)(name - start);
        if (plen >= prefix_len) plen = prefix_len - 1;
        memcpy(prefix, start, plen);
        prefix[plen] = '\0';
    }
    if (tuple) *tuple = slash;
    size_t len = (size_t)(end - name);
    if (len >= tok_len) len = tok_len - 1;
    memcpy(tok, name, len);
    tok[len] = '\0';
    *p = s;
    return 1;
}

static int next_token(const char **p, char *tok, size_t tok_len) {
    return next_token_ex(p, tok, tok_len, NULL, 0, NULL);
}

/* OpenSSL >= 3.5 keyword for its own default list. */
static int is_default_keyword(const char *tok) { return strcasecmp(tok, "DEFAULT") == 0; }

static int probe_list(const char *list) {
    SSL_CTX *probe = SSL_CTX_new(TLS_server_method());
    int ok = probe && SSL_CTX_set1_groups_list(probe, list) == 1;
    SSL_CTX_free(probe);
    ERR_clear_error();
    return ok;
}

/* OpenSSL >= 3.5 group syntax: '/' tuples and '*' key-share prefixes. */
static int tuples_supported(void) {
    return probe_list("*secp256r1/secp384r1");
}

/* On OpenSSL >= 3.5 the DEFAULT list starts with X25519MLKEM768 whenever
 * the providers implement it. */
static int default_has_pq(void) {
    return OpenSSL_version_num() >= 0x30500000L && probe_list("DEFAULT") &&
           probe_list("X25519MLKEM768");
}

/* OpenSSL accepts several names for the NIST curves. Map them to one
 * canonical spelling so aliases compare equal on every OpenSSL version
 * (3.0 rejects a list containing an alias twice, 3.5+ silently drops it).
 * Hybrid/PQ group names have no aliases; names compare case-insensitively. */
static const char *canonical_group(const char *name) {
    static const char *const aliases[][2] = {
        { "prime256v1", "secp256r1" }, { "P-256", "secp256r1" },
        { "P-384", "secp384r1" },      { "P-521", "secp521r1" },
        { "prime192v1", "secp192r1" }, { "P-192", "secp192r1" },
        { "P-224", "secp224r1" },
    };
    for (size_t i = 0; i < sizeof(aliases) / sizeof(aliases[0]); i++) {
        if (strcasecmp(name, aliases[i][0]) == 0) return aliases[i][1];
    }
    return name;
}

/* 1 if @p list removes @p name with a "-name" entry (OpenSSL >= 3.5). */
static int list_removes(const char *list, const char *name) {
    char tok[128];
    const char *p = list;
    while (next_token(&p, tok, sizeof(tok)))
        if (tok[0] == '-' && strcasecmp(canonical_group(tok + 1), canonical_group(name)) == 0)
            return 1;
    return 0;
}

/* The post-quantum group of OpenSSL's DEFAULT list (>= 3.5). */
#define DEFAULT_PQ_GROUP "X25519MLKEM768"

int pq_tls_groups_have_pq(const char *groups) {
    if (!groups) return 0;
    char tok[128];
    const char *p = groups;
    while (next_token(&p, tok, sizeof(tok))) {
        if (tok[0] == '-' || list_removes(groups, tok)) continue;
        if (pq_tls_group_is_pq(tok)) return 1;
        if (is_default_keyword(tok) && default_has_pq() &&
            !list_removes(groups, DEFAULT_PQ_GROUP)) return 1;
    }
    return 0;
}

#define MAX_TRACKED_GROUPS 64

static int group_seen(char seen[][128], int n, const char *name) {
    const char *c = canonical_group(name);
    for (int i = 0; i < n; i++) {
        if (strcasecmp(seen[i], c) == 0) return 1;
    }
    return 0;
}

static void group_remember(char seen[][128], int *n, const char *name) {
    if (*n >= MAX_TRACKED_GROUPS) return;
    snprintf(seen[*n], 128, "%s", canonical_group(name));
    (*n)++;
}

/* 1 if the list can be applied verbatim: it names no group twice and every
 * entry is supported on its own (OpenSSL >= 3.5 accepts a list in which a
 * "?name" entry is unknown and silently leaves it out). */
static int list_is_clean(const char *list) {
    char seen[MAX_TRACKED_GROUPS][128];
    int n = 0;
    char tok[128];
    const char *p = list;
    while (next_token(&p, tok, sizeof(tok))) {
        if (tok[0] == '-') return 0;                 /* resolved below */
        if (!is_default_keyword(tok) && !probe_list(tok)) return 0;
        if (group_seen(seen, n, tok) || n >= MAX_TRACKED_GROUPS) return 0;
        group_remember(seen, &n, tok);
    }
    return 1;
}

static void append_list(char *buf, size_t len, const char *item) {
    if (!buf || len == 0) return;
    size_t used = strlen(buf);
    if (used + (used ? 1 : 0) + strlen(item) >= len) return;
    if (used) buf[used++] = ':';
    memcpy(buf + used, item, strlen(item) + 1);
}

int pq_tls_resolve_groups(const char *requested, int pq_only,
                          char *out, size_t out_len, pq_tls_dropped_t *dropped) {
    if (!requested || !out || out_len == 0) return -1;
    out[0] = '\0';
    if (dropped) memset(dropped, 0, sizeof(*dropped));

    int count = 0;
    char tok[128], prefix[8];
    const char *p;

    /* Fast path: the whole list is valid and nothing needs filtering. */
    if (!pq_only && requested[0] && strlen(requested) < out_len &&
        probe_list(requested) && list_is_clean(requested)) {
        memcpy(out, requested, strlen(requested) + 1);
        p = requested;
        while (next_token(&p, tok, sizeof(tok))) count++;
        return count;
    }

    SSL_CTX *probe = SSL_CTX_new(TLS_server_method());
    char *candidate = malloc(out_len);
    if (!probe || !candidate) {
        SSL_CTX_free(probe);
        free(candidate);
        ERR_clear_error();
        return -1;
    }
    /* Keep tuple boundaries and prefixes where OpenSSL understands them
     * (>= 3.5); older versions get a plain colon-separated list. */
    const int tuples = tuples_supported();

    char kept[MAX_TRACKED_GROUPS][128];
    int nkept = 0, tuple = 0, boundary = 0, kept_default = 0;
    p = requested;
    while (next_token_ex(&p, tok, sizeof(tok), prefix, sizeof(prefix), &tuple)) {
        if (!tok[0]) continue;
        boundary |= tuple;        /* a tuple boundary survives dropped entries */

        /* "-name" (OpenSSL >= 3.5) removes a group. Applied here to the
         * names listed; passed on only after DEFAULT, whose members only
         * OpenSSL knows. It is not a group of its own. */
        const int removal = tok[0] == '-';
        if (removal && (pq_only || !kept_default)) continue;
        if (!removal && list_removes(requested, tok)) continue;
        /* require_pq: DEFAULT stands for its post-quantum group. */
        if (pq_only && is_default_keyword(tok) && default_has_pq() &&
            !list_removes(requested, DEFAULT_PQ_GROUP))
            snprintf(tok, sizeof(tok), "%s", DEFAULT_PQ_GROUP);

        if (pq_only && !pq_tls_group_is_pq(tok)) {
            if (dropped) append_list(dropped->classical, sizeof(dropped->classical), tok);
            continue;
        }
        if (!removal && (group_seen(kept, nkept, tok) || nkept >= MAX_TRACKED_GROUPS)) {
            if (dropped) append_list(dropped->duplicate, sizeof(dropped->duplicate), tok);
            continue;
        }
        /* Unsupported by the loaded providers (or unknown name). The
         * combined list must remain acceptable to OpenSSL as well. */
        int n = snprintf(candidate, out_len, "%s%s%s%s", out,
                         out[0] ? (tuples && boundary ? "/" : ":") : "",
                         tuples ? prefix : "", tok);
        if ((!removal && SSL_CTX_set1_groups_list(probe, tok) != 1) || n < 0 ||
            (size_t)n >= out_len || SSL_CTX_set1_groups_list(probe, candidate) != 1) {
            if (dropped) append_list(dropped->unsupported, sizeof(dropped->unsupported), tok);
            continue;
        }
        memcpy(out, candidate, (size_t)n + 1);
        boundary = 0;
        if (removal) continue;
        kept_default |= is_default_keyword(tok);
        group_remember(kept, &nkept, tok);
        count++;
    }

    free(candidate);
    SSL_CTX_free(probe);
    /* Probing failures leave entries on this thread's error queue. */
    ERR_clear_error();
    return count;
}

const char *pq_tls_negotiated_group(SSL *ssl) {
    if (!ssl) return "unknown";
#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    const char *name = SSL_get0_group_name(ssl);
    if (name) return name;
#endif
    int gid = SSL_get_negotiated_group(ssl);
    if (gid == 0 || gid == NID_undef) return "unknown";
    const char *n = SSL_group_to_name(ssl, gid);
    return n ? n : "unknown";
}

int pq_tls_alpn_select_http1(SSL *ssl, const unsigned char **out,
                             unsigned char *outlen, const unsigned char *in,
                             unsigned int inlen, void *arg) {
    (void)ssl;
    (void)arg;
    static const unsigned char server_protos[] = "\x08http/1.1\x08http/1.0";
    unsigned char *sel = NULL;
    unsigned char sel_len = 0;

    if (!in || inlen == 0) return SSL_TLSEXT_ERR_NOACK;
    if (SSL_select_next_proto(&sel, &sel_len, server_protos,
                              sizeof(server_protos) - 1, in, inlen)
            != OPENSSL_NPN_NEGOTIATED) {
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    }
    *out = sel;
    *outlen = sel_len;
    return SSL_TLSEXT_ERR_OK;
}
