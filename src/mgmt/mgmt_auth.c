/**
 * @file mgmt_auth.c
 * @brief PBKDF2-SHA256 password hashing and session token management
 */

#include "mgmt_auth.h"
#include "../core/server_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/params.h>
#include <openssl/core_names.h>

#define PBKDF2_ITERATIONS  600000
#define PBKDF2_SALT_LEN    16
#define PBKDF2_KEY_LEN     32

typedef struct {
    char     token[MGMT_TOKEN_HEX_LEN + 1];
    char     username[64];
    time_t   created_at;
    time_t   last_active;
} mgmt_session_t;

static struct {
    mgmt_session_t sessions[MGMT_MAX_SESSIONS];
    pthread_mutex_t mutex;
    int             initialized;
} auth;

static void hex_encode(const unsigned char *in, size_t in_len, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < in_len; i++) {
        out[i * 2]     = digits[in[i] >> 4];
        out[i * 2 + 1] = digits[in[i] & 0x0f];
    }
    out[in_len * 2] = '\0';
}

/* ---- One-time first-run setup token ----
 * Until an admin account exists, /api/auth/setup would let anyone who can
 * reach the dashboard create it. The setup token is generated at startup,
 * printed to the server log only, and required to complete setup. */
static char g_setup_token[33];
static pthread_mutex_t g_setup_lock = PTHREAD_MUTEX_INITIALIZER;

const char *mgmt_auth_setup_token_init(void) {
    pthread_mutex_lock(&g_setup_lock);
    if (!g_setup_token[0]) {
        unsigned char raw[16];
        if (RAND_bytes(raw, sizeof(raw)) == 1) hex_encode(raw, sizeof(raw), g_setup_token);
        OPENSSL_cleanse(raw, sizeof(raw));
    }
    pthread_mutex_unlock(&g_setup_lock);
    return g_setup_token;
}

int mgmt_auth_setup_token_check(const char *token) {
    int ok = 0;
    pthread_mutex_lock(&g_setup_lock);
    size_t n = strlen(g_setup_token);
    if (n == 32 && token && strlen(token) == n)
        ok = CRYPTO_memcmp(token, g_setup_token, n) == 0;
    pthread_mutex_unlock(&g_setup_lock);
    return ok;
}

void mgmt_auth_setup_token_clear(void) {
    pthread_mutex_lock(&g_setup_lock);
    OPENSSL_cleanse(g_setup_token, sizeof(g_setup_token));
    g_setup_token[0] = '\0';
    pthread_mutex_unlock(&g_setup_lock);
}

static int hex_decode(const char *in, unsigned char *out, size_t out_max) {
    /* SECURITY: Validate input parameters and hex character format explicitly */
    if (!in || !out || out_max == 0) return -1;

    size_t in_len = strlen(in);
    if (in_len == 0 || in_len % 2 != 0 || in_len / 2 > out_max) return -1;

    /* Validate each character is valid hex before attempting decode */
    for (size_t i = 0; i < in_len; i++) {
        char c = in[i];
        if (!((c >= '0' && c <= '9') ||
              (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) {
            return -1;
        }
    }

    /* Decode hex string to bytes */
    for (size_t i = 0; i < in_len / 2; i++) {
        unsigned int byte;
        if (sscanf(in + i * 2, "%2x", &byte) != 1) return -1;
        out[i] = (unsigned char)byte;
    }
    return (int)(in_len / 2);
}

void mgmt_auth_init(void) {
    memset(&auth, 0, sizeof(auth));
    pthread_mutex_init(&auth.mutex, NULL);
    auth.initialized = 1;
}

int mgmt_auth_hash_password(const char *password, char *out, size_t out_size) {
    if (!password || !out || out_size < 128) return -1;

    unsigned char salt[PBKDF2_SALT_LEN];
    if (RAND_bytes(salt, PBKDF2_SALT_LEN) != 1) return -1;

    unsigned char derived[PBKDF2_KEY_LEN];
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                           salt, PBKDF2_SALT_LEN,
                           PBKDF2_ITERATIONS, EVP_sha256(),
                           PBKDF2_KEY_LEN, derived) != 1) {
        return -1;
    }

    /* Format: iterations$salt_hex$key_hex */
    char salt_hex[PBKDF2_SALT_LEN * 2 + 1];
    char key_hex[PBKDF2_KEY_LEN * 2 + 1];
    hex_encode(salt, PBKDF2_SALT_LEN, salt_hex);
    hex_encode(derived, PBKDF2_KEY_LEN, key_hex);

    snprintf(out, out_size, "%d$%s$%s", PBKDF2_ITERATIONS, salt_hex, key_hex);
    return 0;
}

int mgmt_auth_verify_password(const char *password, const char *stored_hash) {
    if (!password || !stored_hash) return 0;

    /* Parse: iterations$salt_hex$key_hex */
    int iterations = 0;
    char salt_hex[64] = {0}, key_hex[128] = {0};

    /* Find first $ */
    const char *p1 = strchr(stored_hash, '$');
    if (!p1) return 0;
    {
        char *endptr = NULL;
        long itmp = strtol(stored_hash, &endptr, 10);
        if (endptr != p1 || itmp <= 0) return 0;
        iterations = (int)itmp;
    }

    const char *p2 = strchr(p1 + 1, '$');
    if (!p2) return 0;

    size_t salt_hex_len = (size_t)(p2 - p1 - 1);
    if (salt_hex_len >= sizeof(salt_hex)) return 0;
    memcpy(salt_hex, p1 + 1, salt_hex_len);
    salt_hex[salt_hex_len] = '\0';

    size_t key_hex_len = strlen(p2 + 1);
    if (key_hex_len >= sizeof(key_hex)) return 0;
    memcpy(key_hex, p2 + 1, key_hex_len);
    key_hex[key_hex_len] = '\0';

    /* Decode salt */
    unsigned char salt[PBKDF2_SALT_LEN];
    int salt_len = hex_decode(salt_hex, salt, sizeof(salt));
    if (salt_len <= 0) return 0;

    /* Decode stored key */
    unsigned char stored_key[PBKDF2_KEY_LEN];
    int key_len = hex_decode(key_hex, stored_key, sizeof(stored_key));
    if (key_len <= 0) return 0;

    /* Derive key from password with same salt */
    unsigned char derived[PBKDF2_KEY_LEN];
    if (PKCS5_PBKDF2_HMAC(password, (int)strlen(password),
                           salt, salt_len,
                           iterations, EVP_sha256(),
                           key_len, derived) != 1) {
        return 0;
    }

    /* Constant-time comparison */
    return CRYPTO_memcmp(derived, stored_key, (size_t)key_len) == 0 ? 1 : 0;
}

int mgmt_auth_create_session(const char *username, char *token_out) {
    if (!auth.initialized || !username || !token_out) return -1;

    unsigned char token_bytes[MGMT_TOKEN_BYTES];
    if (RAND_bytes(token_bytes, MGMT_TOKEN_BYTES) != 1) return -1;

    char token_hex[MGMT_TOKEN_HEX_LEN + 1];
    hex_encode(token_bytes, MGMT_TOKEN_BYTES, token_hex);

    pthread_mutex_lock(&auth.mutex);

    /* Find empty or oldest slot */
    int slot = -1;
    time_t oldest = 0;
    int oldest_idx = 0;
    int found_oldest = 0;

    for (int i = 0; i < MGMT_MAX_SESSIONS; i++) {
        if (auth.sessions[i].token[0] == '\0') {
            slot = i;
            break;
        }
        if (!found_oldest || auth.sessions[i].last_active < oldest) {
            oldest = auth.sessions[i].last_active;
            oldest_idx = i;
            found_oldest = 1;
        }
    }

    if (slot < 0) slot = oldest_idx; /* Evict oldest */

    mgmt_session_t *s = &auth.sessions[slot];
    memcpy(s->token, token_hex, MGMT_TOKEN_HEX_LEN + 1);
    snprintf(s->username, sizeof(s->username), "%s", username);
    s->username[sizeof(s->username) - 1] = '\0';
    s->created_at = time(NULL);
    s->last_active = s->created_at;

    pthread_mutex_unlock(&auth.mutex);

    memcpy(token_out, token_hex, MGMT_TOKEN_HEX_LEN + 1);
    return 0;
}

int mgmt_auth_validate_session(const char *token) {
    if (!auth.initialized || !token || strlen(token) != MGMT_TOKEN_HEX_LEN)
        return 0;

    pthread_mutex_lock(&auth.mutex);
    time_t now = time(NULL);
    int valid = 0;

    for (int i = 0; i < MGMT_MAX_SESSIONS; i++) {
        mgmt_session_t *s = &auth.sessions[i];
        if (s->token[0] == '\0') continue;

        /* Check expiry */
        if (now - s->last_active > MGMT_SESSION_TTL_SEC) {
            memset(s, 0, sizeof(*s));
            continue;
        }

        if (CRYPTO_memcmp(s->token, token, MGMT_TOKEN_HEX_LEN) == 0) {
            s->last_active = now; /* Sliding expiry */
            valid = 1;
            break;
        }
    }

    pthread_mutex_unlock(&auth.mutex);
    return valid;
}

void mgmt_auth_destroy_session(const char *token) {
    if (!auth.initialized || !token) return;

    pthread_mutex_lock(&auth.mutex);
    for (int i = 0; i < MGMT_MAX_SESSIONS; i++) {
        if (auth.sessions[i].token[0] &&
            CRYPTO_memcmp(auth.sessions[i].token, token, MGMT_TOKEN_HEX_LEN) == 0) {
            memset(&auth.sessions[i], 0, sizeof(auth.sessions[i]));
            break;
        }
    }
    pthread_mutex_unlock(&auth.mutex);
}

int mgmt_auth_needs_setup(const pq_server_config_t *cfg) {
    return (cfg->mgmt_admin_user[0] == '\0' || cfg->mgmt_admin_pass_hash[0] == '\0');
}

/* ========================================================================
 * TOTP 2FA — RFC 6238 (HMAC-SHA1, 6-digit, 30-second time step)
 * ======================================================================== */

static const char BASE32_ALPHABET[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

static int base32_decode(const char *in, unsigned char *out, size_t out_max) {
    size_t in_len = strlen(in);
    size_t bitbuf = 0;
    int bitcount = 0;
    size_t out_pos = 0;

    for (size_t i = 0; i < in_len; i++) {
        char c = (char)toupper((unsigned char)in[i]);
        if (c == '=') break; /* padding */
        if (c == ' ' || c == '-') continue;   /* grouped form shown by many apps */
        const char *p = c ? strchr(BASE32_ALPHABET, c) : NULL;
        if (!p) return -1;
        bitbuf = (bitbuf << 5) | (unsigned int)(p - BASE32_ALPHABET);
        bitcount += 5;
        if (bitcount >= 8) {
            bitcount -= 8;
            if (out_pos >= out_max) return -1;
            out[out_pos++] = (unsigned char)(bitbuf >> bitcount);
        }
    }
    return (int)out_pos;
}

static void base32_encode(const unsigned char *in, size_t in_len, char *out) {
    size_t bitbuf = 0;
    int bitcount = 0;
    size_t out_pos = 0;
    for (size_t i = 0; i < in_len; i++) {
        bitbuf = (bitbuf << 8) | in[i];
        bitcount += 8;
        while (bitcount >= 5) {
            bitcount -= 5;
            out[out_pos++] = BASE32_ALPHABET[(bitbuf >> bitcount) & 0x1F];
        }
    }
    if (bitcount > 0) {
        out[out_pos++] = BASE32_ALPHABET[(bitbuf << (5 - bitcount)) & 0x1F];
    }
    out[out_pos] = '\0';
}

int mgmt_auth_totp_generate_secret(char *out, size_t out_size) {
    if (!out || out_size < MGMT_TOTP_BASE32_LEN + 1) return -1;
    unsigned char secret[MGMT_TOTP_SECRET_BYTES];
    if (RAND_bytes(secret, MGMT_TOTP_SECRET_BYTES) != 1) return -1;
    base32_encode(secret, MGMT_TOTP_SECRET_BYTES, out);
    return 0;
}

/* 1 if code is valid for one of the time steps around now (+-window);
 * *step_out gets that step. */
static int totp_match(const char *code, const char *secret_b32, uint64_t *step_out) {
    if (!code || !secret_b32 || strlen(code) != MGMT_TOTP_DIGITS) return 0;
    for (const char *c = code; *c; c++)
        if (*c < '0' || *c > '9') return 0;

    /* Decode base32 secret */
    unsigned char key[MGMT_TOTP_SECRET_BYTES];
    int key_len = base32_decode(secret_b32, key, sizeof(key));
    if (key_len <= 0) return 0;

    unsigned long code_val = strtoul(code, NULL, 10);

    /* Compute current time step (RFC 6238 §4.1) */
    uint64_t counter = (uint64_t)time(NULL) / MGMT_TOTP_PERIOD;

    /* Try ±window steps to tolerate clock skew */
    for (int offset = -MGMT_TOTP_WINDOW; offset <= MGMT_TOTP_WINDOW; offset++) {
        uint64_t step = counter + (uint64_t)(int64_t)offset;
        uint64_t s = step;
        /* Convert counter to big-endian 8 bytes */
        unsigned char msg[8];
        for (int i = 7; i >= 0; i--) {
            msg[i] = (unsigned char)(s & 0xFF);
            s >>= 8;
        }

        /* HMAC-SHA1(key, msg) */
        unsigned char hmac[20]; /* SHA1 digest = 20 bytes */
        size_t hmac_len = sizeof(hmac);
        int ok = 0;

        EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
        if (mac) {
            EVP_MAC_CTX *mctx = EVP_MAC_CTX_new(mac);
            OSSL_PARAM params[] = {
                OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST,
                                                 "SHA1", 0),
                OSSL_PARAM_END
            };
            if (EVP_MAC_init(mctx, key, (size_t)key_len, params)
                && EVP_MAC_update(mctx, msg, sizeof(msg))
                && EVP_MAC_final(mctx, hmac, &hmac_len, sizeof(hmac))) {
                ok = 1;
            }
            EVP_MAC_CTX_free(mctx);
            EVP_MAC_free(mac);
        }

        if (!ok) continue;

        /* Dynamic truncation (RFC 4226 §5.3) */
        int offset_dt = hmac[hmac_len - 1] & 0x0F;
        unsigned int binary =
            ((unsigned int)(hmac[offset_dt] & 0x7F) << 24) |
            ((unsigned int)(hmac[offset_dt + 1]) << 16) |
            ((unsigned int)(hmac[offset_dt + 2]) << 8) |
            ((unsigned int)(hmac[offset_dt + 3]));

        unsigned int totp = binary % 1000000;
        if (code_val == totp) {
            OPENSSL_cleanse(key, sizeof(key));
            *step_out = step;
            return 1;
        }
    }
    OPENSSL_cleanse(key, sizeof(key));
    return 0;
}

int mgmt_auth_totp_verify(const char *code, const char *secret_b32) {
    uint64_t step;
    return totp_match(code, secret_b32, &step);
}

int mgmt_auth_is_totp_enabled(const pq_server_config_t *cfg) {
    return (cfg && cfg->mgmt_totp_secret[0] != '\0');
}

/* ── Login rate limiter (C-1 fix) ──────────────────────────────────── */
#define MGMT_LOGIN_MAX_TRACKED 256

typedef struct {
    char           ip[64];          /* source key: IPv4 address or IPv6 /64 */
    int            fail_count;      /* failures in the current window */
    int            strikes;         /* lockouts so far (the 2nd and later escalate) */
    time_t         last_fail;
    time_t         blocked_until;
    int            active;
} login_tracker_t;

static struct {
    login_tracker_t entries[MGMT_LOGIN_MAX_TRACKED];
    pthread_mutex_t lock;
} login_rl = { .lock = PTHREAD_MUTEX_INITIALIZER };

/* An entry whose state has run out completely: reusing it loses nothing. */
static int tracker_expired(const login_tracker_t *e, time_t now) {
    if (e->blocked_until > now) return 0;
    if (e->strikes > 0 && now - e->blocked_until <= MGMT_LOGIN_ESCALATED_SEC) return 0;
    return e->fail_count == 0 || now - e->last_fail > MGMT_LOGIN_WINDOW_SEC;
}

void mgmt_auth_source_key(const char *ip, char *out, size_t cap) {
    struct in6_addr a;
    char buf[INET6_ADDRSTRLEN];
    if (strchr(ip, ':') && inet_pton(AF_INET6, ip, &a) == 1) {
        memset(a.s6_addr + 8, 0, 8);
        if (inet_ntop(AF_INET6, &a, buf, sizeof(buf))) {
            snprintf(out, cap, "%s/64", buf);
            return;
        }
    }
    snprintf(out, cap, "%s", ip);
}

int mgmt_auth_login_rate_check(const char *ip, int success) {
    char key[64];
    mgmt_auth_source_key(ip ? ip : "?", key, sizeof(key));
    pthread_mutex_lock(&login_rl.lock);
    time_t now = time(NULL);
    login_tracker_t *e = NULL, *spare = NULL, *victim = NULL;

    for (int i = 0; i < MGMT_LOGIN_MAX_TRACKED; i++) {
        login_tracker_t *t = &login_rl.entries[i];
        if (t->active && strcmp(t->ip, key) == 0) { e = t; break; }
        if (!t->active || tracker_expired(t, now)) {
            if (!spare) spare = t;
        } else if (!victim ||                       /* unblocked first, then oldest */
                   (victim->blocked_until > now) > (t->blocked_until > now) ||
                   ((victim->blocked_until > now) == (t->blocked_until > now) &&
                    t->last_fail < victim->last_fail)) {
            victim = t;
        }
    }
    if (!e && success) {                /* nothing recorded for this source */
        pthread_mutex_unlock(&login_rl.lock);
        return 1;
    }
    /* A source with no recorded failures is never refused: when the table
     * is full it takes the place of the least recently failed source (an
     * unblocked one if there is any). A shared overflow bucket would let a
     * few hundred addresses lock the admin out from everywhere else. */
    if (!e) {
        e = spare ? spare : victim;
        memset(e, 0, sizeof(*e));
        e->active = 1;
        snprintf(e->ip, sizeof(e->ip), "%s", key);
    }

    int allowed = 1;
    if (success) {
        memset(e, 0, sizeof(*e));
    } else if (e->blocked_until > now) {
        allowed = 0;
    } else {
        if (e->strikes > 0 && now - e->blocked_until > MGMT_LOGIN_ESCALATED_SEC)
            e->strikes = 0;             /* long quiet since the last lockout */
        if (now - e->last_fail > MGMT_LOGIN_WINDOW_SEC) e->fail_count = 0;
        e->last_fail = now;
        if (++e->fail_count >= MGMT_LOGIN_MAX_ATTEMPTS) {
            e->fail_count = 0;
            e->blocked_until = now + (e->strikes++ ? MGMT_LOGIN_ESCALATED_SEC
                                                   : MGMT_LOGIN_LOCKOUT_SEC);
            allowed = 0;
        }
    }
    pthread_mutex_unlock(&login_rl.lock);
    return allowed;
}

/* ── TOTP replay protection (H-6 fix) ─────────────────────────────── */
/* RFC 6238 §5.2: a code is used at most once, so remember the last
 * accepted time step and accept only later ones. A code stays valid for
 * the whole +-window, so remembering code values for a while is not
 * enough. */
static pthread_mutex_t g_totp_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_totp_last_step;

int mgmt_auth_totp_verify_nr(const char *code, const char *secret_b32) {
    uint64_t step;
    if (!totp_match(code, secret_b32, &step)) return 0;
    pthread_mutex_lock(&g_totp_lock);
    int ok = step > g_totp_last_step;
    if (ok) g_totp_last_step = step;
    pthread_mutex_unlock(&g_totp_lock);
    return ok;
}

/* ── Audit logging (M-13 fix) ────────────────────────────────────── */

/* Client-supplied text for a log field: control characters, quotes,
 * backslashes and non-ASCII bytes become \xHH, so a value can neither
 * start a new log line nor end its quoted field. */
static void audit_escape(char *out, size_t cap, const char *in) {
    size_t j = 0;
    for (; *in && j + 5 < cap; in++) {
        unsigned char c = (unsigned char)*in;
        if (c < 0x20 || c >= 0x7f || c == '"' || c == '\\')
            j += (size_t)snprintf(out + j, cap - j, "\\x%02x", c);
        else
            out[j++] = (char)c;
    }
    out[j] = '\0';
}

void mgmt_auth_audit_log(const char *ip, const char *username, const char *event) {
    int failure = strstr(event, "FAIL") || strstr(event, "BLOCKED");
    if (strcmp(event, "LOGIN_BLOCKED") == 0) {
        /* refused without a password check: at most one line a second */
        static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
        static time_t last;
        pthread_mutex_lock(&lk);
        time_t now = time(NULL);
        int skip = now == last;
        last = now;
        pthread_mutex_unlock(&lk);
        if (skip) return;
    }
    char user[64 * 4 + 1], addr[64 * 4 + 1];
    audit_escape(user, sizeof(user), username ? username : "?");
    audit_escape(addr, sizeof(addr), ip ? ip : "?");
    pq_server_log((failure ? PQ_LOG_WARN : PQ_LOG_INFO) | PQ_LOG_ALWAYS,
           "AUDIT event=%s ip=%s user=\"%s\"", event, addr, user);
}

void mgmt_auth_cleanup(void) {
    if (!auth.initialized) return;
    auth.initialized = 0; /* Prevent new callers from entering */
    pthread_mutex_lock(&auth.mutex);
    memset(auth.sessions, 0, sizeof(auth.sessions));
    pthread_mutex_unlock(&auth.mutex);
    pthread_mutex_destroy(&auth.mutex);
}
