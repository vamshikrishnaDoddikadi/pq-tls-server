/**
 * @file config_writer.c
 * @brief Saves settings changed through the management API into the INI file
 *
 * The file is edited, not regenerated: the keys whose value changed are
 * replaced in place (keeping their inline comments) or added at the end of
 * their section, and every other line is kept, so comments, settings the API
 * does not manage and values that came from the command line are not
 * touched. The result is written to a temporary file of its own, read back
 * with the configuration loader and compared with what was meant to be
 * written before it is renamed over the original.
 */

#define _POSIX_C_SOURCE 200809L

#include "config_writer.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>

#define SET_ERR(...) do { if (err && errlen) snprintf(err, errlen, __VA_ARGS__); } while (0)

#define MAX_FILE_SIZE (4 * 1024 * 1024)
#define VALS_CAP      32768           /* all values of one key, '\n'-separated */

/* ======================================================================== */
/* Keys the writer manages                                                   */
/* ======================================================================== */

typedef enum {
    K_STR, K_INT, K_U16, K_BOOL,
    K_MINVER, K_LEVEL, K_PMODE, K_AMODE,          /* enums with names */
    K_BACKENDS, K_PROXIES, K_ACL                  /* repeatable keys  */
} kind_t;

typedef struct {
    const char *section;
    const char *key;
    kind_t      kind;
    size_t      off;
} key_def_t;

#define F(field) offsetof(pq_server_config_t, field)
static const key_def_t KEYS[] = {
    { "listen",     "address",            K_STR,      F(bind_address) },
    { "listen",     "port",               K_U16,      F(listen_port) },
    { "listen",     "trusted_proxy",      K_PROXIES,  0 },
    { "tls",        "cert",               K_STR,      F(cert_file) },
    { "tls",        "key",                K_STR,      F(key_file) },
    { "tls",        "ca",                 K_STR,      F(ca_file) },
    { "tls",        "ocsp_response",      K_STR,      F(ocsp_response_file) },
    { "tls",        "client_auth",        K_BOOL,     F(require_client_auth) },
    { "tls",        "groups",             K_STR,      F(tls_groups) },
    { "tls",        "require_pq",         K_BOOL,     F(require_pq) },
    { "tls",        "min_version",        K_MINVER,   0 },
    { "tls",        "session_cache_size", K_INT,      F(session_cache_size) },
    { "tls",        "handshake_timeout",  K_INT,      F(handshake_timeout_ms) },
    { "upstream",   "backend",            K_BACKENDS, 0 },
    { "upstream",   "timeout",            K_INT,      F(upstream_timeout_ms) },
    { "upstream",   "connect_timeout",    K_INT,      F(upstream_connect_timeout_ms) },
    { "upstream",   "mode",               K_PMODE,    0 },
    { "upstream",   "tls_ca",             K_STR,      F(backend_tls_ca) },
    { "upstream",   "tls_cert",           K_STR,      F(backend_tls_cert) },
    { "upstream",   "tls_key",            K_STR,      F(backend_tls_key) },
    { "upstream",   "tls_verify",         K_BOOL,     F(backend_tls_verify) },
    { "server",     "workers",            K_INT,      F(worker_threads) },
    { "server",     "max_connections",    K_INT,      F(max_connections) },
    { "server",     "drain_timeout",      K_INT,      F(drain_timeout_ms) },
    { "server",     "daemonize",          K_BOOL,     F(daemonize) },
    { "server",     "pid_file",           K_STR,      F(pid_file) },
    { "logging",    "file",               K_STR,      F(log_file) },
    { "logging",    "level",              K_LEVEL,    0 },
    { "logging",    "access_log",         K_BOOL,     F(access_log) },
    { "logging",    "json",               K_BOOL,     F(json_logging) },
    { "health",     "port",               K_INT,      F(health_port) },
    { "rate_limit", "per_ip",             K_INT,      F(rate_limit_per_ip) },
    { "rate_limit", "burst",              K_INT,      F(rate_limit_burst) },
    { "acl",        "mode",               K_AMODE,    0 },
    { "acl",        "entry",              K_ACL,      0 },
    { "mgmt",       "enabled",            K_BOOL,     F(mgmt_enabled) },
    { "mgmt",       "admin_user",         K_STR,      F(mgmt_admin_user) },
    { "mgmt",       "admin_pass_hash",    K_STR,      F(mgmt_admin_pass_hash) },
    { "mgmt",       "totp_secret",        K_STR,      F(mgmt_totp_secret) },
    { "mgmt",       "cert_store",         K_STR,      F(cert_store_path) },
};
#undef F
#define NKEYS (sizeof(KEYS) / sizeof(KEYS[0]))

int pq_config_format_backend(const pq_upstream_t *u, char *buf, size_t len) {
    int n;
    if (strncmp(u->host, "unix:", 5) == 0) {
        n = snprintf(buf, len, "%s", u->host);
        if (n >= 0 && (size_t)n < len && u->weight != 1)
            n += snprintf(buf + n, len - (size_t)n, ";weight=%d", u->weight);
    } else {
        int v6 = strchr(u->host, ':') != NULL;
        n = snprintf(buf, len, "%s%s%s%s:%u", u->use_tls ? "tls://" : "",
                     v6 ? "[" : "", u->host, v6 ? "]" : "", u->port);
        if (n >= 0 && (size_t)n < len && u->weight != 1)
            n += snprintf(buf + n, len - (size_t)n, ";weight=%d", u->weight);
        if (n >= 0 && (size_t)n < len && u->use_tls && u->sni[0])
            n += snprintf(buf + n, len - (size_t)n, ";sni=%s", u->sni);
    }
    return (n < 0 || (size_t)n >= len) ? -1 : 0;
}

/* Append one value; values must not contain control characters, which
 * would let a caller inject extra lines (e.g. a new admin_pass_hash). */
static int add_val(char *out, size_t cap, size_t *len, int *n, const char *s) {
    for (const char *p = s; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20 || c == 0x7f) return -1;
    }
    int w = snprintf(out + *len, cap - *len, "%s%s", *n ? "\n" : "", s);
    if (w < 0 || (size_t)w >= cap - *len) return -1;
    *len += (size_t)w;
    (*n)++;
    return 0;
}

/* All values of key k in c, '\n'-separated, into out.
 * @return the number of values, -1 on an invalid or oversized value. */
static int fmt_key(const pq_server_config_t *c, const key_def_t *k, char *out, size_t cap) {
    const char *field = (const char *)c + k->off;
    size_t len = 0;
    int n = 0;
    char one[1024];
    out[0] = '\0';
#define ADD(s) do { if (add_val(out, cap, &len, &n, (s)) != 0) return -1; } while (0)
    switch (k->kind) {
    case K_STR:  ADD(field); break;
    case K_INT:  snprintf(one, sizeof(one), "%d", *(const int *)(const void *)field); ADD(one); break;
    case K_U16:  snprintf(one, sizeof(one), "%u", *(const uint16_t *)(const void *)field); ADD(one); break;
    case K_BOOL: ADD(*(const int *)(const void *)field ? "true" : "false"); break;
    case K_MINVER: ADD(c->tls_min_version == 0x0303 ? "1.2" : "1.3"); break;
    case K_LEVEL: {
        static const char *const names[] = { "debug", "info", "warn", "error" };
        int l = c->log_level < 0 ? 0 : (c->log_level > 3 ? 3 : c->log_level);
        ADD(names[l]);
        break;
    }
    case K_PMODE: ADD(c->proxy_mode == PQ_PROXY_MODE_TCP ? "tcp" : "http"); break;
    case K_AMODE:
        ADD(c->acl_mode == PQ_ACL_MODE_ALLOWLIST ? "allowlist" :
            c->acl_mode == PQ_ACL_MODE_BLOCKLIST ? "blocklist" : "disabled");
        break;
    case K_BACKENDS:
        for (int i = 0; i < c->upstream_count; i++) {
            if (pq_config_format_backend(&c->upstreams[i], one, sizeof(one)) != 0) return -1;
            ADD(one);
        }
        break;
    case K_PROXIES:
        for (int i = 0; i < c->forwarding_proxy_count; i++) ADD(c->forwarding_proxies[i]);
        break;
    case K_ACL:
        for (int i = 0; i < c->acl_count; i++) ADD(c->acl_entries[i]);
        break;
    }
#undef ADD
    return n;
}

/* ======================================================================== */
/* Line editing                                                              */
/* ======================================================================== */

typedef struct {
    char  **v;
    size_t  n, cap;
} lines_t;

static int lines_insert(lines_t *l, size_t at, const char *s, size_t len) {
    if (l->n == l->cap) {
        size_t cap = l->cap ? l->cap * 2 : 64;
        char **v = realloc(l->v, cap * sizeof(*v));
        if (!v) return -1;
        l->v = v;
        l->cap = cap;
    }
    char *copy = malloc(len + 1);
    if (!copy) return -1;
    memcpy(copy, s, len);
    copy[len] = '\0';
    memmove(l->v + at + 1, l->v + at, (l->n - at) * sizeof(*l->v));
    l->v[at] = copy;
    l->n++;
    return 0;
}

static int lines_push(lines_t *l, const char *s) { return lines_insert(l, l->n, s, strlen(s)); }

static void lines_free(lines_t *l) {
    for (size_t i = 0; i < l->n; i++) {
        /* lines may hold a password hash or a TOTP secret */
        memset(l->v[i], 0, strlen(l->v[i]));
        free(l->v[i]);
    }
    free(l->v);
    memset(l, 0, sizeof(*l));
}

typedef struct {
    const key_def_t *k;
    char *vals;         /* '\n'-separated */
    int   count;
    int   emitted;
} change_t;

typedef struct {
    const char *text;   /* the file as it was */
    size_t      len;
} orig_t;

/* Trim in place, like the loader does. */
static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
    return s;
}

enum { L_OTHER, L_SECTION, L_KEY };

/* Classify the line p[0..len): a section header (its name into section), a
 * "key = value" line (its key into key) or anything else. */
static int classify(const char *p, size_t len, char *section, size_t scap,
                    char *key, size_t kcap) {
    char buf[4096];
    snprintf(buf, sizeof(buf), "%.*s", (int)(len < sizeof(buf) ? len : sizeof(buf) - 1), p);
    char *t = trim(buf);
    if (t[0] == '[' && strchr(t, ']')) {
        *strchr(t, ']') = '\0';
        snprintf(section, scap, "%s", trim(t + 1));
        return L_SECTION;
    }
    if (t[0] && t[0] != '#' && t[0] != ';' && strchr(t, '=')) {
        *strchr(t, '=') = '\0';
        snprintf(key, kcap, "%s", trim(t));
        return L_KEY;
    }
    return L_OTHER;
}

/* Inline comment of the "key = value   # note" line p[0..len) the way the
 * loader cuts it (a '#' after whitespace), with the whitespace before it;
 * *vlen: the length of the line up to it. */
static const char *inline_comment(const char *p, size_t len, size_t *vlen) {
    const char *eq = memchr(p, '=', len), *end = p + len;
    for (const char *c = eq ? eq + 1 : end; c < end; c++) {
        if (*c == '#' && isspace((unsigned char)c[-1])) {
            while (c > eq + 1 && isspace((unsigned char)c[-1])) c--;
            *vlen = (size_t)(c - p);
            return c;
        }
    }
    *vlen = len;
    return end;
}

/* The inline comment to keep on the new line of key k with value v: that of
 * the key's line in the file (of a repeatable key: of its line with the same
 * value), "" if none. */
static void old_comment(const orig_t *o, const key_def_t *k, const char *v, size_t vl,
                        char *out, size_t cap) {
    char section[64] = "", key[64];
    out[0] = '\0';
    for (const char *p = o->text, *end = o->text + o->len; p < end; ) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t len = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (classify(p, len, section, sizeof(section), key, sizeof(key)) == L_KEY &&
            strcmp(section, k->section) == 0 && strcmp(key, k->key) == 0) {
            size_t upto;
            const char *c = inline_comment(p, len, &upto);
            const char *val = (const char *)memchr(p, '=', len) + 1;
            while (val < p + upto && isspace((unsigned char)*val)) val++;
            while (upto > (size_t)(val - p) && isspace((unsigned char)p[upto - 1])) upto--;
            int same = (size_t)(p + upto - val) == vl && memcmp(val, v, vl) == 0;
            if (k->kind < K_BACKENDS || same) {
                snprintf(out, cap, "%.*s", (int)(p + len - c), c);
                return;
            }
        }
        p = nl ? nl + 1 : end;
    }
}

/* Insert "key = value" lines of change ch at position *at. */
static int emit(lines_t *out, size_t *at, change_t *ch, const orig_t *o) {
    ch->emitted = 1;
    const char *p = ch->vals;
    for (int i = 0; i < ch->count; i++) {
        const char *nl = strchr(p, '\n');
        size_t vlen = nl ? (size_t)(nl - p) : strlen(p);
        char line[4096], note[2048];
        old_comment(o, ch->k, p, vlen, note, sizeof(note));
        int w = snprintf(line, sizeof(line), "%s = %.*s%s", ch->k->key, (int)vlen, p, note);
        if (w >= 1022)   /* the loader reads lines of up to 1023 characters */
            w = snprintf(line, sizeof(line), "%s = %.*s", ch->k->key, (int)vlen, p);
        if (w < 0 || (size_t)w >= sizeof(line)) return -1;
        if (lines_insert(out, (*at)++, line, (size_t)w) != 0) return -1;
        p = nl ? nl + 1 : p + vlen;
    }
    return 0;
}

static int flush_section(lines_t *out, size_t at, const char *section,
                         change_t *ch, int nch, const orig_t *o) {
    for (int i = 0; i < nch; i++) {
        if (!ch[i].emitted && strcmp(ch[i].k->section, section) == 0 &&
            emit(out, &at, &ch[i], o) != 0)
            return -1;
    }
    return 0;
}

/* Rebuild the file content: original lines, changed keys replaced in place
 * (all occurrences of a repeatable key collapse into the new list), keys not
 * present yet added at the end of their section or in a new section. */
static int edit_lines(const char *orig, size_t orig_len, change_t *ch, int nch, lines_t *out) {
    char section[64] = "", next[64] = "", key[64];
    size_t insert_at = 0;
    const char *p = orig, *end = orig + orig_len;
    const orig_t o = { orig, orig_len };

    while (p < end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t len = nl ? (size_t)(nl - p) : (size_t)(end - p);
        int kind = classify(p, len, next, sizeof(next), key, sizeof(key));

        if (kind == L_SECTION) {
            if (flush_section(out, insert_at, section, ch, nch, &o) != 0) return -1;
            memcpy(section, next, sizeof(section));
            if (lines_insert(out, out->n, p, len) != 0) return -1;
            insert_at = out->n;
        } else if (kind == L_KEY) {
            int hit = -1;
            for (int i = 0; i < nch && hit < 0; i++)
                if (strcmp(ch[i].k->section, section) == 0 && strcmp(ch[i].k->key, key) == 0)
                    hit = i;
            if (hit >= 0) {
                if (!ch[hit].emitted) {
                    size_t at = out->n;
                    if (emit(out, &at, &ch[hit], &o) != 0) return -1;
                }
            } else if (lines_insert(out, out->n, p, len) != 0) {
                return -1;
            }
            insert_at = out->n;
        } else if (lines_insert(out, out->n, p, len) != 0) {
            return -1;
        }
        p = nl ? nl + 1 : end;
    }
    if (flush_section(out, insert_at, section, ch, nch, &o) != 0) return -1;

    const char *last = NULL;
    for (int i = 0; i < nch; i++) {
        if (ch[i].emitted) continue;
        if (!last || strcmp(last, ch[i].k->section) != 0) {
            char hdr[80];
            snprintf(hdr, sizeof(hdr), "[%s]", ch[i].k->section);
            if ((out->n && lines_push(out, "") != 0) || lines_push(out, hdr) != 0) return -1;
            last = ch[i].k->section;
        }
        size_t at = out->n;
        if (emit(out, &at, &ch[i], &o) != 0) return -1;
    }
    return 0;
}

/* ======================================================================== */
/* Save                                                                      */
/* ======================================================================== */

static int read_existing(const char *path, char **data, size_t *len, int *exists,
                         char *err, size_t errlen) {
    *data = NULL;
    *len = 0;
    *exists = 0;
    FILE *fp = fopen(path, "r");
    if (!fp) {
        if (errno == ENOENT) return 0;
        SET_ERR("cannot read %s: %s", path, strerror(errno));
        return -1;
    }
    *exists = 1;
    char *buf = malloc(MAX_FILE_SIZE + 1);
    if (!buf) { fclose(fp); SET_ERR("out of memory"); return -1; }
    size_t n = fread(buf, 1, MAX_FILE_SIZE + 1, fp);
    int rerr = ferror(fp);
    fclose(fp);
    if (rerr || n > MAX_FILE_SIZE) {
        free(buf);
        SET_ERR(rerr ? "cannot read %s" : "%s is too large", path);
        return -1;
    }
    buf[n] = '\0';
    *data = buf;
    *len = n;
    return 0;
}

/* The directory of path (for messages). */
static void dir_of(const char *path, char *out, size_t cap) {
    const char *slash = strrchr(path, '/');
    if (!slash) snprintf(out, cap, ".");
    else snprintf(out, cap, "%.*s", slash == path ? 1 : (int)(slash - path), path);
}

/* The first message the loader wrote, "line N: ..." for the temporary file. */
static void loader_message(const char *msgs, const char *tmp, char *out, size_t cap) {
    const char *m = msgs ? msgs : "";
    size_t n = strcspn(m, "\n");
    char pre[PATH_MAX + 48];
    int pl = snprintf(pre, sizeof(pre), "config: %s:", tmp);
    if (pl > 0 && (size_t)pl <= n && strncmp(m, pre, (size_t)pl) == 0)
        snprintf(out, cap, "line %.*s", (int)(n - (size_t)pl), m + pl);
    else if (n)
        snprintf(out, cap, "%.*s", (int)n, m);
    else
        snprintf(out, cap, "no reason given");
}

int pq_server_config_save_changes(const pq_server_config_t *live,
                                  const pq_server_config_t *base,
                                  const char *path, char *err, size_t errlen) {
    if (!live || !base || !path || !path[0]) { SET_ERR("no configuration file"); return -1; }

    int rc = -1, nch = 0, exists = 0, fd = -1;
    change_t ch[NKEYS];
    lines_t out = {0};
    char *orig = NULL, *a = malloc(VALS_CAP), *b = malloc(VALS_CAP);
    pq_server_config_t *check = malloc(sizeof(*check));
    char target[PATH_MAX], tmp[PATH_MAX + 32];
    size_t orig_len = 0;
    memset(ch, 0, sizeof(ch));
    tmp[0] = '\0';
    if (!a || !b || !check) { SET_ERR("out of memory"); goto out; }

    /* 1. What changed since the last save. */
    for (size_t i = 0; i < NKEYS; i++) {
        int na = fmt_key(live, &KEYS[i], a, VALS_CAP);
        int nb = fmt_key(base, &KEYS[i], b, VALS_CAP);
        if (na < 0) {
            SET_ERR("invalid value for [%s] %s", KEYS[i].section, KEYS[i].key);
            goto out;
        }
        if (na == nb && strcmp(a, b) == 0) continue;
        ch[nch].k = &KEYS[i];
        ch[nch].count = na;
        ch[nch].vals = strdup(a);
        if (!ch[nch].vals) { SET_ERR("out of memory"); goto out; }
        nch++;
    }
    if (nch == 0) { rc = 0; goto out; }

    /* 2. Edit the file the configuration was loaded from (through a
     *    symlink to its target). */
    if (!realpath(path, target)) {
        if (errno != ENOENT || strlen(path) >= sizeof(target)) {
            SET_ERR("cannot resolve %s: %s", path, strerror(errno));
            goto out;
        }
        snprintf(target, sizeof(target), "%s", path);
    }
    if (read_existing(target, &orig, &orig_len, &exists, err, errlen) != 0) goto out;
    if (!exists &&
        (lines_push(&out, "# PQ-TLS Server configuration") != 0 ||
         lines_push(&out, "# Settings changed in the management dashboard are saved here.") != 0)) {
        SET_ERR("out of memory");
        goto out;
    }
    if (edit_lines(orig ? orig : "", orig_len, ch, nch, &out) != 0) {
        SET_ERR("out of memory or line too long");
        goto out;
    }

    /* 3. A temporary file of this save's own next to the target (mkstemp:
     *    a new name, created exclusively, mode 0600: password hash, TOTP
     *    secret). */
    snprintf(tmp, sizeof(tmp), "%s.tmp.XXXXXX", target);
    fd = mkstemp(tmp);
    if (fd < 0) {
        int e = errno;
        char dir[PATH_MAX];
        dir_of(target, dir, sizeof(dir));
        SET_ERR("cannot write %s: cannot create a file in %s: %s", target, dir, strerror(e));
        tmp[0] = '\0';
        goto out;
    }
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)fchmod(fd, 0600);
    FILE *fp = fdopen(fd, "w");
    if (!fp) { SET_ERR("cannot write %s: %s", target, strerror(errno)); close(fd); goto out; }
    for (size_t i = 0; i < out.n; i++) fprintf(fp, "%s\n", out.v[i]);
    int werr = ferror(fp) || fflush(fp) != 0 || fsync(fileno(fp)) != 0;
    int e = errno;
    if (fclose(fp) != 0 && !werr) { werr = 1; e = errno; }
    if (werr) { SET_ERR("cannot write %s: %s", target, strerror(e)); goto out; }

    /* 4. Read it back: it must load, and every changed key must come back
     *    with the value that was written. The loader's messages (this thread's
     *    error stream) go into the answer. */
    char *msgs = NULL;
    size_t msgs_len = 0;
    FILE *es = open_memstream(&msgs, &msgs_len);
    pq_server_config_set_error_stream(es);
    pq_server_config_defaults(check);
    int loaded = pq_server_config_load(check, tmp) == 0;
    pq_server_config_set_error_stream(NULL);
    if (es) fclose(es);
    if (!loaded) {
        char why[512];
        loader_message(msgs, tmp, why, sizeof(why));
        SET_ERR("the edited configuration would not load (%s); %s was not changed", why, target);
    }
    free(msgs);
    if (!loaded) goto out;
    for (int i = 0; i < nch; i++) {
        int n = fmt_key(check, ch[i].k, a, VALS_CAP);
        if (n != ch[i].count || strcmp(a, ch[i].vals) != 0) {
            SET_ERR("[%s] %s would not read back as written; %s was not changed",
                    ch[i].k->section, ch[i].k->key, target);
            goto out;
        }
    }

    if (rename(tmp, target) != 0) {
        SET_ERR("cannot replace %s: %s", target, strerror(errno));
        goto out;
    }
    tmp[0] = '\0';
    rc = 0;

out:
    if (tmp[0]) unlink(tmp);
    for (int i = 0; i < nch; i++) {
        if (ch[i].vals) { memset(ch[i].vals, 0, strlen(ch[i].vals)); free(ch[i].vals); }
    }
    lines_free(&out);
    if (orig) { memset(orig, 0, orig_len); free(orig); }
    free(a);
    free(b);
    free(check);
    return rc;
}

int pq_server_config_save(const pq_server_config_t *cfg, const char *path) {
    pq_server_config_t *defaults = malloc(sizeof(*defaults));
    if (!defaults) return -1;
    pq_server_config_defaults(defaults);
    int rc = pq_server_config_save_changes(cfg, defaults, path, NULL, 0);
    free(defaults);
    return rc;
}

int config_change_needs_restart(const char *section) {
    if (!section) return 1;

    /* These sections can be applied at runtime */
    if (strcmp(section, "rate_limit") == 0) return 0;
    if (strcmp(section, "acl") == 0) return 0;

    /* Everything else needs restart */
    return 1;
}
