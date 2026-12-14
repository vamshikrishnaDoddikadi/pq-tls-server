/**
 * @file crypto_registry.c
 * @brief Crypto-Agility Algorithm Registry — Implementation
 * @author Vamshi Krishna Doddikadi
 * @date 2026
 */

#include "crypto_registry.h"
#include "pq_errors.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <pthread.h>
#include <time.h>
#include <limits.h>
#include <errno.h>

#include <openssl/ssl.h>

#ifndef _WIN32
#include <dlfcn.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* ========================================================================
 * Internal Structures
 * ======================================================================== */

#define NEGOTIATION_LOG_SIZE PQ_REGISTRY_NEGOTIATION_LOG_SIZE

/* Upper bound for any provider size (keys, ciphertexts, signatures) */
#define PQ_PROVIDER_MAX_SIZE (1u << 20)

typedef struct {
    void *handle;               /* dlopen handle */
    const char *path;           /* file path (strdup'd) */
    const pq_plugin_descriptor_t *desc;
} pq_loaded_plugin_t;

struct pq_registry {
    /* --- KEM providers --- */
    const pq_kem_provider_t *kems[PQ_REGISTRY_MAX_KEM_PROVIDERS];
    size_t kem_count;

    /* --- SIG providers --- */
    const pq_sig_provider_t *sigs[PQ_REGISTRY_MAX_SIG_PROVIDERS];
    size_t sig_count;

    /* --- Combiners --- */
    const pq_hybrid_combiner_t *combiners[PQ_REGISTRY_MAX_COMBINERS];
    size_t combiner_count;

    /* --- Hybrid KEM pairs --- */
    pq_hybrid_kem_t hybrids[PQ_REGISTRY_MAX_HYBRID_KEMS];
    size_t hybrid_count;

    /* --- Preference ordering (indices into hybrids / kems / sigs) --- */
    const char *kem_preference[PQ_REGISTRY_MAX_HYBRID_KEMS];
    size_t kem_pref_count;

    const char *sig_preference[PQ_REGISTRY_MAX_SIG_PROVIDERS];
    size_t sig_pref_count;

    /* --- Policy --- */
    pq_crypto_policy_t policy;

    /* --- Negotiation audit log (ring buffer) --- */
    pq_negotiation_log_entry_t neg_log[NEGOTIATION_LOG_SIZE];
    size_t neg_log_head;
    size_t neg_log_count;
    uint64_t neg_log_total;
    pthread_mutex_t neg_log_mutex;

    /* --- Loaded plugins --- */
    pq_loaded_plugin_t plugins[PQ_REGISTRY_MAX_PLUGINS];
    size_t plugin_count;
};

/* ========================================================================
 * Helpers
 * ======================================================================== */

static uint64_t now_wall_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
}

/* Names end up in JSON (/api/algorithms) and in TLS group strings: printable
 * ASCII without quotes, backslashes or list separators, 1..63 characters. */
static bool valid_name(const char *s)
{
    if (!s || !s[0]) return false;
    size_t n = 0;
    for (; s[n]; n++) {
        unsigned char c = (unsigned char)s[n];
        if (c < 0x20 || c > 0x7e || c == '"' || c == '\\' || c == ':' || n >= 63)
            return false;
    }
    return true;
}

/* Same, but NULL / "" are allowed (optional strings such as tls_group). */
static bool valid_opt_name(const char *s)
{
    return !s || !s[0] || valid_name(s);
}

static bool valid_metadata(const char *name, const pq_algorithm_metadata_t *m)
{
    if (!m || !valid_name(name) || !m->name || strcmp(m->name, name) != 0)
        return false;
    if (!valid_opt_name(m->tls_group) || !valid_opt_name(m->oid))
        return false;
    if (m->nist_level < 0 || m->nist_level > 5)
        return false;
    return m->pk_size <= PQ_PROVIDER_MAX_SIZE && m->sk_size <= PQ_PROVIDER_MAX_SIZE &&
           m->ct_size <= PQ_PROVIDER_MAX_SIZE && m->ss_size <= PQ_PROVIDER_MAX_SIZE;
}

/* A provider must implement every operation (cleanup is optional) and
 * describe itself consistently. */
static bool valid_kem_provider(const pq_kem_provider_t *p)
{
    return p && p->name && p->metadata && p->keygen && p->encapsulate &&
           p->decapsulate && p->is_available &&
           valid_metadata(p->name(), p->metadata());
}

static bool valid_sig_provider(const pq_sig_provider_t *p)
{
    return p && p->name && p->metadata && p->keygen && p->sign && p->verify &&
           p->is_available && valid_metadata(p->name(), p->metadata());
}

/* ========================================================================
 * Lifecycle
 * ======================================================================== */

pq_registry_t *pq_registry_create(void)
{
    pq_registry_t *reg = calloc(1, sizeof(*reg));
    if (!reg) return NULL;

    pthread_mutex_init(&reg->neg_log_mutex, NULL);

    /* Sensible default policy */
    reg->policy.allow_classical_only = true;
    reg->policy.min_nist_level       = 1;
    reg->policy.log_negotiation      = true;

    return reg;
}

void pq_registry_destroy(pq_registry_t *reg)
{
    if (!reg) return;

    /* Cleanup providers */
    for (size_t i = 0; i < reg->kem_count; i++) {
        if (reg->kems[i] && reg->kems[i]->cleanup)
            reg->kems[i]->cleanup();
    }
    for (size_t i = 0; i < reg->sig_count; i++) {
        if (reg->sigs[i] && reg->sigs[i]->cleanup)
            reg->sigs[i]->cleanup();
    }

    /* Unload plugins */
#ifndef _WIN32
    for (size_t i = 0; i < reg->plugin_count; i++) {
        if (reg->plugins[i].handle)
            dlclose(reg->plugins[i].handle);
        free((void *)reg->plugins[i].path);
    }
#endif

    pthread_mutex_destroy(&reg->neg_log_mutex);
    free(reg);
}

/* ========================================================================
 * Provider Registration
 * ======================================================================== */

int pq_registry_register_kem(pq_registry_t *reg, const pq_kem_provider_t *provider)
{
    if (!reg || !valid_kem_provider(provider))
        return PQ_ERR_INVALID_PARAMETER;
    if (reg->kem_count >= PQ_REGISTRY_MAX_KEM_PROVIDERS)
        return PQ_ERR_BUFFER_TOO_SMALL;

    /* Check for duplicates */
    const char *pname = provider->name();
    for (size_t i = 0; i < reg->kem_count; i++) {
        if (strcmp(reg->kems[i]->name(), pname) == 0)
            return PQ_ERR_INVALID_PARAMETER; /* duplicate */
    }

    reg->kems[reg->kem_count++] = provider;
    return PQ_SUCCESS;
}

int pq_registry_register_sig(pq_registry_t *reg, const pq_sig_provider_t *provider)
{
    if (!reg || !valid_sig_provider(provider))
        return PQ_ERR_INVALID_PARAMETER;
    if (reg->sig_count >= PQ_REGISTRY_MAX_SIG_PROVIDERS)
        return PQ_ERR_BUFFER_TOO_SMALL;

    const char *pname = provider->name();
    for (size_t i = 0; i < reg->sig_count; i++) {
        if (strcmp(reg->sigs[i]->name(), pname) == 0)
            return PQ_ERR_INVALID_PARAMETER;
    }

    reg->sigs[reg->sig_count++] = provider;
    return PQ_SUCCESS;
}

int pq_registry_register_combiner(pq_registry_t *reg, const pq_hybrid_combiner_t *combiner)
{
    if (!reg || !combiner || !combiner->combine || !combiner->output_size ||
        !valid_name(combiner->name))
        return PQ_ERR_INVALID_PARAMETER;
    if (reg->combiner_count >= PQ_REGISTRY_MAX_COMBINERS)
        return PQ_ERR_BUFFER_TOO_SMALL;

    reg->combiners[reg->combiner_count++] = combiner;
    return PQ_SUCCESS;
}

int pq_registry_register_hybrid(pq_registry_t *reg, const pq_hybrid_kem_t *hybrid)
{
    if (!reg || !hybrid || !hybrid->tls_group || !valid_opt_name(hybrid->tls_group) ||
        !valid_opt_name(hybrid->label))
        return PQ_ERR_INVALID_PARAMETER;
    if ((hybrid->classical && !valid_kem_provider(hybrid->classical)) ||
        (hybrid->pq && !valid_kem_provider(hybrid->pq)))
        return PQ_ERR_INVALID_PARAMETER;
    if (reg->hybrid_count >= PQ_REGISTRY_MAX_HYBRID_KEMS)
        return PQ_ERR_BUFFER_TOO_SMALL;

    reg->hybrids[reg->hybrid_count++] = *hybrid;
    return PQ_SUCCESS;
}

/* ========================================================================
 * Dynamic Plugin Loading
 *
 * dlopen() runs a library's constructors, so the file is checked BEFORE it
 * is opened.  The path is resolved here, one directory entry at a time,
 * symbolic links included: every entry the lookup passes must be owned by
 * root or the effective user, in a directory nobody else can write (a
 * world-writable directory is tolerated only with the sticky bit, as for
 * /tmp).  Otherwise another user could swap an entry, e.g. a symbolic link
 * in a group-writable directory could point the load anywhere.  The plugin
 * file and its own directory must not be group- or world-writable at all.
 * ======================================================================== */

#ifndef _WIN32
static bool owner_ok(const struct stat *st)
{
    return st->st_uid == 0 || st->st_uid == geteuid();
}

static int check_trusted(const char *path, const struct stat *st, const char *what)
{
    if (!owner_ok(st)) {
        fprintf(stderr, "[registry] refusing %s %s: owned by uid %u (need root or uid %u)\n",
                what, path, (unsigned)st->st_uid, (unsigned)geteuid());
        return PQ_ERR_UNTRUSTED_FILE;
    }
    if (st->st_mode & (S_IWGRP | S_IWOTH)) {
        fprintf(stderr, "[registry] refusing %s %s: group- or world-writable (mode %04o)\n",
                what, path, (unsigned)(st->st_mode & 07777));
        return PQ_ERR_UNTRUSTED_FILE;
    }
    return PQ_SUCCESS;
}

/* realpath() for an absolute @p path that also checks every directory entry
 * it passes (see above).  @p out receives the resolved path (PATH_MAX). */
static int resolve_trusted(const char *path, char *out)
{
    char todo[PATH_MAX], target[PATH_MAX], rest[PATH_MAX];
    struct stat st;
    int hops = 0;

    if (snprintf(todo, sizeof(todo), "%s", path) >= (int)sizeof(todo))
        return PQ_ERR_INVALID_PARAMETER;
    if (stat("/", &st) != 0 || check_trusted("/", &st, "plugin path") != PQ_SUCCESS)
        return PQ_ERR_UNTRUSTED_FILE;
    out[0] = '\0';                      /* "" is the root directory */
    for (char *p = todo; *p; ) {
        while (*p == '/') p++;
        size_t len = strcspn(p, "/");
        if (len == 0 || (len == 1 && p[0] == '.')) { p += len; continue; }
        if (len == 2 && p[0] == '.' && p[1] == '.') {
            char *s = strrchr(out, '/');
            if (s) *s = '\0';
            p += len;
            continue;
        }
        const char *dir = out[0] ? out : "/";
        if (stat(dir, &st) != 0) return PQ_ERR_INVALID_PARAMETER;
        if ((st.st_mode & (S_IWGRP | S_IWOTH)) && !(st.st_mode & S_ISVTX)) {
            fprintf(stderr, "[registry] refusing plugin %s: directory %s is writable by "
                    "other users\n", path, dir);
            return PQ_ERR_UNTRUSTED_FILE;
        }
        size_t ol = strlen(out);
        if (ol + 1 + len >= PATH_MAX) return PQ_ERR_INVALID_PARAMETER;
        out[ol] = '/';
        memcpy(out + ol + 1, p, len);
        out[ol + 1 + len] = '\0';
        p += len;
        if (lstat(out, &st) != 0) {
            fprintf(stderr, "[registry] plugin %s: %s: %s\n", path, out, strerror(errno));
            return PQ_ERR_ALGORITHM_NOT_AVAILABLE;
        }
        if (!owner_ok(&st)) {
            fprintf(stderr, "[registry] refusing plugin %s: %s is owned by uid %u (need root "
                    "or uid %u)\n", path, out, (unsigned)st.st_uid, (unsigned)geteuid());
            return PQ_ERR_UNTRUSTED_FILE;
        }
        if (S_ISLNK(st.st_mode)) {
            ssize_t n = ++hops > 40 ? -1 : readlink(out, target, sizeof(target) - 1);
            if (n <= 0) {
                fprintf(stderr, "[registry] plugin %s: cannot follow %s\n", path, out);
                return PQ_ERR_INVALID_PARAMETER;
            }
            target[n] = '\0';
            out[target[0] == '/' ? 0 : ol] = '\0';     /* relative: from the link's dir */
            snprintf(rest, sizeof(rest), "%s", p);      /* "" or "/..." */
            if (snprintf(todo, sizeof(todo), "%s%s", target, rest) >= (int)sizeof(todo))
                return PQ_ERR_INVALID_PARAMETER;
            p = todo;
        }
    }
    if (!out[0]) snprintf(out, PATH_MAX, "/");
    return PQ_SUCCESS;
}

/* Count the entries of a NULL-terminated provider array, reading at most
 * limit + 1 elements; returns limit + 1 if no terminator was found. */
static size_t bounded_count(const void *const *arr, size_t limit)
{
    size_t n = 0;
    while (n <= limit && arr[n]) n++;
    return n;
}
#endif

int pq_registry_load_plugin(pq_registry_t *reg, const char *path)
{
#ifdef _WIN32
    (void)reg; (void)path;
    return PQ_ERR_UNSUPPORTED_ALGORITHM; /* not yet implemented on Windows */
#else
    if (!reg || !path)
        return PQ_ERR_INVALID_PARAMETER;
    if (path[0] != '/') {
        /* A bare name would go through the dynamic linker's search path */
        fprintf(stderr, "[registry] refusing plugin %s: path must be absolute\n", path);
        return PQ_ERR_INVALID_PARAMETER;
    }
    if (reg->plugin_count >= PQ_REGISTRY_MAX_PLUGINS)
        return PQ_ERR_BUFFER_TOO_SMALL;

    /* --- trust checks (before any code of the plugin can run) --- */
    char real[PATH_MAX];
    int rc = resolve_trusted(path, real);
    if (rc != PQ_SUCCESS) return rc;
    struct stat st;
    if (stat(real, &st) != 0 || !S_ISREG(st.st_mode)) {
        fprintf(stderr, "[registry] refusing plugin %s: not a regular file (name the "
                "plugin file; directories are not scanned)\n", path);
        return PQ_ERR_INVALID_PARAMETER;
    }
    rc = check_trusted(real, &st, "plugin");
    if (rc != PQ_SUCCESS) return rc;

    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", real);
    char *slash = strrchr(dir, '/');
    if (slash == dir) dir[1] = '\0'; else if (slash) *slash = '\0';
    if (stat(dir, &st) != 0) return PQ_ERR_INVALID_PARAMETER;
    rc = check_trusted(dir, &st, "plugin directory");
    if (rc != PQ_SUCCESS) return rc;

    void *handle = dlopen(real, RTLD_NOW | RTLD_LOCAL);
    if (!handle) {
        fprintf(stderr, "[registry] dlopen(%s): %s\n", path, dlerror());
        return PQ_ERR_ALGORITHM_NOT_AVAILABLE;
    }

    /* --- ABI check before running the plugin's entry point --- */
    const int *abi = (const int *)dlsym(handle, PQ_PLUGIN_API_VERSION_SYMBOL);
    if (!abi || *abi != PQ_PLUGIN_API_VERSION) {
        if (abi)
            fprintf(stderr, "[registry] %s: API version mismatch (got %d, want %d)\n",
                    path, *abi, PQ_PLUGIN_API_VERSION);
        else
            fprintf(stderr, "[registry] %s: missing %s symbol (plugin API < %d)\n",
                    path, PQ_PLUGIN_API_VERSION_SYMBOL, PQ_PLUGIN_API_VERSION);
        dlclose(handle);
        return PQ_ERR_INVALID_PARAMETER;
    }

    pq_plugin_init_fn init_fn;
    *(void**)(&init_fn) = dlsym(handle, "pq_plugin_init");
    if (!init_fn) {
        fprintf(stderr, "[registry] %s: missing pq_plugin_init symbol\n", path);
        dlclose(handle);
        return PQ_ERR_ALGORITHM_NOT_AVAILABLE;
    }

    const pq_plugin_descriptor_t *desc = init_fn();
    const char *why = NULL;
    if (!desc)
        why = "pq_plugin_init returned NULL";
    else if (desc->api_version != PQ_PLUGIN_API_VERSION)
        why = "descriptor API version mismatch";
    else if (!valid_name(desc->plugin_name) || !valid_name(desc->plugin_version))
        why = "invalid plugin name or version";
    else if (desc->kem_count > PQ_REGISTRY_MAX_KEM_PROVIDERS ||
             desc->sig_count > PQ_REGISTRY_MAX_SIG_PROVIDERS)
        why = "too many providers";
    else if ((desc->kem_count && !desc->kem_providers) ||
             (desc->sig_count && !desc->sig_providers))
        why = "provider array missing";
    else if ((desc->kem_providers &&
              bounded_count((const void *const *)desc->kem_providers, desc->kem_count)
                  != desc->kem_count) ||
             (desc->sig_providers &&
              bounded_count((const void *const *)desc->sig_providers, desc->sig_count)
                  != desc->sig_count))
        why = "kem_count/sig_count do not match the NULL-terminated arrays";
    else if (desc->kem_count + desc->sig_count == 0)
        why = "no providers";
    for (size_t i = 0; !why && i < desc->kem_count; i++)
        if (!valid_kem_provider(desc->kem_providers[i])) why = "incomplete KEM provider";
    for (size_t i = 0; !why && i < desc->sig_count; i++)
        if (!valid_sig_provider(desc->sig_providers[i])) why = "incomplete SIG provider";
    if (why) {
        fprintf(stderr, "[registry] refusing plugin %s: %s\n", path, why);
        dlclose(handle);
        return PQ_ERR_INVALID_PARAMETER;
    }

    /* Register all providers from this plugin */
    size_t kems_ok = 0, sigs_ok = 0;
    for (size_t i = 0; i < desc->kem_count; i++) {
        rc = pq_registry_register_kem(reg, desc->kem_providers[i]);
        if (rc == PQ_SUCCESS) kems_ok++;
        else
            fprintf(stderr, "[registry] %s: KEM %s not registered: %s\n",
                    path, desc->kem_providers[i]->name(), pq_error_string(rc));
    }
    for (size_t i = 0; i < desc->sig_count; i++) {
        rc = pq_registry_register_sig(reg, desc->sig_providers[i]);
        if (rc == PQ_SUCCESS) sigs_ok++;
        else
            fprintf(stderr, "[registry] %s: SIG %s not registered: %s\n",
                    path, desc->sig_providers[i]->name(), pq_error_string(rc));
    }
    if (kems_ok + sigs_ok == 0) {
        fprintf(stderr, "[registry] %s: no provider registered, plugin unloaded\n", path);
        dlclose(handle);
        return PQ_ERR_INVALID_PARAMETER;
    }

    /* Track plugin for cleanup */
    pq_loaded_plugin_t *p = &reg->plugins[reg->plugin_count++];
    p->handle = handle;
    p->path   = strdup(real);
    p->desc   = desc;

    fprintf(stderr, "[registry] loaded plugin: %s v%s from %s (%zu KEMs, %zu SIGs registered)\n",
            desc->plugin_name, desc->plugin_version, real, kems_ok, sigs_ok);

    return PQ_SUCCESS;
#endif
}

size_t pq_registry_plugin_count(const pq_registry_t *reg)
{
    return reg ? reg->plugin_count : 0;
}

/* ========================================================================
 * Provider Lookup
 * ======================================================================== */

const pq_kem_provider_t *pq_registry_find_kem(const pq_registry_t *reg,
                                                const char *name)
{
    if (!reg || !name) return NULL;
    for (size_t i = 0; i < reg->kem_count; i++) {
        if (strcmp(reg->kems[i]->name(), name) == 0)
            return reg->kems[i];
    }
    return NULL;
}

const pq_sig_provider_t *pq_registry_find_sig(const pq_registry_t *reg,
                                                const char *name)
{
    if (!reg || !name) return NULL;
    for (size_t i = 0; i < reg->sig_count; i++) {
        if (strcmp(reg->sigs[i]->name(), name) == 0)
            return reg->sigs[i];
    }
    return NULL;
}

const pq_hybrid_combiner_t *pq_registry_find_combiner(const pq_registry_t *reg,
                                                       pq_combiner_method_t method)
{
    if (!reg) return NULL;
    for (size_t i = 0; i < reg->combiner_count; i++) {
        if (reg->combiners[i]->method == method)
            return reg->combiners[i];
    }
    return NULL;
}

const pq_hybrid_kem_t *pq_registry_find_hybrid(const pq_registry_t *reg,
                                                 const char *tls_group)
{
    if (!reg || !tls_group) return NULL;
    for (size_t i = 0; i < reg->hybrid_count; i++) {
        if (reg->hybrids[i].tls_group &&
            strcmp(reg->hybrids[i].tls_group, tls_group) == 0)
            return &reg->hybrids[i];
    }
    return NULL;
}

/* ========================================================================
 * Enumeration
 * ======================================================================== */

size_t pq_registry_list_kems(const pq_registry_t *reg,
                              const pq_kem_provider_t **out, size_t max)
{
    if (!reg || !out) return 0;
    size_t n = reg->kem_count < max ? reg->kem_count : max;
    for (size_t i = 0; i < n; i++)
        out[i] = reg->kems[i];
    return n;
}

size_t pq_registry_list_sigs(const pq_registry_t *reg,
                              const pq_sig_provider_t **out, size_t max)
{
    if (!reg || !out) return 0;
    size_t n = reg->sig_count < max ? reg->sig_count : max;
    for (size_t i = 0; i < n; i++)
        out[i] = reg->sigs[i];
    return n;
}

size_t pq_registry_unavailable(const pq_registry_t *reg, const char **names, size_t max)
{
    if (!reg || !names) return 0;
    size_t n = 0;
    for (size_t i = 0; i < reg->kem_count && n < max; i++)
        if (!reg->kems[i]->is_available()) names[n++] = reg->kems[i]->name();
    for (size_t i = 0; i < reg->sig_count && n < max; i++)
        if (!reg->sigs[i]->is_available()) names[n++] = reg->sigs[i]->name();
    return n;
}

size_t pq_registry_list_hybrids(const pq_registry_t *reg,
                                 const pq_hybrid_kem_t **out, size_t max)
{
    if (!reg || !out) return 0;
    size_t n = reg->hybrid_count < max ? reg->hybrid_count : max;
    for (size_t i = 0; i < n; i++)
        out[i] = &reg->hybrids[i];
    return n;
}

size_t pq_registry_filter_kems_by_level(const pq_registry_t *reg,
                                         int min_level,
                                         const pq_kem_provider_t **out,
                                         size_t max)
{
    if (!reg || !out) return 0;
    size_t n = 0;
    for (size_t i = 0; i < reg->kem_count && n < max; i++) {
        const pq_algorithm_metadata_t *m = reg->kems[i]->metadata();
        if (m && m->nist_level >= min_level)
            out[n++] = reg->kems[i];
    }
    return n;
}

size_t pq_registry_filter_kems_by_family(const pq_registry_t *reg,
                                          pq_algorithm_family_t family,
                                          const pq_kem_provider_t **out,
                                          size_t max)
{
    if (!reg || !out) return 0;
    size_t n = 0;
    for (size_t i = 0; i < reg->kem_count && n < max; i++) {
        const pq_algorithm_metadata_t *m = reg->kems[i]->metadata();
        if (m && m->family == family)
            out[n++] = reg->kems[i];
    }
    return n;
}

/* ========================================================================
 * Preference Ordering & TLS Group Generation
 * ======================================================================== */

int pq_registry_set_kem_preference(pq_registry_t *reg, const char **names)
{
    if (!reg || !names) return PQ_ERR_INVALID_PARAMETER;

    reg->kem_pref_count = 0;
    for (size_t i = 0; names[i] != NULL; i++) {
        if (reg->kem_pref_count >= PQ_REGISTRY_MAX_HYBRID_KEMS)
            break;
        /* Validate: must be a known hybrid or KEM name */
        if (!pq_registry_find_hybrid(reg, names[i]) &&
            !pq_registry_find_kem(reg, names[i])) {
            fprintf(stderr, "[registry] unknown KEM preference: %s\n", names[i]);
            return PQ_ERR_INVALID_PARAMETER;
        }
        reg->kem_preference[reg->kem_pref_count++] = names[i];
    }
    return PQ_SUCCESS;
}

int pq_registry_set_sig_preference(pq_registry_t *reg, const char **names)
{
    if (!reg || !names) return PQ_ERR_INVALID_PARAMETER;

    reg->sig_pref_count = 0;
    for (size_t i = 0; names[i] != NULL; i++) {
        if (reg->sig_pref_count >= PQ_REGISTRY_MAX_SIG_PROVIDERS)
            break;
        if (!pq_registry_find_sig(reg, names[i])) {
            fprintf(stderr, "[registry] unknown SIG preference: %s\n", names[i]);
            return PQ_ERR_INVALID_PARAMETER;
        }
        reg->sig_preference[reg->sig_pref_count++] = names[i];
    }
    return PQ_SUCCESS;
}

/* Helper: check if group name is already present in a colon-separated buffer */
static int group_already_in_buf(const char *buf, const char *group)
{
    if (!buf[0]) return 0;
    const char *p = buf;
    size_t glen = strlen(group);
    while (p) {
        if (strncmp(p, group, glen) == 0 &&
            (p[glen] == ':' || p[glen] == '\0'))
            return 1;
        p = strchr(p, ':');
        if (p) p++;
    }
    return 0;
}

int pq_registry_generate_groups_string(const pq_registry_t *reg,
                                        char *buf, size_t buf_size)
{
    if (!reg || !buf || buf_size == 0)
        return PQ_ERR_INVALID_PARAMETER;

    buf[0] = '\0';
    size_t offset = 0;

    /* If preference list is set, use it */
    if (reg->kem_pref_count > 0) {
        for (size_t i = 0; i < reg->kem_pref_count; i++) {
            const char *name = reg->kem_preference[i];

            /* Look up the TLS group name */
            const char *group = name;
            const pq_hybrid_kem_t *h = pq_registry_find_hybrid(reg, name);
            const pq_kem_provider_t *k = h ? NULL : pq_registry_find_kem(reg, name);
            if (h) group = h->tls_group;
            else if (k) group = k->metadata()->tls_group;

            /* Skip NULL or empty group names */
            if (!group || !group[0]) continue;

            /* The policy applies to explicit preferences too */
            bool classical = h ? !h->pq
                               : (k && k->metadata()->family == PQ_ALG_FAMILY_CLASSICAL);
            int level = h ? h->nist_level : (k ? k->metadata()->nist_level : 0);
            if (classical ? !reg->policy.allow_classical_only
                          : level < reg->policy.min_nist_level)
                continue;

            /* Dedup: skip if already in buffer */
            if (group_already_in_buf(buf, group)) continue;

            int written;
            if (offset > 0) {
                written = snprintf(buf + offset, buf_size - offset, ":%s", group);
            } else {
                written = snprintf(buf + offset, buf_size - offset, "%s", group);
            }
            if (written < 0 || (size_t)written >= buf_size - offset)
                return PQ_ERR_BUFFER_TOO_SMALL;
            offset += (size_t)written;
        }
    } else {
        /* Default: list all hybrids first, then classical KEMs */
        for (size_t i = 0; i < reg->hybrid_count; i++) {
            if (!reg->hybrids[i].tls_group || !reg->hybrids[i].tls_group[0])
                continue;

            /* Classical-only entries follow allow_classical_only; the
             * minimum NIST level applies to post-quantum entries. */
            if (!reg->hybrids[i].pq) {
                if (!reg->policy.allow_classical_only) continue;
            } else if (reg->hybrids[i].nist_level < reg->policy.min_nist_level) {
                continue;
            }

            /* Dedup: skip if already in buffer */
            if (group_already_in_buf(buf, reg->hybrids[i].tls_group))
                continue;

            int written;
            if (offset > 0) {
                written = snprintf(buf + offset, buf_size - offset,
                                   ":%s", reg->hybrids[i].tls_group);
            } else {
                written = snprintf(buf + offset, buf_size - offset,
                                   "%s", reg->hybrids[i].tls_group);
            }
            if (written < 0 || (size_t)written >= buf_size - offset)
                return PQ_ERR_BUFFER_TOO_SMALL;
            offset += (size_t)written;
        }

        /* Classical fallback (if allowed by policy) */
        if (reg->policy.allow_classical_only) {
            for (size_t i = 0; i < reg->kem_count; i++) {
                const pq_algorithm_metadata_t *m = reg->kems[i]->metadata();
                if (!m || m->family != PQ_ALG_FAMILY_CLASSICAL) continue;
                if (!m->tls_group || !m->tls_group[0]) continue;

                /* Dedup: skip if already in buffer */
                if (group_already_in_buf(buf, m->tls_group)) continue;

                int written;
                if (offset > 0) {
                    written = snprintf(buf + offset, buf_size - offset,
                                       ":%s", m->tls_group);
                } else {
                    written = snprintf(buf + offset, buf_size - offset,
                                       "%s", m->tls_group);
                }
                if (written < 0 || (size_t)written >= buf_size - offset)
                    return PQ_ERR_BUFFER_TOO_SMALL;
                offset += (size_t)written;
            }
        }
    }

    return (int)offset;
}

/* ========================================================================
 * Policy
 * ======================================================================== */

int pq_registry_set_policy(pq_registry_t *reg, const pq_crypto_policy_t *policy)
{
    if (!reg || !policy) return PQ_ERR_INVALID_PARAMETER;
    reg->policy = *policy;
    return PQ_SUCCESS;
}

const pq_crypto_policy_t *pq_registry_get_policy(const pq_registry_t *reg)
{
    if (!reg) return NULL;
    return &reg->policy;
}

/* ========================================================================
 * Negotiation Audit Log
 * ======================================================================== */

static void copy_field(char *dst, size_t cap, const char *src)
{
    snprintf(dst, cap, "%s", src ? src : "");
}

int pq_registry_log_negotiation(pq_registry_t *reg,
                                 const pq_negotiation_log_entry_t *entry)
{
    if (!reg || !entry) return PQ_ERR_INVALID_PARAMETER;
    if (!reg->policy.log_negotiation) return PQ_SUCCESS;

    pthread_mutex_lock(&reg->neg_log_mutex);

    pq_negotiation_log_entry_t *slot = &reg->neg_log[reg->neg_log_head];
    *slot = *entry;
    /* The caller's arrays need not be terminated */
    slot->client[sizeof(slot->client) - 1] = '\0';
    slot->group[sizeof(slot->group) - 1] = '\0';
    slot->cipher[sizeof(slot->cipher) - 1] = '\0';
    slot->protocol[sizeof(slot->protocol) - 1] = '\0';
    slot->client_groups[sizeof(slot->client_groups) - 1] = '\0';
    if (slot->timestamp_us == 0)
        slot->timestamp_us = now_wall_us();

    reg->neg_log_head = (reg->neg_log_head + 1) % NEGOTIATION_LOG_SIZE;
    if (reg->neg_log_count < NEGOTIATION_LOG_SIZE)
        reg->neg_log_count++;
    reg->neg_log_total++;

    pthread_mutex_unlock(&reg->neg_log_mutex);
    return PQ_SUCCESS;
}

/* Registry entry describing a TLS group name as OpenSSL reports it
 * ("x25519", "secp256r1", "X25519MLKEM768", ...). */
static const pq_hybrid_kem_t *hybrid_for_group(const pq_registry_t *reg, const char *group)
{
    static const struct { const char *ossl, *reg; } alias[] = {
        { "secp256r1", "P-256" }, { "prime256v1", "P-256" }, { "secp384r1", "P-384" },
    };
    for (size_t i = 0; i < sizeof(alias) / sizeof(alias[0]); i++)
        if (strcasecmp(group, alias[i].ossl) == 0) group = alias[i].reg;
    for (size_t i = 0; i < reg->hybrid_count; i++) {
        if (reg->hybrids[i].tls_group && reg->hybrids[i].tls_group[0] &&
            strcasecmp(reg->hybrids[i].tls_group, group) == 0)
            return &reg->hybrids[i];
    }
    return NULL;
}

const pq_hybrid_kem_t *pq_registry_describe_group(const pq_registry_t *reg,
                                                   const char *group)
{
    return (reg && group) ? hybrid_for_group(reg, group) : NULL;
}

int pq_registry_log_tls_handshake(pq_registry_t *reg, struct ssl_st *ssl,
                                   const char *client_addr, unsigned client_port,
                                   const char *group, bool is_pq, bool accepted)
{
    if (!reg) return PQ_ERR_INVALID_PARAMETER;
    if (!reg->policy.log_negotiation) return PQ_SUCCESS;

    pq_negotiation_log_entry_t e;
    memset(&e, 0, sizeof(e));
    e.timestamp_us = now_wall_us();
    if (!client_addr) client_addr = "?";
    if (strchr(client_addr, ':'))
        snprintf(e.client, sizeof(e.client), "[%s]:%u", client_addr, client_port);
    else
        snprintf(e.client, sizeof(e.client), "%s:%u", client_addr, client_port);
    copy_field(e.group, sizeof(e.group), group ? group : "unknown");
    e.is_pq = is_pq;
    e.accepted = accepted;

    const pq_hybrid_kem_t *h = group ? hybrid_for_group(reg, group) : NULL;
    if (h) {
        e.is_hybrid = h->classical && h->pq;
        e.nist_level = h->pq ? h->nist_level : 0;
    } else if (is_pq) {
        /* Not described by the registry (e.g. an oqs-provider group) */
        e.is_hybrid = group && (strncasecmp(group, "x25519", 6) == 0 ||
                                strncasecmp(group, "x448", 4) == 0 ||
                                strncasecmp(group, "secp", 4) == 0 ||
                                strncasecmp(group, "p256_", 5) == 0 ||
                                strncasecmp(group, "p384_", 5) == 0 ||
                                strncasecmp(group, "p521_", 5) == 0);
        e.nist_level = (group && strstr(group, "512")) ? 1 :
                       (group && strstr(group, "768")) ? 3 :
                       (group && strstr(group, "1024")) ? 5 : 0;
    }

    if (ssl) {
        copy_field(e.cipher, sizeof(e.cipher), SSL_get_cipher_name(ssl));
        copy_field(e.protocol, sizeof(e.protocol), SSL_get_version(ssl));

        /* Groups the client offered in supported_groups */
        int n = (int)SSL_get1_groups(ssl, NULL);
        if (n > 0 && n <= 256) {
            int *ids = malloc(sizeof(int) * (size_t)n);
            if (ids && SSL_get1_groups(ssl, ids) == n) {
                size_t off = 0;
                for (int i = 0; i < n; i++) {
                    char unk[16];
                    /* Provider groups (the ML-KEM hybrids, native or via
                     * oqs-provider) come as TLSEXT_nid_unknown | id, which
                     * SSL_group_to_name resolves; hex only for unknown ids. */
                    const char *nm = SSL_group_to_name(ssl, ids[i]);
                    if (!nm) {
                        snprintf(unk, sizeof(unk), "0x%04x", (unsigned)(ids[i] & 0xffff));
                        nm = unk;
                    }
                    int w = snprintf(e.client_groups + off, sizeof(e.client_groups) - off,
                                     "%s%s", off ? ":" : "", nm);
                    if (w < 0 || (size_t)w >= sizeof(e.client_groups) - off) {
                        e.client_groups[off] = '\0';   /* drop a truncated name */
                        break;
                    }
                    off += (size_t)w;
                }
            }
            free(ids);
        }
    }
    return pq_registry_log_negotiation(reg, &e);
}

size_t pq_registry_get_negotiation_log(const pq_registry_t *reg,
                                        pq_negotiation_log_entry_t *out,
                                        size_t max)
{
    if (!reg || !out) return 0;

    /* Cast away const for mutex (readers still need the lock) */
    pq_registry_t *mutable_reg = (pq_registry_t *)reg;
    pthread_mutex_lock(&mutable_reg->neg_log_mutex);

    size_t n = reg->neg_log_count < max ? reg->neg_log_count : max;

    /* Read from oldest to newest */
    size_t start;
    if (reg->neg_log_count < NEGOTIATION_LOG_SIZE)
        start = 0;
    else
        start = reg->neg_log_head; /* oldest entry */

    for (size_t i = 0; i < n; i++) {
        size_t idx = (start + (reg->neg_log_count - n) + i) % NEGOTIATION_LOG_SIZE;
        out[i] = reg->neg_log[idx];
    }

    pthread_mutex_unlock(&mutable_reg->neg_log_mutex);
    return n;
}

uint64_t pq_registry_negotiation_total(const pq_registry_t *reg)
{
    if (!reg) return 0;
    pq_registry_t *mutable_reg = (pq_registry_t *)reg;
    pthread_mutex_lock(&mutable_reg->neg_log_mutex);
    uint64_t t = reg->neg_log_total;
    pthread_mutex_unlock(&mutable_reg->neg_log_mutex);
    return t;
}

/* ========================================================================
 * Capability Reporting (JSON)
 *
 * Every string written here passed valid_name() at registration, so it can
 * be embedded in JSON without escaping.
 * ======================================================================== */

typedef struct {
    char  *buf;
    size_t cap;
    size_t off;
    int    err;
} jout_t;

static void jprintf(jout_t *j, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

static void jprintf(jout_t *j, const char *fmt, ...)
{
    if (j->err) return;
    va_list ap;
    va_start(ap, fmt);
    int w = vsnprintf(j->buf + j->off, j->cap - j->off, fmt, ap);
    va_end(ap);
    if (w < 0 || (size_t)w >= j->cap - j->off) { j->err = 1; return; }
    j->off += (size_t)w;
}

static const char *construction_of(const pq_hybrid_kem_t *h)
{
    if (!h->pq) return "classical";
    if (h->combiner && h->tls_group && h->tls_group[0] &&
        (h->combiner->method == PQ_COMBINER_TLS_CONCAT_PQ_FIRST ||
         h->combiner->method == PQ_COMBINER_TLS_CONCAT_CLASSICAL_FIRST))
        return "tls";
    return "benchmark";
}

static void catalogue(const pq_registry_t *reg, jout_t *j)
{
    jprintf(j, "\"kem_providers\":[");
    int first = 1;
    for (size_t i = 0; i < reg->kem_count; i++) {
        const pq_algorithm_metadata_t *m = reg->kems[i]->metadata();
        if (!m || !valid_name(m->name)) continue;
        jprintf(j, "%s{\"name\":\"%s\",\"family\":%d,\"status\":%d,"
                   "\"nist_level\":%d,\"tls_group\":\"%s\",\"pk_size\":%zu,\"sk_size\":%zu,"
                   "\"ct_size\":%zu,\"ss_size\":%zu,\"available\":%s}",
                first ? "" : ",", m->name, m->family, m->status, m->nist_level,
                valid_opt_name(m->tls_group) && m->tls_group ? m->tls_group : "",
                m->pk_size, m->sk_size, m->ct_size, m->ss_size,
                reg->kems[i]->is_available() ? "true" : "false");
        first = 0;
    }

    jprintf(j, "],\"sig_providers\":[");
    first = 1;
    for (size_t i = 0; i < reg->sig_count; i++) {
        const pq_algorithm_metadata_t *m = reg->sigs[i]->metadata();
        if (!m || !valid_name(m->name)) continue;
        jprintf(j, "%s{\"name\":\"%s\",\"family\":%d,\"status\":%d,"
                   "\"nist_level\":%d,\"pk_size\":%zu,\"sig_size\":%zu,"
                   "\"available\":%s}",
                first ? "" : ",", m->name, m->family, m->status, m->nist_level,
                m->pk_size, m->ct_size,
                reg->sigs[i]->is_available() ? "true" : "false");
        first = 0;
    }

    jprintf(j, "],\"hybrid_kems\":[");
    for (size_t i = 0; i < reg->hybrid_count; i++) {
        const pq_hybrid_kem_t *h = &reg->hybrids[i];
        jprintf(j, "%s{\"label\":\"%s\",\"tls_group\":\"%s\",\"nist_level\":%d,"
                   "\"classical\":\"%s\",\"pq\":\"%s\",\"combiner\":\"%s\","
                   "\"construction\":\"%s\"}",
                i > 0 ? "," : "",
                h->label ? h->label : "",
                h->tls_group ? h->tls_group : "",
                h->nist_level,
                h->classical ? h->classical->name() : "",
                h->pq ? h->pq->name() : "",
                h->combiner ? h->combiner->name : "",
                construction_of(h));
    }
    jprintf(j, "]");
}

int pq_registry_catalogue_json(const pq_registry_t *reg, char *buf, size_t buf_size)
{
    if (!reg || !buf || buf_size == 0) return PQ_ERR_INVALID_PARAMETER;
    jout_t j = { buf, buf_size, 0, 0 };
    buf[0] = '\0';
    catalogue(reg, &j);
    return j.err ? PQ_ERR_BUFFER_TOO_SMALL : (int)j.off;
}

int pq_registry_to_json(const pq_registry_t *reg, char *buf, size_t buf_size)
{
    if (!reg || !buf || buf_size == 0) return PQ_ERR_INVALID_PARAMETER;
    jout_t j = { buf, buf_size, 0, 0 };
    buf[0] = '\0';
    jprintf(&j, "{");
    catalogue(reg, &j);
    jprintf(&j, ",\"policy\":{\"allow_classical_only\":%s,"
                "\"min_nist_level\":%d,\"log_negotiation\":%s}}",
            reg->policy.allow_classical_only ? "true" : "false",
            reg->policy.min_nist_level,
            reg->policy.log_negotiation ? "true" : "false");
    return j.err ? PQ_ERR_BUFFER_TOO_SMALL : (int)j.off;
}

size_t pq_registry_kem_count(const pq_registry_t *reg)
{
    return reg ? reg->kem_count : 0;
}

size_t pq_registry_sig_count(const pq_registry_t *reg)
{
    return reg ? reg->sig_count : 0;
}
