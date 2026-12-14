/**
 * @file crypto_registry.h
 * @brief Crypto-Agility Algorithm Registry
 * @author Vamshi Krishna Doddikadi
 * @date 2026
 *
 * Runtime registry that discovers, stores, and queries algorithm providers.
 * Supports both static (compiled-in) and dynamic (shared library plugin)
 * registration.
 *
 * What the registry is (and is not): a catalogue and benchmark library.
 * The server's TLS key exchange is done by OpenSSL providers; the server
 * uses the registry for /api/algorithms and for the negotiation audit log,
 * which the handshake path feeds (pq_registry_log_tls_handshake).  The TLS
 * group list does not come from the registry (an empty [tls] groups means
 * PQ_DEFAULT_TLS_GROUPS); pq_registry_generate_groups_string() and the
 * registry policy serve library users only.  The server does not load
 * plugins; only bench_runner -p FILE does.
 *
 * Usage:
 *   pq_registry_t *reg = pq_registry_create();
 *   pq_registry_register_builtins(reg);          // ML-KEM, ML-DSA, X25519, ...
 *   pq_registry_load_plugin(reg, "/usr/lib/pq-tls/plugins/x.so");  // absolute, trusted
 *   pq_registry_set_kem_preference(reg, names);
 *   const pq_kem_provider_t *p = pq_registry_find_kem(reg, "ML-KEM-768");
 */

#ifndef PQ_CRYPTO_REGISTRY_H
#define PQ_CRYPTO_REGISTRY_H

#include "crypto_provider.h"
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================
 * Registry Limits
 * ======================================================================== */

#define PQ_REGISTRY_MAX_KEM_PROVIDERS   32
#define PQ_REGISTRY_MAX_SIG_PROVIDERS   32
#define PQ_REGISTRY_MAX_COMBINERS        8
#define PQ_REGISTRY_MAX_HYBRID_KEMS     32
#define PQ_REGISTRY_MAX_PLUGINS         16

/* ========================================================================
 * Negotiation Audit Log Entry
 * ======================================================================== */

/**
 * @brief Records the outcome of one TLS key-exchange negotiation
 *
 * All strings are copied into the entry (NUL-terminated, truncated to the
 * field size), so an entry stays valid after the connection is gone.
 */
#define PQ_NEG_ADDR_LEN     64
#define PQ_NEG_NAME_LEN     64
#define PQ_NEG_PROTO_LEN    16
#define PQ_NEG_GROUPS_LEN  160

typedef struct {
    uint64_t    timestamp_us;                   /**< Wall clock, microseconds since the
                                                     Unix epoch (0 = fill in on logging) */
    char        client[PQ_NEG_ADDR_LEN];        /**< Client address "ip:port" / "[ip6]:port" */
    char        group[PQ_NEG_NAME_LEN];         /**< Negotiated key-exchange group */
    char        cipher[PQ_NEG_NAME_LEN];        /**< Negotiated cipher suite */
    char        protocol[PQ_NEG_PROTO_LEN];     /**< e.g. "TLSv1.3" */
    char        client_groups[PQ_NEG_GROUPS_LEN]; /**< Groups the client supports
                                                     (colon-separated, truncated) */
    int         nist_level;                     /**< NIST PQ level of the group, 0 = classical */
    bool        is_pq;                          /**< Group includes post-quantum key exchange */
    bool        is_hybrid;                      /**< Classical + PQ hybrid group */
    bool        accepted;                       /**< false = refused by policy (--require-pq) */
} pq_negotiation_log_entry_t;

/* ========================================================================
 * Registry Opaque Type
 * ======================================================================== */

typedef struct pq_registry pq_registry_t;

/* ========================================================================
 * Lifecycle
 * ======================================================================== */

/**
 * @brief Create a new empty registry
 * @return Registry handle, or NULL on allocation failure
 */
pq_registry_t *pq_registry_create(void);

/**
 * @brief Destroy registry and release all resources
 *
 * Calls cleanup() on every registered provider and unloads plugins.
 * @param reg  Registry to destroy (may be NULL)
 */
void pq_registry_destroy(pq_registry_t *reg);

/* ========================================================================
 * Provider Registration
 * ======================================================================== */

/**
 * @brief Register a KEM provider
 * @return PQ_SUCCESS or PQ_ERR_* on failure (duplicate name, table full)
 */
int pq_registry_register_kem(pq_registry_t *reg, const pq_kem_provider_t *provider);

/**
 * @brief Register a signature provider
 * @return PQ_SUCCESS or PQ_ERR_* on failure
 */
int pq_registry_register_sig(pq_registry_t *reg, const pq_sig_provider_t *provider);

/**
 * @brief Register a hybrid combiner
 * @return PQ_SUCCESS or PQ_ERR_* on failure
 */
int pq_registry_register_combiner(pq_registry_t *reg, const pq_hybrid_combiner_t *combiner);

/**
 * @brief Register a hybrid KEM pair (classical + PQ + combiner)
 * @return PQ_SUCCESS or PQ_ERR_* on failure
 */
int pq_registry_register_hybrid(pq_registry_t *reg, const pq_hybrid_kem_t *hybrid);

/**
 * @brief Register all built-in providers (ML-KEM, ML-DSA, X25519, Ed25519, ...)
 *
 * Convenience function that registers every compiled-in provider and the
 * default KDF-concat combiner.
 * @return PQ_SUCCESS or first error encountered
 */
int pq_registry_register_builtins(pq_registry_t *reg);

/* ========================================================================
 * Dynamic Plugin Loading
 * ======================================================================== */

/**
 * @brief Load a single plugin shared library
 *
 * Checks, in this order: the path is absolute; every directory entry the
 * lookup passes, symbolic links included, is owned by root or the effective
 * user and sits in a directory no other user can write (world-writable only
 * with the sticky bit, as /tmp); the resolved file is a regular file (not a
 * directory: plugins are loaded only by explicit file name) that is not
 * group- or world-writable, in a directory that is not either (only then is
 * it dlopen()ed, which runs its constructors); the plugin exports
 * PQ_PLUGIN_API_VERSION_SYMBOL with the value PQ_PLUGIN_API_VERSION (read
 * before pq_plugin_init() is called); the descriptor's counts match its
 * NULL-terminated arrays; every provider is complete.  A plugin counts as
 * loaded only if at least one of its providers was registered; otherwise
 * it is unloaded again.
 *
 * @return PQ_SUCCESS or error code
 */
int pq_registry_load_plugin(pq_registry_t *reg, const char *path);

/** Number of plugins currently loaded */
size_t pq_registry_plugin_count(const pq_registry_t *reg);

/* ========================================================================
 * Provider Lookup
 * ======================================================================== */

/**
 * @brief Look up a KEM provider by canonical name
 * @return Provider pointer or NULL if not found
 */
const pq_kem_provider_t *pq_registry_find_kem(const pq_registry_t *reg,
                                                const char *name);

/**
 * @brief Look up a signature provider by canonical name
 * @return Provider pointer or NULL if not found
 */
const pq_sig_provider_t *pq_registry_find_sig(const pq_registry_t *reg,
                                                const char *name);

/**
 * @brief Look up a hybrid combiner by method
 * @return Combiner pointer or NULL if not found
 */
const pq_hybrid_combiner_t *pq_registry_find_combiner(const pq_registry_t *reg,
                                                       pq_combiner_method_t method);

/**
 * @brief Look up a hybrid KEM pair by TLS group name
 * @return Hybrid descriptor or NULL if not found
 */
const pq_hybrid_kem_t *pq_registry_find_hybrid(const pq_registry_t *reg,
                                                 const char *tls_group);

/**
 * @brief Registry entry describing a TLS group as OpenSSL names it
 *
 * Case-insensitive; accepts OpenSSL's names for the classical groups
 * ("x25519", "secp256r1", "prime256v1", "secp384r1").
 * @return Hybrid descriptor (pq == NULL for classical groups) or NULL
 */
const pq_hybrid_kem_t *pq_registry_describe_group(const pq_registry_t *reg,
                                                   const char *group);

/* ========================================================================
 * Enumeration
 * ======================================================================== */

/**
 * @brief Get all registered KEM providers
 * @param reg    Registry
 * @param out    Output array of provider pointers
 * @param max    Maximum entries in out
 * @return Number of providers written
 */
size_t pq_registry_list_kems(const pq_registry_t *reg,
                              const pq_kem_provider_t **out, size_t max);

/**
 * @brief Get all registered SIG providers
 */
size_t pq_registry_list_sigs(const pq_registry_t *reg,
                              const pq_sig_provider_t **out, size_t max);

/**
 * @brief Providers whose is_available() is false: for the built-ins, the
 *        ones that failed their self test (run at registration)
 * @param names  Output: provider names (static strings), KEMs first
 * @return Number of names written
 */
size_t pq_registry_unavailable(const pq_registry_t *reg, const char **names, size_t max);

/**
 * @brief Get all registered hybrid KEM pairs
 */
size_t pq_registry_list_hybrids(const pq_registry_t *reg,
                                 const pq_hybrid_kem_t **out, size_t max);

/**
 * @brief Filter KEM providers by minimum NIST security level
 */
size_t pq_registry_filter_kems_by_level(const pq_registry_t *reg,
                                         int min_level,
                                         const pq_kem_provider_t **out,
                                         size_t max);

/**
 * @brief Filter KEM providers by algorithm family
 */
size_t pq_registry_filter_kems_by_family(const pq_registry_t *reg,
                                          pq_algorithm_family_t family,
                                          const pq_kem_provider_t **out,
                                          size_t max);

/* ========================================================================
 * Preference Ordering & TLS Group Generation
 * ======================================================================== */

/**
 * @brief Set KEM preference order for TLS negotiation
 *
 * The preference list is an ordered array of hybrid KEM names (TLS group
 * strings).  During TLS handshake, the first mutually-supported entry wins.
 *
 * @param reg    Registry
 * @param names  NULL-terminated array of TLS group name strings
 * @return PQ_SUCCESS or PQ_ERR_INVALID_PARAMETER if a name is unknown
 */
int pq_registry_set_kem_preference(pq_registry_t *reg, const char **names);

/**
 * @brief Set signature preference order
 */
int pq_registry_set_sig_preference(pq_registry_t *reg, const char **names);

/**
 * @brief Generate an OpenSSL-compatible groups string from preferences
 *
 * Produces a colon-separated string like "X25519MLKEM768:X25519:P256"
 * suitable for SSL_CTX_set1_curves_list().
 *
 * @param reg          Registry
 * @param buf          Output buffer
 * @param buf_size     Buffer size
 * @return Length of string (excluding NUL), or negative error code
 */
int pq_registry_generate_groups_string(const pq_registry_t *reg,
                                        char *buf, size_t buf_size);

/* ========================================================================
 * Policy Configuration
 * ======================================================================== */

/**
 * Crypto-agility policy.  It shapes pq_registry_generate_groups_string()
 * and whether pq_registry_log_negotiation() records anything; the server
 * maps --require-pq onto allow_classical_only = false.
 */
typedef struct {
    bool  allow_classical_only;   /**< false = classical-only groups are left out */
    int   min_nist_level;         /**< Minimum NIST level of post-quantum entries */
    bool  log_negotiation;        /**< Record negotiations in the audit log */
} pq_crypto_policy_t;

/**
 * @brief Set the crypto-agility policy
 */
int pq_registry_set_policy(pq_registry_t *reg, const pq_crypto_policy_t *policy);

/**
 * @brief Get the current policy (read-only)
 */
const pq_crypto_policy_t *pq_registry_get_policy(const pq_registry_t *reg);

/* ========================================================================
 * Negotiation Audit Log
 * ======================================================================== */

/** Capacity of the negotiation audit ring buffer */
#define PQ_REGISTRY_NEGOTIATION_LOG_SIZE 1024

/**
 * @brief Record a negotiation outcome
 *
 * Thread-safe (mutex-protected ring buffer of the most recent
 * PQ_REGISTRY_NEGOTIATION_LOG_SIZE entries).  The entry is copied.  Does
 * nothing (and returns PQ_SUCCESS) when the policy disables logging.
 */
int pq_registry_log_negotiation(pq_registry_t *reg,
                                 const pq_negotiation_log_entry_t *entry);

struct ssl_st;

/**
 * @brief Record a completed TLS handshake in the negotiation audit log
 *
 * Fills an entry from the connection (protocol, cipher, the groups the
 * client supports) and the caller's view of it.  Called by the server's
 * handshake path for every completed handshake.
 *
 * @param ssl          Established connection (may be NULL in tests)
 * @param client_addr  Client IP address (text)
 * @param client_port  Client port
 * @param group        Negotiated key-exchange group name
 * @param is_pq        Whether @p group is post-quantum
 * @param accepted     false if the server refused the connection by policy
 */
int pq_registry_log_tls_handshake(pq_registry_t *reg, struct ssl_st *ssl,
                                   const char *client_addr, unsigned client_port,
                                   const char *group, bool is_pq, bool accepted);

/**
 * @brief Read recent negotiation log entries
 * @param reg    Registry
 * @param out    Output array
 * @param max    Maximum entries to return
 * @return Number of entries written: the most recent min(max, logged)
 *         entries, oldest first
 */
size_t pq_registry_get_negotiation_log(const pq_registry_t *reg,
                                        pq_negotiation_log_entry_t *out,
                                        size_t max);

/** Total number of negotiations recorded since the registry was created */
uint64_t pq_registry_negotiation_total(const pq_registry_t *reg);

/* ========================================================================
 * Capability Reporting (for management API)
 * ======================================================================== */

/**
 * @brief Emit a JSON summary of all registered algorithms
 *
 * {"kem_providers":[...],"sig_providers":[...],"hybrid_kems":[...],
 *  "policy":{...}}.  Every hybrid entry carries "tls_group" (empty if it
 * has no TLS codepoint), "combiner" and "construction": "tls" when the
 * entry describes what the TLS group computes (draft-ietf-tls-ecdhe-mlkem
 * concatenation), "classical" for classical-only groups, "benchmark" for
 * constructions that only the benchmarks run.
 *
 * @param reg          Registry
 * @param buf          Output buffer
 * @param buf_size     Buffer size
 * @return Length of JSON string, or negative error
 */
int pq_registry_to_json(const pq_registry_t *reg, char *buf, size_t buf_size);

/**
 * @brief Like pq_registry_to_json() without the enclosing braces and the
 *        policy: "kem_providers":[...],"sig_providers":[...],"hybrid_kems":[...]
 *
 * For callers that embed the catalogue in a larger JSON object.
 */
int pq_registry_catalogue_json(const pq_registry_t *reg, char *buf, size_t buf_size);

/**
 * @brief Get count of available KEM providers
 */
size_t pq_registry_kem_count(const pq_registry_t *reg);

/**
 * @brief Get count of available SIG providers
 */
size_t pq_registry_sig_count(const pq_registry_t *reg);

#ifdef __cplusplus
}
#endif

#endif /* PQ_CRYPTO_REGISTRY_H */
