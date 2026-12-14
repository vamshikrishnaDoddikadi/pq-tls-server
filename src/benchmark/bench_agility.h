/**
 * @file bench_agility.h
 * @brief ML-KEM Hybrid Benchmark Suite — Microbenchmark Harness
 * @author Vamshi Krishna Doddikadi
 * @date 2026
 *
 * Provides a reproducible benchmarking framework for comparing KEM/SIG
 * performance across the crypto-agility registry.  Measures keygen,
 * encapsulate, decapsulate (sign, verify) times.
 *
 * What is measured: the registry providers, i.e. liboqs for ML-KEM /
 * ML-DSA / HQC and OpenSSL for X25519 / P-256 / P-384 / Ed25519.  On
 * OpenSSL >= 3.5 the server's TLS handshakes use OpenSSL's own ML-KEM
 * instead; `pq-tls-server benchmark` measures that implementation.
 *
 * Statistics: per operation the median, inter-quartile range (p25..p75),
 * p95 and mean of all samples.  Samples are not independent (frequency
 * scaling, caches, other load), so no confidence interval of the mean is
 * reported; instead each benchmark can be repeated (cfg.repeats) and the
 * spread of the per-run medians is reported as run_spread_pct.
 */

#ifndef PQ_BENCH_AGILITY_H
#define PQ_BENCH_AGILITY_H

#include "../common/crypto_registry.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ========================================================================
 * Benchmark Result Structures
 * ======================================================================== */

typedef struct {
    double min_us;      /**< Minimum time (microseconds) */
    double max_us;      /**< Maximum time */
    double mean_us;     /**< Arithmetic mean */
    double median_us;   /**< Median */
    double stddev_us;   /**< Standard deviation */
    double p25_us;      /**< 25th percentile (lower quartile) */
    double p75_us;      /**< 75th percentile (upper quartile) */
    double p95_us;      /**< 95th percentile */
    double p99_us;      /**< 99th percentile */
    double run_spread_pct; /**< (max - min) / median of the per-run medians, in %
                                (0 with a single run) */
    size_t runs;        /**< Number of independent runs pooled */
    size_t samples;     /**< Number of valid samples (all runs) */
} pq_bench_stats_t;

typedef struct {
    const char *algorithm_name;
    int nist_level;
    pq_algorithm_family_t family;

    /* KEM-specific benchmarks */
    pq_bench_stats_t keygen;
    pq_bench_stats_t encapsulate;
    pq_bench_stats_t decapsulate;

    /* Size metrics */
    size_t pk_bytes;
    size_t sk_bytes;
    size_t ct_bytes;
    size_t ss_bytes;
    size_t total_handshake_bytes;  /**< pk + ct (wire overhead) */
} pq_kem_bench_result_t;

typedef struct {
    const char *algorithm_name;
    int nist_level;
    pq_algorithm_family_t family;

    pq_bench_stats_t keygen;
    pq_bench_stats_t sign;
    pq_bench_stats_t verify;

    size_t pk_bytes;
    size_t sig_bytes;
} pq_sig_bench_result_t;

typedef struct {
    const char *label;
    const char *tls_group;              /**< "" for benchmark-only constructions */
    int nist_level;

    pq_bench_stats_t hybrid_keygen;     /**< Both classical + PQ keygen */
    pq_bench_stats_t hybrid_encapsulate;/**< Both encaps + combine (sender secret) */
    pq_bench_stats_t hybrid_decapsulate;/**< Both decaps + combine (receiver secret) */
    pq_bench_stats_t combine;           /**< Combiner only */

    size_t total_pk_bytes;
    size_t total_ct_bytes;
    size_t total_handshake_bytes;
} pq_hybrid_bench_result_t;

/* ========================================================================
 * Benchmark Configuration
 * ======================================================================== */

typedef struct {
    int iterations;         /**< Measured iterations per run (1 .. PQ_BENCH_MAX_ITERATIONS) */
    int warmup_iterations;  /**< Discarded iterations before each run */
    int repeats;            /**< Independent runs per benchmark (1 .. 100) */
    int cpu_pin;            /**< CPU core to pin to (-1 = no pinning) */
    int verbose;            /**< Print progress during benchmarks (stderr) */
} pq_bench_config_t;

/** Upper bound for iterations, warm-up and iterations * repeats */
#define PQ_BENCH_MAX_ITERATIONS 10000000

/** Get default benchmark config (1000 iterations, 100 warmup, 3 runs) */
void pq_bench_config_default(pq_bench_config_t *cfg);

/** 1 if the configuration is within the documented limits */
int pq_bench_config_valid(const pq_bench_config_t *cfg);

/**
 * Parse a decimal integer argument strictly (whole string, no sign games,
 * within [min, max]).  @return 0 on success, -1 otherwise.
 */
int pq_bench_parse_int(const char *s, long min, long max, int *out);

/** Pin the calling thread to @p core.  @return 0 on success, -1 on failure */
int pq_bench_pin_cpu(int core);

/** Current CPU frequency governor of cpu0 ("unknown" if not readable) */
const char *pq_bench_cpu_governor(char *buf, size_t len);

/**
 * Compute statistics over @p runs runs of @p per_run samples each, stored
 * consecutively in @p samples (the array is reordered).
 */
void pq_bench_compute_stats(double *samples, size_t per_run, size_t runs,
                            pq_bench_stats_t *out);

/* ========================================================================
 * Benchmark Execution
 * ======================================================================== */

/**
 * @brief Benchmark a single KEM provider
 */
int pq_bench_kem(const pq_kem_provider_t *provider,
                  const pq_bench_config_t *cfg,
                  pq_kem_bench_result_t *result);

/**
 * @brief Benchmark a single SIG provider
 */
int pq_bench_sig(const pq_sig_provider_t *provider,
                  const pq_bench_config_t *cfg,
                  pq_sig_bench_result_t *result);

/**
 * @brief Benchmark a hybrid KEM pair (classical + PQ + combiner)
 */
int pq_bench_hybrid(const pq_hybrid_kem_t *hybrid,
                     const pq_bench_config_t *cfg,
                     pq_hybrid_bench_result_t *result);

/**
 * @brief Benchmark all KEM providers in the registry
 *
 * @param reg      Registry with providers
 * @param cfg      Benchmark configuration
 * @param results  Output array (must be large enough)
 * @param max      Maximum results to write
 * @return Number of results written
 */
size_t pq_bench_all_kems(const pq_registry_t *reg,
                          const pq_bench_config_t *cfg,
                          pq_kem_bench_result_t *results, size_t max);

/**
 * @brief Benchmark all hybrid KEM pairs in the registry
 *
 * TLS-group entries (TLS concatenation combiner) are timed as TLS computes
 * them: both component KEMs plus the concatenation.  Benchmark-only
 * entries additionally hash the transcript and run their KDF combiner.
 */
size_t pq_bench_all_hybrids(const pq_registry_t *reg,
                             const pq_bench_config_t *cfg,
                             pq_hybrid_bench_result_t *results, size_t max);

/**
 * @brief Benchmark all signature providers in the registry
 */
size_t pq_bench_all_sigs(const pq_registry_t *reg,
                          const pq_bench_config_t *cfg,
                          pq_sig_bench_result_t *results, size_t max);

/**
 * Number of benchmarks that failed (not merely "not available") in the
 * pq_bench_all_*() calls since the last reset (thread-unsafe, for CLIs).
 */
int pq_bench_failures(void);
void pq_bench_reset_failures(void);

/* ========================================================================
 * Result Output
 * ======================================================================== */

/**
 * @brief Print KEM benchmark results as a formatted table
 */
void pq_bench_print_kem_results(const pq_kem_bench_result_t *results, size_t count);

/**
 * @brief Print hybrid benchmark results as a formatted table
 */
void pq_bench_print_hybrid_results(const pq_hybrid_bench_result_t *results, size_t count);

/**
 * @brief Print signature benchmark results as a formatted table
 */
void pq_bench_print_sig_results(const pq_sig_bench_result_t *results, size_t count);

/** All results of one registry benchmark run, for the exporters */
typedef struct {
    const pq_kem_bench_result_t    *kems;    size_t kem_count;
    const pq_hybrid_bench_result_t *hybrids; size_t hybrid_count;
    const pq_sig_bench_result_t    *sigs;    size_t sig_count;
    const pq_bench_config_t        *cfg;
} pq_bench_results_t;

/**
 * @brief Export results as CSV for analysis pipeline
 *
 * One rectangular table; rows of type "kem", "hybrid" and "sig".  For
 * "sig" rows the encaps_* / decaps_* columns hold sign / verify and
 * ct_bytes the signature size.
 * @return PQ_SUCCESS, or PQ_ERR_CONFIG_SAVE_FAILED (errno set) if the file
 *         cannot be written
 */
int pq_bench_export_csv(const char *filename, const pq_bench_results_t *r);

/**
 * @brief Export results as JSON (same content, plus the configuration)
 */
int pq_bench_export_json(const char *filename, const pq_bench_results_t *r);

#ifdef __cplusplus
}
#endif

#endif /* PQ_BENCH_AGILITY_H */
