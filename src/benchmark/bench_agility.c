/**
 * @file bench_agility.c
 * @brief ML-KEM Hybrid Benchmark Suite — Implementation
 * @author Vamshi Krishna Doddikadi
 * @date 2026
 */

#include "bench_agility.h"
#include "../common/hybrid_combiner.h"
#include "../common/pq_errors.h"

#include <openssl/crypto.h>

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <time.h>

#ifndef _WIN32
#include <sched.h>
#endif

/* ========================================================================
 * Timing Helpers
 * ======================================================================== */

static inline uint64_t clock_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

/* ========================================================================
 * Statistics Helpers
 * ======================================================================== */

static int cmp_double(const void *a, const void *b)
{
    double da = *(const double *)a, db = *(const double *)b;
    return (da > db) - (da < db);
}

/* Nearest-rank percentile of sorted samples (0 < p <= 1) */
static double percentile(const double *sorted, size_t n, double p)
{
    size_t rank = (size_t)ceil(p * (double)n);
    if (rank < 1) rank = 1;
    if (rank > n) rank = n;
    return sorted[rank - 1];
}

static double median_sorted(const double *sorted, size_t n)
{
    return (n % 2) ? sorted[n / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0;
}

void pq_bench_compute_stats(double *samples, size_t per_run, size_t runs,
                            pq_bench_stats_t *out)
{
    size_t count = per_run * runs;
    memset(out, 0, sizeof(*out));
    if (!samples || count == 0) return;

    /* Spread of the per-run medians: how much one run differs from another */
    if (runs > 1) {
        double lo = 0, hi = 0;
        double *meds = malloc(sizeof(double) * runs);
        if (meds) {
            for (size_t r = 0; r < runs; r++) {
                double *seg = samples + r * per_run;
                qsort(seg, per_run, sizeof(double), cmp_double);
                meds[r] = median_sorted(seg, per_run);
                if (r == 0 || meds[r] < lo) lo = meds[r];
                if (r == 0 || meds[r] > hi) hi = meds[r];
            }
            qsort(meds, runs, sizeof(double), cmp_double);
            double mid = median_sorted(meds, runs);
            out->run_spread_pct = mid > 0 ? (hi - lo) / mid * 100.0 : 0.0;
            free(meds);
        }
    }

    qsort(samples, count, sizeof(double), cmp_double);
    out->min_us = samples[0];
    out->max_us = samples[count - 1];
    out->median_us = median_sorted(samples, count);
    out->p25_us = percentile(samples, count, 0.25);
    out->p75_us = percentile(samples, count, 0.75);
    out->p95_us = percentile(samples, count, 0.95);
    out->p99_us = percentile(samples, count, 0.99);
    out->runs = runs;
    out->samples = count;

    double sum = 0;
    for (size_t i = 0; i < count; i++) sum += samples[i];
    out->mean_us = sum / (double)count;

    double var = 0;
    for (size_t i = 0; i < count; i++) {
        double d = samples[i] - out->mean_us;
        var += d * d;
    }
    out->stddev_us = sqrt(var / (double)count);
}

/* ========================================================================
 * CLI helpers
 * ======================================================================== */

int pq_bench_parse_int(const char *s, long min, long max, int *out)
{
    if (!s || !*s || !out) return -1;
    for (const char *p = s; *p; p++)
        if (*p < '0' || *p > '9') return -1;   /* digits only: no sign, 1e3, 0x */
    errno = 0;
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (errno || *end || v < min || v > max || v > INT_MAX) return -1;
    *out = (int)v;
    return 0;
}

int pq_bench_pin_cpu(int core)
{
#ifndef _WIN32
    if (core < 0 || core >= CPU_SETSIZE) { errno = EINVAL; return -1; }
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(core, &set);
    return sched_setaffinity(0, sizeof(set), &set) == 0 ? 0 : -1;
#else
    (void)core;
    errno = ENOSYS;
    return -1;
#endif
}

const char *pq_bench_cpu_governor(char *buf, size_t len)
{
    snprintf(buf, len, "unknown");
    FILE *f = fopen("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor", "r");
    if (f) {
        if (fgets(buf, (int)len, f)) buf[strcspn(buf, "\r\n")] = '\0';
        if (!buf[0]) snprintf(buf, len, "unknown");
        fclose(f);
    }
    return buf;
}

/* ========================================================================
 * Default Config
 * ======================================================================== */

void pq_bench_config_default(pq_bench_config_t *cfg)
{
    if (!cfg) return;
    cfg->iterations        = 1000;
    cfg->warmup_iterations = 100;
    cfg->repeats           = 3;
    cfg->cpu_pin           = -1;
    cfg->verbose           = 0;
}

int pq_bench_config_valid(const pq_bench_config_t *cfg)
{
    return cfg && cfg->iterations > 0 && cfg->iterations <= PQ_BENCH_MAX_ITERATIONS &&
           cfg->warmup_iterations >= 0 && cfg->warmup_iterations <= PQ_BENCH_MAX_ITERATIONS &&
           cfg->repeats >= 1 && cfg->repeats <= 100 &&
           (long long)cfg->iterations * cfg->repeats <= PQ_BENCH_MAX_ITERATIONS;
}

/* ========================================================================
 * Common helpers
 *
 * Every benchmark checks every operation's return value and ABORTS on the
 * first failure (returning the error) instead of silently skipping or
 * timing an error path.  KEM runs also verify that encapsulation and
 * decapsulation agree; signature runs verify every signature.
 * ======================================================================== */

static int g_failures = 0;

int pq_bench_failures(void) { return g_failures; }
void pq_bench_reset_failures(void) { g_failures = 0; }

static void secure_free(uint8_t *p, size_t len)
{
    if (p) OPENSSL_cleanse(p, len);
    free(p);
}

static int bench_fail(const char *what, const char *alg, int iteration, int rc)
{
    fprintf(stderr, "[bench] %s: %s failed at iteration %d: %s\n",
            alg, what, iteration, pq_error_string(rc));
    return rc;
}

static int bench_prepare(const pq_bench_config_t *cfg)
{
    if (!pq_bench_config_valid(cfg)) return PQ_ERR_INVALID_PARAMETER;
    if (cfg->cpu_pin >= 0 && pq_bench_pin_cpu(cfg->cpu_pin) != 0) {
        fprintf(stderr, "[bench] cannot pin to CPU %d: %s\n", cfg->cpu_pin, strerror(errno));
        return PQ_ERR_INVALID_PARAMETER;
    }
    return PQ_SUCCESS;
}

/* Is sample i of the loop a measured one, and where does it go? */
#define LOOP_TOTAL(cfg)  ((cfg)->warmup_iterations + (cfg)->iterations)

/* ========================================================================
 * KEM Benchmark
 * ======================================================================== */

int pq_bench_kem(const pq_kem_provider_t *provider,
                  const pq_bench_config_t *cfg,
                  pq_kem_bench_result_t *result)
{
    if (!provider || !cfg || !result) return PQ_ERR_INVALID_PARAMETER;
    int rc = bench_prepare(cfg);
    if (rc != PQ_SUCCESS) return rc;
    if (!provider->is_available()) return PQ_ERR_ALGORITHM_NOT_AVAILABLE;

    const pq_algorithm_metadata_t *m = provider->metadata();
    if (!m || !m->pk_size || !m->sk_size || !m->ct_size || !m->ss_size)
        return PQ_ERR_INVALID_PARAMETER;

    memset(result, 0, sizeof(*result));
    result->algorithm_name = m->name;
    result->nist_level = m->nist_level;
    result->family = m->family;
    result->pk_bytes = m->pk_size;
    result->sk_bytes = m->sk_size;
    result->ct_bytes = m->ct_size;
    result->ss_bytes = m->ss_size;
    result->total_handshake_bytes = m->pk_size + m->ct_size;

    size_t n = (size_t)cfg->iterations * (size_t)cfg->repeats;
    rc = PQ_ERR_MEMORY_ALLOCATION;
    double *keygen_times = malloc(sizeof(double) * n);
    double *encaps_times = malloc(sizeof(double) * n);
    double *decaps_times = malloc(sizeof(double) * n);
    /* Buffers are sized from the provider metadata (for HQC these are the
     * runtime sizes reported by liboqs). */
    uint8_t *pk = malloc(m->pk_size);
    uint8_t *sk = malloc(m->sk_size);
    uint8_t *ct = malloc(m->ct_size);
    uint8_t *ss1 = malloc(m->ss_size);
    uint8_t *ss2 = malloc(m->ss_size);
    if (!keygen_times || !encaps_times || !decaps_times ||
        !pk || !sk || !ct || !ss1 || !ss2)
        goto done;

    size_t idx = 0;
    for (int run = 0; run < cfg->repeats; run++) {
        for (int i = 0; i < LOOP_TOTAL(cfg); i++) {
            uint64_t t0 = clock_ns();
            rc = provider->keygen(pk, sk);
            uint64_t t1 = clock_ns();
            if (rc != PQ_SUCCESS) { bench_fail("keygen", m->name, i, rc); goto done; }

            uint64_t t2 = clock_ns();
            rc = provider->encapsulate(pk, ct, ss1);
            uint64_t t3 = clock_ns();
            if (rc != PQ_SUCCESS) { bench_fail("encapsulate", m->name, i, rc); goto done; }

            uint64_t t4 = clock_ns();
            rc = provider->decapsulate(sk, ct, ss2);
            uint64_t t5 = clock_ns();
            if (rc != PQ_SUCCESS) { bench_fail("decapsulate", m->name, i, rc); goto done; }

            if (CRYPTO_memcmp(ss1, ss2, m->ss_size) != 0) {
                rc = bench_fail("shared-secret check", m->name, i, PQ_ERR_CRYPTO_FAILED);
                goto done;
            }

            if (i >= cfg->warmup_iterations) {
                keygen_times[idx] = (double)(t1 - t0) / 1000.0; /* ns -> us */
                encaps_times[idx] = (double)(t3 - t2) / 1000.0;
                decaps_times[idx] = (double)(t5 - t4) / 1000.0;
                idx++;
            }
        }
    }

    pq_bench_compute_stats(keygen_times, (size_t)cfg->iterations, (size_t)cfg->repeats, &result->keygen);
    pq_bench_compute_stats(encaps_times, (size_t)cfg->iterations, (size_t)cfg->repeats, &result->encapsulate);
    pq_bench_compute_stats(decaps_times, (size_t)cfg->iterations, (size_t)cfg->repeats, &result->decapsulate);
    rc = PQ_SUCCESS;

done:
    free(pk); secure_free(sk, m->sk_size); free(ct);
    secure_free(ss1, m->ss_size); secure_free(ss2, m->ss_size);
    free(keygen_times); free(encaps_times); free(decaps_times);
    return rc;
}

/* ========================================================================
 * SIG Benchmark
 * ======================================================================== */

int pq_bench_sig(const pq_sig_provider_t *provider,
                  const pq_bench_config_t *cfg,
                  pq_sig_bench_result_t *result)
{
    if (!provider || !cfg || !result) return PQ_ERR_INVALID_PARAMETER;
    int rc = bench_prepare(cfg);
    if (rc != PQ_SUCCESS) return rc;
    if (!provider->is_available()) return PQ_ERR_ALGORITHM_NOT_AVAILABLE;

    const pq_algorithm_metadata_t *m = provider->metadata();
    if (!m || !m->pk_size || !m->sk_size || !m->ct_size) return PQ_ERR_INVALID_PARAMETER;

    memset(result, 0, sizeof(*result));
    result->algorithm_name = m->name;
    result->nist_level = m->nist_level;
    result->family = m->family;
    result->pk_bytes = m->pk_size;
    result->sig_bytes = m->ct_size;

    size_t n = (size_t)cfg->iterations * (size_t)cfg->repeats;
    rc = PQ_ERR_MEMORY_ALLOCATION;
    double *keygen_times = malloc(sizeof(double) * n);
    double *sign_times = malloc(sizeof(double) * n);
    double *verify_times = malloc(sizeof(double) * n);
    uint8_t *pk = malloc(m->pk_size);
    uint8_t *sk = malloc(m->sk_size);
    uint8_t *sig = malloc(m->ct_size);   /* ct_size = max signature size */
    if (!keygen_times || !sign_times || !verify_times || !pk || !sk || !sig)
        goto done;

    const uint8_t msg[] = "benchmark test message for PQ digital signatures";
    size_t msg_len = sizeof(msg) - 1;

    size_t idx = 0;
    for (int run = 0; run < cfg->repeats; run++) {
        for (int i = 0; i < LOOP_TOTAL(cfg); i++) {
            uint64_t t0 = clock_ns();
            rc = provider->keygen(pk, sk);
            uint64_t t1 = clock_ns();
            if (rc != PQ_SUCCESS) { bench_fail("keygen", m->name, i, rc); goto done; }

            /* Reset to the buffer capacity before EVERY sign: it is
             * overwritten with the signature length. */
            size_t sig_len = m->ct_size;
            uint64_t t2 = clock_ns();
            rc = provider->sign(sk, msg, msg_len, sig, &sig_len);
            uint64_t t3 = clock_ns();
            if (rc == PQ_SUCCESS && (sig_len == 0 || sig_len > m->ct_size))
                rc = PQ_ERR_SIGNATURE_FAILED;
            if (rc != PQ_SUCCESS) { bench_fail("sign", m->name, i, rc); goto done; }

            uint64_t t4 = clock_ns();
            rc = provider->verify(pk, msg, msg_len, sig, sig_len);
            uint64_t t5 = clock_ns();
            if (rc != PQ_SUCCESS) { bench_fail("verify", m->name, i, rc); goto done; }

            if (i >= cfg->warmup_iterations) {
                keygen_times[idx] = (double)(t1 - t0) / 1000.0;
                sign_times[idx]   = (double)(t3 - t2) / 1000.0;
                verify_times[idx] = (double)(t5 - t4) / 1000.0;
                idx++;
            }
        }
    }

    pq_bench_compute_stats(keygen_times, (size_t)cfg->iterations, (size_t)cfg->repeats, &result->keygen);
    pq_bench_compute_stats(sign_times, (size_t)cfg->iterations, (size_t)cfg->repeats, &result->sign);
    pq_bench_compute_stats(verify_times, (size_t)cfg->iterations, (size_t)cfg->repeats, &result->verify);
    rc = PQ_SUCCESS;

done:
    free(pk); secure_free(sk, m->sk_size); free(sig);
    free(keygen_times); free(sign_times); free(verify_times);
    return rc;
}

/* ========================================================================
 * Hybrid Benchmark
 * ======================================================================== */

#define HYBRID_SS_MAX 128

static bool is_tls_combiner(const pq_hybrid_combiner_t *c)
{
    return c && (c->method == PQ_COMBINER_TLS_CONCAT_PQ_FIRST ||
                 c->method == PQ_COMBINER_TLS_CONCAT_CLASSICAL_FIRST);
}

/* TLS groups: plain concatenation (the TLS key schedule binds the
 * transcript).  Benchmark constructions: transcript hash (binds ciphertexts
 * + public keys) followed by combine(). */
static int hybrid_combine(const pq_hybrid_kem_t *hybrid,
                          const pq_algorithm_metadata_t *cm,
                          const pq_algorithm_metadata_t *pm,
                          const uint8_t *c_pk, const uint8_t *c_ct, const uint8_t *c_ss,
                          const uint8_t *p_pk, const uint8_t *p_ct, const uint8_t *p_ss,
                          uint8_t out[HYBRID_SS_MAX], size_t *out_len)
{
    *out_len = HYBRID_SS_MAX;
    if (is_tls_combiner(hybrid->combiner))
        return hybrid->combiner->combine(c_ss, cm->ss_size, p_ss, pm->ss_size,
                                         out, out_len, NULL, 0);

    uint8_t binding[PQ_COMBINER_TRANSCRIPT_HASH_BYTES];
    int rc = pq_combiner_transcript_hash(c_ct, cm->ct_size, p_ct, pm->ct_size,
                                         c_pk, cm->pk_size, p_pk, pm->pk_size,
                                         binding);
    if (rc != PQ_SUCCESS) return rc;
    return hybrid->combiner->combine(c_ss, cm->ss_size, p_ss, pm->ss_size,
                                     out, out_len, binding, sizeof(binding));
}

int pq_bench_hybrid(const pq_hybrid_kem_t *hybrid,
                     const pq_bench_config_t *cfg,
                     pq_hybrid_bench_result_t *result)
{
    if (!hybrid || !cfg || !result) return PQ_ERR_INVALID_PARAMETER;
    int rc = bench_prepare(cfg);
    if (rc != PQ_SUCCESS) return rc;
    if (!hybrid->classical || !hybrid->classical->is_available())
        return PQ_ERR_ALGORITHM_NOT_AVAILABLE;
    if (hybrid->pq && !hybrid->pq->is_available())
        return PQ_ERR_ALGORITHM_NOT_AVAILABLE;

    const pq_algorithm_metadata_t *cm = hybrid->classical->metadata();
    const pq_algorithm_metadata_t *pm = hybrid->pq ? hybrid->pq->metadata() : NULL;
    if (!cm || !cm->pk_size || !cm->sk_size || !cm->ct_size || !cm->ss_size)
        return PQ_ERR_INVALID_PARAMETER;
    if (hybrid->pq && (!pm || !pm->pk_size || !pm->sk_size || !pm->ct_size || !pm->ss_size))
        return PQ_ERR_INVALID_PARAMETER;
    const bool combining = hybrid->pq && hybrid->combiner;
    if (combining && hybrid->combiner->output_size(cm->ss_size, pm->ss_size) > HYBRID_SS_MAX)
        return PQ_ERR_INVALID_PARAMETER;

    memset(result, 0, sizeof(*result));
    result->label = hybrid->label;
    result->tls_group = hybrid->tls_group ? hybrid->tls_group : "";
    result->nist_level = hybrid->nist_level;
    result->total_pk_bytes = cm->pk_size + (pm ? pm->pk_size : 0);
    result->total_ct_bytes = cm->ct_size + (pm ? pm->ct_size : 0);
    result->total_handshake_bytes = result->total_pk_bytes + result->total_ct_bytes;

    size_t n = (size_t)cfg->iterations * (size_t)cfg->repeats;
    rc = PQ_ERR_MEMORY_ALLOCATION;
    const char *label = hybrid->label ? hybrid->label : "hybrid";
    double *kg_times  = malloc(sizeof(double) * n);
    double *enc_times = malloc(sizeof(double) * n);
    double *dec_times = malloc(sizeof(double) * n);
    double *comb_times = malloc(sizeof(double) * n);

    /* Separate encaps-side and decaps-side secrets so they can be compared */
    uint8_t *c_pk = malloc(cm->pk_size), *c_sk = malloc(cm->sk_size);
    uint8_t *c_ct = malloc(cm->ct_size);
    uint8_t *c_ss_e = malloc(cm->ss_size), *c_ss_d = malloc(cm->ss_size);
    uint8_t *p_pk = NULL, *p_sk = NULL, *p_ct = NULL, *p_ss_e = NULL, *p_ss_d = NULL;
    uint8_t enc_ss[HYBRID_SS_MAX], dec_ss[HYBRID_SS_MAX];
    size_t enc_ss_len = 0, dec_ss_len = 0;

    if (!kg_times || !enc_times || !dec_times || !comb_times ||
        !c_pk || !c_sk || !c_ct || !c_ss_e || !c_ss_d)
        goto done;
    if (pm) {
        p_pk = malloc(pm->pk_size); p_sk = malloc(pm->sk_size);
        p_ct = malloc(pm->ct_size);
        p_ss_e = malloc(pm->ss_size); p_ss_d = malloc(pm->ss_size);
        if (!p_pk || !p_sk || !p_ct || !p_ss_e || !p_ss_d) goto done;
    }

    size_t idx = 0;
    for (int run = 0; run < cfg->repeats; run++) {
        for (int i = 0; i < LOOP_TOTAL(cfg); i++) {
            /* Combined keygen */
            uint64_t t0 = clock_ns();
            rc = hybrid->classical->keygen(c_pk, c_sk);
            if (rc == PQ_SUCCESS && pm)
                rc = hybrid->pq->keygen(p_pk, p_sk);
            uint64_t t1 = clock_ns();
            if (rc != PQ_SUCCESS) { bench_fail("keygen", label, i, rc); goto done; }

            /* Combined encapsulate, including the sender-side combiner */
            uint64_t t2 = clock_ns();
            rc = hybrid->classical->encapsulate(c_pk, c_ct, c_ss_e);
            if (rc == PQ_SUCCESS && pm)
                rc = hybrid->pq->encapsulate(p_pk, p_ct, p_ss_e);
            uint64_t t3 = clock_ns();
            if (rc == PQ_SUCCESS && combining)
                rc = hybrid_combine(hybrid, cm, pm, c_pk, c_ct, c_ss_e, p_pk, p_ct, p_ss_e,
                                    enc_ss, &enc_ss_len);
            uint64_t t4 = clock_ns();
            if (rc != PQ_SUCCESS) { bench_fail("encapsulate", label, i, rc); goto done; }

            /* Combined decapsulate, including the receiver-side combiner */
            uint64_t t6 = clock_ns();
            rc = hybrid->classical->decapsulate(c_sk, c_ct, c_ss_d);
            if (rc == PQ_SUCCESS && pm)
                rc = hybrid->pq->decapsulate(p_sk, p_ct, p_ss_d);
            if (rc == PQ_SUCCESS && combining)
                rc = hybrid_combine(hybrid, cm, pm, c_pk, c_ct, c_ss_d, p_pk, p_ct, p_ss_d,
                                    dec_ss, &dec_ss_len);
            uint64_t t7 = clock_ns();
            if (rc != PQ_SUCCESS) { bench_fail("decapsulate", label, i, rc); goto done; }

            /* Correctness: both sides must derive the same secret(s) */
            bool match;
            if (combining) {
                match = enc_ss_len == dec_ss_len && enc_ss_len > 0 &&
                        CRYPTO_memcmp(enc_ss, dec_ss, enc_ss_len) == 0;
            } else {
                match = CRYPTO_memcmp(c_ss_e, c_ss_d, cm->ss_size) == 0 &&
                        (!pm || CRYPTO_memcmp(p_ss_e, p_ss_d, pm->ss_size) == 0);
            }
            if (!match) {
                rc = bench_fail("shared-secret check", label, i, PQ_ERR_CRYPTO_FAILED);
                goto done;
            }

            if (i >= cfg->warmup_iterations) {
                kg_times[idx]   = (double)(t1 - t0) / 1000.0;
                enc_times[idx]  = (double)(t4 - t2) / 1000.0;
                comb_times[idx] = (double)(t4 - t3) / 1000.0;
                dec_times[idx]  = (double)(t7 - t6) / 1000.0;
                idx++;
            }
        }
    }

    size_t per = (size_t)cfg->iterations, runs = (size_t)cfg->repeats;
    pq_bench_compute_stats(kg_times, per, runs, &result->hybrid_keygen);
    pq_bench_compute_stats(enc_times, per, runs, &result->hybrid_encapsulate);
    pq_bench_compute_stats(dec_times, per, runs, &result->hybrid_decapsulate);
    pq_bench_compute_stats(comb_times, per, runs, &result->combine);
    rc = PQ_SUCCESS;

done:
    OPENSSL_cleanse(enc_ss, sizeof(enc_ss));
    OPENSSL_cleanse(dec_ss, sizeof(dec_ss));
    free(c_pk); secure_free(c_sk, cm->sk_size); free(c_ct);
    secure_free(c_ss_e, cm->ss_size); secure_free(c_ss_d, cm->ss_size);
    if (pm) {
        free(p_pk); secure_free(p_sk, pm->sk_size); free(p_ct);
        secure_free(p_ss_e, pm->ss_size); secure_free(p_ss_d, pm->ss_size);
    }
    free(kg_times); free(enc_times); free(dec_times); free(comb_times);
    return rc;
}

/* ========================================================================
 * Batch Benchmarks
 * ======================================================================== */

static void report(const pq_bench_config_t *cfg, const char *kind, const char *name, int rc)
{
    if (rc == PQ_ERR_ALGORITHM_NOT_AVAILABLE) {
        if (cfg->verbose)
            fprintf(stderr, "[bench] %s %s: not available, skipped\n", kind, name);
    } else if (rc != PQ_SUCCESS) {
        fprintf(stderr, "[bench] %s %s: benchmark aborted (%s)\n", kind, name,
                pq_error_string(rc));
        g_failures++;
    }
}

size_t pq_bench_all_kems(const pq_registry_t *reg,
                          const pq_bench_config_t *cfg,
                          pq_kem_bench_result_t *results, size_t max)
{
    const pq_kem_provider_t *providers[PQ_REGISTRY_MAX_KEM_PROVIDERS];
    size_t count = pq_registry_list_kems(reg, providers, PQ_REGISTRY_MAX_KEM_PROVIDERS);

    size_t n = 0;
    for (size_t i = 0; i < count && n < max; i++) {
        if (cfg->verbose)
            fprintf(stderr, "[bench] KEM: %s...\n", providers[i]->name());
        int rc = pq_bench_kem(providers[i], cfg, &results[n]);
        if (rc == PQ_SUCCESS) n++;
        report(cfg, "KEM", providers[i]->name(), rc);
    }
    return n;
}

size_t pq_bench_all_hybrids(const pq_registry_t *reg,
                             const pq_bench_config_t *cfg,
                             pq_hybrid_bench_result_t *results, size_t max)
{
    const pq_hybrid_kem_t *hybrids[PQ_REGISTRY_MAX_HYBRID_KEMS];
    size_t count = pq_registry_list_hybrids(reg, hybrids, PQ_REGISTRY_MAX_HYBRID_KEMS);

    size_t n = 0;
    for (size_t i = 0; i < count && n < max; i++) {
        if (!hybrids[i]->pq) continue; /* skip classical-only for hybrid bench */
        const char *label = hybrids[i]->label ? hybrids[i]->label : "hybrid";
        if (cfg->verbose)
            fprintf(stderr, "[bench] Hybrid: %s...\n", label);
        int rc = pq_bench_hybrid(hybrids[i], cfg, &results[n]);
        if (rc == PQ_SUCCESS) n++;
        report(cfg, "Hybrid", label, rc);
    }
    return n;
}

size_t pq_bench_all_sigs(const pq_registry_t *reg,
                          const pq_bench_config_t *cfg,
                          pq_sig_bench_result_t *results, size_t max)
{
    const pq_sig_provider_t *providers[PQ_REGISTRY_MAX_SIG_PROVIDERS];
    size_t count = pq_registry_list_sigs(reg, providers, PQ_REGISTRY_MAX_SIG_PROVIDERS);

    size_t n = 0;
    for (size_t i = 0; i < count && n < max; i++) {
        if (cfg->verbose)
            fprintf(stderr, "[bench] SIG: %s...\n", providers[i]->name());
        int rc = pq_bench_sig(providers[i], cfg, &results[n]);
        if (rc == PQ_SUCCESS) n++;
        report(cfg, "SIG", providers[i]->name(), rc);
    }
    return n;
}

/* ========================================================================
 * Output: Formatted Table
 * ======================================================================== */

static const char *level_str(int level, char buf[8])
{
    if (level <= 0 || level > 9) return "class";
    buf[0] = 'L';
    buf[1] = (char)('0' + level);
    buf[2] = '\0';
    return buf;
}

void pq_bench_print_kem_results(const pq_kem_bench_result_t *results, size_t count)
{
    printf("\n%-16s %5s  %10s %10s %10s  %10s %10s %10s  %7s  %6s\n",
           "KEM", "NIST", "kg(us)", "enc(us)", "dec(us)",
           "kg_p95", "enc_p95", "dec_p95", "spread%", "wire(B)");
    printf("%-16s %5s  %10s %10s %10s  %10s %10s %10s  %7s  %6s\n",
           "----------------", "-----",
           "----------", "----------", "----------",
           "----------", "----------", "----------", "-------", "------");

    for (size_t i = 0; i < count; i++) {
        const pq_kem_bench_result_t *r = &results[i];
        char lv[8];
        double spread = fmax(r->keygen.run_spread_pct,
                             fmax(r->encapsulate.run_spread_pct, r->decapsulate.run_spread_pct));
        printf("%-16s %5s  %10.2f %10.2f %10.2f  %10.2f %10.2f %10.2f  %7.1f  %6zu\n",
               r->algorithm_name, level_str(r->nist_level, lv),
               r->keygen.median_us, r->encapsulate.median_us, r->decapsulate.median_us,
               r->keygen.p95_us, r->encapsulate.p95_us, r->decapsulate.p95_us,
               spread, r->total_handshake_bytes);
    }
    printf("\n");
}

void pq_bench_print_hybrid_results(const pq_hybrid_bench_result_t *results, size_t count)
{
    printf("\n%-28s %-19s %5s  %10s %10s %10s %10s  %7s  %6s\n",
           "Hybrid", "TLS group", "NIST", "kg(us)", "enc(us)", "dec(us)", "comb(us)",
           "spread%", "wire(B)");
    printf("%-28s %-19s %5s  %10s %10s %10s %10s  %7s  %6s\n",
           "----------------------------", "-------------------", "-----",
           "----------", "----------", "----------", "----------", "-------", "------");

    for (size_t i = 0; i < count; i++) {
        const pq_hybrid_bench_result_t *r = &results[i];
        char lv[8];
        double spread = fmax(r->hybrid_keygen.run_spread_pct,
                             fmax(r->hybrid_encapsulate.run_spread_pct,
                                  r->hybrid_decapsulate.run_spread_pct));
        printf("%-28s %-19s %5s  %10.2f %10.2f %10.2f %10.2f  %7.1f  %6zu\n",
               r->label, r->tls_group && r->tls_group[0] ? r->tls_group : "(benchmark only)",
               level_str(r->nist_level, lv),
               r->hybrid_keygen.median_us, r->hybrid_encapsulate.median_us,
               r->hybrid_decapsulate.median_us, r->combine.median_us,
               spread, r->total_handshake_bytes);
    }
    printf("\n");
}

void pq_bench_print_sig_results(const pq_sig_bench_result_t *results, size_t count)
{
    printf("\n%-16s %5s  %10s %10s %10s  %10s %10s  %7s  %6s\n",
           "Signature", "NIST", "kg(us)", "sign(us)", "verify(us)",
           "sign_p95", "vfy_p95", "spread%", "sig(B)");
    printf("%-16s %5s  %10s %10s %10s  %10s %10s  %7s  %6s\n",
           "----------------", "-----", "----------", "----------", "----------",
           "----------", "----------", "-------", "------");
    for (size_t i = 0; i < count; i++) {
        const pq_sig_bench_result_t *r = &results[i];
        char lv[8];
        double spread = fmax(r->keygen.run_spread_pct,
                             fmax(r->sign.run_spread_pct, r->verify.run_spread_pct));
        printf("%-16s %5s  %10.2f %10.2f %10.2f  %10.2f %10.2f  %7.1f  %6zu\n",
               r->algorithm_name, level_str(r->nist_level, lv),
               r->keygen.median_us, r->sign.median_us, r->verify.median_us,
               r->sign.p95_us, r->verify.p95_us, spread, r->sig_bytes);
    }
    printf("\n");
}

/* ========================================================================
 * Export: CSV
 * ======================================================================== */

static void csv_stats(FILE *f, const pq_bench_stats_t *s)
{
    fprintf(f, "%.3f,%.3f,%.3f,%.3f,%.3f,%.2f,",
            s->mean_us, s->median_us, s->p25_us, s->p75_us, s->p95_us, s->run_spread_pct);
}

static int finish_file(FILE *f)
{
    int bad = ferror(f);
    if (fclose(f) != 0) bad = 1;
    return bad ? PQ_ERR_CONFIG_SAVE_FAILED : PQ_SUCCESS;
}

int pq_bench_export_csv(const char *filename, const pq_bench_results_t *r)
{
    if (!filename || !r) return PQ_ERR_INVALID_PARAMETER;
    FILE *f = fopen(filename, "w");
    if (!f) return PQ_ERR_CONFIG_SAVE_FAILED;

    static const char *ops[] = { "keygen", "encaps", "decaps" };
    fprintf(f, "type,algorithm,tls_group,nist_level,family,");
    for (int o = 0; o < 3; o++)
        fprintf(f, "%s_mean_us,%s_median_us,%s_p25_us,%s_p75_us,%s_p95_us,%s_run_spread_pct,",
                ops[o], ops[o], ops[o], ops[o], ops[o], ops[o]);
    fprintf(f, "pk_bytes,ct_bytes,wire_bytes,samples\n");

    for (size_t i = 0; i < r->kem_count; i++) {
        const pq_kem_bench_result_t *k = &r->kems[i];
        fprintf(f, "kem,%s,,%d,%d,", k->algorithm_name, k->nist_level, k->family);
        csv_stats(f, &k->keygen); csv_stats(f, &k->encapsulate); csv_stats(f, &k->decapsulate);
        fprintf(f, "%zu,%zu,%zu,%zu\n", k->pk_bytes, k->ct_bytes, k->total_handshake_bytes,
                k->keygen.samples);
    }
    for (size_t i = 0; i < r->hybrid_count; i++) {
        const pq_hybrid_bench_result_t *h = &r->hybrids[i];
        fprintf(f, "hybrid,%s,%s,%d,%d,", h->label, h->tls_group ? h->tls_group : "",
                h->nist_level, PQ_ALG_FAMILY_HYBRID);
        csv_stats(f, &h->hybrid_keygen); csv_stats(f, &h->hybrid_encapsulate);
        csv_stats(f, &h->hybrid_decapsulate);
        fprintf(f, "%zu,%zu,%zu,%zu\n", h->total_pk_bytes, h->total_ct_bytes,
                h->total_handshake_bytes, h->hybrid_keygen.samples);
    }
    for (size_t i = 0; i < r->sig_count; i++) {
        const pq_sig_bench_result_t *s = &r->sigs[i];
        fprintf(f, "sig,%s,,%d,%d,", s->algorithm_name, s->nist_level, s->family);
        csv_stats(f, &s->keygen); csv_stats(f, &s->sign); csv_stats(f, &s->verify);
        fprintf(f, "%zu,%zu,%zu,%zu\n", s->pk_bytes, s->sig_bytes, s->pk_bytes + s->sig_bytes,
                s->keygen.samples);
    }
    return finish_file(f);
}

/* ========================================================================
 * Export: JSON
 * ======================================================================== */

static void json_stats(FILE *f, const char *key, const pq_bench_stats_t *s, const char *sep)
{
    fprintf(f, "\"%s\":{\"median_us\":%.3f,\"p25_us\":%.3f,\"p75_us\":%.3f,\"p95_us\":%.3f,"
               "\"mean_us\":%.3f,\"stddev_us\":%.3f,\"min_us\":%.3f,\"max_us\":%.3f,"
               "\"run_spread_pct\":%.2f}%s",
            key, s->median_us, s->p25_us, s->p75_us, s->p95_us, s->mean_us, s->stddev_us,
            s->min_us, s->max_us, s->run_spread_pct, sep);
}

int pq_bench_export_json(const char *filename, const pq_bench_results_t *r)
{
    if (!filename || !r) return PQ_ERR_INVALID_PARAMETER;
    FILE *f = fopen(filename, "w");
    if (!f) return PQ_ERR_CONFIG_SAVE_FAILED;

    char gov[64];
    const pq_bench_config_t *c = r->cfg;
    fprintf(f, "{\n  \"config\": {\"iterations\":%d,\"warmup\":%d,\"repeats\":%d,"
               "\"cpu_pin\":%d,\"cpu_governor\":\"%s\","
               "\"implementations\":\"registry providers: liboqs for ML-KEM/ML-DSA/HQC, "
               "OpenSSL for X25519/P-256/P-384/Ed25519\"},\n",
            c ? c->iterations : 0, c ? c->warmup_iterations : 0, c ? c->repeats : 0,
            c ? c->cpu_pin : -1, pq_bench_cpu_governor(gov, sizeof(gov)));

    fprintf(f, "  \"kem_benchmarks\": [\n");
    for (size_t i = 0; i < r->kem_count; i++) {
        const pq_kem_bench_result_t *k = &r->kems[i];
        fprintf(f, "    {\"algorithm\":\"%s\",\"nist_level\":%d,", k->algorithm_name, k->nist_level);
        json_stats(f, "keygen", &k->keygen, ",");
        json_stats(f, "encapsulate", &k->encapsulate, ",");
        json_stats(f, "decapsulate", &k->decapsulate, ",");
        fprintf(f, "\"wire_bytes\":%zu,\"samples\":%zu}%s\n", k->total_handshake_bytes,
                k->keygen.samples, i + 1 < r->kem_count ? "," : "");
    }
    fprintf(f, "  ],\n  \"hybrid_benchmarks\": [\n");
    for (size_t i = 0; i < r->hybrid_count; i++) {
        const pq_hybrid_bench_result_t *h = &r->hybrids[i];
        fprintf(f, "    {\"label\":\"%s\",\"tls_group\":\"%s\",\"nist_level\":%d,",
                h->label, h->tls_group ? h->tls_group : "", h->nist_level);
        json_stats(f, "keygen", &h->hybrid_keygen, ",");
        json_stats(f, "encapsulate", &h->hybrid_encapsulate, ",");
        json_stats(f, "decapsulate", &h->hybrid_decapsulate, ",");
        json_stats(f, "combine", &h->combine, ",");
        fprintf(f, "\"wire_bytes\":%zu,\"samples\":%zu}%s\n", h->total_handshake_bytes,
                h->hybrid_keygen.samples, i + 1 < r->hybrid_count ? "," : "");
    }
    fprintf(f, "  ],\n  \"sig_benchmarks\": [\n");
    for (size_t i = 0; i < r->sig_count; i++) {
        const pq_sig_bench_result_t *s = &r->sigs[i];
        fprintf(f, "    {\"algorithm\":\"%s\",\"nist_level\":%d,", s->algorithm_name, s->nist_level);
        json_stats(f, "keygen", &s->keygen, ",");
        json_stats(f, "sign", &s->sign, ",");
        json_stats(f, "verify", &s->verify, ",");
        fprintf(f, "\"pk_bytes\":%zu,\"sig_bytes\":%zu,\"samples\":%zu}%s\n", s->pk_bytes,
                s->sig_bytes, s->keygen.samples, i + 1 < r->sig_count ? "," : "");
    }
    fprintf(f, "  ]\n}\n");
    return finish_file(f);
}
