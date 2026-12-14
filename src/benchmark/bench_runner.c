/**
 * @file bench_runner.c
 * @brief CLI tool for running the ML-KEM Hybrid Benchmark Suite
 * @author Vamshi Krishna Doddikadi
 * @date 2026
 *
 * Usage:
 *   ./bench_runner [options]
 *
 * Options:
 *   -n <iterations>     Number of iterations (default: 1000)
 *   -w <warmup>         Warmup iterations (default: 100)
 *   -r <runs>           Independent runs (default: 3)
 *   -c <cpu>            Pin to CPU core (default: no pinning)
 *   -o <file.csv>       Export CSV results
 *   -j <file.json>      Export JSON results
 *   -p <plugin-dir>     Load algorithm plugins from an absolute, trusted directory
 *   -a <algorithm>      Benchmark specific algorithm only
 *   -v                  Verbose output
 *   -h                  Show help
 */

#include "bench_agility.h"
#include "../common/crypto_registry.h"
#include "../common/hybrid_combiner.h"
#include "../common/kem_hqc.h"
#include "../common/pq_errors.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <time.h>

static void print_usage(FILE *out, const char *prog)
{
    fprintf(out,
        "Crypto-agility registry benchmark runner\n"
        "Usage: %s [options]\n\n"
        "Options:\n"
        "  -n <iterations>   Measured iterations per run (default: 1000)\n"
        "  -w <warmup>       Warmup iterations to discard (default: 100)\n"
        "  -r <runs>         Independent runs, reports their spread (default: 3)\n"
        "  -c <cpu>          Pin to CPU core (default: no pinning)\n"
        "  -o <file.csv>     Export results to CSV\n"
        "  -j <file.json>    Export results to JSON\n"
        "  -p <file.so>      Load an algorithm plugin (absolute, trusted path; repeatable)\n"
        "  -a <name>         Benchmark one algorithm only (KEM, SIG or TLS group name)\n"
        "  -v                Verbose output\n"
        "  -h                Show this help\n"
        "\n"
        "Measures the registry providers: liboqs for ML-KEM/ML-DSA/HQC, OpenSSL for\n"
        "X25519/P-256/P-384/Ed25519.  On OpenSSL >= 3.5 TLS uses OpenSSL's own ML-KEM;\n"
        "`pq-tls-server benchmark` measures that.\n"
        "\n", prog);
}

static int int_opt(const char *name, const char *val, long lo, long hi, int *out)
{
    if (pq_bench_parse_int(val, lo, hi, out) != 0) {
        fprintf(stderr, "bench_runner: -%s needs an integer in %ld..%ld\n", name, lo, hi);
        return -1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    pq_bench_config_t cfg;
    pq_bench_config_default(&cfg);

    const char *csv_file = NULL;
    const char *json_file = NULL;
    const char *plugins[PQ_REGISTRY_MAX_PLUGINS];
    int nplugins = 0;
    const char *specific_alg = NULL;

    int opt;
    while ((opt = getopt(argc, argv, "n:w:r:c:o:j:p:a:vh")) != -1) {
        switch (opt) {
            case 'n': if (int_opt("n", optarg, 1, PQ_BENCH_MAX_ITERATIONS, &cfg.iterations)) return 2; break;
            case 'w': if (int_opt("w", optarg, 0, PQ_BENCH_MAX_ITERATIONS, &cfg.warmup_iterations)) return 2; break;
            case 'r': if (int_opt("r", optarg, 1, 100, &cfg.repeats)) return 2; break;
            case 'c': if (int_opt("c", optarg, 0, 4095, &cfg.cpu_pin)) return 2; break;
            case 'o': csv_file = optarg; break;
            case 'j': json_file = optarg; break;
            case 'p':
                if (nplugins == PQ_REGISTRY_MAX_PLUGINS) {
                    fprintf(stderr, "bench_runner: at most %d -p plugins\n", PQ_REGISTRY_MAX_PLUGINS);
                    return 2;
                }
                plugins[nplugins++] = optarg;
                break;
            case 'a': specific_alg = optarg; break;
            case 'v': cfg.verbose = 1; break;
            case 'h': print_usage(stdout, argv[0]); return 0;
            default:  print_usage(stderr, argv[0]); return 2;
        }
    }
    if (optind < argc) {
        fprintf(stderr, "bench_runner: unexpected argument '%s'\n", argv[optind]);
        return 2;
    }
    if (!pq_bench_config_valid(&cfg)) {
        fprintf(stderr, "bench_runner: iterations x runs must not exceed %d\n",
                PQ_BENCH_MAX_ITERATIONS);
        return 2;
    }
    if (cfg.cpu_pin >= 0 && pq_bench_pin_cpu(cfg.cpu_pin) != 0) {
        fprintf(stderr, "bench_runner: cannot pin to CPU %d: %s\n", cfg.cpu_pin, strerror(errno));
        return 1;
    }

    /* Print header */
    time_t now = time(NULL);
    char gov[64];
    printf("=============================================================\n");
    printf("  Crypto-agility registry benchmark\n");
    printf("  Date: %s", ctime(&now));
    printf("  Iterations: %d (warmup: %d, runs: %d)\n", cfg.iterations,
           cfg.warmup_iterations, cfg.repeats);
    printf("  CPU governor: %s\n", pq_bench_cpu_governor(gov, sizeof(gov)));
    if (cfg.cpu_pin >= 0)
        printf("  CPU pin: core %d\n", cfg.cpu_pin);
    printf("=============================================================\n");

    /* Create registry and load providers */
    pq_registry_t *reg = pq_registry_create();
    if (!reg) {
        fprintf(stderr, "Failed to create registry\n");
        return 1;
    }

    int rc = pq_registry_register_builtins(reg);
    if (rc != PQ_SUCCESS) {
        fprintf(stderr, "Failed to register builtins: %s\n", pq_error_string(rc));
        pq_registry_destroy(reg);
        return 1;
    }

    /* Also register HQC for benchmarking (never registered by the server).
     * HQC names and sizes depend on the linked liboqs (and HQC is often
     * compiled out), so only register the providers that are actually
     * available; their metadata() then carries the sizes liboqs uses. */
    const pq_kem_provider_t *hqc[] = {
        pq_kem_provider_hqc128(), pq_kem_provider_hqc192(), pq_kem_provider_hqc256(),
    };
    for (size_t i = 0; i < sizeof(hqc) / sizeof(hqc[0]); i++) {
        if (!hqc[i]->is_available()) {
            printf("Note: %s not available in this liboqs build - skipped\n",
                   hqc[i]->name());
            continue;
        }
        rc = pq_registry_register_kem(reg, hqc[i]);
        if (rc != PQ_SUCCESS)
            fprintf(stderr, "Failed to register %s: %s\n", hqc[i]->name(), pq_error_string(rc));
    }

    /* Register the HQC hybrid only if both components are present */
    const pq_kem_provider_t *x25519 = pq_registry_find_kem(reg, "X25519");
    const pq_kem_provider_t *hqc_l1 = pq_registry_find_kem(reg, pq_kem_provider_hqc128()->name());
    if (x25519 && hqc_l1) {
        pq_hybrid_kem_t h_x25519_hqc128 = {
            .label = "X25519 + HQC-128 (KDF)", .tls_group = "",
            .classical = x25519,
            .pq = hqc_l1,
            .combiner = pq_combiner_kdf_concat(), .nist_level = 1,
        };
        rc = pq_registry_register_hybrid(reg, &h_x25519_hqc128);
        if (rc != PQ_SUCCESS)
            fprintf(stderr, "Failed to register X25519 + HQC-128: %s\n", pq_error_string(rc));
    }

    /* Load plugins if specified */
    int exit_code = 0;
    for (int i = 0; i < nplugins; i++) {
        int rc = pq_registry_load_plugin(reg, plugins[i]);
        if (rc != PQ_SUCCESS) {
            fprintf(stderr, "Cannot load plugin %s: %s\n", plugins[i], pq_error_string(rc));
            pq_registry_destroy(reg);
            return 1;
        }
    }
    if (nplugins) printf("Loaded %d plugins\n", nplugins);

    printf("\nRegistered: %zu KEMs, %zu SIGs\n\n",
           pq_registry_kem_count(reg), pq_registry_sig_count(reg));

    /* Run benchmarks */
    pq_kem_bench_result_t kem_results[PQ_REGISTRY_MAX_KEM_PROVIDERS];
    pq_hybrid_bench_result_t hybrid_results[PQ_REGISTRY_MAX_HYBRID_KEMS];
    pq_sig_bench_result_t sig_results[PQ_REGISTRY_MAX_SIG_PROVIDERS];
    size_t kem_count = 0, hybrid_count = 0, sig_count = 0;

    pq_bench_reset_failures();
    if (specific_alg) {
        /* Benchmark one algorithm */
        const pq_kem_provider_t *kem = pq_registry_find_kem(reg, specific_alg);
        const pq_sig_provider_t *sig = pq_registry_find_sig(reg, specific_alg);
        const pq_hybrid_kem_t *hybrid = pq_registry_find_hybrid(reg, specific_alg);
        if (!kem && !sig && !hybrid) {
            fprintf(stderr, "Algorithm '%s' not found in registry\n", specific_alg);
            pq_registry_destroy(reg);
            return 1;
        }
        if (kem) {
            printf("Benchmarking KEM: %s\n", specific_alg);
            rc = pq_bench_kem(kem, &cfg, &kem_results[0]);
            if (rc == PQ_SUCCESS) kem_count = 1;
            else { fprintf(stderr, "KEM %s: %s\n", specific_alg, pq_error_string(rc)); exit_code = 1; }
        }
        if (sig) {
            printf("Benchmarking SIG: %s\n", specific_alg);
            rc = pq_bench_sig(sig, &cfg, &sig_results[0]);
            if (rc == PQ_SUCCESS) sig_count = 1;
            else { fprintf(stderr, "SIG %s: %s\n", specific_alg, pq_error_string(rc)); exit_code = 1; }
        }
        if (hybrid && hybrid->pq) {
            printf("Benchmarking Hybrid: %s\n", specific_alg);
            rc = pq_bench_hybrid(hybrid, &cfg, &hybrid_results[0]);
            if (rc == PQ_SUCCESS) hybrid_count = 1;
            else { fprintf(stderr, "Hybrid %s: %s\n", specific_alg, pq_error_string(rc)); exit_code = 1; }
        }
    } else {
        /* Benchmark everything */
        printf("[KEM Algorithms]\n");
        kem_count = pq_bench_all_kems(reg, &cfg, kem_results, PQ_REGISTRY_MAX_KEM_PROVIDERS);

        printf("[Hybrid Algorithms]\n");
        hybrid_count = pq_bench_all_hybrids(reg, &cfg, hybrid_results, PQ_REGISTRY_MAX_HYBRID_KEMS);

        printf("[Signature Algorithms]\n");
        sig_count = pq_bench_all_sigs(reg, &cfg, sig_results, PQ_REGISTRY_MAX_SIG_PROVIDERS);
        if (pq_bench_failures() > 0) exit_code = 1;
    }
    if (kem_count + hybrid_count + sig_count == 0) {
        fprintf(stderr, "Nothing was benchmarked\n");
        exit_code = 1;
    }

    /* Print results */
    if (kem_count > 0)
        pq_bench_print_kem_results(kem_results, kem_count);
    if (hybrid_count > 0)
        pq_bench_print_hybrid_results(hybrid_results, hybrid_count);
    if (sig_count > 0)
        pq_bench_print_sig_results(sig_results, sig_count);

    /* Export */
    pq_bench_results_t res = { kem_results, kem_count, hybrid_results, hybrid_count,
                               sig_results, sig_count, &cfg };
    if (csv_file) {
        if (pq_bench_export_csv(csv_file, &res) == PQ_SUCCESS) {
            printf("\nCSV exported to: %s\n", csv_file);
        } else {
            fprintf(stderr, "Cannot write %s: %s\n", csv_file, strerror(errno));
            exit_code = 1;
        }
    }
    if (json_file) {
        if (pq_bench_export_json(json_file, &res) == PQ_SUCCESS) {
            printf("JSON exported to: %s\n", json_file);
        } else {
            fprintf(stderr, "Cannot write %s: %s\n", json_file, strerror(errno));
            exit_code = 1;
        }
    }

    pq_registry_destroy(reg);
    printf("\n%s\n", exit_code ? "Done (with errors)." : "Done.");
    return exit_code;
}
