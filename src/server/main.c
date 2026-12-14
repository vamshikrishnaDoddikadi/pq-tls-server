/**
 * @file main.c
 * @brief PQ-TLS Server — All-in-one Post-Quantum TLS Reverse Proxy
 *
 * @author Vamshi Krishna Doddikadi
 */

#include "../core/server_config.h"
#include "../core/connection_manager.h"
#include "../benchmark/bench.h"
#include "../benchmark/bench_agility.h"
#include "../common/crypto_registry.h"
#include "../common/hybrid_combiner.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/stat.h>
#include <sys/resource.h>

#include <oqs/oqs.h>
#include <openssl/crypto.h>

extern char **environ;

/* Set by the build system from the project version (CMakeLists.txt). */
#ifndef PQ_TLS_SERVER_VERSION
#define PQ_TLS_SERVER_VERSION "2.3.0"
#endif

/* Default configuration locations, tried in order when --config is absent. */
static const char *const default_config_paths[] = {
    "/etc/pq-tls-server/pq-tls-server.conf",
    "/etc/pq-tls-server.conf",
    NULL
};

static pq_conn_manager_t *g_manager = NULL;

/* ======================================================================== */
/* Signal handling (async-signal-safe: only set flags)                      */
/* ======================================================================== */

static atomic_int g_shutdown = 0;  /* lock-free atomics are async-signal-safe */
static atomic_int g_reload   = 0;

static void shutdown_handler(int sig) {
    (void)sig;
    g_shutdown = 1;
    /*
     * pq_conn_manager_stop() calls shutdown() on the listen fd which IS
     * async-signal-safe per POSIX. However, calling atomic_store inside
     * it is technically not guaranteed safe. To be fully correct, we only
     * set our flag and let the watcher thread handle the actual stop.
     */
}

static void reload_handler(int sig) {
    (void)sig;
    g_reload = 1;
}

static void setup_signals(void) {
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = shutdown_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    /* SIGHUP triggers certificate reload */
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = reload_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;
    sigaction(SIGHUP, &sa, NULL);

    /* Ignore SIGPIPE using sigaction (not signal()) for portability and consistency.
     * Handle send errors via return values. */
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGPIPE, &sa, NULL);
}

static void setup_resource_limits(void) {
    /* Each connection needs two descriptors (client + backend). Raise the
     * soft limit as far as the hard limit allows. */
    const rlim_t desired = 65536;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur >= desired) return;

    rlim_t target = desired;
    if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < target) target = rl.rlim_max;
    if (target > rl.rlim_cur) {
        struct rlimit want = { .rlim_cur = target, .rlim_max = rl.rlim_max };
        if (setrlimit(RLIMIT_NOFILE, &want) == 0) rl.rlim_cur = target;
    }
    if (rl.rlim_cur < desired) {
        fprintf(stderr, "Note: open-file limit is %lu (hard limit %lu); raise it "
                "(ulimit -n / systemd LimitNOFILE) to serve many connections\n",
                (unsigned long)rl.rlim_cur, (unsigned long)rl.rlim_max);
    }
}

/* ======================================================================== */
/* Signal watcher thread — polls flags, performs non-async-safe actions     */
/* ======================================================================== */

static atomic_int g_watcher_exit = 0;

static void* signal_watcher_thread(void *arg) {
    pq_conn_manager_t *mgr = (pq_conn_manager_t*)arg;

    while (!g_shutdown && !g_watcher_exit) {
        if (atomic_exchange(&g_reload, 0)) {
            pq_conn_manager_reload(mgr);
        }
        usleep(500000); /* Check every 500ms */
    }

    /* Shutdown was requested (or the server stopped for another reason) —
     * perform the actual stop from this non-signal context. */
    pq_conn_manager_stop(mgr);
    return NULL;
}

/* ======================================================================== */
/* Help text                                                                */
/* ======================================================================== */

static void print_banner(void) {
    printf("\n  PQ-TLS Server v%s — Post-Quantum TLS 1.3 Termination Reverse Proxy\n"
           "  Hybrid key exchange: X25519MLKEM768 (ML-KEM, FIPS 203)\n"
           "  %s, liboqs %s\n\n",
           PQ_TLS_SERVER_VERSION, OpenSSL_version(OPENSSL_VERSION), OQS_version());
}

static void print_help(const char *prog) {
    printf("Usage: %s [OPTIONS]\n", prog);
    printf("       %s benchmark [--iterations N] [--format table|json|csv] [--impl ...]\n", prog);
    printf("       %s agility [-n N] [-w N] [-r N] [-o file.csv] [-j file.json] [-v]\n\n", prog);
    printf("Options:\n");
    printf("  -f, --config FILE    Configuration file (INI format)\n");
    printf("  -p, --port PORT      Listen port (default: 8443)\n");
    printf("  -c, --cert FILE      TLS certificate file (PEM)\n");
    printf("  -k, --key FILE       TLS private key file (PEM)\n");
    printf("  -a, --ca FILE        CA certificate for client auth\n");
    printf("  -O, --ocsp-response FILE  DER OCSP response to staple (refresh + SIGHUP)\n");
    printf("  -b, --backend ADDR   Upstream backend (repeatable): host:port,\n");
    printf("                       [ipv6]:port, unix:/path/to/sock, tls://host:port,\n");
    printf("                       with ;weight=N and (tls://) ;sni=NAME options\n");
    printf("      --backend-ca FILE     CA bundle for tls:// backends (default: system)\n");
    printf("      --backend-cert FILE   Client certificate for tls:// backends\n");
    printf("      --backend-key FILE    Its private key\n");
    printf("      --backend-no-verify   Do not verify backend certificates (insecure)\n");
    printf("  -m, --mode MODE      http (default: rewrites X-Forwarded-*/X-PQ-* headers)\n");
    printf("                       or tcp (opaque byte relay for non-HTTP protocols)\n");
    printf("  -T, --trusted-proxy LIST  Comma-separated IPs/CIDRs of upstream proxies whose\n");
    printf("                       X-Forwarded-* headers are kept and extended (repeatable)\n");
    printf("  -g, --groups LIST    TLS key exchange groups, in preference order\n");
    printf("                       (default: X25519MLKEM768:SecP256r1MLKEM768:X25519:P-256)\n");
    printf("  -Q, --require-pq     Refuse clients that cannot do post-quantum key exchange\n");
    printf("  -w, --workers N      Acceptor threads (0 = auto)\n");
    printf("  -l, --log FILE       Log file (default: stderr)\n");
    printf("  -j, --json-log       Enable structured JSON logging\n");
    printf("  -v, --verbose        Enable debug logging\n");
    printf("  -d, --daemon         Run as daemon\n");
    printf("  -H, --health-port N  Dashboard/metrics HTTP port (0 = off)\n");
    printf("  -R, --rate-limit N   Max connections per second per IP\n");
    printf("  -S, --session-cache  TLS session cache size (default: 20000)\n");
    printf("  -h, --help           Show this help\n");
    printf("\nBenchmark:\n");
    printf("  %s benchmark [--iterations 1000] [--format table|json|csv]\n", prog);
    printf("  Times what TLS uses: key exchange per group, signatures, TLS 1.3 handshakes\n");
    printf("  (%s benchmark --help for all options)\n\n", prog);
    printf("  %s agility [-n 1000] [-w 100] [-r 3] [-o results.csv] [-j results.json]\n", prog);
    printf("  Benchmarks every crypto-agility registry provider (KEMs, hybrids, signatures)\n");
    printf("\nSignals:\n");
    printf("  SIGHUP   Reload TLS certificates without dropping connections\n");
    printf("  SIGINT   Graceful shutdown\n");
    printf("  SIGTERM  Graceful shutdown\n");
    printf("\nExamples:\n");
    printf("  %s -c cert.pem -k key.pem -b 127.0.0.1:8080\n", prog);
    printf("  %s -c cert.pem -k key.pem -b 127.0.0.1:8080 -H 9090 -R 50 --json-log\n", prog);
    printf("  %s --config /etc/pq-tls-server/pq-tls-server.conf\n\n", prog);
    printf("Without --config, %s or %s is loaded if present.\n\n",
           default_config_paths[0], default_config_paths[1]);
}

/* ======================================================================== */
/* Benchmark subcommand                                                     */
/* ======================================================================== */


/* ======================================================================== */
/* Agility benchmark subcommand (registry-wide, includes hybrids)            */
/* ======================================================================== */

static void agility_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage: %s agility [-n N] [-w N] [-r N] [-c CPU] [-o file.csv] [-j file.json] [-v]\n"
        "  Benchmarks every crypto-agility registry provider (KEMs, hybrids,\n"
        "  signatures).  The registry uses liboqs for ML-KEM/ML-DSA; on OpenSSL >= 3.5\n"
        "  TLS uses OpenSSL's own ML-KEM instead (see the 'benchmark' subcommand).\n"
        "  -n, --iterations N  measured iterations per run (default 1000)\n"
        "  -w, --warmup N      discarded iterations before each run (default 100)\n"
        "  -r, --repeats N     independent runs; reports the spread of their medians (default 3)\n"
        "  -c, --cpu N         pin to CPU core N\n"
        "  -o FILE / -j FILE   export CSV / JSON\n"
        "  -v, --verbose       progress on stderr\n", prog);
}

static int run_agility(int argc, char **argv) {
    pq_bench_config_t cfg;
    pq_bench_config_default(&cfg);
    const char *csv_file = NULL, *json_file = NULL;

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        int *target = NULL;
        long lo = 0, hi = PQ_BENCH_MAX_ITERATIONS;
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            agility_usage(stdout, argv[0]);
            return 0;
        } else if (strcmp(a, "-v") == 0 || strcmp(a, "--verbose") == 0) {
            cfg.verbose = 1;
            continue;
        } else if (strcmp(a, "-n") == 0 || strcmp(a, "--iterations") == 0) {
            target = &cfg.iterations; lo = 1;
        } else if (strcmp(a, "-w") == 0 || strcmp(a, "--warmup") == 0) {
            target = &cfg.warmup_iterations;
        } else if (strcmp(a, "-r") == 0 || strcmp(a, "--repeats") == 0) {
            target = &cfg.repeats; lo = 1; hi = 100;
        } else if (strcmp(a, "-c") == 0 || strcmp(a, "--cpu") == 0) {
            target = &cfg.cpu_pin; hi = 4095;
        } else if (strcmp(a, "-o") == 0 || strcmp(a, "-j") == 0) {
            if (i + 1 >= argc || !argv[i + 1][0]) {
                fprintf(stderr, "agility: %s needs a file name\n", a);
                return 2;
            }
            if (a[1] == 'o') csv_file = argv[++i]; else json_file = argv[++i];
            continue;
        } else {
            fprintf(stderr, "agility: unknown option '%s'\n", a);
            agility_usage(stderr, argv[0]);
            return 2;
        }
        if (i + 1 >= argc || pq_bench_parse_int(argv[i + 1], lo, hi, target) != 0) {
            fprintf(stderr, "agility: %s needs an integer in %ld..%ld\n", a, lo, hi);
            return 2;
        }
        i++;
    }
    if (!pq_bench_config_valid(&cfg)) {
        fprintf(stderr, "agility: iterations x repeats must not exceed %d\n",
                PQ_BENCH_MAX_ITERATIONS);
        return 2;
    }
    if (cfg.cpu_pin >= 0 && pq_bench_pin_cpu(cfg.cpu_pin) != 0) {
        fprintf(stderr, "agility: cannot pin to CPU %d: %s\n", cfg.cpu_pin, strerror(errno));
        return 1;
    }

    fprintf(stderr, "PQ-TLS Server v%s crypto-agility benchmark (%s, liboqs %s)\n",
            PQ_TLS_SERVER_VERSION, OpenSSL_version(OPENSSL_VERSION), OQS_version());

    pq_registry_t *reg = pq_registry_create();
    if (!reg) {
        fprintf(stderr, "Failed to create algorithm registry\n");
        return 1;
    }
    pq_registry_register_builtins(reg);

    pq_kem_bench_result_t *kem_results =
        calloc(PQ_REGISTRY_MAX_KEM_PROVIDERS, sizeof(pq_kem_bench_result_t));
    pq_hybrid_bench_result_t *hybrid_results =
        calloc(PQ_REGISTRY_MAX_HYBRID_KEMS, sizeof(pq_hybrid_bench_result_t));
    pq_sig_bench_result_t *sig_results =
        calloc(PQ_REGISTRY_MAX_SIG_PROVIDERS, sizeof(pq_sig_bench_result_t));
    if (!kem_results || !hybrid_results || !sig_results) {
        fprintf(stderr, "Out of memory\n");
        pq_registry_destroy(reg);
        free(kem_results); free(hybrid_results); free(sig_results);
        return 1;
    }

    char gov[64];
    printf("=== Crypto-Agility Registry Benchmark ===\n");
    printf("Iterations: %d  Warmup: %d  Runs: %d  CPU governor: %s%s\n",
           cfg.iterations, cfg.warmup_iterations, cfg.repeats,
           pq_bench_cpu_governor(gov, sizeof(gov)), cfg.cpu_pin >= 0 ? "  (pinned)" : "");
    printf("Times are medians in microseconds; spread%% = range of the per-run medians.\n"
           "Implementations: ML-KEM/ML-DSA via liboqs, X25519/P-256/P-384/Ed25519 via OpenSSL.\n");

    pq_bench_reset_failures();
    size_t kem_count = pq_bench_all_kems(reg, &cfg, kem_results, PQ_REGISTRY_MAX_KEM_PROVIDERS);
    if (kem_count > 0) pq_bench_print_kem_results(kem_results, kem_count);
    size_t hybrid_count = pq_bench_all_hybrids(reg, &cfg, hybrid_results,
                                                PQ_REGISTRY_MAX_HYBRID_KEMS);
    if (hybrid_count > 0) pq_bench_print_hybrid_results(hybrid_results, hybrid_count);
    size_t sig_count = pq_bench_all_sigs(reg, &cfg, sig_results, PQ_REGISTRY_MAX_SIG_PROVIDERS);
    if (sig_count > 0) pq_bench_print_sig_results(sig_results, sig_count);

    int rc = 0;
    if (pq_bench_failures() > 0) {
        fprintf(stderr, "agility: %d benchmark(s) failed\n", pq_bench_failures());
        rc = 1;
    }
    if (kem_count + hybrid_count + sig_count == 0) {
        fprintf(stderr, "agility: nothing was benchmarked\n");
        rc = 1;
    }

    pq_bench_results_t res = { kem_results, kem_count, hybrid_results, hybrid_count,
                               sig_results, sig_count, &cfg };
    if (rc == 0 && csv_file) {
        if (pq_bench_export_csv(csv_file, &res) == 0) {
            fprintf(stderr, "Results exported to: %s\n", csv_file);
        } else {
            fprintf(stderr, "agility: cannot write %s: %s\n", csv_file, strerror(errno));
            rc = 1;
        }
    }
    if (rc == 0 && json_file) {
        if (pq_bench_export_json(json_file, &res) == 0) {
            fprintf(stderr, "Results exported to: %s\n", json_file);
        } else {
            fprintf(stderr, "agility: cannot write %s: %s\n", json_file, strerror(errno));
            rc = 1;
        }
    }

    free(kem_results);
    free(hybrid_results);
    free(sig_results);
    pq_registry_destroy(reg);
    return rc;
}

static void benchmark_usage(FILE *out, const char *prog) {
    fprintf(out,
        "Usage: %s benchmark [--iterations N] [--warmup N] [--handshakes N]\n"
        "                    [--format table|json|csv] [--impl auto|openssl|liboqs|all]\n"
        "  Times the cryptography TLS uses: key exchange per TLS group, certificate\n"
        "  signatures and full TLS 1.3 handshakes.  Results go to stdout, progress to\n"
        "  stderr.\n"
        "  -n, --iterations N  measured iterations per operation (default 1000)\n"
        "  -w, --warmup N      discarded iterations per algorithm\n"
        "                      (default 10%% of --iterations, 5..100)\n"
        "      --handshakes N  TLS handshakes per group (default 200, 0 = none)\n"
        "      --format F      table (default), json or csv\n"
        "      --impl I        auto (what TLS uses here, default), openssl, liboqs, all\n",
        prog);
}

static int run_benchmark(int argc, char **argv) {
    pq_bench_options_t o = {
        .iterations = 1000, .warmup = -1, .handshakes = 200,
        .format = PQ_BENCH_FORMAT_TABLE, .impl = PQ_BENCH_IMPL_AUTO,
        .version = PQ_TLS_SERVER_VERSION,
    };

    for (int i = 2; i < argc; i++) {
        const char *a = argv[i];
        const char *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0) {
            benchmark_usage(stdout, argv[0]);
            return 0;
        }
        int *target = NULL;
        long lo = 0;
        if (strcmp(a, "--iterations") == 0 || strcmp(a, "-n") == 0) { target = &o.iterations; lo = 1; }
        else if (strcmp(a, "--warmup") == 0 || strcmp(a, "-w") == 0) target = &o.warmup;
        else if (strcmp(a, "--handshakes") == 0) target = &o.handshakes;
        if (target) {
            if (!v || pq_bench_parse_int(v, lo, PQ_BENCH_MAX_ITERATIONS, target) != 0) {
                fprintf(stderr, "benchmark: %s needs an integer in %ld..%d\n", a, lo,
                        PQ_BENCH_MAX_ITERATIONS);
                return 2;
            }
            i++;
        } else if (strcmp(a, "--format") == 0) {
            if (v && strcmp(v, "table") == 0) o.format = PQ_BENCH_FORMAT_TABLE;
            else if (v && strcmp(v, "json") == 0) o.format = PQ_BENCH_FORMAT_JSON;
            else if (v && strcmp(v, "csv") == 0) o.format = PQ_BENCH_FORMAT_CSV;
            else {
                fprintf(stderr, "benchmark: --format must be table, json or csv\n");
                return 2;
            }
            i++;
        } else if (strcmp(a, "--impl") == 0) {
            if (v && strcmp(v, "auto") == 0) o.impl = PQ_BENCH_IMPL_AUTO;
            else if (v && strcmp(v, "openssl") == 0) o.impl = PQ_BENCH_IMPL_OPENSSL;
            else if (v && strcmp(v, "liboqs") == 0) o.impl = PQ_BENCH_IMPL_LIBOQS;
            else if (v && strcmp(v, "all") == 0) o.impl = PQ_BENCH_IMPL_ALL;
            else {
                fprintf(stderr, "benchmark: --impl must be auto, openssl, liboqs or all\n");
                return 2;
            }
            i++;
        } else {
            fprintf(stderr, "benchmark: unknown option '%s'\n", a);
            benchmark_usage(stderr, argv[0]);
            return 2;
        }
    }
    if (o.warmup < 0) {
        o.warmup = o.iterations / 10;
        if (o.warmup < 5) o.warmup = 5;
        if (o.warmup > 100) o.warmup = 100;
    }

    /* Banner and progress on stderr: stdout carries only the results */
    fprintf(stderr, "PQ-TLS Server v%s benchmark: %s, liboqs %s\n"
                    "Iterations: %d  Warm-up: %d  Handshakes per group: %d\n",
            PQ_TLS_SERVER_VERSION, OpenSSL_version(OPENSSL_VERSION), OQS_version(),
            o.iterations, o.warmup, o.handshakes);
    return pq_bench_run(&o);
}

/* ======================================================================== */
/* Daemonize                                                                */
/* ======================================================================== */

static void daemonize_process(const char *pid_file) {
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(1); }
    if (pid > 0) exit(0); /* parent exits */

    setsid();
    umask(027);  /* log/PID files must not become world-writable */
    if (chdir("/") != 0) {
        perror("chdir");
    }

    /* Redirect stdin/stdout/stderr to /dev/null (not just close them).
     * Closing fd 0-2 causes newly opened fds to take those numbers,
     * and any library writing to stderr would crash with EBADF. */
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO)
            close(devnull);
    }

    /* Close all inherited file descriptors above stderr to prevent leaks.
     * Keep 0-2 (stdin/stdout/stderr) as they are now pointing to /dev/null. */
    int max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 1024) max_fd = 1024;
    if (max_fd > 65536) max_fd = 65536;  /* Limit to prevent excessive loops */
    for (int fd = 3; fd < max_fd; fd++) {
        int flags = fcntl(fd, F_GETFD);
        if (flags != -1) close(fd);
    }

    /* Write PID file */
    if (pid_file && pid_file[0]) {
        FILE *fp = fopen(pid_file, "w");
        if (fp) {
            fprintf(fp, "%d\n", getpid());
            fclose(fp);
        }
    }
}

/* ======================================================================== */
/* Main                                                                     */
/* ======================================================================== */

int main(int argc, char **argv) {
    /* Check for subcommands */
    if (argc >= 2 && strcmp(argv[1], "benchmark") == 0) {
        return run_benchmark(argc, argv);
    }
    if (argc >= 2 && strcmp(argv[1], "agility") == 0) {
        return run_agility(argc, argv);
    }

    pq_server_config_t config;
    pq_server_config_defaults(&config);

    /* First pass: find --config/-f to load config file first */
    int config_loaded = 0;
    for (int i = 1; i < argc; i++) {
        const char *path = NULL;
        if ((strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--config") == 0) && i + 1 < argc)
            path = argv[i + 1];
        else if (strncmp(argv[i], "--config=", 9) == 0)
            path = argv[i] + 9;
        if (path) {
            if (pq_server_config_load(&config, path) != 0) {
                return 1;
            }
            snprintf(config.config_file_path, sizeof(config.config_file_path), "%s", path);
            config_loaded = 1;
            break;
        }
    }
    /* Auto-load the default config if one exists (a missing file is fine,
     * a broken one is not). */
    for (int i = 0; !config_loaded && default_config_paths[i]; i++) {
        if (access(default_config_paths[i], F_OK) != 0) continue;
        if (pq_server_config_load(&config, default_config_paths[i]) != 0) return 1;
        snprintf(config.config_file_path, sizeof(config.config_file_path), "%s",
                 default_config_paths[i]);
        config_loaded = 1;
    }

    /* Second pass: CLI args override config file */
    int ret = pq_server_config_parse_args(&config, argc, argv);
    if (ret > 0) {
        print_banner();
        print_help(argv[0]);
        return 0;
    }
    if (ret < 0) {
        fprintf(stderr, "Try '%s --help' for usage.\n", argv[0]);
        return 1;
    }

    /* Validate */
    if (pq_server_config_validate(&config) != 0) {
        return 1;
    }

    /* Print banner (before daemonizing) */
    if (!config.daemonize) {
        print_banner();
        if (config.verbose) {
            pq_server_config_print(&config);
        }
    }

    /* Daemonize if requested */
    if (config.daemonize) {
        daemonize_process(config.pid_file);
    }

    setup_signals();
    setup_resource_limits();
    OQS_init();

    /* Create connection manager */
    g_manager = pq_conn_manager_create(&config);
    if (!g_manager) {
        fprintf(stderr, "Failed to initialize server\n");
        return 1;
    }

    /* Start signal watcher thread — handles SIGHUP reload and shutdown
     * from a non-signal context where it's safe to call any function. */
    pthread_t sig_tid;
    if (pthread_create(&sig_tid, NULL, signal_watcher_thread, g_manager) != 0) {
        fprintf(stderr, "Failed to create signal watcher thread\n");
        pq_conn_manager_destroy(g_manager);
        return 1;
    }

    if (!config.daemonize) {
        printf("Server ready. Press Ctrl+C to stop.\n");
        printf("Send SIGHUP to reload certificates.\n\n");
    }

    /* Run server (blocks until stopped and drained) */
    int run_rc = pq_conn_manager_run(g_manager);

    /* Check if restart was requested by management UI */
    int do_restart = (atomic_load(&g_manager->restart_pending) == 2);

    /* The watcher uses the manager (SIGHUP reload): stop and join it before
     * the manager is freed. */
    g_watcher_exit = 1;
    pthread_join(sig_tid, NULL);

    /* Cleanup */
    pq_conn_manager_destroy(g_manager);
    g_manager = NULL;
    OQS_destroy();

    if (do_restart) {
        if (!config.daemonize) {
            printf("\nServer restarting...\n");
        }
        /* Re-exec ourselves to restart with same arguments */
        execve("/proc/self/exe", argv, environ);
        /* execve only returns on error */
        perror("execve failed during restart");
        return 1;
    }

    if (!config.daemonize) {
        printf("\nServer stopped.\n");
    }

    /* Remove PID file */
    if (config.pid_file[0]) {
        unlink(config.pid_file);
    }

    return run_rc == 0 ? 0 : 1;
}
