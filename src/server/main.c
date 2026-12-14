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
#include <sys/file.h>
#include <errno.h>
#include <limits.h>

#include <oqs/oqs.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/provider.h>

extern char **environ;

/* Set by the build system from the project version (CMakeLists.txt). */
#ifndef PQ_TLS_SERVER_VERSION
#define PQ_TLS_SERVER_VERSION "unknown"
#endif

/* Pid file written in daemon mode when neither [server] pid_file nor
 * --pid-file names one (best effort: a failure only warns). */
#define DEFAULT_DAEMON_PID_FILE "/run/pq-tls-server.pid"

/* Default configuration locations, tried in order when --config is absent. */
static const char *const default_config_paths[] = {
    "/etc/pq-tls-server/pq-tls-server.conf",
    "/etc/pq-tls-server.conf",
    NULL
};

static pq_conn_manager_t *g_manager = NULL;

/* Command line and start directory, to read the configuration again on
 * SIGHUP exactly as at startup. */
static int    g_argc;
static char **g_argv;
static char   g_cwd[PATH_MAX];
/* The configuration file as loaded at startup (absolute in daemon mode);
 * a copy, since the live configuration is changed by other threads. */
static char   g_config_path[PQ_MAX_PATH];

/* Defaults, then the configuration file (if any), then the command-line
 * overrides; validated. Returns 0, pq_server_config_parse_args()'s codes
 * (>0 help, -1 bad option) or -2 for an invalid configuration. */
static int load_config(pq_server_config_t *cfg, const char *path) {
    pq_server_config_defaults(cfg);
    if (path) {
        if (pq_server_config_load(cfg, path) != 0) return -2;
        snprintf(cfg->config_file_path, sizeof(cfg->config_file_path), "%s", path);
    }
    int ret = pq_server_config_parse_args(cfg, g_argc, g_argv);
    if (ret != 0) return ret;
    /* Daemon mode runs in "/": resolve relative paths against the start
     * directory first (they are checked, and re-read on SIGHUP, from there). */
    if (cfg->daemonize && pq_server_config_absolute_paths(cfg, g_cwd) != 0) return -2;
    return pq_server_config_validate(cfg) == 0 ? 0 : -2;
}

/* SIGHUP: read the configuration file again and apply its [tls] settings
 * (certificates are re-read in any case). */
static void reload_config(pq_conn_manager_t *mgr) {
    const char *path = g_config_path;
    if (!path[0]) {
        pq_conn_manager_reload(mgr);
        return;
    }
    pq_server_config_t *fresh = malloc(sizeof(*fresh));
    char *errs = NULL;
    size_t errs_len = 0;
    /* From reading the file to applying it: a [tls] change saved by the
     * management API meanwhile would otherwise be undone by older values. */
    pthread_mutex_lock(&mgr->reload_lock);
    FILE *es = open_memstream(&errs, &errs_len);
    pq_server_config_set_error_stream(es);
    int ok = fresh && es && load_config(fresh, path) == 0;
    pq_server_config_set_error_stream(NULL);
    if (es) fclose(es);
    pq_conn_manager_reload_config(mgr, ok ? fresh : NULL, errs && errs[0] ? errs : "out of memory");
    pthread_mutex_unlock(&mgr->reload_lock);
    free(errs);
    free(fresh);
}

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
            reload_config(mgr);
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
    printf("  -f, --config FILE    Configuration file (INI format); -b and -T given on the\n");
    printf("                       command line replace the file's backends / proxies\n");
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
    printf("  -g, --groups LIST    TLS key exchange groups, in preference order; '/' starts\n");
    printf("                       a new preference tuple (OpenSSL >= 3.5)\n");
    printf("                       (default: %s)\n", PQ_DEFAULT_TLS_GROUPS);
    printf("  -Q, --require-pq     Refuse clients that cannot do post-quantum key exchange\n");
    printf("  -w, --workers N      Acceptor threads (0 = auto)\n");
    printf("  -l, --log FILE       Log file (default: stderr)\n");
    printf("  -j, --json-log       Enable structured JSON logging\n");
    printf("  -v, --verbose        Enable debug logging\n");
    printf("  -d, --daemon         Run as daemon (exits 0 once the server listens, 1 if\n");
    printf("                       startup fails; pid file default: %s)\n", DEFAULT_DAEMON_PID_FILE);
    printf("  -P, --pid-file FILE  Write the process id to FILE (for kill -HUP $(cat FILE))\n");
    printf("  -H, --health-port N  Dashboard/metrics HTTP port (0 = off)\n");
    printf("      --mgmt-bind ADDR Address of the dashboard/metrics port (default 127.0.0.1)\n");
    printf("  -R, --rate-limit N   Max new connections per second per IPv4 address or\n");
    printf("                       IPv6 /64\n");
    printf("  -S, --session-cache  TLS session cache size (default: 20000)\n");
    printf("  -V, --version        Show the version and exit\n");
    printf("  -h, --help           Show this help\n");
    printf("\nBenchmark:\n");
    printf("  %s benchmark [--iterations 1000] [--format table|json|csv]\n", prog);
    printf("  Times what TLS uses: key exchange per group, signatures, TLS 1.3 handshakes\n");
    printf("  (%s benchmark --help for all options)\n\n", prog);
    printf("  %s agility [-n 1000] [-w 100] [-r 3] [-o results.csv] [-j results.json]\n", prog);
    printf("  Benchmarks every crypto-agility registry provider (KEMs, hybrids, signatures)\n");
    printf("\nSignals:\n");
    printf("  SIGHUP   Re-read the [tls] settings of the config file and the certificate,\n");
    printf("           key, CA and OCSP files without dropping connections\n");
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

    /* Load what the server's TLS loads (load_providers() in
     * connection_manager.c): before OpenSSL 3.5 the PQ groups come from
     * oqs-provider, found the same way. */
    OSSL_PROVIDER *dflt = NULL, *oqs = NULL;
    if (OpenSSL_version_num() < 0x30500000L) {
        dflt = OSSL_PROVIDER_load(NULL, "default");
        pq_setup_oqs_provider_path();
        oqs = OSSL_PROVIDER_load(NULL, "oqsprovider");
        ERR_clear_error();
    }

    /* Banner and progress on stderr: stdout carries only the results */
    fprintf(stderr, "PQ-TLS Server v%s benchmark: %s, liboqs %s\n"
                    "Iterations: %d  Warm-up: %d  Handshakes per group: %d\n",
            PQ_TLS_SERVER_VERSION, OpenSSL_version(OPENSSL_VERSION), OQS_version(),
            o.iterations, o.warmup, o.handshakes);
    if (OpenSSL_version_num() < 0x30500000L)
        fprintf(stderr, "oqs-provider: %s (OPENSSL_MODULES=%s)\n", oqs ? "loaded" : "not available",
                getenv("OPENSSL_MODULES") ? getenv("OPENSSL_MODULES") : "not set");
    int rc = pq_bench_run(&o);
    if (oqs) OSSL_PROVIDER_unload(oqs);
    if (dflt) OSSL_PROVIDER_unload(dflt);
    return rc;
}

/* ======================================================================== */
/* Daemonize                                                                */
/* ======================================================================== */

/* Write end of the pipe on which the daemon reports its startup result. */
static int g_ready_fd = -1;

/*
 * Daemon mode, part 1 (before startup): fork. The parent waits until the
 * child reports that the server is listening (exit 0) or the child exits
 * because startup failed (exit 1), so init scripts and Type=forking units
 * see the real result. Until then the child keeps the caller's stderr, so
 * startup errors are visible.
 */
static void daemonize_start(void) {
    int pfd[2];
    if (pipe2(pfd, O_CLOEXEC) != 0) { perror("pipe"); exit(1); }
    fflush(NULL);
    pid_t pid = fork();
    if (pid < 0) { perror("fork"); exit(1); }
    if (pid > 0) {
        close(pfd[1]);
        char c = 0;
        ssize_t n;
        do n = read(pfd[0], &c, 1); while (n < 0 && errno == EINTR);
        _exit(n == 1 && c == '0' ? 0 : 1);
    }
    close(pfd[0]);
    g_ready_fd = pfd[1];

    setsid();
    umask(027);  /* log/PID files must not become world-writable */
    if (chdir("/") != 0) {
        perror("chdir");
    }
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
        if (devnull > STDERR_FILENO) close(devnull);
    }

    /* Close all inherited file descriptors above stderr to prevent leaks. */
    int max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 1024) max_fd = 1024;
    if (max_fd > 65536) max_fd = 65536;  /* Limit to prevent excessive loops */
    for (int fd = 3; fd < max_fd; fd++) {
        if (fd != g_ready_fd && fcntl(fd, F_GETFD) != -1) close(fd);
    }
}

/* Daemon mode, part 2: the server listens. Detach stdout/stderr and let
 * the waiting parent exit 0. */
static void daemon_ready(void) {
    if (g_ready_fd < 0) return;
    fflush(NULL);
    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
        if (devnull > STDERR_FILENO) close(devnull);
    }
    ssize_t n = write(g_ready_fd, "0", 1);
    (void)n;
    close(g_ready_fd);
    g_ready_fd = -1;
}

/* Pid file: locked while this process runs, so a second instance cannot
 * take it over, and removed on exit only by the process that wrote it. */
static int g_pid_fd = -1;
static const char *g_pid_path;

static int write_pid_file(const char *path) {
    int fd = open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0) {
        fprintf(stderr, "Cannot open pid file %s: %s\n", path, strerror(errno));
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        char other[24] = "";
        ssize_t n = read(fd, other, sizeof(other) - 1);
        if (n > 0) other[strcspn(other, "\n")] = '\0';
        fprintf(stderr, "Pid file %s is held by a running instance%s%s%s\n", path,
                other[0] ? " (pid " : "", other, other[0] ? ")" : "");
        close(fd);
        return -1;
    }
    char buf[24];
    int len = snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
    if (ftruncate(fd, 0) != 0 || pwrite(fd, buf, (size_t)len, 0) != len) {
        fprintf(stderr, "Cannot write pid file %s: %s\n", path, strerror(errno));
        close(fd);
        return -1;
    }
    g_pid_fd = fd;
    g_pid_path = path;
    return 0;
}

static void remove_pid_file(void) {
    if (g_pid_fd < 0) return;
    unlink(g_pid_path);
    close(g_pid_fd);
    g_pid_fd = -1;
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

    g_argc = argc;
    g_argv = argv;
    if (!getcwd(g_cwd, sizeof(g_cwd))) {
        perror("getcwd");
        return 1;
    }

    /* First pass: the config file (and --help / --version) */
    const char *config_path = NULL;
    int pre = pq_server_config_prescan(argc, argv, &config_path);
    if (pre == 1) {
        print_banner();
        print_help(argv[0]);
        return 0;
    }
    if (pre == 2) {
        printf("pq-tls-server %s\n%s\nliboqs %s\n", PQ_TLS_SERVER_VERSION,
               OpenSSL_version(OPENSSL_VERSION), OQS_version());
        return 0;
    }
    /* Auto-load the default config if one exists (a missing file is fine,
     * a broken one is not). */
    for (int i = 0; !config_path && default_config_paths[i]; i++) {
        if (access(default_config_paths[i], F_OK) == 0) config_path = default_config_paths[i];
    }

    /* Config file, then CLI overrides, then validation */
    pq_server_config_t config;
    int ret = load_config(&config, config_path);
    if (ret != 0) {
        if (ret == -1) fprintf(stderr, "Try '%s --help' for usage.\n", argv[0]);
        return 1;
    }
    snprintf(g_config_path, sizeof(g_config_path), "%s", config.config_file_path);

    /* Print banner (before daemonizing) */
    if (!config.daemonize) {
        print_banner();
        if (config.verbose) {
            pq_server_config_print(&config);
        }
    }

    /* Daemonize if requested: the parent exits once startup has finished */
    if (config.daemonize) {
        daemonize_start();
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

    /* Pid file once the certificates are loaded and the port is bound. Only
     * a daemon's explicit one is required: in the foreground (systemd
     * Type=simple) nothing needs it, and older versions ignored it there. */
    const char *pid_file = config.pid_file[0] ? config.pid_file
                         : config.daemonize ? DEFAULT_DAEMON_PID_FILE : NULL;
    if (pid_file && write_pid_file(pid_file) != 0) {
        if (config.daemonize && config.pid_file[0]) {
            pq_conn_manager_destroy(g_manager);
            return 1;
        }
        fprintf(stderr, "Continuing without a pid file%s\n",
                config.daemonize ? " (set one with --pid-file)" : "");
    }
    g_manager->on_ready = daemon_ready;

    /* Start signal watcher thread — handles SIGHUP reload and shutdown
     * from a non-signal context where it's safe to call any function. */
    pthread_t sig_tid;
    if (pthread_create(&sig_tid, NULL, signal_watcher_thread, g_manager) != 0) {
        fprintf(stderr, "Failed to create signal watcher thread\n");
        pq_conn_manager_destroy(g_manager);
        remove_pid_file();
        return 1;
    }

    if (!config.daemonize) {
        printf("Server ready. Press Ctrl+C to stop.\n");
        printf("Send SIGHUP to reload the TLS settings and certificates.\n\n");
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
        /* Re-exec ourselves to restart with same arguments (relative
         * paths in them are relative to the start directory). */
        if (chdir(g_cwd) != 0) perror("chdir");
        execve("/proc/self/exe", argv, environ);
        /* execve only returns on error */
        perror("execve failed during restart");
        return 1;
    }

    if (!config.daemonize) {
        printf("\nServer stopped.\n");
    }

    remove_pid_file();

    return run_rc == 0 ? 0 : 1;
}
