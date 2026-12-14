/**
 * @file bench.h
 * @brief `pq-tls-server benchmark`: the cryptography TLS really runs
 * @author Vamshi Krishna Doddikadi
 *
 * Measures, with the implementation the server's TLS stack uses:
 *   - key exchange per TLS group: X25519, P-256, ML-KEM-512/768/1024,
 *     X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024
 *     (keygen = client key share, encaps = server share incl. decoding the
 *     client's share, decaps = client side)
 *   - signatures used for certificates: ML-DSA-44/65/87, Ed25519,
 *     ECDSA P-256 (keygen, sign, verify; keys held as EVP_PKEY, as a TLS
 *     server holds its key)
 *   - full TLS 1.3 handshakes per group (client + server in one process,
 *     in-memory transport, ECDSA P-256 certificate, no session tickets)
 *
 * Implementation (the --impl values): "openssl" = OpenSSL's EVP API with
 * the providers the server loads: native ML-KEM / ML-DSA on OpenSSL >= 3.5,
 * oqs-provider on OpenSSL < 3.5 (loaded like the server does, via
 * OPENSSL_MODULES or next to the binary); rows say "openssl",
 * "oqs-provider" or, for handshakes, "openssl+oqs-provider".  "liboqs" =
 * the registry providers (rows "registry:liboqs" / "registry:openssl"),
 * which liboqs build that is and whether TLS uses it depends on the host.
 * "auto" times through EVP whatever EVP offers and falls back to the
 * registry for the rest.
 *
 * Output formats: human-readable table, JSON object, CSV.  Only the results
 * go to stdout; banner and progress go to stderr.
 */

#ifndef PQ_BENCH_H
#define PQ_BENCH_H

typedef enum {
    PQ_BENCH_FORMAT_TABLE,
    PQ_BENCH_FORMAT_JSON,
    PQ_BENCH_FORMAT_CSV
} pq_bench_format_t;

typedef enum {
    PQ_BENCH_IMPL_AUTO,      /**< what TLS uses on this host */
    PQ_BENCH_IMPL_OPENSSL,   /**< OpenSSL EVP (native ML-KEM/ML-DSA needs >= 3.5) */
    PQ_BENCH_IMPL_LIBOQS,    /**< registry providers (liboqs + OpenSSL classical) */
    PQ_BENCH_IMPL_ALL        /**< both */
} pq_bench_impl_t;

typedef struct {
    int iterations;              /**< measured iterations per operation */
    int warmup;                  /**< discarded iterations per algorithm */
    int handshakes;              /**< TLS handshakes per group (0 = none) */
    pq_bench_format_t format;
    pq_bench_impl_t impl;
    const char *version;         /**< server version for the JSON output */
} pq_bench_options_t;

/**
 * Run the benchmark suite and print the results to stdout.
 * Every operation is checked: a benchmark aborts on the first failing
 * operation, KEM shared-secret mismatch or signature that does not verify.
 * Algorithms the implementation does not offer are skipped (listed in the
 * output).
 * @return 0 on success, 1 if any benchmark failed or nothing was measured
 */
int pq_bench_run(const pq_bench_options_t *opts);

#endif /* PQ_BENCH_H */
