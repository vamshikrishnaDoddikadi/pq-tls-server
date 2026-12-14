/**
 * @file crypto_builtins.c
 * @brief Registers all built-in crypto providers with the registry
 * @author Vamshi Krishna Doddikadi
 * @date 2026
 *
 * Called by pq_registry_register_builtins() to populate the registry
 * with all compiled-in KEM, SIG, and combiner providers plus the
 * standard hybrid KEM pair definitions.
 *
 * Hybrid entries come in two kinds:
 *   - TLS groups (tls_group set, TLS concatenation combiner): they describe
 *     exactly what the TLS 1.3 group computes in OpenSSL
 *     (draft-ietf-tls-ecdhe-mlkem): X25519MLKEM768, SecP256r1MLKEM768,
 *     SecP384r1MLKEM1024.  The TLS handshake itself is done by OpenSSL.
 *   - Benchmark constructions (no TLS codepoint, KDF-Concat combiner):
 *     X25519 + ML-KEM-512 / ML-KEM-1024.  No TLS peer can negotiate them.
 * HQC is not registered here (see bench_runner, H-2 in SECURITY-ASSESSMENT).
 */

#include "crypto_registry.h"
#include "kem_mlkem.h"
#include "kem_classical.h"
#include "sig_providers.h"
#include "hybrid_combiner.h"
#include "pq_errors.h"

#include <stdio.h>

static void reg_kem(pq_registry_t *reg, const pq_kem_provider_t *p)
{
    int rc = pq_registry_register_kem(reg, p);
    if (rc != PQ_SUCCESS)
        fprintf(stderr, "[builtins] %s registration: %s\n", p->name(), pq_error_string(rc));
}

static void reg_sig(pq_registry_t *reg, const pq_sig_provider_t *p)
{
    int rc = pq_registry_register_sig(reg, p);
    if (rc != PQ_SUCCESS)
        fprintf(stderr, "[builtins] %s registration: %s\n", p->name(), pq_error_string(rc));
}

static void reg_hybrid(pq_registry_t *reg, const char *label, const char *tls_group,
                       const pq_kem_provider_t *classical, const pq_kem_provider_t *pq,
                       const pq_hybrid_combiner_t *combiner, int nist_level)
{
    const pq_hybrid_kem_t h = {
        .label = label, .tls_group = tls_group, .classical = classical, .pq = pq,
        .combiner = combiner, .nist_level = nist_level,
    };
    int rc = pq_registry_register_hybrid(reg, &h);
    if (rc != PQ_SUCCESS)
        fprintf(stderr, "[builtins] %s hybrid: %s\n", label, pq_error_string(rc));
}

int pq_registry_register_builtins(pq_registry_t *reg)
{
    if (!reg) return PQ_ERR_INVALID_PARAMETER;

    /* ---- KEM Providers ---- */

    /* Post-quantum (lattice-based, liboqs) */
    reg_kem(reg, pq_kem_provider_mlkem512());
    reg_kem(reg, pq_kem_provider_mlkem768());
    reg_kem(reg, pq_kem_provider_mlkem1024());

    /* Classical (OpenSSL) */
    reg_kem(reg, pq_kem_provider_x25519());
    reg_kem(reg, pq_kem_provider_p256());
    reg_kem(reg, pq_kem_provider_p384());

    /* ---- Signature Providers ---- */

    reg_sig(reg, pq_sig_provider_mldsa44());
    reg_sig(reg, pq_sig_provider_mldsa65());
    reg_sig(reg, pq_sig_provider_mldsa87());
    reg_sig(reg, pq_sig_provider_ed25519());

    /* ---- Combiners ---- */

    const pq_hybrid_combiner_t *combiners[] = {
        pq_combiner_tls_concat_pq_first(), pq_combiner_tls_concat_classical_first(),
        pq_combiner_kdf_concat(), pq_combiner_xor(),
    };
    for (size_t i = 0; i < sizeof(combiners) / sizeof(combiners[0]); i++) {
        int rc = pq_registry_register_combiner(reg, combiners[i]);
        if (rc != PQ_SUCCESS)
            fprintf(stderr, "[builtins] %s combiner: %s\n", combiners[i]->name,
                    pq_error_string(rc));
    }

    /* ---- Hybrid KEM Pairs ---- */

    /* TLS 1.3 hybrid groups, in the order of the default group list */
    reg_hybrid(reg, "X25519 + ML-KEM-768", "X25519MLKEM768",
               pq_kem_provider_x25519(), pq_kem_provider_mlkem768(),
               pq_combiner_tls_concat_pq_first(), 3);
    reg_hybrid(reg, "P-256 + ML-KEM-768", "SecP256r1MLKEM768",
               pq_kem_provider_p256(), pq_kem_provider_mlkem768(),
               pq_combiner_tls_concat_classical_first(), 3);
    reg_hybrid(reg, "P-384 + ML-KEM-1024", "SecP384r1MLKEM1024",
               pq_kem_provider_p384(), pq_kem_provider_mlkem1024(),
               pq_combiner_tls_concat_classical_first(), 5);

    /* Benchmark-only constructions (no TLS codepoint) */
    reg_hybrid(reg, "X25519 + ML-KEM-512 (KDF)", "",
               pq_kem_provider_x25519(), pq_kem_provider_mlkem512(),
               pq_combiner_kdf_concat(), 1);
    reg_hybrid(reg, "X25519 + ML-KEM-1024 (KDF)", "",
               pq_kem_provider_x25519(), pq_kem_provider_mlkem1024(),
               pq_combiner_kdf_concat(), 5);

    /* Classical-only TLS groups (no post-quantum security: level 0) */
    reg_hybrid(reg, "X25519 (classical)", "X25519",
               pq_kem_provider_x25519(), NULL, NULL, 0);
    reg_hybrid(reg, "P-256 (classical)", "P-256",
               pq_kem_provider_p256(), NULL, NULL, 0);

    /* Run every provider's one-time self test now (at start-up) rather than
     * on the first /api/algorithms request: liboqs exits the process if an
     * allocation fails inside its hash code, which is far less harmful
     * before the server starts serving. */
    const pq_kem_provider_t *kems[PQ_REGISTRY_MAX_KEM_PROVIDERS];
    size_t nk = pq_registry_list_kems(reg, kems, PQ_REGISTRY_MAX_KEM_PROVIDERS);
    for (size_t i = 0; i < nk; i++) (void)kems[i]->is_available();
    const pq_sig_provider_t *sigs[PQ_REGISTRY_MAX_SIG_PROVIDERS];
    size_t ns = pq_registry_list_sigs(reg, sigs, PQ_REGISTRY_MAX_SIG_PROVIDERS);
    for (size_t i = 0; i < ns; i++) (void)sigs[i]->is_available();

    return PQ_SUCCESS;
}
