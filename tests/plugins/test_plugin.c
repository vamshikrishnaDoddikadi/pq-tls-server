/*
 * test_plugin.c - plugins for the loader tests in test_crypto_registry.c.
 *
 * One source, built once per variant (CMake: -DPLUGIN_VARIANT_<name>):
 *   good      valid plugin with one toy KEM ("TOY-KEM-1")
 *   noabi     no pq_plugin_api_version symbol
 *   badabi    pq_plugin_api_version = 99 (pq_plugin_init must not run)
 *   noinit    no pq_plugin_init
 *   dup       its only KEM is named "ML-KEM-768" (duplicate of a built-in)
 *   badcount  kem_count = 4, but the array holds one provider
 *   nullfn    provider without decapsulate()
 *   nullmeta  metadata() returns NULL
 *   badname   provider name contains a double quote
 *
 * Every variant has a constructor that creates the file named by
 * $PQ_TEST_PLUGIN_MARKER, and pq_plugin_init() creates the file named by
 * $PQ_TEST_PLUGIN_INIT_MARKER, so the tests can see whether any plugin code
 * ran.  The toy KEM is NOT secure: pk = sk, ss = ct XOR pk.
 */
#include "crypto_provider.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void touch(const char *env)
{
    const char *p = getenv(env);
    if (p) {
        int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (fd >= 0) close(fd);
    }
}

__attribute__((constructor)) static void plugin_ctor(void) { touch("PQ_TEST_PLUGIN_MARKER"); }

#if defined(PLUGIN_VARIANT_dup)
#  define TOY_NAME "ML-KEM-768"
#elif defined(PLUGIN_VARIANT_badname)
#  define TOY_NAME "TOY\"KEM"
#else
#  define TOY_NAME "TOY-KEM-1"
#endif

static const char *toy_name(void) { return TOY_NAME; }

__attribute__((unused)) static const pq_algorithm_metadata_t toy_meta = {
    .name = TOY_NAME, .oid = "1.2.3.4", .tls_group = NULL,
    .family = PQ_ALG_FAMILY_LATTICE, .status = PQ_ALG_STATUS_EXPERIMENTAL,
    .nist_level = 1, .pk_size = 32, .sk_size = 32, .ct_size = 32, .ss_size = 32,
};

static const pq_algorithm_metadata_t *toy_metadata(void)
{
#if defined(PLUGIN_VARIANT_nullmeta)
    return NULL;
#else
    return &toy_meta;
#endif
}

static void fill(uint8_t *b, size_t n)
{
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0 || read(fd, b, n) != (ssize_t)n) memset(b, 0x5a, n);
    if (fd >= 0) close(fd);
}

static int toy_keygen(uint8_t *pk, uint8_t *sk) { fill(sk, 32); memcpy(pk, sk, 32); return 0; }
static int toy_encaps(const uint8_t *pk, uint8_t *ct, uint8_t *ss)
{
    fill(ct, 32);
    for (int i = 0; i < 32; i++) ss[i] = ct[i] ^ pk[i];
    return 0;
}
__attribute__((unused)) static int toy_decaps(const uint8_t *sk, const uint8_t *ct, uint8_t *ss)
{
    for (int i = 0; i < 32; i++) ss[i] = ct[i] ^ sk[i];
    return 0;
}
static bool toy_available(void) { return true; }

static const pq_kem_provider_t toy_provider = {
    .name = toy_name, .metadata = toy_metadata, .keygen = toy_keygen,
    .encapsulate = toy_encaps,
#if defined(PLUGIN_VARIANT_nullfn)
    .decapsulate = NULL,
#else
    .decapsulate = toy_decaps,
#endif
    .is_available = toy_available, .cleanup = NULL,
};

static const pq_kem_provider_t *kems[] = { &toy_provider, NULL };

__attribute__((unused)) static const pq_plugin_descriptor_t desc = {
    .api_version = PQ_PLUGIN_API_VERSION,
    .plugin_name = "test-plugin",
    .plugin_version = "0.0.1",
    .kem_providers = kems,
#if defined(PLUGIN_VARIANT_badcount)
    .kem_count = 4,
#else
    .kem_count = 1,
#endif
    .sig_providers = NULL,
    .sig_count = 0,
};

#if defined(PLUGIN_VARIANT_badabi)
const int pq_plugin_api_version = 99;
#elif !defined(PLUGIN_VARIANT_noabi)
const int pq_plugin_api_version = PQ_PLUGIN_API_VERSION;
#endif

#if !defined(PLUGIN_VARIANT_noinit)
const pq_plugin_descriptor_t *pq_plugin_init(void);
const pq_plugin_descriptor_t *pq_plugin_init(void)
{
    touch("PQ_TEST_PLUGIN_INIT_MARKER");
    return &desc;
}
#endif
