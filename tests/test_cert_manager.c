/*
 * test_cert_manager.c - Certificate store operations of the management API
 *
 * Generated certificates are usable (unencrypted 0600 key, server
 * extensions), PEM data is validated before it is stored or applied
 * (pair, chain order, validity, truncation, encryption, no private key in
 * the certificate data), apply keeps a backup that can be restored and keeps
 * symlinked files symlinks, store names cannot clobber another entry's key,
 * concurrent writes use temporary files of their own, and key types are
 * named (ML-DSA).
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/err.h>

#include "../src/mgmt/cert_manager.h"

#define TEST(name) static void name(void)
#define ASSERT(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        exit(1); \
    } \
} while (0)
#define PASS(name) printf("PASS: %s\n", name)

static char g_dir[256];

static void path_of(char *buf, size_t n, const char *name) {
    snprintf(buf, n, "%s/%s", g_dir, name);
}

static int file_mode(const char *path) {
    struct stat st;
    return stat(path, &st) == 0 ? (int)(st.st_mode & 0777) : -1;
}

static size_t slurp(const char *path, char *buf, size_t cap) {
    FILE *fp = fopen(path, "r");
    ASSERT(fp);
    size_t n = fread(buf, 1, cap - 1, fp);
    fclose(fp);
    buf[n] = '\0';
    return n;
}

static void spit(const char *path, const char *data, size_t n) {
    FILE *fp = fopen(path, "w");
    ASSERT(fp);
    ASSERT(fwrite(data, 1, n, fp) == n);
    fclose(fp);
}

static EVP_PKEY *ec_key(void) {
    EVP_PKEY *k = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    ASSERT(k);
    return k;
}

/* Certificate for `key`, signed by issuer_key (self-signed when NULL),
 * valid from now+start_days to now+end_days. */
static X509 *make_cert(const char *cn, EVP_PKEY *key, X509 *issuer, EVP_PKEY *issuer_key,
                       long start_days, long end_days) {
    X509 *x = X509_new();
    ASSERT(x && X509_set_version(x, 2));
    ASN1_INTEGER_set(X509_get_serialNumber(x), 1);
    X509_gmtime_adj(X509_getm_notBefore(x), start_days * 86400L);
    X509_gmtime_adj(X509_getm_notAfter(x), end_days * 86400L);
    X509_set_pubkey(x, key);
    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_issuer_name(x, issuer ? X509_get_subject_name(issuer) : name);
    ASSERT(X509_sign(x, issuer_key ? issuer_key : key, EVP_sha256()) > 0);
    return x;
}

/* PEM of certs (and key) into buf. */
static size_t pem_of(char *buf, size_t cap, X509 *a, X509 *b, EVP_PKEY *key, const char *pass) {
    BIO *bio = BIO_new(BIO_s_mem());
    if (a) PEM_write_bio_X509(bio, a);
    if (b) PEM_write_bio_X509(bio, b);
    if (key) PEM_write_bio_PrivateKey(bio, key, pass ? EVP_aes_256_cbc() : NULL,
                                      (unsigned char *)pass, pass ? (int)strlen(pass) : 0,
                                      NULL, NULL);
    char *data = NULL;
    long n = BIO_get_mem_data(bio, &data);
    ASSERT(n > 0 && (size_t)n < cap);
    memcpy(buf, data, (size_t)n);
    buf[n] = '\0';
    BIO_free(bio);
    return (size_t)n;
}

static int mldsa_available(void) {
    EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
    EVP_PKEY_CTX_free(c);
    ERR_clear_error();
    return c != NULL;
}

TEST(test_generate) {
    char cert[512], key[512], err[512] = "";
    cert_info_t info;

    path_of(cert, sizeof(cert), "ec.pem");
    path_of(key, sizeof(key), "ec-key.pem");
    ASSERT(cert_generate_self_signed("ec.example", "Org", "DE", NULL, 30, "ec.example, 127.0.0.1, ::1",
                                     cert, key, err, sizeof(err)) == CERT_OK);
    ASSERT(file_mode(key) == 0600);
    ASSERT(cert_check_files(cert, key, err, sizeof(err)) == CERT_OK);
    ASSERT(cert_parse_pem_file(cert, &info) == 0);
    ASSERT(strcmp(info.key_type, "ECDSA-256") == 0 && info.is_self_signed);
    ASSERT(info.days_remaining >= 29 && info.days_remaining <= 30);
    char pem[16384];
    slurp(key, pem, sizeof(pem));
    ASSERT(strstr(pem, "-----BEGIN PRIVATE KEY-----"));            /* not encrypted */

    path_of(cert, sizeof(cert), "rsa.pem");
    path_of(key, sizeof(key), "rsa-key.pem");
    ASSERT(cert_generate_self_signed("rsa", NULL, NULL, "rsa", 1, NULL, cert, key,
                                     err, sizeof(err)) == CERT_OK);
    ASSERT(cert_parse_pem_file(cert, &info) == 0 && strcmp(info.key_type, "RSA-2048") == 0);

    if (mldsa_available()) {
        path_of(cert, sizeof(cert), "pq.pem");
        path_of(key, sizeof(key), "pq-key.pem");
        ASSERT(cert_generate_self_signed("pq", NULL, NULL, "mldsa65", 10, NULL, cert, key,
                                         err, sizeof(err)) == CERT_OK);
        ASSERT(cert_check_files(cert, key, err, sizeof(err)) == CERT_OK);
        ASSERT(cert_parse_pem_file(cert, &info) == 0);
        ASSERT(strcmp(info.key_type, "ML-DSA-65") == 0);         /* not "Unknown(-1)" */
        ASSERT(strcmp(info.sig_algo, "unknown") != 0);
    }

    /* bad input: nothing written */
    path_of(cert, sizeof(cert), "bad.pem");
    path_of(key, sizeof(key), "bad-key.pem");
    ASSERT(cert_generate_self_signed("bad", NULL, NULL, "dsa", 10, NULL, cert, key,
                                     err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(cert_generate_self_signed("bad", NULL, NULL, NULL, 0, NULL, cert, key,
                                     err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(cert_generate_self_signed("bad", NULL, NULL, NULL, 5, "ok.example,DNS:x,URI:y", cert, key,
                                     err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(cert_generate_self_signed("bad", NULL, "DEU", NULL, 5, NULL, cert, key,
                                     err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(access(cert, F_OK) != 0 && access(key, F_OK) != 0);

    /* unwritable destination: error, no file left */
    ASSERT(cert_generate_self_signed("x", NULL, NULL, NULL, 5, NULL, "/nonexistent-dir/x.pem",
                                     "/nonexistent-dir/x-key.pem", err, sizeof(err)) == CERT_ERR_IO);
    ASSERT(strstr(err, "/nonexistent-dir/"));
    PASS("test_generate");
}

TEST(test_check_pem) {
    char err[512], pem[32768], kpem[16384];
    EVP_PKEY *ca_key = ec_key(), *leaf_key = ec_key(), *other_key = ec_key();
    X509 *ca = make_cert("ca", ca_key, NULL, NULL, -1, 30);
    X509 *leaf = make_cert("leaf", leaf_key, ca, ca_key, -1, 30);
    X509 *expired = make_cert("old", leaf_key, NULL, NULL, -10, -1);
    X509 *future = make_cert("new", leaf_key, NULL, NULL, 2, 30);

    size_t n = pem_of(pem, sizeof(pem), leaf, ca, NULL, NULL);
    size_t kn = pem_of(kpem, sizeof(kpem), NULL, NULL, leaf_key, NULL);
    ASSERT(cert_check_pem(pem, n, kpem, kn, err, sizeof(err)) == CERT_OK);
    ASSERT(cert_check_pem(pem, n, NULL, 0, err, sizeof(err)) == CERT_OK);

    /* a private key inside the certificate data (a combined PEM) would be
     * stored world-readable: refused, whatever the key data */
    char both[49152];
    snprintf(both, sizeof(both), "%s%s", pem, kpem);
    ASSERT(cert_check_pem(both, strlen(both), kpem, kn, err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(strstr(err, "contains a private key"));
    ASSERT(cert_check_pem(both, strlen(both), NULL, 0, err, sizeof(err)) == CERT_ERR_INPUT);

    /* the key of another pair */
    kn = pem_of(kpem, sizeof(kpem), NULL, NULL, other_key, NULL);
    ASSERT(cert_check_pem(pem, n, kpem, kn, err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(strstr(err, "does not belong"));

    /* encrypted key: refused without prompting for a passphrase */
    kn = pem_of(kpem, sizeof(kpem), NULL, NULL, leaf_key, "secret");
    ASSERT(cert_check_pem(pem, n, kpem, kn, err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(strstr(err, "encrypted"));

    /* chain in the wrong order */
    n = pem_of(pem, sizeof(pem), ca, leaf, NULL, NULL);
    ASSERT(cert_check_pem(pem, n, NULL, 0, err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(strstr(err, "not issued"));

    /* truncated: at the end of the leaf and inside the chain */
    n = pem_of(pem, sizeof(pem), leaf, ca, NULL, NULL);
    ASSERT(cert_check_pem(pem, 200, NULL, 0, err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(cert_check_pem(pem, n - 40, NULL, 0, err, sizeof(err)) == CERT_ERR_INPUT);
    ASSERT(strstr(err, "truncated"));
    ASSERT(cert_check_pem("hello", 5, NULL, 0, err, sizeof(err)) == CERT_ERR_INPUT);

    /* validity period */
    n = pem_of(pem, sizeof(pem), expired, NULL, NULL, NULL);
    ASSERT(cert_check_pem(pem, n, NULL, 0, err, sizeof(err)) == CERT_ERR_INPUT && strstr(err, "expired"));
    n = pem_of(pem, sizeof(pem), future, NULL, NULL, NULL);
    ASSERT(cert_check_pem(pem, n, NULL, 0, err, sizeof(err)) == CERT_ERR_INPUT && strstr(err, "not valid yet"));

    X509_free(ca); X509_free(leaf); X509_free(expired); X509_free(future);
    EVP_PKEY_free(ca_key); EVP_PKEY_free(leaf_key); EVP_PKEY_free(other_key);
    PASS("test_check_pem");
}

TEST(test_upload_and_store) {
    char err[512], store[512], pem[16384], kpem[8192], path[600];
    EVP_PKEY *k = ec_key();
    X509 *x = make_cert("up", k, NULL, NULL, -1, 30);
    size_t n = pem_of(pem, sizeof(pem), x, NULL, NULL, NULL);
    size_t kn = pem_of(kpem, sizeof(kpem), NULL, NULL, k, NULL);

    /* any store directory (created on first use), not only /etc/pq-tls-server */
    path_of(store, sizeof(store), "store");
    ASSERT(cert_save_upload(store, "up", pem, n, kpem, kn, err, sizeof(err)) == CERT_OK);
    ASSERT(file_mode(store) == 0700);
    snprintf(path, sizeof(path), "%s/up-key.pem", store);
    ASSERT(file_mode(path) == 0600);

    const char *bad[] = { "../x", "a/b", ".hidden", "", "a b",
                          "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                          "up-key" /* the key file of entry "up" */ };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        ASSERT(cert_save_upload(store, bad[i], pem, n, NULL, 0, err, sizeof(err)) == CERT_ERR_INPUT);
    char kbuf[8192];
    ASSERT(slurp(path, kbuf, sizeof(kbuf)) == kn && memcmp(kbuf, kpem, kn) == 0);

    cert_info_t list[CERT_MAX_STORE];
    ASSERT(cert_list_store(store, list, CERT_MAX_STORE) == 1);   /* the key file is not listed */
    ASSERT(strcmp(list[0].filename, "up.pem") == 0);

    /* a store path that is a file, not a directory */
    path_of(path, sizeof(path), "plainfile");
    spit(path, "x", 1);
    ASSERT(cert_store_ensure(path, err, sizeof(err)) == CERT_ERR_IO && strstr(err, path));

    X509_free(x);
    EVP_PKEY_free(k);
    PASS("test_upload_and_store");
}

TEST(test_apply_backup_restore) {
    char err[512], a_cert[512], a_key[512], b_cert[512], b_key[512];
    char live_cert[512], live_key[512], bak[600], buf1[16384], buf2[16384];

    path_of(a_cert, sizeof(a_cert), "a.pem");
    path_of(a_key, sizeof(a_key), "a-key.pem");
    path_of(b_cert, sizeof(b_cert), "b.pem");
    path_of(b_key, sizeof(b_key), "b-key.pem");
    path_of(live_cert, sizeof(live_cert), "live.pem");
    path_of(live_key, sizeof(live_key), "live-key.pem");
    ASSERT(cert_generate_self_signed("a", NULL, NULL, NULL, 5, NULL, a_cert, a_key, err, sizeof(err)) == 0);
    ASSERT(cert_generate_self_signed("b", NULL, NULL, NULL, 5, NULL, b_cert, b_key, err, sizeof(err)) == 0);
    ASSERT(cert_generate_self_signed("live", NULL, NULL, NULL, 5, NULL, live_cert, live_key,
                                     err, sizeof(err)) == 0);
    size_t live_len = slurp(live_cert, buf1, sizeof(buf1));

    ASSERT(cert_apply(a_cert, a_key, live_cert, live_key, err, sizeof(err)) == CERT_OK);
    ASSERT(cert_check_files(live_cert, live_key, err, sizeof(err)) == CERT_OK);
    cert_info_t info;
    ASSERT(cert_parse_pem_file(live_cert, &info) == 0 && strstr(info.subject, "CN=a"));
    ASSERT(file_mode(live_key) == 0600);
    snprintf(bak, sizeof(bak), "%s.bak", live_cert);
    ASSERT(slurp(bak, buf2, sizeof(buf2)) == live_len && memcmp(buf1, buf2, live_len) == 0);
    snprintf(bak, sizeof(bak), "%s.bak", live_key);
    ASSERT(file_mode(bak) == 0600);

    ASSERT(cert_restore_backup(live_cert, live_key, err, sizeof(err)) == CERT_OK);
    ASSERT(cert_check_files(live_cert, live_key, err, sizeof(err)) == CERT_OK);
    ASSERT(cert_parse_pem_file(live_cert, &info) == 0 && strstr(info.subject, "CN=live"));

    /* missing source key: nothing changes */
    ASSERT(cert_apply(b_cert, "/nonexistent-key.pem", live_cert, live_key, err, sizeof(err)) == CERT_ERR_IO);
    ASSERT(cert_check_files(live_cert, live_key, err, sizeof(err)) == CERT_OK);
    ASSERT(cert_parse_pem_file(live_cert, &info) == 0 && strstr(info.subject, "CN=live"));

    /* mismatched pair is caught before anything is applied */
    ASSERT(cert_check_files(a_cert, b_key, err, sizeof(err)) == CERT_ERR_INPUT);
    PASS("test_apply_backup_restore");
}

static int is_symlink(const char *path) {
    struct stat st;
    return lstat(path, &st) == 0 && S_ISLNK(st.st_mode);
}

/* certbot's layout: live/x/fullchain.pem -> ../../archive/x/fullchain1.pem.
 * Apply and restore replace the targets; the symlinks stay. */
TEST(test_apply_keeps_symlinks) {
    char err[512], a_cert[512], a_key[512], arch_cert[512], arch_key[512];
    char link_cert[512], link_key[512], dir[512];
    cert_info_t info;
    path_of(a_cert, sizeof(a_cert), "a.pem");
    path_of(a_key, sizeof(a_key), "a-key.pem");
    const char *dirs[] = { "le", "le/archive", "le/archive/x", "le/live", "le/live/x" };
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        path_of(dir, sizeof(dir), dirs[i]);
        ASSERT(mkdir(dir, 0700) == 0);
    }
    path_of(arch_cert, sizeof(arch_cert), "le/archive/x/fullchain1.pem");
    path_of(arch_key, sizeof(arch_key), "le/archive/x/privkey1.pem");
    path_of(link_cert, sizeof(link_cert), "le/live/x/fullchain.pem");
    path_of(link_key, sizeof(link_key), "le/live/x/privkey.pem");
    ASSERT(cert_generate_self_signed("le", NULL, NULL, NULL, 5, NULL, arch_cert, arch_key,
                                     err, sizeof(err)) == 0);
    ASSERT(symlink("../../archive/x/fullchain1.pem", link_cert) == 0);
    ASSERT(symlink("../../archive/x/privkey1.pem", link_key) == 0);

    ASSERT(cert_apply(a_cert, a_key, link_cert, link_key, err, sizeof(err)) == CERT_OK);
    ASSERT(is_symlink(link_cert) && is_symlink(link_key));
    ASSERT(cert_parse_pem_file(arch_cert, &info) == 0 && strstr(info.subject, "CN=a"));
    ASSERT(cert_check_files(link_cert, link_key, err, sizeof(err)) == CERT_OK);
    ASSERT(file_mode(arch_key) == 0600);

    ASSERT(cert_restore_backup(link_cert, link_key, err, sizeof(err)) == CERT_OK);
    ASSERT(is_symlink(link_cert) && is_symlink(link_key));
    ASSERT(cert_parse_pem_file(arch_cert, &info) == 0 && strstr(info.subject, "CN=le"));
    ASSERT(cert_check_files(link_cert, link_key, err, sizeof(err)) == CERT_OK);
    PASS("test_apply_keeps_symlinks");
}

/* Writes running at the same time to the same files each use a temporary
 * file of their own: none fails, none is left behind. */
static char g_pem[16384], g_kpem[8192];
static size_t g_pem_n, g_kpem_n;

static void *upload_loop(void *arg) {
    const char *store = arg;
    long fails = 0;
    for (int i = 0; i < 40; i++) {
        char err[512];
        if (cert_save_upload(store, "same", g_pem, g_pem_n, g_kpem, g_kpem_n,
                             err, sizeof(err)) != CERT_OK)
            fails++;
    }
    return (void *)fails;
}

TEST(test_concurrent_writes) {
    char store[512];
    EVP_PKEY *k = ec_key();
    X509 *x = make_cert("same", k, NULL, NULL, -1, 30);
    g_pem_n = pem_of(g_pem, sizeof(g_pem), x, NULL, NULL, NULL);
    g_kpem_n = pem_of(g_kpem, sizeof(g_kpem), NULL, NULL, k, NULL);
    path_of(store, sizeof(store), "cstore");
    pthread_t t[4];
    for (int i = 0; i < 4; i++) ASSERT(pthread_create(&t[i], NULL, upload_loop, store) == 0);
    long fails = 0;
    for (int i = 0; i < 4; i++) {
        void *r;
        pthread_join(t[i], &r);
        fails += (long)r;
    }
    ASSERT(fails == 0);
    int files = 0;
    DIR *d = opendir(store);
    ASSERT(d);
    for (struct dirent *e; (e = readdir(d)) != NULL; )
        if (e->d_name[0] != '.' || strstr(e->d_name, "tmp")) files++;
    closedir(d);
    ASSERT(files == 2);   /* same.pem and same-key.pem, no temporary file */
    X509_free(x);
    EVP_PKEY_free(k);
    PASS("test_concurrent_writes");
}

int run_cert_manager_tests(void) {
    snprintf(g_dir, sizeof(g_dir), "/tmp/pq-cm-test-XXXXXX");
    ASSERT(mkdtemp(g_dir));

    test_generate();
    test_check_pem();
    test_upload_and_store();
    test_apply_backup_restore();
    test_apply_keeps_symlinks();
    test_concurrent_writes();

    char cmd[512];
    snprintf(cmd, sizeof(cmd), "rm -rf '%s'", g_dir);
    ASSERT(system(cmd) == 0);
    return 0;
}
