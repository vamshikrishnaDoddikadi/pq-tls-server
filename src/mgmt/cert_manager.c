/**
 * @file cert_manager.c
 * @brief X.509 certificate operations using OpenSSL APIs
 *
 * The certificate store is the directory configured as [mgmt] cert_store
 * (default "certs", relative to the working directory like every other path
 * in the configuration). It is set by the operator only; the API supplies
 * nothing but a file-name stem, which is checked against a strict allowlist,
 * and every file is created under a new temporary name (mkstemp) and renamed
 * into place.
 */

#include "cert_manager.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <dirent.h>
#include <unistd.h>
#include <time.h>
#include <sys/stat.h>
#include <limits.h>
#include <errno.h>
#include <fcntl.h>
#include <arpa/inet.h>

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/rsa.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/rand.h>

#define CERT_MAX_FILE   (1024 * 1024)   /* largest PEM file read */
#define CERT_MAX_CHAIN  10

#define SET_ERR(...) do { if (err && errlen) snprintf(err, errlen, __VA_ARGS__); } while (0)

static void x509_name_to_str(X509_NAME *name, char *buf, size_t buf_size) {
    if (!name || !buf || buf_size == 0) return;
    X509_NAME_oneline(name, buf, (int)buf_size);
}

static int asn1_time_days_remaining(const ASN1_TIME *t) {
    int day = 0, sec = 0;
    if (ASN1_TIME_diff(&day, &sec, NULL, t))
        return day;
    return -1;
}

static void asn1_time_to_str(const ASN1_TIME *t, char *buf, size_t buf_size) {
    if (!t || !buf || buf_size == 0) return;
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) { buf[0] = '\0'; return; }
    ASN1_TIME_print(bio, t);
    int n = BIO_read(bio, buf, (int)(buf_size - 1));
    if (n < 0) n = 0;
    buf[n] = '\0';
    BIO_free(bio);
}

static void get_key_type(EVP_PKEY *pkey, char *buf, size_t buf_size) {
    if (!pkey || !buf || buf_size == 0) return;
    int id = EVP_PKEY_id(pkey);
    switch (id) {
    case EVP_PKEY_RSA:   snprintf(buf, buf_size, "RSA-%d", EVP_PKEY_bits(pkey)); break;
    case EVP_PKEY_EC:    snprintf(buf, buf_size, "ECDSA-%d", EVP_PKEY_bits(pkey)); break;
    case EVP_PKEY_ED25519: snprintf(buf, buf_size, "Ed25519"); break;
    case EVP_PKEY_ED448:   snprintf(buf, buf_size, "Ed448"); break;
    default: {
        /* Provider-only key types (ML-DSA, SLH-DSA, oqs-provider names)
         * have no legacy id: EVP_PKEY_id() returns -1 for them. */
        const char *name = EVP_PKEY_get0_type_name(pkey);
        /* oqs-provider names ML-DSA "mldsa65", OpenSSL >= 3.5 "ML-DSA-65":
         * show the FIPS 204 name whichever provider made the key. */
        if (name && strncasecmp(name, "mldsa", 5) == 0 && name[5] >= '0' && name[5] <= '9' &&
            strspn(name + 5, "0123456789") == strlen(name + 5))
            snprintf(buf, buf_size, "ML-DSA-%s", name + 5);
        else if (name)
            snprintf(buf, buf_size, "%s", name);
        else
            snprintf(buf, buf_size, "Unknown(%d)", id);
        break;
    }
    }
}

static void get_sig_algo(X509 *cert, char *buf, size_t buf_size) {
    int nid = X509_get_signature_nid(cert);
    const char *name = nid != NID_undef ? OBJ_nid2ln(nid) : NULL;
    if (name) { snprintf(buf, buf_size, "%s", name); return; }
    /* Not known to libcrypto by NID (e.g. an oqs-provider algorithm): use
     * the registered short name or the dotted OID. */
    const X509_ALGOR *alg = NULL;
    const ASN1_OBJECT *obj = NULL;
    X509_get0_signature(NULL, &alg, cert);
    if (alg) X509_ALGOR_get0(&obj, NULL, NULL, alg);
    if (!obj || OBJ_obj2txt(buf, (int)buf_size, obj, 0) <= 0)
        snprintf(buf, buf_size, "unknown");
}

static void compute_fingerprint(X509 *cert, char *buf, size_t buf_size) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int len = 0;
    if (X509_digest(cert, EVP_sha256(), md, &len)) {
        size_t pos = 0;
        for (unsigned int i = 0; i < len && pos + 3 < buf_size; i++) {
            if (i > 0) buf[pos++] = ':';
            snprintf(buf + pos, buf_size - pos, "%02X", md[i]);
            pos += 2;
        }
        buf[pos] = '\0';
    } else {
        buf[0] = '\0';
    }
}

static int parse_x509(X509 *cert, cert_info_t *info) {
    if (!cert || !info) return -1;

    x509_name_to_str(X509_get_subject_name(cert), info->subject, sizeof(info->subject));
    x509_name_to_str(X509_get_issuer_name(cert), info->issuer, sizeof(info->issuer));

    asn1_time_to_str(X509_get0_notBefore(cert), info->not_before, sizeof(info->not_before));
    asn1_time_to_str(X509_get0_notAfter(cert), info->not_after, sizeof(info->not_after));

    info->days_remaining = asn1_time_days_remaining(X509_get0_notAfter(cert));

    EVP_PKEY *pkey = X509_get0_pubkey(cert);
    get_key_type(pkey, info->key_type, sizeof(info->key_type));
    get_sig_algo(cert, info->sig_algo, sizeof(info->sig_algo));

    compute_fingerprint(cert, info->fingerprint, sizeof(info->fingerprint));

    /* Issued by itself and signed with its own key. (X509_check_issued()
     * also wants keyCertSign, which a server certificate does not have.) */
    info->is_self_signed =
        X509_NAME_cmp(X509_get_subject_name(cert), X509_get_issuer_name(cert)) == 0 &&
        pkey && X509_verify(cert, pkey) == 1;
    ERR_clear_error();

    return 0;
}

int cert_parse_pem_file(const char *pem_path, cert_info_t *info) {
    if (!pem_path || !info) return -1;
    memset(info, 0, sizeof(*info));

    FILE *fp = fopen(pem_path, "r");
    if (!fp) return -1;

    X509 *cert = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);
    ERR_clear_error();
    if (!cert) return -1;

    /* Extract filename */
    const char *slash = strrchr(pem_path, '/');
    snprintf(info->filename, sizeof(info->filename), "%s", slash ? slash + 1 : pem_path);

    int ret = parse_x509(cert, info);
    X509_free(cert);
    return ret;
}

int cert_parse_pem_data(const char *pem_data, size_t pem_len, cert_info_t *info) {
    if (!pem_data || !info || pem_len == 0 || pem_len > CERT_MAX_FILE) return -1;
    memset(info, 0, sizeof(*info));

    BIO *bio = BIO_new_mem_buf(pem_data, (int)pem_len);
    if (!bio) return -1;

    X509 *cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
    BIO_free(bio);
    ERR_clear_error();
    if (!cert) return -1;

    int ret = parse_x509(cert, info);
    X509_free(cert);
    return ret;
}

static int has_suffix(const char *s, const char *suffix) {
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

int cert_list_store(const char *store_dir, cert_info_t *certs, int max_certs) {
    if (!store_dir || !certs || max_certs <= 0) return -1;

    DIR *dir = opendir(store_dir);
    if (!dir) return -1;

    int count = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL && count < max_certs) {
        const char *n = ent->d_name;
        if (n[0] == '.') continue;                            /* temporary files */
        if (!has_suffix(n, ".pem") && !has_suffix(n, ".crt")) continue;
        if (has_suffix(n, "-key.pem")) continue;              /* private keys */

        char path[PATH_MAX];
        if (snprintf(path, sizeof(path), "%s/%s", store_dir, n) >= (int)sizeof(path)) continue;

        if (cert_parse_pem_file(path, &certs[count]) == 0) {
            count++;
        }
    }

    closedir(dir);
    return count;
}

int cert_store_ensure(const char *store_dir, char *err, size_t errlen) {
    struct stat st;
    if (mkdir(store_dir, 0700) == 0) return CERT_OK;
    if (errno == EEXIST && stat(store_dir, &st) == 0 && S_ISDIR(st.st_mode)) return CERT_OK;
    int e = errno == EEXIST ? ENOTDIR : errno;
    char cwd[PATH_MAX] = "";
    if (store_dir[0] != '/' && !getcwd(cwd, sizeof(cwd))) cwd[0] = '\0';
    SET_ERR("cannot create the certificate store %s%s%s%s: %s", store_dir,
            cwd[0] ? " (relative to the working directory " : "", cwd, cwd[0] ? ")" : "",
            strerror(e));
    return CERT_ERR_IO;
}

/* ======================================================================== */
/* Files                                                                     */
/* ======================================================================== */

/* Write data to path atomically: a temporary file of its own in the same
 * directory (mkstemp: a new name, created exclusively, hidden from the store
 * listing by its leading '.') renamed over path. */
static int write_file_atomic(const char *path, const void *data, size_t len, mode_t mode,
                             char *err, size_t errlen) {
    char tmp[PATH_MAX];
    const char *slash = strrchr(path, '/');
    int dirlen = slash ? (int)(slash - path + 1) : 0;
    if (snprintf(tmp, sizeof(tmp), "%.*s.%s.tmp.XXXXXX", dirlen, path,
                 slash ? slash + 1 : path) >= (int)sizeof(tmp)) {
        SET_ERR("path too long: %s", path);
        return CERT_ERR_IO;
    }
    int fd = mkstemp(tmp);
    if (fd < 0) {
        SET_ERR("cannot write %s: %s", path, strerror(errno));
        return CERT_ERR_IO;
    }
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)fchmod(fd, mode);   /* mkstemp creates 0600 */
    const char *p = data;
    size_t left = len;
    while (left > 0) {
        ssize_t w = write(fd, p, left);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;
        }
        p += w;
        left -= (size_t)w;
    }
    int e = left ? errno : 0;
    if (!e && fsync(fd) != 0) e = errno;
    if (close(fd) != 0 && !e) e = errno;
    if (!e && rename(tmp, path) != 0) e = errno;
    if (e) {
        unlink(tmp);
        SET_ERR("cannot write %s: %s", path, strerror(e));
        return CERT_ERR_IO;
    }
    return CERT_OK;
}

/* Read a whole (small) file. Caller frees *out. */
static int read_file(const char *path, char **out, size_t *out_len, char *err, size_t errlen) {
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        SET_ERR("cannot read %s: %s", path, strerror(errno));
        return CERT_ERR_IO;
    }
    char *buf = malloc(CERT_MAX_FILE + 1);
    if (!buf) { fclose(fp); SET_ERR("out of memory"); return CERT_ERR_IO; }
    size_t n = fread(buf, 1, CERT_MAX_FILE + 1, fp);
    int rerr = ferror(fp);
    fclose(fp);
    if (rerr || n > CERT_MAX_FILE) {
        free(buf);
        SET_ERR(rerr ? "cannot read %s" : "%s is larger than 1 MB", path);
        return CERT_ERR_IO;
    }
    buf[n] = '\0';
    *out = buf;
    *out_len = n;
    return CERT_OK;
}

static int copy_file_atomic(const char *src, const char *dst, mode_t mode,
                            char *err, size_t errlen) {
    char *data = NULL;
    size_t len = 0;
    int rc = read_file(src, &data, &len, err, errlen);
    if (rc != CERT_OK) return rc;
    rc = write_file_atomic(dst, data, len, mode, err, errlen);
    OPENSSL_cleanse(data, len);   /* may be a private key */
    free(data);
    return rc;
}

/* ======================================================================== */
/* Validation                                                                */
/* ======================================================================== */

/* Never prompt for a passphrase (the default callback reads the terminal). */
static int no_passphrase(char *buf, int size, int rwflag, void *u) {
    (void)buf; (void)size; (void)rwflag; (void)u;
    return -1;
}

/* After the last PEM block, OpenSSL reports "no start line": that is the
 * normal end of the data. Anything else means a damaged block. */
static int pem_clean_end(void) {
    unsigned long e = ERR_peek_last_error();
    int clean = (e == 0) ||
                (ERR_GET_LIB(e) == ERR_LIB_PEM && ERR_GET_REASON(e) == PEM_R_NO_START_LINE);
    ERR_clear_error();
    return clean;
}

int cert_check_pem(const char *cert_pem, size_t cert_len,
                   const char *key_pem, size_t key_len, char *err, size_t errlen) {
    X509 *chain[CERT_MAX_CHAIN] = {0};
    int n = 0, rc = CERT_ERR_INPUT;
    EVP_PKEY *key = NULL;
    BIO *bio = NULL;

    if (!cert_pem || cert_len == 0 || cert_len > CERT_MAX_FILE) {
        SET_ERR("no certificate data");
        return CERT_ERR_INPUT;
    }
    /* Certificate files are world-readable (0644): a key in them (a
     * combined PEM) would be published. PEM_read_bio_X509 skips such blocks. */
    if (memmem(cert_pem, cert_len, "PRIVATE KEY-----", 16)) {
        SET_ERR("the certificate data contains a private key: give the key separately "
                "(certificate files are readable by everyone)");
        return CERT_ERR_INPUT;
    }
    ERR_clear_error();
    bio = BIO_new_mem_buf(cert_pem, (int)cert_len);
    if (!bio) { SET_ERR("out of memory"); return CERT_ERR_IO; }
    while (n < CERT_MAX_CHAIN) {
        X509 *x = PEM_read_bio_X509(bio, NULL, no_passphrase, NULL);
        if (!x) break;
        chain[n++] = x;
    }
    BIO_free(bio);
    bio = NULL;
    if (!pem_clean_end()) {
        SET_ERR(n == 0 ? "the certificate PEM is damaged or truncated"
                       : "certificate %d in the chain is damaged or truncated", n + 1);
        goto out;
    }
    if (n == 0) {
        SET_ERR("no certificate found (expected a PEM block '-----BEGIN CERTIFICATE-----')");
        goto out;
    }
    if (n == CERT_MAX_CHAIN) {
        SET_ERR("more than %d certificates in the chain", CERT_MAX_CHAIN - 1);
        goto out;
    }
    /* The chain must be in order: leaf first, each certificate issued by
     * the next one (what a TLS client expects to receive). */
    for (int i = 0; i + 1 < n; i++) {
        if (X509_check_issued(chain[i + 1], chain[i]) != X509_V_OK) {
            SET_ERR("certificate %d is not issued by certificate %d: the chain is in the "
                    "wrong order or contains an unrelated certificate", i + 1, i + 2);
            goto out;
        }
    }
    if (X509_cmp_current_time(X509_get0_notBefore(chain[0])) > 0) {
        SET_ERR("the certificate is not valid yet");
        goto out;
    }
    if (X509_cmp_current_time(X509_get0_notAfter(chain[0])) < 0) {
        SET_ERR("the certificate has expired");
        goto out;
    }

    if (key_pem && key_len > 0) {
        if (key_len > CERT_MAX_FILE) { SET_ERR("the private key is too large"); goto out; }
        bio = BIO_new_mem_buf(key_pem, (int)key_len);
        if (!bio) { SET_ERR("out of memory"); rc = CERT_ERR_IO; goto out; }
        key = PEM_read_bio_PrivateKey(bio, NULL, no_passphrase, NULL);
        ERR_clear_error();
        if (!key) {
            int encrypted = memmem(key_pem, key_len, "ENCRYPTED", 9) != NULL;
            SET_ERR(encrypted ? "the private key is encrypted: the server needs an "
                                "unencrypted key (protect it with file permissions)"
                              : "no usable private key found (damaged, truncated or an "
                                "unsupported key type)");
            goto out;
        }
        if (X509_check_private_key(chain[0], key) != 1) {
            ERR_clear_error();
            SET_ERR("the private key does not belong to the certificate");
            goto out;
        }
    }
    rc = CERT_OK;

out:
    BIO_free(bio);
    EVP_PKEY_free(key);
    for (int i = 0; i < n; i++) X509_free(chain[i]);
    ERR_clear_error();
    return rc;
}

int cert_check_files(const char *cert_path, const char *key_path, char *err, size_t errlen) {
    char *cert = NULL, *key = NULL;
    size_t cert_len = 0, key_len = 0;
    int rc = read_file(cert_path, &cert, &cert_len, err, errlen);
    if (rc == CERT_OK && key_path) rc = read_file(key_path, &key, &key_len, err, errlen);
    if (rc == CERT_OK) rc = cert_check_pem(cert, cert_len, key, key_len, err, errlen);
    free(cert);
    if (key) { OPENSSL_cleanse(key, key_len); free(key); }
    return rc;
}

/* ======================================================================== */
/* Self-signed generation                                                    */
/* ======================================================================== */

/* "a.example, 10.0.0.1,::1" -> "DNS:a.example,IP:10.0.0.1,IP:::1".
 * Only DNS names (letters, digits, '-', '.', '_', a leading "*." wildcard)
 * and IP addresses are accepted, so nothing else can reach the X509V3
 * configuration syntax. */
static int build_san(const char *sans, const char *cn, char *out, size_t cap,
                     char *err, size_t errlen) {
    char buf[1024];
    if (snprintf(buf, sizeof(buf), "%s", (sans && sans[0]) ? sans : cn) >= (int)sizeof(buf)) {
        SET_ERR("too many subject alternative names");
        return CERT_ERR_INPUT;
    }
    out[0] = '\0';
    size_t len = 0;
    int count = 0;
    char *save = NULL;
    for (char *tok = strtok_r(buf, ",", &save); tok; tok = strtok_r(NULL, ",", &save)) {
        while (*tok == ' ') tok++;
        char *end = tok + strlen(tok);
        while (end > tok && end[-1] == ' ') *--end = '\0';
        if (!*tok) continue;

        unsigned char ip[16];
        int is_ip = inet_pton(AF_INET, tok, ip) == 1 || inet_pton(AF_INET6, tok, ip) == 1;
        if (!is_ip) {
            size_t n = strlen(tok);
            const char *p = tok;
            if (strncmp(p, "*.", 2) == 0) p += 2;
            int ok = n > 0 && n <= 253 && *p && *p != '.' && *p != '-';
            for (; ok && *p; p++) {
                char c = *p;
                ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_';
            }
            if (!ok) {
                SET_ERR("invalid subject alternative name '%.64s' (expected DNS names or "
                        "IP addresses, comma-separated)", tok);
                return CERT_ERR_INPUT;
            }
        }
        if (++count > 32) { SET_ERR("more than 32 subject alternative names"); return CERT_ERR_INPUT; }
        int w = snprintf(out + len, cap - len, "%s%s:%s", len ? "," : "", is_ip ? "IP" : "DNS", tok);
        if (w < 0 || (size_t)w >= cap - len) {
            SET_ERR("too many subject alternative names");
            return CERT_ERR_INPUT;
        }
        len += (size_t)w;
    }
    if (!len) { SET_ERR("no subject alternative name"); return CERT_ERR_INPUT; }
    return CERT_OK;
}

static int add_ext(X509 *x509, int nid, const char *value) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, x509, x509, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, value);
    if (!ext) return 0;
    int ok = X509_add_ext(x509, ext, -1);
    X509_EXTENSION_free(ext);
    return ok;
}

static EVP_PKEY *generate_key(const char *key_type, int *is_rsa, int *no_digest,
                              char *err, size_t errlen) {
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *pctx = NULL;
    *is_rsa = *no_digest = 0;

    if (!key_type || !key_type[0] || strcmp(key_type, "ecdsa") == 0) {
        pctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
        if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0)
            goto fail;
    } else if (strcmp(key_type, "rsa") == 0) {
        *is_rsa = 1;
        pctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
        if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0 ||
            EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) <= 0)
            goto fail;
    } else if (strcmp(key_type, "mldsa65") == 0 || strcmp(key_type, "ml-dsa-65") == 0) {
        /* Native in OpenSSL >= 3.5; "mldsa65" is oqs-provider's name. */
        *no_digest = 1;
        pctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
        if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0) {
            EVP_PKEY_CTX_free(pctx);
            ERR_clear_error();
            pctx = EVP_PKEY_CTX_new_from_name(NULL, "mldsa65", NULL);
            if (!pctx || EVP_PKEY_keygen_init(pctx) <= 0) {
                EVP_PKEY_CTX_free(pctx);
                ERR_clear_error();
                SET_ERR("ML-DSA-65 keys need OpenSSL 3.5 or newer (or oqs-provider); "
                        "this server runs %s", OpenSSL_version(OPENSSL_VERSION));
                return NULL;
            }
        }
    } else {
        SET_ERR("unsupported key_type '%.32s' (expected ecdsa, rsa or mldsa65)", key_type);
        return NULL;
    }

    if (EVP_PKEY_keygen(pctx, &pkey) <= 0) goto fail;
    EVP_PKEY_CTX_free(pctx);
    return pkey;

fail:
    EVP_PKEY_CTX_free(pctx);
    ERR_clear_error();
    SET_ERR("key generation failed");
    return NULL;
}

int cert_generate_self_signed(const char *cn, const char *org,
                              const char *country, const char *key_type,
                              int days, const char *sans,
                              const char *cert_out_path,
                              const char *key_out_path,
                              char *err, size_t errlen) {
    EVP_PKEY *pkey = NULL;
    X509 *x509 = NULL;
    BIO *cbio = NULL, *kbio = NULL;
    int ret = CERT_ERR_INPUT;
    char san[2048];

    if (!cn || !cn[0] || strlen(cn) > 64) { SET_ERR("the common name must be 1-64 characters"); return ret; }
    if (days < 1 || days > 3650) { SET_ERR("days must be 1-3650"); return ret; }
    if (country && country[0] && strlen(country) != 2) { SET_ERR("country must be a 2-letter code"); return ret; }
    if (build_san(sans, cn, san, sizeof(san), err, errlen) != CERT_OK) return ret;

    int is_rsa = 0, no_digest = 0;
    pkey = generate_key(key_type, &is_rsa, &no_digest, err, errlen);
    if (!pkey) return ret;

    ret = CERT_ERR_IO;
    x509 = X509_new();
    if (!x509 || X509_set_version(x509, 2) != 1) goto fail;   /* v3: has extensions */

    /* Random positive 127-bit serial number (RFC 5280: at most 20 octets) */
    {
        unsigned char serial_bytes[16];
        if (RAND_bytes(serial_bytes, sizeof(serial_bytes)) != 1) goto fail;
        serial_bytes[0] &= 0x7F;
        serial_bytes[0] |= 0x01;
        BIGNUM *bn = BN_bin2bn(serial_bytes, sizeof(serial_bytes), NULL);
        int ok = bn && BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x509)) != NULL;
        BN_free(bn);
        if (!ok) goto fail;
    }
    if (!X509_gmtime_adj(X509_getm_notBefore(x509), 0) ||
        !X509_gmtime_adj(X509_getm_notAfter(x509), (long)days * 86400L) ||
        X509_set_pubkey(x509, pkey) != 1)
        goto fail;

    X509_NAME *name = X509_get_subject_name(x509);
    if (!X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_UTF8, (const unsigned char *)cn, -1, -1, 0) ||
        (org && org[0] &&
         !X509_NAME_add_entry_by_txt(name, "O", MBSTRING_UTF8, (const unsigned char *)org, -1, -1, 0)) ||
        (country && country[0] &&
         !X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC, (const unsigned char *)country, -1, -1, 0))) {
        ERR_clear_error();
        SET_ERR("invalid subject (organization or country)");
        ret = CERT_ERR_INPUT;
        goto out;
    }
    if (X509_set_issuer_name(x509, name) != 1) goto fail;

    /* A server certificate a TLS client accepts once it trusts it. */
    if (!add_ext(x509, NID_subject_alt_name, san) ||
        !add_ext(x509, NID_basic_constraints, "critical,CA:FALSE") ||
        !add_ext(x509, NID_key_usage, is_rsa ? "critical,digitalSignature,keyEncipherment"
                                             : "critical,digitalSignature") ||
        !add_ext(x509, NID_ext_key_usage, "serverAuth") ||
        !add_ext(x509, NID_subject_key_identifier, "hash"))
        goto fail;

    /* ML-DSA signs the message itself: no separate digest. */
    if (X509_sign(x509, pkey, no_digest ? NULL : EVP_sha256()) == 0) goto fail;

    cbio = BIO_new(BIO_s_mem());
    kbio = BIO_new(BIO_s_mem());
    if (!cbio || !kbio || PEM_write_bio_X509(cbio, x509) != 1 ||
        PEM_write_bio_PrivateKey(kbio, pkey, NULL, NULL, 0, NULL, NULL) != 1)
        goto fail;

    char *cdata = NULL, *kdata = NULL;
    long clen = BIO_get_mem_data(cbio, &cdata);
    long klen = BIO_get_mem_data(kbio, &kdata);
    if (clen <= 0 || klen <= 0) goto fail;

    /* Key first: a certificate whose key is missing is never left behind. */
    if (write_file_atomic(key_out_path, kdata, (size_t)klen, 0600, err, errlen) != CERT_OK)
        goto out;
    if (write_file_atomic(cert_out_path, cdata, (size_t)clen, 0644, err, errlen) != CERT_OK) {
        unlink(key_out_path);
        goto out;
    }
    ret = CERT_OK;
    goto out;

fail:
    ERR_clear_error();
    SET_ERR("certificate generation failed");
out:
    BIO_free(cbio);
    BIO_free(kbio);   /* BIO_free of a memory BIO does not cleanse; the key is in a 0600 file anyway */
    EVP_PKEY_free(pkey);
    X509_free(x509);
    return ret;
}

/* ======================================================================== */
/* Apply / upload                                                            */
/* ======================================================================== */

static int backup_path(const char *path, char *out, size_t cap) {
    return snprintf(out, cap, "%s.bak", path) < (int)cap ? 0 : -1;
}

/* The file to replace for a destination path: a symlink (such as certbot's
 * live/ directory) stays one, its target is replaced. */
static int write_target(const char *path, char *out, size_t cap, char *err, size_t errlen) {
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISLNK(st.st_mode))
        return snprintf(out, cap, "%s", path) < (int)cap ? CERT_OK : CERT_ERR_IO;
    char real[PATH_MAX];
    if (!realpath(path, real) || snprintf(out, cap, "%s", real) >= (int)cap) {
        SET_ERR("cannot resolve the symlink %s: %s", path, strerror(errno));
        return CERT_ERR_IO;
    }
    return CERT_OK;
}

int cert_apply(const char *cert_src, const char *key_src,
               const char *cert_dst, const char *key_dst,
               char *err, size_t errlen) {
    if (!cert_src || !key_src || !cert_dst || !key_dst) return CERT_ERR_IO;

    char cert_bak[PATH_MAX], key_bak[PATH_MAX];
    if (backup_path(cert_dst, cert_bak, sizeof(cert_bak)) != 0 ||
        backup_path(key_dst, key_bak, sizeof(key_bak)) != 0) {
        SET_ERR("path too long");
        return CERT_ERR_IO;
    }
    char cert_w[PATH_MAX], key_w[PATH_MAX];
    if (write_target(cert_dst, cert_w, sizeof(cert_w), err, errlen) != CERT_OK ||
        write_target(key_dst, key_w, sizeof(key_w), err, errlen) != CERT_OK)
        return CERT_ERR_IO;

    /* 1. Back up the files in use (nothing replaced yet if this fails). */
    if (access(cert_dst, F_OK) == 0 &&
        copy_file_atomic(cert_dst, cert_bak, 0644, err, errlen) != CERT_OK)
        return CERT_ERR_IO;
    if (access(key_dst, F_OK) == 0 &&
        copy_file_atomic(key_dst, key_bak, 0600, err, errlen) != CERT_OK)
        return CERT_ERR_IO;

    /* 2. Replace them. If the second step fails, put the first one back. */
    if (copy_file_atomic(cert_src, cert_w, 0644, err, errlen) != CERT_OK)
        return CERT_ERR_IO;
    if (copy_file_atomic(key_src, key_w, 0600, err, errlen) != CERT_OK) {
        if (access(cert_bak, F_OK) == 0)
            (void)copy_file_atomic(cert_bak, cert_w, 0644, NULL, 0);
        return CERT_ERR_IO;
    }
    return CERT_OK;
}

int cert_restore_backup(const char *cert_dst, const char *key_dst, char *err, size_t errlen) {
    char cert_bak[PATH_MAX], key_bak[PATH_MAX];
    if (backup_path(cert_dst, cert_bak, sizeof(cert_bak)) != 0 ||
        backup_path(key_dst, key_bak, sizeof(key_bak)) != 0) {
        SET_ERR("path too long");
        return CERT_ERR_IO;
    }
    char cert_w[PATH_MAX], key_w[PATH_MAX];
    int rc = write_target(cert_dst, cert_w, sizeof(cert_w), err, errlen);
    if (rc == CERT_OK) rc = write_target(key_dst, key_w, sizeof(key_w), err, errlen);
    if (rc == CERT_OK) rc = copy_file_atomic(cert_bak, cert_w, 0644, err, errlen);
    if (rc == CERT_OK) rc = copy_file_atomic(key_bak, key_w, 0600, err, errlen);
    return rc;
}

int cert_save_upload(const char *store_dir, const char *name,
                     const char *cert_pem, size_t cert_len,
                     const char *key_pem, size_t key_len,
                     char *err, size_t errlen) {
    if (!store_dir || !store_dir[0] || !name || !cert_pem || cert_len == 0) {
        SET_ERR("missing certificate data");
        return CERT_ERR_INPUT;
    }

    /* The name becomes part of a file path: a plain file-name stem only,
     * and not another entry's key file ("x-key.pem" is the key of "x"). */
    size_t n = strlen(name);
    int ok = n > 0 && n <= 64 && name[0] != '.' && !strstr(name, "..") &&
             !(n >= 4 && strcmp(name + n - 4, "-key") == 0);
    for (size_t i = 0; ok && i < n; i++) {
        char c = name[i];
        ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
             (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
    }
    if (!ok) {
        SET_ERR("invalid name (1-64 characters: letters, digits, '-', '_', '.'; not ending "
                "in \"-key\")");
        return CERT_ERR_INPUT;
    }

    int rc = cert_store_ensure(store_dir, err, errlen);
    if (rc != CERT_OK) return rc;

    char cert_path[PATH_MAX], key_path[PATH_MAX];
    if (snprintf(cert_path, sizeof(cert_path), "%s/%s.pem", store_dir, name) >= (int)sizeof(cert_path) ||
        snprintf(key_path, sizeof(key_path), "%s/%s-key.pem", store_dir, name) >= (int)sizeof(key_path)) {
        SET_ERR("path too long");
        return CERT_ERR_IO;
    }

    if (key_pem && key_len > 0) {
        rc = write_file_atomic(key_path, key_pem, key_len, 0600, err, errlen);
        if (rc != CERT_OK) return rc;
    }
    return write_file_atomic(cert_path, cert_pem, cert_len, 0644, err, errlen);
}
