/**
 * @file cert_manager.h
 * @brief X.509 certificate parsing, store management, self-signed generation
 */

#ifndef PQ_CERT_MANAGER_H
#define PQ_CERT_MANAGER_H

#include <stddef.h>

#define CERT_MAX_STORE 64

/* Return codes of the functions below that take an error buffer. */
#define CERT_OK         0
#define CERT_ERR_IO    -1   /* file system error: the server's fault, not the caller's */
#define CERT_ERR_INPUT -2   /* the request or the PEM data is invalid */

typedef struct {
    char filename[256];
    char subject[256];
    char issuer[256];
    char not_before[32];
    char not_after[32];
    char key_type[32];
    char sig_algo[64];
    char fingerprint[96];
    int  days_remaining;
    int  is_self_signed;
} cert_info_t;

/**
 * Parse X.509 certificate details from a PEM file.
 * @return 0 on success, -1 on error.
 */
int cert_parse_pem_file(const char *pem_path, cert_info_t *info);

/**
 * Parse X.509 certificate details from PEM data in memory.
 * @return 0 on success, -1 on error.
 */
int cert_parse_pem_data(const char *pem_data, size_t pem_len, cert_info_t *info);

/**
 * List certificates in a directory (private key files are skipped).
 * @return Number of certificates found, -1 on error.
 */
int cert_list_store(const char *store_dir, cert_info_t *certs, int max_certs);

/**
 * Create the certificate store directory (0700) if it does not exist.
 * @return CERT_OK, or CERT_ERR_IO with the reason in err.
 */
int cert_store_ensure(const char *store_dir, char *err, size_t errlen);

/**
 * Check PEM data before it is stored or used: cert_pem must hold a valid,
 * currently valid leaf certificate, optionally followed by its chain (each
 * certificate issued by the next one), and no private key (certificate
 * files are world-readable). If key_pem is given, it must be an unencrypted
 * private key that belongs to the leaf.
 * @return CERT_OK, or CERT_ERR_INPUT with the reason in err.
 */
int cert_check_pem(const char *cert_pem, size_t cert_len,
                   const char *key_pem, size_t key_len, char *err, size_t errlen);

/** Same check for files. A file that cannot be read gives CERT_ERR_IO. */
int cert_check_files(const char *cert_path, const char *key_path, char *err, size_t errlen);

/**
 * Generate a self-signed server certificate and an unencrypted private key
 * (file mode 0600; the server cannot load encrypted keys).
 * @param key_type "ecdsa" (P-256, the default when NULL or empty), "rsa"
 *                 (2048-bit) or "mldsa65" / "ml-dsa-65" (needs OpenSSL 3.5,
 *                 or oqs-provider loaded on older versions)
 * @param days     Validity, 1-3650 days
 * @param sans     Comma-separated DNS names and IP addresses (NULL: the CN)
 * Files are written to temporary names first and renamed into place, so a
 * failure leaves nothing behind.
 * @return CERT_OK, CERT_ERR_INPUT (bad parameter, unsupported key type) or
 *         CERT_ERR_IO, with the reason in err.
 */
int cert_generate_self_signed(const char *cn, const char *org,
                              const char *country, const char *key_type,
                              int days, const char *sans,
                              const char *cert_out_path,
                              const char *key_out_path,
                              char *err, size_t errlen);

/**
 * Install cert_src/key_src as cert_dst/key_dst. The current destination
 * files are copied to "<dst>.bak" first (the key backup keeps mode 0600);
 * each destination is replaced atomically (temporary file + rename), a
 * symlinked one through the link (the symlink stays).
 * Validate the pair (cert_check_files) before calling this.
 * @return CERT_OK, or CERT_ERR_IO with the reason in err; on error the
 *         destination files are unchanged.
 */
int cert_apply(const char *cert_src, const char *key_src,
               const char *cert_dst, const char *key_dst,
               char *err, size_t errlen);

/**
 * Put the "<dst>.bak" copies made by cert_apply() back in place (through
 * symlinks, like cert_apply()).
 * @return CERT_OK, or CERT_ERR_IO with the reason in err.
 */
int cert_restore_backup(const char *cert_dst, const char *key_dst, char *err, size_t errlen);

/**
 * Save uploaded PEM data to the cert store directory as <name>.pem and
 * <name>-key.pem (0600). The name must be a plain file-name stem not ending
 * in "-key". The data is not validated here; call cert_check_pem() first.
 * @return CERT_OK, CERT_ERR_INPUT (bad name) or CERT_ERR_IO, reason in err.
 */
int cert_save_upload(const char *store_dir, const char *name,
                     const char *cert_pem, size_t cert_len,
                     const char *key_pem, size_t key_len,
                     char *err, size_t errlen);

#endif /* PQ_CERT_MANAGER_H */
