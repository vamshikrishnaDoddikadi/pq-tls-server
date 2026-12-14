/**
 * @file config_writer.h
 * @brief Saves settings changed through the management API into the INI file
 */

#ifndef PQ_CONFIG_WRITER_H
#define PQ_CONFIG_WRITER_H

#include "../core/server_config.h"

/**
 * Save the settings that differ between `live` and `base` into the INI file
 * at `path` (created if it does not exist).
 *
 * Only those keys are written; every other line of the file (comments,
 * keys the API does not manage, other settings) is kept as it is, so values
 * that came from the command line (they are in both `live` and `base`) never
 * reach the file. Backends listed in `cli_backends` are left out of a changed
 * backend list for the same reason.
 *
 * The new content is written to a temporary file (mode 0600), read back with
 * pq_server_config_load() and compared with what was meant to be written,
 * and only then renamed over `path`; on any failure `path` is unchanged and
 * `err` holds the reason.
 *
 * @return 0 on success, -1 on error.
 */
int pq_server_config_save_changes(const pq_server_config_t *live,
                                  const pq_server_config_t *base,
                                  const pq_upstream_t *cli_backends, int cli_backend_count,
                                  const char *path, char *err, size_t errlen);

/**
 * Save every setting that differs from the defaults (same rules as above).
 * @return 0 on success, -1 on error.
 */
int pq_server_config_save(const pq_server_config_t *cfg, const char *path);

/**
 * Format a backend the way the config file and --backend spell it
 * ("tls://host:port;weight=N;sni=NAME", "[v6]:port", "unix:/path").
 * @return 0, or -1 if it does not fit.
 */
int pq_config_format_backend(const pq_upstream_t *u, char *buf, size_t len);

/**
 * Backends of `effective` that are not in `file` (each file entry matches at
 * most one): the ones given on the command line.
 * @return their number, copied to out (room for PQ_MAX_UPSTREAMS).
 */
int pq_config_cli_backends(const pq_server_config_t *effective, const pq_server_config_t *file,
                           pq_upstream_t *out);

/**
 * Check if a particular config section change requires a restart.
 * @return 1 if restart required, 0 if runtime-reloadable.
 */
int config_change_needs_restart(const char *section);

#endif /* PQ_CONFIG_WRITER_H */
