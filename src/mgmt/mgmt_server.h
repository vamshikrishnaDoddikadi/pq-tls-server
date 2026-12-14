/**
 * @file mgmt_server.h
 * @brief Management HTTP server (dashboard, REST API, probes, metrics)
 *
 * Runs on [health] port, bound to [mgmt] bind (default 127.0.0.1), serving:
 *   - /health and /metrics (always)
 *   - with [mgmt] enabled (default): the SPA, the REST API, /api/stats and
 *     the SSE streams
 */

#ifndef PQ_MGMT_SERVER_H
#define PQ_MGMT_SERVER_H

#include "../core/connection_manager.h"
#include "../core/server_config.h"

/**
 * Bind and listen on [mgmt] bind : [health] port. Call once at startup,
 * before pq_mgmt_start(). Logs the reason and returns -1 on failure: the
 * server must not start without the port it was told to serve.
 */
int pq_mgmt_listen(const pq_server_config_t *cfg);

/**
 * Start serving on the socket from pq_mgmt_listen() (own threads).
 *
 * @param mgr         Connection manager (for metrics + reload)
 * @param config      Mutable server config (for write-back)
 * @param config_path Path to INI config file (for save-back)
 * @return 0 on success, -1 on error.
 */
int pq_mgmt_start(pq_conn_manager_t *mgr, pq_server_config_t *config,
                  const char *config_path);

/**
 * Stop the management server and close its socket. Idempotent. From a
 * request handler it only signals the stop; the owner joins later.
 */
void pq_mgmt_stop(void);

/**
 * From a request handler: run fn(fd, arg) on a dedicated thread for a
 * long-lived response (SSE). fn owns and must close fd. Requests with a
 * valid session use 8 reserved slots; anonymous ones share 8 others (4 per
 * client address) and end after 10 minutes.
 * @return 0 on success (fd transferred), -1 if no slot is free or a thread
 *         cannot be created (the caller still owns fd).
 */
int pq_mgmt_spawn_stream(int fd, void (*fn)(int fd, void *arg), void *arg);

#endif /* PQ_MGMT_SERVER_H */
