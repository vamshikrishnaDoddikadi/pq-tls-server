/**
 * @file server_log.h
 * @brief Process-wide logger for modules that have no manager pointer
 *
 * Messages go through the running connection manager's logger, so they
 * honour [logging] file / level / json and reach daemon mode and the
 * dashboard log viewer. Before a manager exists they go to stderr.
 * Implemented in connection_manager.c.
 */

#ifndef PQ_SERVER_LOG_H
#define PQ_SERVER_LOG_H

#define PQ_LOG_DEBUG  0
#define PQ_LOG_INFO   1
#define PQ_LOG_WARN   2
#define PQ_LOG_ERROR  3
/* OR into the level: print even when [logging] level is higher. */
#define PQ_LOG_ALWAYS 0x100

void pq_server_log(int lvl, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

#endif /* PQ_SERVER_LOG_H */
