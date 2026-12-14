/**
 * @file log_streamer.c
 * @brief Ring buffer log collector + SSE streaming to management clients
 */

#include "log_streamer.h"

#include "json_helpers.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/socket.h>
#include <poll.h>
#include <errno.h>

#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif

typedef struct {
    char     level[8];
    char     message[LOG_LINE_MAX];
    char     timestamp[32];
} log_entry_t;

/* The mutex is statically initialized and never destroyed: the server's
 * logger pushes into the ring from every thread, including while the
 * management server starts or stops. */
static struct {
    log_entry_t     ring[LOG_RING_SIZE];
    int             head;       /* Next write position */
    int             count;      /* Total entries in ring */
    pthread_mutex_t mutex;
    atomic_int      initialized;
    atomic_int      running;
} ls = { .mutex = PTHREAD_MUTEX_INITIALIZER };

void log_streamer_init(const char *log_file) {
    (void)log_file; /* File tailing not used — the logger pushes entries */
    pthread_mutex_lock(&ls.mutex);
    ls.head = 0;
    ls.count = 0;
    pthread_mutex_unlock(&ls.mutex);
    atomic_store(&ls.running, 1);
    atomic_store(&ls.initialized, 1);
}

void log_streamer_push(const char *level, const char *message) {
    if (!atomic_load(&ls.initialized) || !level || !message) return;

    pthread_mutex_lock(&ls.mutex);

    log_entry_t *e = &ls.ring[ls.head];
    snprintf(e->level, sizeof(e->level), "%s", level);
    e->level[sizeof(e->level) - 1] = '\0';
    snprintf(e->message, sizeof(e->message), "%s", message);
    e->message[sizeof(e->message) - 1] = '\0';

    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    strftime(e->timestamp, sizeof(e->timestamp), "%Y-%m-%d %H:%M:%S", &tm);

    ls.head = (ls.head + 1) % LOG_RING_SIZE;
    if (ls.count < LOG_RING_SIZE) ls.count++;

    pthread_mutex_unlock(&ls.mutex);
}

int log_streamer_recent(char *buf, size_t cap, int count) {
    if (!buf || cap == 0) return 0;
    if (!atomic_load(&ls.initialized)) {
        snprintf(buf, cap, "[]");
        return 2;
    }

    pthread_mutex_lock(&ls.mutex);

    int total = ls.count;
    if (count <= 0 || count > total) count = total;

    int start_idx = (ls.head - count + LOG_RING_SIZE) % LOG_RING_SIZE;

    json_builder_t jb;
    jb_init(&jb, buf, cap);
    jb_array_start(&jb);

    for (int i = 0; i < count; i++) {
        int idx = (start_idx + i) % LOG_RING_SIZE;
        log_entry_t *e = &ls.ring[idx];

        jb_object_start(&jb);
        jb_key_str(&jb, "ts", e->timestamp);
        jb_key_str(&jb, "level", e->level);
        jb_key_str(&jb, "msg", e->message);
        jb_object_end(&jb);
        if (jb.error) break;
    }

    jb_array_end(&jb);
    size_t pos = jb_finish(&jb);
    if (pos == 0) {
        snprintf(buf, cap, "[]");
        pos = 2;
    }

    pthread_mutex_unlock(&ls.mutex);
    return (int)pos;
}

/* The client has closed (or reset) its end. Checked on every round, so a
 * stream that is closed on a quiet server frees its slot within one poll
 * interval instead of waiting for the next log line to fail a send(). */
static int peer_gone(int fd) {
    struct pollfd p = { .fd = fd, .events = POLLIN | POLLRDHUP };
    if (poll(&p, 1, 0) <= 0) return 0;
    if (p.revents & (POLLHUP | POLLERR | POLLRDHUP | POLLNVAL)) return 1;
    char sink[512];                     /* a client has nothing more to send */
    ssize_t n = recv(fd, sink, sizeof(sink), MSG_DONTWAIT);
    return n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR);
}

#define LOG_SSE_HEARTBEAT_MS 15000      /* keeps proxies with an idle timeout open */

void log_streamer_stream_sse(int client_fd) {
    log_entry_t *pending = malloc(sizeof(log_entry_t) * LOG_RING_SIZE);
    if (!atomic_load(&ls.initialized) || !pending) {
        free(pending);
        close(client_fd);
        return;
    }

    /* Send SSE headers */
    const char *headers =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/event-stream\r\n"
        "Cache-Control: no-cache\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: keep-alive\r\n\r\n";
    send(client_fd, headers, strlen(headers), MSG_NOSIGNAL);

    pthread_mutex_lock(&ls.mutex);
    int last_head = ls.head;
    pthread_mutex_unlock(&ls.mutex);
    int quiet_ms = 0;

    while (atomic_load(&ls.running) && !peer_gone(client_fd)) {
        int batch_count = 0;

        /* SECURITY: Read new entries from the ring buffer while holding
         * the mutex, then unlock BEFORE sending data to the client.
         * Previously the mutex was held during send() (blocking I/O),
         * which could stall log_streamer_push() indefinitely if the
         * client had a slow connection. CWE-667. */
        pthread_mutex_lock(&ls.mutex);

        int current_head = ls.head;
        int start = last_head;

        while (start != current_head) {
            pending[batch_count] = ls.ring[start];
            batch_count++;
            start = (start + 1) % LOG_RING_SIZE;
        }
        last_head = current_head;

        pthread_mutex_unlock(&ls.mutex);

        /* Send all batched entries now (no lock held during I/O) */
        for (int i = 0; i < batch_count; i++) {
            log_entry_t *e = &pending[i];

            /* Build properly escaped JSON */
            char json_buf[LOG_LINE_MAX + 256];
            json_builder_t jb;
            jb_init(&jb, json_buf, sizeof(json_buf));
            jb_object_start(&jb);
            jb_key_str(&jb, "ts", e->timestamp);
            jb_key_str(&jb, "level", e->level);
            jb_key_str(&jb, "msg", e->message);
            jb_object_end(&jb);
            jb_finish(&jb);

            char event[LOG_LINE_MAX + 300];
            int n = snprintf(event, sizeof(event), "data: %s\n\n", json_buf);

            if (n > 0) {
                ssize_t sent = send(client_fd, event, (size_t)n, MSG_NOSIGNAL);
                if (sent <= 0) {
                    goto done;
                }
            }
        }

        quiet_ms = batch_count ? 0 : quiet_ms + 500;
        if (quiet_ms >= LOG_SSE_HEARTBEAT_MS) {     /* SSE comment, ignored by clients */
            quiet_ms = 0;
            if (send(client_fd, ": ping\n\n", 8, MSG_NOSIGNAL) <= 0) goto done;
        }

        usleep(500000); /* 500ms poll interval */
    }

done:
    free(pending);
    close(client_fd);
}

void log_streamer_cleanup(void) {
    if (!atomic_load(&ls.initialized)) return;
    atomic_store(&ls.running, 0);
    atomic_store(&ls.initialized, 0);
    /* Streams notice running=0 within one poll interval; the management
     * server waits for them before the manager is torn down. */
}
