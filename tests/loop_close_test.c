/* us_loop_close_sockets leaves nothing active on the loop, whatever its sockets were doing.
 *
 * An embedder on a borrowed loop (Node.js: each worker thread has its own libuv loop) can be stopped with
 * sockets still open, and the owner closes the loop right after. A poll left behind made that fail, or
 * fired into memory that was already freed. Here a loop with listening, accepted, opened, connecting and
 * resolving sockets is stopped after 0, 1, 2 ... iterations, so that every state is met, closed with
 * us_loop_close_sockets and freed:
 *   - on_close runs once for each socket that opened, and never for one that did not;
 *   - closing reports no connect error;
 *   - under libuv the owner's uv_loop_close succeeds; elsewhere us_loop_run returns, as no poll is left.
 * With TLS the accepted sockets also wait in the low priority queue (their handshakes exceed its budget).
 * Built with ASan it checks that the sockets closed last are freed along with the loop. */
/* uv.h needs the POSIX types that -std=c11 hides */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/libusockets.h"

#ifdef LIBUS_USE_LIBUV
#include <uv.h>
static uv_loop_t uv;
#endif

#define CLIENTS 20
#define MAX_TURNS 12

static int ssl;
static int opened, closed, connect_errors;
static int turn, stop_at, stopped;

/* Two calls, as the second has to find nothing left to close */
static void close_all(struct us_loop_t *loop) {
    int connect_errors_before = connect_errors;
    stopped = 1;
    us_loop_close_sockets(loop);
    us_loop_close_sockets(loop);
    assert(opened == closed);
    assert(connect_errors == connect_errors_before);
}

static void loop_noop(struct us_loop_t *loop) {
    (void) loop;
}

static void on_post(struct us_loop_t *loop) {
    turn++;
#ifdef LIBUS_USE_LIBUV
    /* Closed from outside the loop, like an embedder whose owner stopped it */
    if (turn >= stop_at) {
        uv_stop(&uv);
    }
#else
    if (turn == stop_at) {
        close_all(loop);
    }
    if (turn > stop_at + 1000) {
        fprintf(stderr, "loop_close_test: polls are left on the loop (tls %d, stopped after %d)\n", ssl, stop_at);
        exit(1);
    }
#endif
    /* Keeps the loop iterating when no socket has anything to do */
    us_wakeup_loop(loop);
}

static struct us_socket_t *on_open(struct us_socket_t *s, int is_client, char *ip, int ip_length) {
    (void) ip; (void) ip_length;
    assert(!stopped);
    opened++;
    if (is_client) {
        us_socket_write(ssl, s, "ping", 4, 0);
    }
    return s;
}

static struct us_socket_t *on_data(struct us_socket_t *s, char *data, int length) {
    (void) data; (void) length;
    return s;
}

static struct us_socket_t *on_close(struct us_socket_t *s, int code, void *reason) {
    (void) code; (void) reason;
    closed++;
    return s;
}

static struct us_socket_t *on_socket_noop(struct us_socket_t *s) {
    return s;
}

static struct us_socket_t *on_end(struct us_socket_t *s) {
    return us_socket_close(ssl, s, 0, NULL);
}

static struct us_socket_t *on_connect_error(struct us_socket_t *s, int code) {
    (void) code;
    connect_errors++;
    return s;
}

static struct us_socket_context_t *create_context(struct us_loop_t *loop) {
    /* Without a certificate a TLS handshake starts, which is all this needs, but does not complete */
    struct us_socket_context_options_t options;
    memset(&options, 0, sizeof(options));
    struct us_socket_context_t *context = us_create_socket_context(ssl, loop, 0, options);
    assert(context);
    us_socket_context_on_open(ssl, context, on_open);
    us_socket_context_on_data(ssl, context, on_data);
    us_socket_context_on_close(ssl, context, on_close);
    us_socket_context_on_writable(ssl, context, on_socket_noop);
    us_socket_context_on_timeout(ssl, context, on_socket_noop);
    us_socket_context_on_long_timeout(ssl, context, on_socket_noop);
    us_socket_context_on_end(ssl, context, on_end);
    us_socket_context_on_connect_error(ssl, context, on_connect_error);
    return context;
}

/* Returns how many sockets had opened when the loop was stopped */
static int run(int with_ssl, int turns) {
    ssl = with_ssl;
    opened = closed = connect_errors = turn = stopped = 0;
    stop_at = turns;

#ifdef LIBUS_USE_LIBUV
    assert(uv_loop_init(&uv) == 0);
    struct us_loop_t *loop = us_create_loop(&uv, loop_noop, loop_noop, on_post, 0);
#else
    struct us_loop_t *loop = us_create_loop(0, loop_noop, loop_noop, on_post, 0);
#endif
    assert(loop);

    struct us_socket_context_t *server = create_context(loop);
    struct us_socket_context_t *client = create_context(loop);

    struct us_listen_socket_t *listener = us_socket_context_listen(ssl, server, "127.0.0.1", 0, 0, 0);
    assert(listener);
    int port = us_socket_local_port(ssl, (struct us_socket_t *) listener);
    assert(port > 0);
    for (int i = 0; i < CLIENTS; i++) {
        assert(us_socket_context_connect(ssl, client, "127.0.0.1", port, 0, 0, 0));
    }
    /* Stays connecting (TEST-NET-1), unless this host has no route at all and the connect fails at once */
    us_socket_context_connect(ssl, client, "192.0.2.1", 81, 0, 0, 0);
    /* Stays resolving for a while */
    assert(us_socket_context_connect(ssl, client, "name.invalid", 81, 0, 0, 0));

    if (turns) {
        us_wakeup_loop(loop);
        us_loop_run(loop);
    }
    int opened_when_stopped = opened;
    if (!stopped) {
        close_all(loop);
    }

    us_socket_context_free(ssl, client);
    us_socket_context_free(ssl, server);
    us_loop_free(loop);

#ifdef LIBUS_USE_LIBUV
    /* The owner's turn: closing handles need an iteration (several on Windows), active ones never go away */
    int busy;
    for (int i = 0; (busy = uv_loop_close(&uv)) && i < 1000; i++) {
        uv_run(&uv, UV_RUN_NOWAIT);
        uv_sleep(1);
    }
    if (busy) {
        fprintf(stderr, "loop_close_test: handles are left on the loop (tls %d, stopped after %d)\n", ssl, stop_at);
        exit(1);
    }
#endif
    return opened_when_stopped;
}

int main() {
#ifdef LIBUS_NO_SSL
    int max_ssl = 0;
#else
    int max_ssl = 1;
#endif
    for (int with_ssl = 0; with_ssl <= max_ssl; with_ssl++) {
        int most_opened = 0;
        for (int turns = 0; turns <= MAX_TURNS; turns++) {
            int count = run(with_ssl, turns);
            most_opened = count > most_opened ? count : most_opened;
        }
        /* The scenario is only worth something if both ends did open */
        assert(most_opened > CLIENTS);
    }
    printf("loop_close_test: ok\n");
    return 0;
}
