/* Connect options LIBUS_CONNECT_IPV4_ONLY / LIBUS_CONNECT_IPV6_ONLY, and a source address deciding the family.
 *
 * A name that resolves to both IPv4 and IPv6 used to be connected over its first address whatever the source
 * address was, so an IPv4 source address failed in bind() when the first address was IPv6 (and the reverse).
 * Here, against one port listening on 127.0.0.1 and on ::1:
 *   - "localhost" with LIBUS_CONNECT_IPV4_ONLY, or with the source 127.0.0.1, connects over IPv4, and with
 *     LIBUS_CONNECT_IPV6_ONLY, or with the source ::1, over IPv6 (checked on the peer address the socket got);
 *   - a numeric destination or source of the other family fails synchronously with EAFNOSUPPORT, both flags
 *     with EINVAL; through the name lookup the same EAFNOSUPPORT arrives in on_connect_error.
 * The IPv6 cases are skipped where the host has no IPv6 loopback or "localhost" has no IPv6 address. */
/* getaddrinfo needs the POSIX declarations that -std=c11 hides */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/libusockets.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define NO_FAMILY WSAEAFNOSUPPORT
#define INVALID WSAEINVAL
#else
#include <netdb.h>
#include <sys/socket.h>
#define NO_FAMILY EAFNOSUPPORT
#define INVALID EINVAL
#endif

/* What each started attempt expects: the length of the peer address it opens with (4 or 16), or the
 * connect error it fails with */
struct expectation {
    const char *what;
    int ip_length;
    int error;
};

#define MAX_ATTEMPTS 8
static struct expectation expected[MAX_ATTEMPTS];
static int attempts, reported;
static struct us_listen_socket_t *listener4, *listener6;
static struct us_timer_t *deadline;

static void loop_noop(struct us_loop_t *loop) {
    (void) loop;
}

static void report(void) {
    if (++reported == attempts) {
        us_listen_socket_close(0, listener4);
        if (listener6) {
            us_listen_socket_close(0, listener6);
        }
        us_timer_close(deadline);
    }
}

static void on_deadline(struct us_timer_t *t) {
    (void) t;
    fprintf(stderr, "connect_family_test: only %d of %d attempts reported within 10 s\n", reported, attempts);
    exit(1);
}

static struct us_socket_t *on_open(struct us_socket_t *s, int is_client, char *ip, int ip_length) {
    (void) ip; (void) ip_length;
    if (!is_client) {
        return s;
    }
    struct expectation *e = &expected[*(int *) us_socket_ext(0, s)];
    char peer[16];
    int peer_length = sizeof(peer);
    us_socket_remote_address(0, s, peer, &peer_length);
    if (e->error || peer_length != e->ip_length) {
        fprintf(stderr, "connect_family_test: %s opened with a %d-byte peer address (want %s %d)\n", e->what, peer_length,
                e->error ? "error" : "length", e->error ? e->error : e->ip_length);
        exit(1);
    }
    report();
    return us_socket_close(0, s, 0, NULL);
}

static struct us_socket_t *on_connect_error(struct us_socket_t *s, int code) {
    struct expectation *e = &expected[*(int *) us_socket_ext(0, s)];
    if (code != e->error) {
        fprintf(stderr, "connect_family_test: %s failed with %d (want %s %d)\n", e->what, code,
                e->error ? "error" : "length", e->error ? e->error : e->ip_length);
        exit(1);
    }
    report();
    return s;
}

static struct us_socket_t *on_end(struct us_socket_t *s) {
    return us_socket_close(0, s, 0, NULL);
}

static struct us_socket_t *on_data(struct us_socket_t *s, char *data, int length) {
    (void) data; (void) length;
    return s;
}

static struct us_socket_t *on_close(struct us_socket_t *s, int code, void *reason) {
    (void) code; (void) reason;
    return s;
}

static struct us_socket_t *on_socket_noop(struct us_socket_t *s) {
    return s;
}

/* Starts an attempt that must report later in the loop */
static void start(struct us_socket_context_t *context, const char *what, const char *host, int port, const char *source, int options,
                  int ip_length, int error) {
    assert(attempts < MAX_ATTEMPTS);
    expected[attempts] = (struct expectation) {what, ip_length, error};
    struct us_socket_t *s = us_socket_context_connect(0, context, host, port, source, options, sizeof(int));
    if (!s) {
        fprintf(stderr, "connect_family_test: %s did not start (error %d)\n", what, us_socket_context_last_connect_error(0, context));
        exit(1);
    }
    *(int *) us_socket_ext(0, s) = attempts++;
}

/* An attempt that must fail before it starts */
static void refused(struct us_socket_context_t *context, const char *what, const char *host, int port, const char *source, int options,
                    int error) {
    struct us_socket_t *s = us_socket_context_connect(0, context, host, port, source, options, sizeof(int));
    int got = us_socket_context_last_connect_error(0, context);
    if (s || got != error) {
        fprintf(stderr, "connect_family_test: %s %s with %d (want refused with %d)\n", what, s ? "started" : "was refused", got, error);
        exit(1);
    }
}

/* Whether "localhost" resolves to an address of this family here, asked for that family as the library asks */
static int localhost_has(int family) {
    struct addrinfo hints, *result = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = SOCK_STREAM;
    int ok = getaddrinfo("localhost", "1", &hints, &result) == 0;
    if (result) {
        freeaddrinfo(result);
    }
    return ok;
}

int main() {
    struct us_loop_t *loop = us_create_loop(0, loop_noop, loop_noop, loop_noop, 0);
    assert(loop);
    struct us_socket_context_options_t options;
    memset(&options, 0, sizeof(options));
    struct us_socket_context_t *context = us_create_socket_context(0, loop, 0, options);
    assert(context);
    us_socket_context_on_open(0, context, on_open);
    us_socket_context_on_data(0, context, on_data);
    us_socket_context_on_close(0, context, on_close);
    us_socket_context_on_writable(0, context, on_socket_noop);
    us_socket_context_on_timeout(0, context, on_socket_noop);
    us_socket_context_on_long_timeout(0, context, on_socket_noop);
    us_socket_context_on_end(0, context, on_end);
    us_socket_context_on_connect_error(0, context, on_connect_error);

    /* One port on both loopbacks, so that "localhost" reaches it over either family */
    listener4 = us_socket_context_listen(0, context, "127.0.0.1", 0, 0, 0);
    assert(listener4);
    int port = us_socket_local_port(0, (struct us_socket_t *) listener4);
    assert(port > 0);
    listener6 = localhost_has(AF_INET6) && localhost_has(AF_INET) ? us_socket_context_listen(0, context, "::1", port, 0, 0) : NULL;
    int ipv6 = listener6 != NULL;

    /* Refused before starting: the numeric destination or source contradicts the family asked for */
    refused(context, "127.0.0.1 IPv6 only", "127.0.0.1", port, NULL, LIBUS_CONNECT_IPV6_ONLY, NO_FAMILY);
    refused(context, "127.0.0.1 from 127.0.0.1 IPv6 only", "127.0.0.1", port, "127.0.0.1", LIBUS_CONNECT_IPV6_ONLY, NO_FAMILY);
    refused(context, "127.0.0.1 both families", "127.0.0.1", port, NULL, LIBUS_CONNECT_IPV4_ONLY | LIBUS_CONNECT_IPV6_ONLY, INVALID);
    if (ipv6) {
        refused(context, "127.0.0.1 from ::1", "127.0.0.1", port, "::1", 0, NO_FAMILY);
        refused(context, "::1 IPv4 only", "::1", port, NULL, LIBUS_CONNECT_IPV4_ONLY, NO_FAMILY);
    }

    /* A numeric connect still starts, and clears the error */
    start(context, "127.0.0.1 IPv4 only", "127.0.0.1", port, NULL, LIBUS_CONNECT_IPV4_ONLY, 4, 0);
    assert(us_socket_context_last_connect_error(0, context) == 0);

    /* Through the name lookup */
    if (localhost_has(AF_INET)) {
        start(context, "localhost IPv4 only", "localhost", port, NULL, LIBUS_CONNECT_IPV4_ONLY, 4, 0);
        start(context, "localhost from 127.0.0.1", "localhost", port, "127.0.0.1", 0, 4, 0);
        start(context, "localhost from 127.0.0.1 IPv6 only", "localhost", port, "127.0.0.1", LIBUS_CONNECT_IPV6_ONLY, 0, NO_FAMILY);
    }
    if (ipv6) {
        start(context, "localhost IPv6 only", "localhost", port, NULL, LIBUS_CONNECT_IPV6_ONLY, 16, 0);
        start(context, "localhost from ::1", "localhost", port, "::1", 0, 16, 0);
    }

    deadline = us_create_timer(loop, 0, 0);
    us_timer_set(deadline, on_deadline, 10000, 0);
    us_loop_run(loop);

    assert(reported == attempts);
    us_socket_context_free(0, context);
    us_loop_free(loop);
    printf("connect_family_test: ok (%d attempts%s)\n", attempts, ipv6 ? "" : ", IPv6 skipped");
    return 0;
}
