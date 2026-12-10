/* ssl_on_data hands the application the records it already decrypted before it closes the socket.
 *
 * A peer's last data and its close_notify usually arrive in one read: an HTTP response sent with
 * "Connection: close", or a WebSocket close frame followed by the TLS shutdown. ssl_on_data used to
 * close the socket as soon as SSL_read reported SSL_ERROR_ZERO_RETURN, dropping the plaintext it had
 * decrypted earlier in that same pass. Here a server answers a request with a payload of several TLS
 * records and shuts down in the same callback, so the client reads the payload and the close_notify
 * together; it must receive every byte before its close. Built without TLS the test is skipped. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/libusockets.h"

#ifdef LIBUS_NO_SSL

int main() {
    printf("ssl_close_test: skipped (built without TLS)\n");
    return 0;
}

#else

/* A self-signed P-256 certificate for localhost, valid until 2126; the client does not verify it */
static const char key_pem[] =
    "-----BEGIN PRIVATE KEY-----\n"
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgRoOAUxWE514HAYIH\n"
    "YgQRdWYIqKfesBhKKfzuQVovAz2hRANCAAT+oHSkNQKDpcHmPhk6ONN9aetBH3To\n"
    "Y+M4X6cUuIm99yjULBmCpi84vrvvTpZUXEt4yQiQYhsmpIaVsq8Q9UQ1\n"
    "-----END PRIVATE KEY-----\n";

static const char cert_pem[] =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBwTCCAWegAwIBAgIUeKOObYh/Ew+0rQpgCN0ke6JjGOowCgYIKoZIzj0EAwIw\n"
    "JzERMA8GA1UECgwIdVNvY2tldHMxEjAQBgNVBAMMCWxvY2FsaG9zdDAgFw0yNjEy\n"
    "MTAxOTE1NDVaGA8yMTI2MTExNjE5MTU0NVowJzERMA8GA1UECgwIdVNvY2tldHMx\n"
    "EjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABP6g\n"
    "dKQ1AoOlweY+GTo4031p60EfdOhj4zhfpxS4ib33KNQsGYKmLzi+u+9OllRcS3jJ\n"
    "CJBiGyakhpWyrxD1RDWjbzBtMB0GA1UdDgQWBBQC1ap3zj8aTiBhsOA4Q40pJnW1\n"
    "ajAfBgNVHSMEGDAWgBQC1ap3zj8aTiBhsOA4Q40pJnW1ajAPBgNVHRMBAf8EBTAD\n"
    "AQH/MBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAKBggqhkjOPQQDAgNIADBF\n"
    "AiAHf2Cw/+OiHVeuZEZAZA9+/GNYigwRs318LvuKOvlkAQIhAJue9VgJLa9OEfT/\n"
    "ktrjsBMuUjYUqJoxUj39oRoOsNY+\n"
    "-----END CERTIFICATE-----\n";

#define KEY_FILE "ssl_close_test_key.pem"
#define CERT_FILE "ssl_close_test_crt.pem"

/* Three full 16 KiB TLS records and a partial one */
#define PAYLOAD_LENGTH (3 * 16384 + 1234)

static char payload[PAYLOAD_LENGTH];

static int request_written;     /* the client's "ping" went out */
static int answered;            /* the server wrote the payload and shut down */
static int received;            /* payload bytes the client got */
static int mismatch;            /* a byte the client got differs from the payload */
static int received_at_close = -1;
static int client_closed, server_closed;

static struct us_listen_socket_t *listener;
static struct us_timer_t *deadline;

static void write_file(const char *name, const char *content) {
    FILE *f = fopen(name, "wb");
    assert(f);
    assert(fwrite(content, 1, strlen(content), f) == strlen(content));
    assert(fclose(f) == 0);
}

/* us_loop_run calls these unconditionally */
static void loop_noop(struct us_loop_t *loop) {
    (void) loop;
}

static struct us_socket_t *on_open_noop(struct us_socket_t *s, int is_client, char *ip, int ip_length) {
    (void) is_client; (void) ip; (void) ip_length;
    return s;
}

static struct us_socket_t *on_socket_noop(struct us_socket_t *s) {
    return s;
}

static struct us_socket_t *on_end_close(struct us_socket_t *s) {
    return us_socket_close(1, s, 0, 0);
}

/* Server: answers "ping" with the whole payload, then its close_notify, in one callback */
static struct us_socket_t *server_on_data(struct us_socket_t *s, char *data, int length) {
    if (answered) {
        return s;
    }
    assert(length == 4 && memcmp(data, "ping", 4) == 0);
    answered = 1;

    assert(us_socket_write(1, s, payload, PAYLOAD_LENGTH, 0) == PAYLOAD_LENGTH);
    us_socket_shutdown(1, s);
    return s;
}

static struct us_socket_t *server_on_close(struct us_socket_t *s, int code, void *reason) {
    (void) code; (void) reason;
    server_closed = 1;
    return s;
}

/* Client: the first write only starts the handshake (it returns 0), so retry until "ping" is out */
static void client_request(struct us_socket_t *s) {
    if (!request_written && us_socket_write(1, s, "ping", 4, 0) == 4) {
        request_written = 1;
    }
}

static struct us_socket_t *client_on_open(struct us_socket_t *s, int is_client, char *ip, int ip_length) {
    (void) is_client; (void) ip; (void) ip_length;
    client_request(s);
    return s;
}

static struct us_socket_t *client_on_writable(struct us_socket_t *s) {
    client_request(s);
    return s;
}

static struct us_socket_t *client_on_data(struct us_socket_t *s, char *data, int length) {
    if (length > PAYLOAD_LENGTH - received || memcmp(data, payload + received, length) != 0) {
        mismatch = 1;
    }
    received += length;
    return s;
}

static struct us_socket_t *client_on_close(struct us_socket_t *s, int code, void *reason) {
    (void) code; (void) reason;
    client_closed = 1;
    received_at_close = received;

    /* Nothing else to wait for: the server side closes on the client's FIN */
    us_listen_socket_close(1, listener);
    us_timer_close(deadline);
    return s;
}

static struct us_socket_t *client_on_connect_error(struct us_socket_t *s, int code) {
    (void) s;
    fprintf(stderr, "ssl_close_test: connect failed (%d)\n", code);
    exit(1);
}

static void on_deadline(struct us_timer_t *t) {
    (void) t;
    fprintf(stderr, "ssl_close_test: timed out (client got %d of %d bytes, closed %d)\n", received, PAYLOAD_LENGTH, client_closed);
    exit(1);
}

static struct us_socket_context_t *create_context(struct us_loop_t *loop, struct us_socket_context_options_t options) {
    struct us_socket_context_t *context = us_create_socket_context(1, loop, 0, options);
    assert(context);
    us_socket_context_on_open(1, context, on_open_noop);
    us_socket_context_on_writable(1, context, on_socket_noop);
    us_socket_context_on_timeout(1, context, on_socket_noop);
    us_socket_context_on_long_timeout(1, context, on_socket_noop);
    us_socket_context_on_end(1, context, on_end_close);
    return context;
}

int main() {
    for (int i = 0; i < PAYLOAD_LENGTH; i++) {
        payload[i] = (char) ('a' + i % 26);
    }

    struct us_loop_t *loop = us_create_loop(0, loop_noop, loop_noop, loop_noop, 0);
    assert(loop);

    /* The context reads the key and certificate while it is created; the files can go right after */
    write_file(KEY_FILE, key_pem);
    write_file(CERT_FILE, cert_pem);
    struct us_socket_context_options_t server_options;
    memset(&server_options, 0, sizeof(server_options));
    server_options.key_file_name = KEY_FILE;
    server_options.cert_file_name = CERT_FILE;
    struct us_socket_context_t *server = create_context(loop, server_options);
    remove(KEY_FILE);
    remove(CERT_FILE);
    us_socket_context_on_data(1, server, server_on_data);
    us_socket_context_on_close(1, server, server_on_close);

    struct us_socket_context_options_t client_options;
    memset(&client_options, 0, sizeof(client_options));
    struct us_socket_context_t *client = create_context(loop, client_options);
    us_socket_context_on_open(1, client, client_on_open);
    us_socket_context_on_writable(1, client, client_on_writable);
    us_socket_context_on_data(1, client, client_on_data);
    us_socket_context_on_close(1, client, client_on_close);
    us_socket_context_on_connect_error(1, client, client_on_connect_error);

    listener = us_socket_context_listen(1, server, "127.0.0.1", 0, 0, 0);
    assert(listener);
    int port = us_socket_local_port(1, (struct us_socket_t *) listener);
    assert(port > 0);
    assert(us_socket_context_connect(1, client, "127.0.0.1", port, 0, 0, 0));

    deadline = us_create_timer(loop, 0, 0);
    us_timer_set(deadline, on_deadline, 10000, 0);

    us_loop_run(loop);

    assert(request_written && answered);
    assert(client_closed && server_closed);
    int ok = received_at_close == PAYLOAD_LENGTH && !mismatch;
    if (!ok) {
        fprintf(stderr, "ssl_close_test: the client got %d of %d bytes before its close%s\n",
            received_at_close, PAYLOAD_LENGTH, mismatch ? ", and they differ from the payload" : "");
    }

    us_socket_context_free(1, client);
    us_socket_context_free(1, server);
    us_loop_free(loop);

    if (!ok) {
        return 1;
    }
    printf("ssl_close_test: ok\n");
    return 0;
}

#endif
