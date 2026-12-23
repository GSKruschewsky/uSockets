/*
 * Authored by Alex Hultman, 2018-2019.
 * Intellectual property of third-party.

 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at

 *     http://www.apache.org/licenses/LICENSE-2.0

 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef BSD_H
#define BSD_H

// top-most wrapper of bsd-like syscalls

// holds everything you need from the bsd/winsock interfaces, only included by internal libusockets.h
// here everything about the syscalls are inline-wrapped and included

#include "libusockets.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#define SETSOCKOPT_PTR_TYPE const char *
#define LIBUS_SOCKET_ERROR INVALID_SOCKET
#else
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
/* For socklen_t */
#include <sys/socket.h>
#define SETSOCKOPT_PTR_TYPE int *
#define LIBUS_SOCKET_ERROR -1
#endif

#define LIBUS_UDP_MAX_SIZE (64 * 1024)
#define LIBUS_UDP_MAX_NUM 1024

struct bsd_addr_t {
    struct sockaddr_storage mem;
    socklen_t len;
    char *ip;
    int ip_length;
    int port;
};

int bsd_sendmmsg(LIBUS_SOCKET_DESCRIPTOR fd, void *msgvec, unsigned int vlen, int flags);
int bsd_recvmmsg(LIBUS_SOCKET_DESCRIPTOR fd, void *msgvec, unsigned int vlen, int flags, void *timeout);
int bsd_udp_packet_buffer_payload_length(void *msgvec, int index);
char *bsd_udp_packet_buffer_payload(void *msgvec, int index);
char *bsd_udp_packet_buffer_peer(void *msgvec, int index);
int bsd_udp_packet_buffer_local_ip(void *msgvec, int index, char *ip);
int bsd_udp_packet_buffer_ecn(void *msgvec, int index);
void *bsd_create_udp_packet_buffer();
void bsd_udp_buffer_set_packet_payload(struct us_udp_packet_buffer_t *send_buf, int index, int offset, void *payload, int length, void *peer_addr);

LIBUS_SOCKET_DESCRIPTOR apple_no_sigpipe(LIBUS_SOCKET_DESCRIPTOR fd);
LIBUS_SOCKET_DESCRIPTOR bsd_set_nonblocking(LIBUS_SOCKET_DESCRIPTOR fd);
void bsd_socket_nodelay(LIBUS_SOCKET_DESCRIPTOR fd, int enabled);
void bsd_socket_flush(LIBUS_SOCKET_DESCRIPTOR fd);
int bsd_socket_error(LIBUS_SOCKET_DESCRIPTOR fd);
int bsd_platform_error();
LIBUS_SOCKET_DESCRIPTOR bsd_create_socket(int domain, int type, int protocol);

void bsd_close_socket(LIBUS_SOCKET_DESCRIPTOR fd);
void bsd_shutdown_socket(LIBUS_SOCKET_DESCRIPTOR fd);
void bsd_shutdown_socket_read(LIBUS_SOCKET_DESCRIPTOR fd);

void internal_finalize_bsd_addr(struct bsd_addr_t *addr);

int bsd_local_addr(LIBUS_SOCKET_DESCRIPTOR fd, struct bsd_addr_t *addr);
int bsd_remote_addr(LIBUS_SOCKET_DESCRIPTOR fd, struct bsd_addr_t *addr);

char *bsd_addr_get_ip(struct bsd_addr_t *addr);
int bsd_addr_get_ip_length(struct bsd_addr_t *addr);

int bsd_addr_get_port(struct bsd_addr_t *addr);

// called by dispatch_ready_poll
LIBUS_SOCKET_DESCRIPTOR bsd_accept_socket(LIBUS_SOCKET_DESCRIPTOR fd, struct bsd_addr_t *addr);

int bsd_recv(LIBUS_SOCKET_DESCRIPTOR fd, void *buf, int length, int flags);
/* Opt-in kernel receive timestamps (Linux SO_TIMESTAMPING): enable on a socket, then read
 * through bsd_recv_ts, which reports the stamp of the returned data next to the byte count */
int bsd_socket_enable_rx_timestamps(LIBUS_SOCKET_DESCRIPTOR fd);
int bsd_recv_ts(LIBUS_SOCKET_DESCRIPTOR fd, void *buf, int length, int flags, unsigned long long *ns, int *from_kernel);
/* CLOCK_REALTIME in nanoseconds since the Unix epoch */
unsigned long long bsd_realtime_ns();
int bsd_send(LIBUS_SOCKET_DESCRIPTOR fd, const char *buf, int length, int msg_more);
int bsd_write2(LIBUS_SOCKET_DESCRIPTOR fd, const char *header, int header_length, const char *payload, int payload_length);
int bsd_would_block();

// return LIBUS_SOCKET_ERROR or the fd that represents listen socket
// listen both on ipv6 and ipv4
LIBUS_SOCKET_DESCRIPTOR bsd_create_listen_socket(const char *host, int port, int options);

LIBUS_SOCKET_DESCRIPTOR bsd_create_listen_socket_unix(const char *path, int options);

/* Creates an UDP socket bound to the hostname and port */
LIBUS_SOCKET_DESCRIPTOR bsd_create_udp_socket(const char *host, int port);

/* Client connects happen in two steps so that the (blocking) name lookup can run off the loop thread:
 * resolve host:port (and optionally the source host) into addrinfo lists, then create the non-blocking
 * socket from them. The resolve functions return 0 on success or the getaddrinfo error; with
 * numeric_only set they never block (AI_NUMERICHOST) and fail for anything but a literal IP. */
struct addrinfo;
int bsd_resolve_connect_addr(const char *host, int port, int numeric_only, struct addrinfo **result);
/* The same, restricted to one family (AF_UNSPEC: any): a resolver may give a name an address only when asked for its family */
int bsd_resolve_connect_addr_family(const char *host, int port, int numeric_only, int family, struct addrinfo **result);
/* The family a connect's name lookup asks for: forced by LIBUS_CONNECT_IPV4_ONLY / _IPV6_ONLY, else the source's, else AF_UNSPEC */
int bsd_connect_lookup_family(struct addrinfo *source_result, int options);
int bsd_resolve_source_addr(const char *source_host, int numeric_only, struct addrinfo **result);
void bsd_free_addrinfo(struct addrinfo *result);
/* Picks the entries of the resolved lists that one connect uses (see LIBUS_CONNECT_IPV4_ONLY):
 * returns 0, or EINVAL / EAFNOSUPPORT (their WSA codes on Windows) */
int bsd_pick_connect_addrs(struct addrinfo *result, struct addrinfo *source_result, int options, struct addrinfo **dest, struct addrinfo **source);
/* Creates the socket, binds it to source_result if given and starts the non-blocking connect.
 * On failure returns LIBUS_SOCKET_ERROR and stores the socket error in *error (if non-null) */
LIBUS_SOCKET_DESCRIPTOR bsd_create_connect_socket_resolved(struct addrinfo *result, struct addrinfo *source_result, int options, int *error);

/* Synchronous (blocking lookup) version of the above two steps */
LIBUS_SOCKET_DESCRIPTOR bsd_create_connect_socket(const char *host, int port, const char *source_host, int options);

LIBUS_SOCKET_DESCRIPTOR bsd_create_connect_socket_unix(const char *server_path, int options);

#endif // BSD_H
