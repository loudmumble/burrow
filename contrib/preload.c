#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int (*real_connect)(int, const struct sockaddr *, socklen_t) = NULL;
static pthread_once_t init_once = PTHREAD_ONCE_INIT;
static pthread_mutex_t log_mu = PTHREAD_MUTEX_INITIALIZER;
static FILE *log_file = NULL;

static void init_preload(void) {
    real_connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "connect");
    const char *path = getenv("BURROW_PROXY_LOG");
    if (path && path[0]) {
        log_file = fopen(path, "a");
    }
}

static void log_msg(const char *fmt, ...) {
    pthread_mutex_lock(&log_mu);
    if (log_file) {
        va_list ap;
        va_start(ap, fmt);
        fprintf(log_file, "[burrow-preload] ");
        vfprintf(log_file, fmt, ap);
        fprintf(log_file, "\n");
        va_end(ap);
        fflush(log_file);
    }
    pthread_mutex_unlock(&log_mu);
}

static int send_all(int sockfd, const unsigned char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(sockfd, buf + sent, len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static int recv_exact(int sockfd, unsigned char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(sockfd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int parse_ipv4_endpoint(const char *addr_str, struct sockaddr_in *out) {
    if (!addr_str || !addr_str[0] || !out) return -1;

    char copy[256];
    size_t slen = strnlen(addr_str, sizeof(copy));
    if (slen == 0 || slen >= sizeof(copy)) return -1;
    memcpy(copy, addr_str, slen + 1);

    char *port_sep = strrchr(copy, ':');
    if (!port_sep || !port_sep[1]) return -1;
    *port_sep = '\0';

    char *endptr = NULL;
    long port = strtol(port_sep + 1, &endptr, 10);
    if (!endptr || *endptr != '\0' || port <= 0 || port > 65535) return -1;

    memset(out, 0, sizeof(*out));
    out->sin_family = AF_INET;
    out->sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, copy, &out->sin_addr) != 1) return -1;
    return 0;
}

static int socks5_connect(const struct sockaddr_in *proxy, int sockfd,
                          const struct sockaddr_in *target) {
    int orig_flags = fcntl(sockfd, F_GETFL, 0);
    int flags_modified = 0;
    int result = -1;
    int saved_errno = ECONNREFUSED;

    int ret = real_connect(sockfd, (const struct sockaddr *)proxy, sizeof(*proxy));
    if (ret < 0 && errno != EINPROGRESS) {
        saved_errno = errno;
        log_msg("proxy connect failed: %s", strerror(saved_errno));
        goto cleanup;
    }
    if (ret < 0 && errno == EINPROGRESS) {
        struct pollfd pfd;
        pfd.fd = sockfd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        do {
            ret = poll(&pfd, 1, 10000);
        } while (ret < 0 && errno == EINTR);
        if (ret <= 0) {
            saved_errno = (ret == 0) ? ETIMEDOUT : errno;
            log_msg("proxy connect poll failed: %s", strerror(saved_errno));
            goto cleanup;
        }
        int sockerr = 0;
        socklen_t errlen = sizeof(sockerr);
        if (getsockopt(sockfd, SOL_SOCKET, SO_ERROR, &sockerr, &errlen) < 0 || sockerr != 0) {
            saved_errno = sockerr ? sockerr : errno;
            log_msg("proxy connect SO_ERROR: %s", strerror(saved_errno));
            goto cleanup;
        }
    }

    /* Temporarily switch to blocking mode for the SOCKS5 handshake and
     * guarantee restoration of O_NONBLOCK in cleanup. */
    if (orig_flags != -1 && (orig_flags & O_NONBLOCK)) {
        if (fcntl(sockfd, F_SETFL, orig_flags & ~O_NONBLOCK) == 0) {
            flags_modified = 1;
        }
    }

    /* RFC 1928 Greeting: VER=5, NMETHODS=1, METHOD=NO_AUTH(0) */
    const unsigned char greeting[3] = {0x05, 0x01, 0x00};
    if (send_all(sockfd, greeting, sizeof(greeting)) < 0) {
        saved_errno = errno;
        log_msg("greeting send failed: %s", strerror(saved_errno));
        goto cleanup;
    }

    unsigned char gresp[2];
    if (recv_exact(sockfd, gresp, sizeof(gresp)) < 0) {
        saved_errno = errno;
        log_msg("greeting recv failed: %s", strerror(saved_errno));
        goto cleanup;
    }
    if (gresp[0] != 0x05 || gresp[1] != 0x00) {
        log_msg("greeting rejected: ver=%u method=%u", gresp[0], gresp[1]);
        goto cleanup;
    }

    /* RFC 1928 CONNECT request for IPv4 target */
    unsigned char req[10];
    req[0] = 0x05;
    req[1] = 0x01; /* CONNECT */
    req[2] = 0x00; /* RSV */
    req[3] = 0x01; /* ATYP IPv4 */
    memcpy(&req[4], &target->sin_addr, 4);
    memcpy(&req[8], &target->sin_port, 2);

    if (send_all(sockfd, req, sizeof(req)) < 0) {
        saved_errno = errno;
        log_msg("connect request send failed: %s", strerror(saved_errno));
        goto cleanup;
    }

    /* Read exact RFC 1928 reply length so server-first application banners
     * (e.g. SSH/SMTP) are never consumed from the socket buffer. */
    unsigned char hdr[4];
    if (recv_exact(sockfd, hdr, sizeof(hdr)) < 0) {
        saved_errno = errno;
        log_msg("connect reply header recv failed: %s", strerror(saved_errno));
        goto cleanup;
    }
    if (hdr[0] != 0x05 || hdr[1] != 0x00) {
        log_msg("connect rejected: ver=%u rep=%u", hdr[0], hdr[1]);
        goto cleanup;
    }

    unsigned char discard[260];
    size_t rem = 0;
    if (hdr[3] == 0x01) {
        rem = 4 + 2; /* IPv4 + port */
    } else if (hdr[3] == 0x04) {
        rem = 16 + 2; /* IPv6 + port */
    } else if (hdr[3] == 0x03) {
        unsigned char dlen = 0;
        if (recv_exact(sockfd, &dlen, 1) < 0) {
            saved_errno = errno;
            goto cleanup;
        }
        rem = (size_t)dlen + 2; /* domain + port */
    } else {
        log_msg("unsupported SOCKS5 reply ATYP=%u", hdr[3]);
        goto cleanup;
    }

    if (recv_exact(sockfd, discard, rem) < 0) {
        saved_errno = errno;
        log_msg("connect reply body recv failed: %s", strerror(saved_errno));
        goto cleanup;
    }

    result = 0;
    log_msg("SOCKS5 connect succeeded");

cleanup:
    if (flags_modified) {
        (void)fcntl(sockfd, F_SETFL, orig_flags);
    }
    if (result < 0) {
        errno = saved_errno;
    }
    return result;
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    pthread_once(&init_once, init_preload);
    if (!real_connect) {
        errno = ENOSYS;
        return -1;
    }

    const char *proxy_env = getenv("BURROW_SOCKS5");
    if (!proxy_env || !proxy_env[0] || !addr || addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
        return real_connect(sockfd, addr, addrlen);
    }

    if (addr->sa_family != AF_INET) {
        return real_connect(sockfd, addr, addrlen);
    }

    int sock_type = 0;
    socklen_t sock_type_len = sizeof(sock_type);
    if (getsockopt(sockfd, SOL_SOCKET, SO_TYPE, &sock_type, &sock_type_len) < 0 || sock_type != SOCK_STREAM) {
        return real_connect(sockfd, addr, addrlen);
    }

    struct sockaddr_in proxy;
    if (parse_ipv4_endpoint(proxy_env, &proxy) < 0) {
        log_msg("invalid BURROW_SOCKS5=%s", proxy_env);
        return real_connect(sockfd, addr, addrlen);
    }

    const struct sockaddr_in *target = (const struct sockaddr_in *)addr;

    /* Always bypass connections directly to the SOCKS5 proxy itself. */
    if (target->sin_addr.s_addr == proxy.sin_addr.s_addr && target->sin_port == proxy.sin_port) {
        return real_connect(sockfd, addr, addrlen);
    }

    /* Exempt 127.0.0.0/8 loopback by default unless BURROW_PROXY_LOOPBACK=1. */
    uint32_t host_ip = ntohl(target->sin_addr.s_addr);
    if ((host_ip >> 24) == 127) {
        const char *proxy_lo = getenv("BURROW_PROXY_LOOPBACK");
        if (!proxy_lo || strcmp(proxy_lo, "1") != 0) {
            return real_connect(sockfd, addr, addrlen);
        }
    }

    char ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &target->sin_addr, ip, sizeof(ip));
    log_msg("redirecting %s:%u via %s", ip, (unsigned)ntohs(target->sin_port), proxy_env);

    return socks5_connect(&proxy, sockfd, target);
}