/*
 * CVE-2026-143204 presence probe.
 *
 * The upstream fix (8cc3aef0cb19) records the socket state at unhash time
 * and rejects the TCP role transitions listener -> connected and
 * connected -> listener with -EINVAL.  This probe exercises those
 * transitions on an ordinary loopback socket pair and prints the return
 * value of each step; no memory corruption or kernel write is involved.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int make_server(int family, struct sockaddr_storage *addr, socklen_t *alen)
{
    int one = 1;
    int fd, pfd;
    socklen_t len = sizeof(*addr);

    fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    memset(addr, 0, sizeof(*addr));
    if (family == AF_INET) {
        struct sockaddr_in *a = (struct sockaddr_in *)addr;

        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a->sin_port = 0;
        *alen = sizeof(*a);
    } else {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)addr;

        a->sin6_family = AF_INET6;
        a->sin6_addr = in6addr_loopback;
        a->sin6_port = 0;
        *alen = sizeof(*a);
    }
    if (bind(fd, (struct sockaddr *)addr, *alen) != 0 ||
        listen(fd, 64) != 0 ||
        getsockname(fd, (struct sockaddr *)addr, alen) != 0) {
        close(fd);
        return -1;
    }
    (void)pfd;
    (void)len;
    return fd;
}

static void report(const char *name, const char *step, int rc)
{
    if (rc == 0)
        printf("%s %-22s rc=0\n", name, step);
    else
        printf("%s %-22s rc=%d errno=%d (%s)\n", name, step, rc, errno,
               strerror(errno));
}

/* connect() -> connect(AF_UNSPEC) -> listen() */
static void test_connect_unspec_listen(int family)
{
    const char *name = family == AF_INET ? "V4" : "V6";
    struct sockaddr_storage saddr, laddr;
    socklen_t slen, llen;
    struct sockaddr unspec;
    int srv, fd, rc;

    memset(&unspec, 0, sizeof(unspec));
    unspec.sa_family = AF_UNSPEC;
    srv = make_server(family, &saddr, &slen);
    if (srv < 0) {
        printf("%s setup failed errno=%d\n", name, errno);
        return;
    }
    fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    rc = connect(fd, (struct sockaddr *)&saddr, slen);
    report(name, "connect_to_server", rc);
    if (rc != 0) {
        close(fd);
        close(srv);
        return;
    }
    rc = connect(fd, &unspec, sizeof(unspec));
    report(name, "connect_AF_UNSPEC", rc);
    rc = listen(fd, 1);
    report(name, "listen_after_unspec", rc);
    if (rc == 0) {
        llen = sizeof(laddr);
        rc = getsockname(fd, (struct sockaddr *)&laddr, &llen);
        report(name, "getsockname", rc);
    }
    close(fd);
    close(srv);
}

/* listen() -> shutdown() -> connect() */
static void test_listen_shutdown_connect(int family)
{
    const char *name = family == AF_INET ? "V4" : "V6";
    struct sockaddr_storage saddr;
    socklen_t slen;
    int srv, fd, rc;

    srv = make_server(family, &saddr, &slen);
    if (srv < 0) {
        printf("%s setup failed errno=%d\n", name, errno);
        return;
    }
    fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    rc = bind(fd, (struct sockaddr *)&saddr, slen);
    if (rc != 0) {
        /* The server owns the port; bind our own instead. */
        struct sockaddr_storage own;
        socklen_t olen = sizeof(own);

        memset(&own, 0, olen);
        if (family == AF_INET) {
            ((struct sockaddr_in *)&own)->sin_family = AF_INET;
            ((struct sockaddr_in *)&own)->sin_addr.s_addr =
                htonl(INADDR_LOOPBACK);
        } else {
            ((struct sockaddr_in6 *)&own)->sin6_family = AF_INET6;
            ((struct sockaddr_in6 *)&own)->sin6_addr = in6addr_loopback;
        }
        errno = 0;
        rc = bind(fd, (struct sockaddr *)&own, olen);
        report(name, "bind_listener", rc);
        if (rc != 0) {
            close(fd);
            close(srv);
            return;
        }
    } else {
        report(name, "bind_listener", rc);
    }
    rc = listen(fd, 1);
    report(name, "listen", rc);
    rc = shutdown(fd, SHUT_RDWR);
    report(name, "shutdown_listener", rc);
    rc = connect(fd, (struct sockaddr *)&saddr, slen);
    report(name, "connect_after_shutdown", rc);
    close(fd);
    close(srv);
}

/* listener -> connect(AF_UNSPEC) (the morph used by the PoC) */
static void test_listen_unspec_connect(int family)
{
    const char *name = family == AF_INET ? "V4" : "V6";
    struct sockaddr_storage saddr, own;
    socklen_t slen, olen = sizeof(own);
    struct sockaddr unspec;
    int srv, fd, rc;
    int zero = 0;

    memset(&unspec, 0, sizeof(unspec));
    unspec.sa_family = AF_UNSPEC;
    memset(&own, 0, sizeof(own));
    if (family == AF_INET) {
        ((struct sockaddr_in *)&own)->sin_family = AF_INET;
        ((struct sockaddr_in *)&own)->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    } else {
        ((struct sockaddr_in6 *)&own)->sin6_family = AF_INET6;
        ((struct sockaddr_in6 *)&own)->sin6_addr = in6addr_loopback;
    }
    srv = make_server(family, &saddr, &slen);
    if (srv < 0) {
        printf("%s setup failed errno=%d\n", name, errno);
        return;
    }
    fd = socket(family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (family == AF_INET6)
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
    rc = bind(fd, (struct sockaddr *)&own, olen);
    report(name, "bind_listener", rc);
    rc = listen(fd, 16);
    report(name, "listen", rc);
    rc = connect(fd, &unspec, sizeof(unspec));
    report(name, "listener_AF_UNSPEC", rc);
    rc = connect(fd, (struct sockaddr *)&saddr, slen);
    report(name, "reconnect_after_unspec", rc);
    close(fd);
    close(srv);
}

int main(void)
{
    printf("probe: CVE-2026-143204 socket role transitions\n");
    test_connect_unspec_listen(AF_INET);
    test_connect_unspec_listen(AF_INET6);
    test_listen_shutdown_connect(AF_INET);
    test_listen_shutdown_connect(AF_INET6);
    test_listen_unspec_connect(AF_INET);
    test_listen_unspec_connect(AF_INET6);
    return 0;
}
