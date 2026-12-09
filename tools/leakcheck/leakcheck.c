// LD_PRELOAD network-leak auditor. Logs every outbound socket connect/sendto
// and every libc name-resolution call to $LEAKCHECK_LOG, then forwards to libc.
// Used by crates/agora-e2e/tests/leak_audit.rs. Build:
//   cc -shared -fPIC -O2 -o leakcheck.so leakcheck.c -ldl
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void logf_(const char *fmt, ...) {
    const char *path = getenv("LEAKCHECK_LOG");
    if (!path) return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof buf - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof buf - 2) n = sizeof buf - 2;
    buf[n++] = '\n';
    int fd = open(path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (fd < 0) return;
    ssize_t w = write(fd, buf, n);
    (void)w;
    close(fd);
}

static void describe(const char *what, const struct sockaddr *sa) {
    char ip[INET6_ADDRSTRLEN] = "?";
    if (!sa) { logf_("%s pid=%d none", what, getpid()); return; }
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *s = (const void *)sa;
        inet_ntop(AF_INET, &s->sin_addr, ip, sizeof ip);
        logf_("%s pid=%d inet %s %d", what, getpid(), ip, ntohs(s->sin_port));
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *s = (const void *)sa;
        inet_ntop(AF_INET6, &s->sin6_addr, ip, sizeof ip);
        logf_("%s pid=%d inet6 %s %d", what, getpid(), ip, ntohs(s->sin6_port));
    } else if (sa->sa_family == AF_UNIX) {
        const struct sockaddr_un *s = (const void *)sa;
        logf_("%s pid=%d unix %s", what, getpid(), s->sun_path[0] ? s->sun_path : "@abstract");
    } else {
        logf_("%s pid=%d family %d", what, getpid(), sa->sa_family);
    }
}

int connect(int fd, const struct sockaddr *sa, socklen_t len) {
    static int (*real)(int, const struct sockaddr *, socklen_t);
    if (!real) real = dlsym(RTLD_NEXT, "connect");
    describe("connect", sa);
    return real(fd, sa, len);
}

ssize_t sendto(int fd, const void *b, size_t n, int fl, const struct sockaddr *sa, socklen_t len) {
    static ssize_t (*real)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
    if (!real) real = dlsym(RTLD_NEXT, "sendto");
    if (sa) describe("sendto", sa);
    return real(fd, b, n, fl, sa, len);
}

int getaddrinfo(const char *node, const char *svc, const struct addrinfo *h, struct addrinfo **res) {
    static int (*real)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
    if (!real) real = dlsym(RTLD_NEXT, "getaddrinfo");
    logf_("dns pid=%d getaddrinfo %s", getpid(), node ? node : "(null)");
    return real(node, svc, h, res);
}

struct hostent *gethostbyname(const char *name) {
    static struct hostent *(*real)(const char *);
    if (!real) real = dlsym(RTLD_NEXT, "gethostbyname");
    logf_("dns pid=%d gethostbyname %s", getpid(), name ? name : "(null)");
    return real(name);
}

int getnameinfo(const struct sockaddr *sa, socklen_t l, char *h, socklen_t hl, char *s, socklen_t sl, int f) {
    static int (*real)(const struct sockaddr *, socklen_t, char *, socklen_t, char *, socklen_t, int);
    if (!real) real = dlsym(RTLD_NEXT, "getnameinfo");
    logf_("dns pid=%d getnameinfo", getpid());
    return real(sa, l, h, hl, s, sl, f);
}
