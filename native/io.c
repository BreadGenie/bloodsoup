// Sockets, epoll, channel pipes and the clock. No protocol logic lives here.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#define BATCH 64

typedef struct {
    uint8_t ip[16];
    uint16_t port;
    uint8_t v6;
    uint8_t set;
} soup_addr;

// One GSO run: `len` contiguous bytes at `off`, cut into `seg`-byte datagrams by the kernel.
typedef struct {
    int32_t fd;
    uint32_t off;
    uint32_t len;
    uint32_t seg;
    soup_addr to;
} soup_run;

static socklen_t to_sockaddr(const soup_addr *a, struct sockaddr_storage *ss) {
    memset(ss, 0, sizeof *ss);
    if (a->v6) {
        struct sockaddr_in6 *s = (void *)ss;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons(a->port);
        memcpy(&s->sin6_addr, a->ip, 16);
        return sizeof *s;
    }
    struct sockaddr_in *s = (void *)ss;
    s->sin_family = AF_INET;
    s->sin_port = htons(a->port);
    memcpy(&s->sin_addr, a->ip, 4);
    return sizeof *s;
}

static void from_sockaddr(const struct sockaddr_storage *ss, soup_addr *a) {
    memset(a, 0, sizeof *a);
    a->set = 1;
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *s = (const void *)ss;
        a->v6 = 1;
        a->port = ntohs(s->sin6_port);
        memcpy(a->ip, &s->sin6_addr, 16);
    } else {
        const struct sockaddr_in *s = (const void *)ss;
        a->port = ntohs(s->sin_port);
        memcpy(a->ip, &s->sin_addr, 4);
    }
}

int32_t soup_addr_parse(const uint8_t *text, size_t len, uint32_t port, soup_addr *out) {
    char buf[INET6_ADDRSTRLEN];
    if (len >= sizeof buf || port > 65535) return -EINVAL;
    memcpy(buf, text, len);
    buf[len] = 0;
    memset(out, 0, sizeof *out);
    if (inet_pton(AF_INET, buf, out->ip) != 1) {
        if (inet_pton(AF_INET6, buf, out->ip) != 1) return -EINVAL;
        out->v6 = 1;
    }
    out->port = (uint16_t)port;
    out->set = 1;
    return 0;
}

int32_t soup_addr_text(const soup_addr *a, uint8_t *out, size_t cap) {
    if (!inet_ntop(a->v6 ? AF_INET6 : AF_INET, a->ip, (char *)out, (socklen_t)cap)) return -errno;
    return (int32_t)strlen((char *)out);
}

#define FLAG_V6_ONLY 1
#define FLAG_REUSE_PORT 2

// Binds a nonblocking socket and writes the port the kernel chose back to `local`.
static int32_t open_bound(int type, soup_addr *local, uint32_t flags, uint32_t sndbuf, uint32_t rcvbuf) {
    int fd = socket(local->v6 ? AF_INET6 : AF_INET, type | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -errno;
    int on = 1, snd = (int)sndbuf, rcv = (int)rcvbuf, v6_only = (flags & FLAG_V6_ONLY) != 0;
    if (snd) setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof snd);
    if (rcv) setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcv, sizeof rcv);
    if (local->v6) setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6_only, sizeof v6_only);
    if (type == SOCK_STREAM) setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on);
    else setsockopt(fd, SOL_SOCKET, SO_TIMESTAMPNS, &on, sizeof on);
    if (type == SOCK_DGRAM && flags & FLAG_REUSE_PORT) setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &on, sizeof on);
    struct sockaddr_storage ss;
    socklen_t sl = to_sockaddr(local, &ss);
    if (bind(fd, (void *)&ss, sl) < 0 || (sl = sizeof ss, getsockname(fd, (void *)&ss, &sl)) < 0 ||
        (type == SOCK_STREAM && listen(fd, 1024) < 0)) {
        int e = errno;
        close(fd);
        return -e;
    }
    from_sockaddr(&ss, local);
    return fd;
}

int32_t soup_udp_open(soup_addr *local, uint32_t flags, uint32_t sndbuf, uint32_t rcvbuf) {
    return open_bound(SOCK_DGRAM, local, flags, sndbuf ? sndbuf : 4 << 20, rcvbuf ? rcvbuf : 4 << 20);
}

int32_t soup_tcp_listen(soup_addr *local, uint32_t flags, uint32_t sndbuf, uint32_t rcvbuf) {
    return open_bound(SOCK_STREAM, local, flags, sndbuf, rcvbuf);
}

// Given up for a moment to turn away a connection there is no descriptor for.
static int spare_fd = -1;

// Accepts one connection and reports both of its ends. Negative when none is waiting.
int32_t soup_tcp_accept(int32_t fd, soup_addr *local, soup_addr *remote) {
    struct sockaddr_storage ss;
    socklen_t sl;
    int c;
    for (;;) {
        sl = sizeof ss;
        c = accept4(fd, (void *)&ss, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (c >= 0) break;
        int e = errno;
        if ((e != EMFILE && e != ENFILE) || spare_fd < 0) return -e;
        // Left waiting, it would wake us for ever.
        close(spare_fd);
        c = accept4(fd, NULL, NULL, SOCK_CLOEXEC);
        if (c >= 0) close(c);
        spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (c < 0) return -e;
    }
    from_sockaddr(&ss, remote);
    sl = sizeof ss;
    if (getsockname(c, (void *)&ss, &sl) == 0) from_sockaddr(&ss, local);
    int on = 1;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
    return c;
}

// Sends what the connection has room for and returns that many bytes, or -1 if it is dead.
int32_t soup_tcp_send(int32_t fd, const uint8_t *buf, size_t len) {
    ssize_t n = send(fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL);
    if (n >= 0) return (int32_t)n;
    return errno == EAGAIN || errno == EINTR ? 0 : -1;
}

int32_t soup_close(int32_t fd) { return close(fd); }

static uint64_t clock_us(clockid_t id) {
    struct timespec t;
    clock_gettime(id, &t);
    return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u;
}

// When the kernel got a datagram, on our clock, or 0 if it does not say. `ahead` is how far the wall
// clock, which the kernel reads, is ahead of ours.
static uint64_t arrival(struct msghdr *h, uint64_t ahead, uint64_t now) {
    for (struct cmsghdr *c = CMSG_FIRSTHDR(h); c; c = CMSG_NXTHDR(h, c)) {
        if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_TIMESTAMPNS) continue;
        struct timespec t;
        memcpy(&t, CMSG_DATA(c), sizeof t);
        uint64_t at = (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u - ahead;
        // The wall clock may have been set since.
        return at <= now && now - at < 1000000u ? at : 0;
    }
    return 0;
}

// Reads up to 64 datagrams into `stride`-byte slots. 0 means the socket is drained.
int32_t soup_udp_recv(int32_t fd, uint8_t *buf, uint32_t stride, uint32_t *lens, soup_addr *from, uint64_t *when) {
    struct mmsghdr m[BATCH];
    struct iovec iov[BATCH];
    struct sockaddr_storage ss[BATCH];
    union { char b[CMSG_SPACE(sizeof(struct timespec))]; struct cmsghdr align; } ctl[BATCH];
    for (int i = 0; i < BATCH; i++) {
        iov[i] = (struct iovec){buf + (size_t)i * stride, stride};
        m[i] = (struct mmsghdr){.msg_hdr = {.msg_name = &ss[i], .msg_namelen = sizeof ss[i], .msg_iov = &iov[i], .msg_iovlen = 1,
                                             .msg_control = ctl[i].b, .msg_controllen = sizeof ctl[i].b}};
    }
    int n = recvmmsg(fd, m, BATCH, MSG_DONTWAIT, NULL);
    if (n <= 0) return 0;
    uint64_t now = clock_us(CLOCK_MONOTONIC), ahead = clock_us(CLOCK_REALTIME) - now;
    for (int i = 0; i < n; i++) {
        // A datagram bigger than a slot is not RTP we can forward.
        lens[i] = (m[i].msg_hdr.msg_flags & MSG_TRUNC) ? 0 : m[i].msg_len;
        from_sockaddr(&ss[i], &from[i]);
        when[i] = arrival(&m[i].msg_hdr, ahead, now);
    }
    return n;
}

static int use_gso = 1;

// What became of the datagrams, counted since the start.
typedef struct {
    uint64_t sent;
    // Lost because the socket was full, or because the system refused them for another reason.
    uint64_t full, refused;
    // Runs the kernel would not cut, sent one datagram at a time.
    uint64_t split;
    // Sends of 1, 2 to 3, 4 to 7, and 8 or more datagrams.
    uint64_t sizes[4];
} soup_tally;

static uint32_t datagrams(const soup_run *r) { return r->seg ? (r->len + r->seg - 1) / r->seg : 1; }

static void count_send(soup_tally *t, uint32_t n) {
    t->sent += n;
    t->sizes[n < 2 ? 0 : n < 4 ? 1 : n < 8 ? 2 : 3]++;
}

static void count_loss(soup_tally *t, uint32_t n, int e) {
    if (e == EAGAIN || e == ENOBUFS) t->full += n;
    else t->refused += n;
}

static void send_run_plain(const uint8_t *buf, const soup_run *r, soup_tally *t) {
    struct sockaddr_storage ss;
    socklen_t sl = to_sockaddr(&r->to, &ss);
    for (uint32_t o = 0; o < r->len; o += r->seg) {
        uint32_t left = r->len - o;
        ssize_t n;
        do n = sendto(r->fd, buf + r->off + o, left < r->seg ? left : r->seg, MSG_DONTWAIT, (void *)&ss, sl);
        while (n < 0 && errno == EINTR);
        if (n >= 0) count_send(t, 1);
        else count_loss(t, 1, errno);
    }
}

// How often in a row a socket may be full before the rest of a batch is given up. It drains
// while we try, so the first refusal says little.
#define FULL_MOST 4

// Sends every run. Media is never queued behind a full socket: a late packet is worth less than a
// lost one, and NACK recovers the ones that matter.
void soup_udp_send(const uint8_t *buf, const soup_run *runs, uint32_t count, soup_tally *tally) {
    int full = 0;
    for (uint32_t at = 0; at < count;) {
        struct mmsghdr m[BATCH];
        struct iovec iov[BATCH];
        struct sockaddr_storage ss[BATCH];
        union { char b[CMSG_SPACE(sizeof(uint16_t))]; struct cmsghdr align; } ctl[BATCH];
        int fd = runs[at].fd, n = 0;
        if (at > 0 && runs[at - 1].fd != fd) full = 0;
        if (full >= FULL_MOST) {
            count_loss(tally, datagrams(&runs[at++]), EAGAIN);
            continue;
        }
        if (!use_gso) {
            send_run_plain(buf, &runs[at++], tally);
            continue;
        }
        for (; n < BATCH && at + n < count && runs[at + n].fd == fd; n++) {
            const soup_run *r = &runs[at + n];
            iov[n] = (struct iovec){(void *)(buf + r->off), r->len};
            m[n] = (struct mmsghdr){.msg_hdr = {.msg_name = &ss[n], .msg_namelen = to_sockaddr(&r->to, &ss[n]), .msg_iov = &iov[n], .msg_iovlen = 1}};
            if (r->len > r->seg) {
                uint16_t seg = (uint16_t)r->seg;
                memset(&ctl[n], 0, sizeof ctl[n]);
                m[n].msg_hdr.msg_control = ctl[n].b;
                m[n].msg_hdr.msg_controllen = sizeof ctl[n].b;
                struct cmsghdr *c = CMSG_FIRSTHDR(&m[n].msg_hdr);
                c->cmsg_level = IPPROTO_UDP;
                c->cmsg_type = UDP_SEGMENT;
                c->cmsg_len = CMSG_LEN(sizeof seg);
                memcpy(CMSG_DATA(c), &seg, sizeof seg);
            }
        }
        int sent = sendmmsg(fd, m, (unsigned)n, MSG_DONTWAIT);
        if (sent > 0) {
            for (int i = 0; i < sent; i++) count_send(tally, datagrams(&runs[at + i]));
            at += (uint32_t)sent;
            full = 0;
        } else if (errno == EINTR) {
            continue;
        } else if ((errno == EIO || errno == EINVAL || errno == EMSGSIZE || errno == EOPNOTSUPP) && runs[at].len > runs[at].seg) {
            // This peer's path is too narrow, or its network device cannot cut runs. Others may be fine.
            tally->split++;
            send_run_plain(buf, &runs[at++], tally);
        } else {
            full = errno == EAGAIN ? full + 1 : 0;
            count_loss(tally, datagrams(&runs[at++]), errno);
        }
    }
}

int32_t soup_epoll_open(void) { return epoll_create1(EPOLL_CLOEXEC); }

int32_t soup_epoll_add(int32_t ep, int32_t fd, uint32_t token) {
    struct epoll_event ev = {.events = EPOLLIN, .data.u32 = token};
    return epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) < 0 ? -errno : 0;
}

// Also waits for room to write while `writable` is set.
int32_t soup_epoll_mod(int32_t ep, int32_t fd, uint32_t token, uint32_t writable) {
    struct epoll_event ev = {.events = EPOLLIN | (writable ? EPOLLOUT : 0), .data.u32 = token};
    return epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev) < 0 ? -errno : 0;
}

// Listens to a pipe, or leaves what it brings where it is.
int32_t soup_epoll_hear(int32_t ep, int32_t fd, uint32_t token, int32_t on) {
    struct epoll_event ev = {.events = on ? EPOLLIN : 0, .data.u32 = token};
    return epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev) < 0 ? -errno : 0;
}

// Waits for room to write in a pipe, or stops waiting.
int32_t soup_epoll_room(int32_t ep, int32_t fd, uint32_t token, int32_t on) {
    struct epoll_event ev = {.events = EPOLLOUT, .data.u32 = token};
    return epoll_ctl(ep, on ? EPOLL_CTL_ADD : EPOLL_CTL_DEL, fd, &ev) < 0 ? -errno : 0;
}

// Negative only when waiting can never work again.
int32_t soup_epoll_wait(int32_t ep, uint32_t *tokens, int32_t timeout_ms) {
    struct epoll_event ev[BATCH];
    int n = epoll_wait(ep, ev, BATCH, timeout_ms);
    for (int i = 0; i < n; i++) tokens[i] = ev[i].data.u32;
    return n >= 0 ? n : errno == EINTR ? 0 : -errno;
}

// Channel pipes. Reading returns -1 at end of stream and 0 when there is nothing to read.
int32_t soup_read(int32_t fd, uint8_t *buf, size_t len) {
    ssize_t n = read(fd, buf, len);
    if (n > 0) return (int32_t)n;
    return n < 0 && (errno == EAGAIN || errno == EINTR) ? 0 : -1;
}

// Writes what the pipe has room for and returns that many bytes, or -1 when nobody reads it any more.
int32_t soup_write(int32_t fd, const uint8_t *buf, size_t len) {
    ssize_t n = write(fd, buf, len > INT32_MAX ? INT32_MAX : len);
    if (n >= 0) return (int32_t)n;
    return errno == EAGAIN || errno == EINTR ? 0 : -1;
}

static int nonblocking(int fd) {
    int fl = fcntl(fd, F_GETFL);
    return fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0 ? -errno : 0;
}

// What the worker is busy with, for its last words. Of a packet only the first bytes, which are never
// encrypted media and never a key.
enum { DOING_TIMERS, DOING_PACKET, DOING_REQUEST, DOING_SENDS };
static struct { uint32_t what, detail, head_len; uint8_t head[12]; } doing;

void soup_doing(uint32_t what, uint32_t detail, const uint8_t *data, size_t len) {
    doing.what = what;
    doing.detail = detail;
    doing.head_len = len < sizeof doing.head ? (uint32_t)len : sizeof doing.head;
    memcpy(doing.head, data, doing.head_len);
}

static char *put_text(char *at, const char *text) { while (*text) *at++ = *text++; return at; }

static char *put_number(char *at, uint32_t n) {
    char digits[10];
    int count = 0;
    do digits[count++] = (char)('0' + n % 10); while (n /= 10);
    while (count) *at++ = digits[--count];
    return at;
}

// Runs in signal handlers, so it calls nothing but write().
static void last_words(void) {
    char text[160], *at = put_text(text, "bloodsoup died ");
    switch (doing.what) {
    case DOING_PACKET:
        at = put_number(put_text(at, "on a packet of "), doing.detail);
        at = put_text(at, " bytes that begins ");
        for (uint32_t i = 0; i < doing.head_len; i++) {
            *at++ = "0123456789abcdef"[doing.head[i] >> 4];
            *at++ = "0123456789abcdef"[doing.head[i] & 15];
        }
        break;
    case DOING_REQUEST: at = put_number(put_text(at, "on a message from the application, method "), doing.detail); break;
    case DOING_SENDS: at = put_text(at, "sending media"); break;
    default: at = put_text(at, "running timers, or idle");
    }
    *at++ = '\n';
    (void)!write(STDERR_FILENO, text, (size_t)(at - text));
}

// Blood ends a program that broke one of its rules here, after saying which and where.
#define TRAPPED 101
__attribute__((noreturn)) void _exit(int code) {
    if (code == TRAPPED) last_words();
    for (;;) syscall(SYS_exit_group, code);
}

static void on_fatal(int sig) {
    last_words();
    // The handler is gone by now, so this ends us as it would have.
    raise(sig);
}

static void hear_fatal_signals(void) {
    static uint8_t stack[16 << 10];
    stack_t own = {.ss_sp = stack, .ss_size = sizeof stack};
    sigaltstack(&own, NULL);
    struct sigaction a = {.sa_handler = on_fatal, .sa_flags = SA_RESETHAND | SA_ONSTACK};
    const int fatal[] = {SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT};
    for (size_t i = 0; i < sizeof fatal / sizeof *fatal; i++) sigaction(fatal[i], &a, NULL);
}

int32_t soup_setup(int32_t rfd, int32_t wfd) {
    if (getenv("BLOODSOUP_NO_GSO")) use_gso = 0;
    // The signals mediasoup's worker ignores; `soup_stop_fd` tells of those that end it.
    const int ignored[] = {SIGPIPE, SIGHUP, SIGALRM, SIGUSR1, SIGUSR2};
    for (size_t i = 0; i < sizeof ignored / sizeof *ignored; i++) signal(ignored[i], SIG_IGN);
    hear_fatal_signals();
    spare_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    int e = nonblocking(rfd);
    return e ? e : nonblocking(wfd);
}

// Readable once the system asks the worker to stop, so that it can tell its peers first.
int32_t soup_stop_fd(void) {
    sigset_t stop;
    sigemptyset(&stop);
    sigaddset(&stop, SIGINT);
    sigaddset(&stop, SIGTERM);
    if (sigprocmask(SIG_BLOCK, &stop, NULL) < 0) return -errno;
    int fd = signalfd(-1, &stop, SFD_NONBLOCK | SFD_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

uint64_t soup_now_us(void) { return clock_us(CLOCK_MONOTONIC); }
uint64_t soup_wall_us(void) { return clock_us(CLOCK_REALTIME); }

int32_t soup_random(uint8_t *buf, size_t len) { return getrandom(buf, len, 0) == (ssize_t)len ? 0 : -1; }
int32_t soup_pid(void) { return getpid(); }

void soup_rusage(uint64_t *out) {
    struct rusage r;
    getrusage(RUSAGE_SELF, &r);
    uint64_t v[16] = {
        (uint64_t)r.ru_utime.tv_sec * 1000 + (uint64_t)r.ru_utime.tv_usec / 1000,
        (uint64_t)r.ru_stime.tv_sec * 1000 + (uint64_t)r.ru_stime.tv_usec / 1000,
        r.ru_maxrss, r.ru_ixrss, r.ru_idrss, r.ru_isrss, r.ru_minflt, r.ru_majflt, r.ru_nswap,
        r.ru_inblock, r.ru_oublock, r.ru_msgsnd, r.ru_msgrcv, r.ru_nsignals, r.ru_nvcsw, r.ru_nivcsw,
    };
    memcpy(out, v, sizeof v);
}
