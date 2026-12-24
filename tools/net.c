// A bad network for UDP: a relay between a client and a server, with loss, delay and a bottleneck
// in each direction. There is no root on some machines, and so no netem.
//
// It reads commands from stdin and answers on stdout, one line each:
//   add <ip> <port>                     makes a link to a server, prints "link <n> <port>"
//   set <n> <up|down> <name>=<value>…   changes one direction; what is not named stays as it is
//   stats <n>                           prints "stats <n> <up counters> <down counters>"
// Names: loss (percent), burst (mean length of a loss in packets, 1 for independent ones), delay
// (ms), jitter (ms, added evenly from nothing to this, in order), reorder (percent of packets that
// are held back by `hold` ms while others pass), dup (percent), rate (kbit/s, 0 for no limit),
// queue (ms of data the bottleneck keeps), out (1 loses everything).
//
// Every client address gets a socket of its own towards the server, as a NAT would do.
// Build: cc -O2 -o build/net tools/net.c
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <time.h>
#include <unistd.h>

enum { LINKS = 64, CLIENTS = 32, MTU = 2048, HELD = 1 << 16, UDP_OVERHEAD = 28 };

struct dir {
    double loss, burst, delay, jitter, reorder, hold, dup, rate, queue;
    int out;
    int bad;            // whether a burst of losses is under way
    uint64_t busy;      // when the bottleneck has sent all it holds
    uint64_t last;      // when the newest packet kept in order arrives
    uint64_t packets, bytes, lost, dropped, repeated;
};

struct client {
    struct sockaddr_in addr;
    int fd;
};

struct link {
    int fd;
    struct sockaddr_in server;
    struct client clients[CLIENTS];
    int n;
    struct dir dir[2];
};

struct packet {
    uint64_t at, order;
    int fd;
    struct sockaddr_in to;
    int len;
    uint8_t data[MTU];
};

static struct link links[LINKS];
static int n_links, ep, timer;
static struct packet *heap[HELD];
static int n_heap;
static uint64_t order, seed = 88172645463325252ull;

static uint64_t now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000ull + t.tv_nsec;
}

static double chance(void) {
    seed ^= seed << 13;
    seed ^= seed >> 7;
    seed ^= seed << 17;
    return (seed >> 11) / 9007199254740992.0;
}

static int before(struct packet *a, struct packet *b) { return a->at < b->at || (a->at == b->at && a->order < b->order); }

static void push(struct packet *p) {
    int i = n_heap++;
    while (i > 0 && before(p, heap[(i - 1) / 2])) {
        heap[i] = heap[(i - 1) / 2];
        i = (i - 1) / 2;
    }
    heap[i] = p;
}

static struct packet *pop(void) {
    struct packet *top = heap[0], *p = heap[--n_heap];
    int i = 0;
    for (;;) {
        int c = 2 * i + 1;
        if (c >= n_heap) break;
        if (c + 1 < n_heap && before(heap[c + 1], heap[c])) c++;
        if (!before(heap[c], p)) break;
        heap[i] = heap[c];
        i = c;
    }
    heap[i] = p;
    return top;
}

static void hold(uint64_t at, int fd, struct sockaddr_in to, const uint8_t *data, int len) {
    if (n_heap == HELD) return;
    struct packet *p = malloc(sizeof *p);
    p->at = at;
    p->order = order++;
    p->fd = fd;
    p->to = to;
    p->len = len;
    memcpy(p->data, data, len);
    push(p);
}

// Whether the next packet is lost. With bursts this is Gilbert's model: a good state that loses
// nothing and a bad one that loses all, left with chance 1/burst.
static int is_lost(struct dir *d) {
    double p = d->loss / 100;
    if (p <= 0) return d->bad = 0;
    if (d->burst <= 1) return chance() < p;
    if (d->bad) d->bad = chance() >= 1 / d->burst;
    else d->bad = p >= 1 || chance() < p / (1 - p) / d->burst;
    return d->bad;
}

static void carry(struct dir *d, int fd, struct sockaddr_in to, const uint8_t *data, int len, uint64_t now) {
    d->packets++;
    d->bytes += len;
    if (d->out || is_lost(d)) {
        d->lost++;
        return;
    }
    uint64_t at = now;
    if (d->rate > 0) {
        if (d->busy < now) d->busy = now;
        // What is already waiting decides, so an empty queue takes a packet of any size.
        if (d->busy - now > d->queue * 1e6) {
            d->dropped++;
            return;
        }
        d->busy += (len + UDP_OVERHEAD) * 8e6 / d->rate;
        at = d->busy;
    }
    at += d->delay * 1e6 + chance() * d->jitter * 1e6;
    if (d->reorder > 0 && chance() * 100 < d->reorder) {
        at += d->hold * 1e6;
    } else {
        if (at < d->last) at = d->last;
        d->last = at;
    }
    hold(at, fd, to, data, len);
    if (d->dup > 0 && chance() * 100 < d->dup) {
        d->repeated++;
        hold(at + 1000000, fd, to, data, len);
    }
}

static int udp(void) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0), size = 4 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
    setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof size);
    struct sockaddr_in any = { .sin_family = AF_INET };
    if (fd < 0 || bind(fd, (struct sockaddr *)&any, sizeof any)) {
        perror("socket");
        exit(1);
    }
    return fd;
}

// The high half of an event's data is the link, the low half the client plus one, or zero for the
// link's own socket.
static void watch(int fd, uint32_t hi, uint32_t lo) {
    struct epoll_event e = { .events = EPOLLIN, .data.u64 = (uint64_t)hi << 32 | lo };
    epoll_ctl(ep, EPOLL_CTL_ADD, fd, &e);
}

static void read_socket(int l, int c, uint64_t now) {
    struct link *k = &links[l];
    uint8_t buf[MTU];
    for (int i = 0; i < 256; i++) {
        struct sockaddr_in from;
        socklen_t size = sizeof from;
        int n = recvfrom(c ? k->clients[c - 1].fd : k->fd, buf, sizeof buf, 0, (struct sockaddr *)&from, &size);
        if (n < 0) return;
        if (c) {
            carry(&k->dir[1], k->fd, k->clients[c - 1].addr, buf, n, now);
            continue;
        }
        int j = 0;
        while (j < k->n && (k->clients[j].addr.sin_port != from.sin_port || k->clients[j].addr.sin_addr.s_addr != from.sin_addr.s_addr)) j++;
        if (j == CLIENTS) continue;
        if (j == k->n) {
            k->clients[j] = (struct client){ .addr = from, .fd = udp() };
            k->n++;
            watch(k->clients[j].fd, l + 2, j + 1);
        }
        carry(&k->dir[0], k->clients[j].fd, k->server, buf, n, now);
    }
}

static void set(struct dir *d, const char *name, double v) {
    if (!strcmp(name, "loss")) d->loss = v;
    else if (!strcmp(name, "burst")) d->burst = v;
    else if (!strcmp(name, "delay")) d->delay = v;
    else if (!strcmp(name, "jitter")) d->jitter = v;
    else if (!strcmp(name, "reorder")) d->reorder = v;
    else if (!strcmp(name, "hold")) d->hold = v;
    else if (!strcmp(name, "dup")) d->dup = v;
    else if (!strcmp(name, "rate")) d->rate = v;
    else if (!strcmp(name, "queue")) d->queue = v;
    else if (!strcmp(name, "out")) d->out = v != 0;
    else printf("error no such condition: %s\n", name);
}

static void command(char *line) {
    char *word = strtok(line, " \n");
    if (!word) return;
    if (!strcmp(word, "add")) {
        char *ip = strtok(NULL, " \n"), *port = strtok(NULL, " \n");
        if (!ip || !port || n_links == LINKS) return;
        struct link *k = &links[n_links];
        k->server = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(atoi(port)), .sin_addr.s_addr = inet_addr(ip) };
        k->fd = udp();
        for (int i = 0; i < 2; i++) k->dir[i] = (struct dir){ .burst = 1, .queue = 100, .hold = 20 };
        watch(k->fd, n_links + 2, 0);
        struct sockaddr_in us;
        socklen_t size = sizeof us;
        getsockname(k->fd, (struct sockaddr *)&us, &size);
        printf("link %d %d\n", n_links++, ntohs(us.sin_port));
        return;
    }
    char *which = strtok(NULL, " \n");
    int l = which ? atoi(which) : -1;
    if (l < 0 || l >= n_links) return;
    struct link *k = &links[l];
    if (!strcmp(word, "stats")) {
        printf("stats %d", l);
        for (int i = 0; i < 2; i++) {
            struct dir *d = &k->dir[i];
            printf(" %llu %llu %llu %llu", (unsigned long long)d->packets, (unsigned long long)d->bytes, (unsigned long long)d->lost, (unsigned long long)d->dropped);
        }
        printf("\n");
        return;
    }
    char *way = strtok(NULL, " \n"), *pair;
    if (!way) return;
    while ((pair = strtok(NULL, " \n"))) {
        char *eq = strchr(pair, '=');
        if (!eq) continue;
        *eq = 0;
        set(&k->dir[!strcmp(way, "down")], pair, atof(eq + 1));
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    ep = epoll_create1(0);
    timer = timerfd_create(CLOCK_MONOTONIC, TFD_NONBLOCK);
    watch(timer, 0, 0);
    fcntl(0, F_SETFL, fcntl(0, F_GETFL) | O_NONBLOCK);
    // A file or a closed pipe cannot be polled, but nobody drives this from one.
    watch(0, 1, 0);
    seed ^= now_ns();
    char text[4096];
    size_t have = 0;
    for (;;) {
        struct epoll_event e[64];
        int n = epoll_wait(ep, e, 64, -1);
        uint64_t now = now_ns();
        for (int i = 0; i < n; i++) {
            uint32_t hi = e[i].data.u64 >> 32, lo = e[i].data.u64;
            if (hi >= 2) {
                read_socket(hi - 2, lo, now);
            } else if (hi == 1) {
                ssize_t got = read(0, text + have, sizeof text - 1 - have);
                if (got == 0 || (got < 0 && errno != EAGAIN)) return 0;
                if (got < 0) continue;
                have += got;
                text[have] = 0;
                char *end;
                while ((end = strchr(text, '\n'))) {
                    char line[sizeof text];
                    memcpy(line, text, end - text);
                    line[end - text] = 0;
                    have -= end + 1 - text;
                    memmove(text, end + 1, have + 1);
                    command(line);
                }
                if (have == sizeof text - 1) have = 0;
            } else {
                uint64_t ticks;
                if (read(timer, &ticks, sizeof ticks) < 0) continue;
            }
        }
        now = now_ns();
        while (n_heap && heap[0]->at <= now) {
            struct packet *p = pop();
            sendto(p->fd, p->data, p->len, 0, (struct sockaddr *)&p->to, sizeof p->to);
            free(p);
        }
        struct itimerspec next = { 0 };
        if (n_heap) {
            next.it_value.tv_sec = heap[0]->at / 1000000000;
            next.it_value.tv_nsec = heap[0]->at % 1000000000;
        }
        timerfd_settime(timer, TFD_TIMER_ABSTIME, &next, NULL);
    }
}
