// Abuses native/io.c under the sanitizers: addresses that are none, sends and receives of every size,
// peers that stall or vanish, and no descriptors left. Run it with tools/sanitize.sh.
#include "../native/io.c"
#include <assert.h>
#include <stdio.h>

static uint64_t seed;
static uint32_t below(uint32_t n) {
    seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
    return (uint32_t)(seed >> 32) % n;
}

static soup_addr parsed(const char *text, uint32_t port) {
    soup_addr a;
    assert(soup_addr_parse((const uint8_t *)text, strlen(text), port, &a) == 0);
    return a;
}

static void addresses(void) {
    static const char letters[] = "0123456789abcdef.:%/ x";
    for (int i = 0; i < 20000; i++) {
        size_t len = below(80);
        uint8_t *text = malloc(len ? len : 1);
        for (size_t k = 0; k < len; k++) text[k] = (uint8_t)letters[below(sizeof letters)];
        soup_addr a;
        if (soup_addr_parse(text, len, below(70000), &a) == 0) {
            size_t cap = below(64);
            uint8_t *out = malloc(cap ? cap : 1);
            soup_addr_text(&a, out, cap);
            free(out);
        }
        free(text);
    }
}

static int got_packets;

static soup_tally tally;

static void traffic(const char *ip) {
    soup_addr here = parsed(ip, 0), there = here;
    int from = soup_udp_open(&here, below(4), 0, 0), to = soup_udp_open(&there, 0, 0, 0);
    if (from < 0 || to < 0) return;
    enum { BIG = 1 << 18 };
    uint8_t *out = calloc(1, BIG);
    for (int turn = 0; turn < 200; turn++) {
        uint32_t count = 1 + below(200), at = 0;
        soup_run *runs = malloc(count * sizeof *runs);
        for (uint32_t i = 0; i < count; i++) {
            uint32_t seg = 1 + below(below(4) ? 1400 : 60000), len = seg * (1 + below(8));
            if (below(2) && len > seg) len -= below(seg);
            if (len > 65000) len = seg;
            // More pieces than the kernel cuts for us.
            if (below(50) == 0) seg = 1, len = 300;
            if (at + len > BIG) at = 0;
            soup_addr dest = below(10) ? there : parsed(below(2) ? "0.0.0.0" : "::1", below(65536));
            runs[i] = (soup_run){.fd = below(20) ? from : below(2) ? -1 : to, .off = at, .len = len, .seg = seg, .to = dest};
            at += len;
        }
        uint64_t want = 0, was = tally.sent + tally.full + tally.refused;
        for (uint32_t i = 0; i < count; i++) want += datagrams(&runs[i]);
        soup_udp_send(out, runs, count, &tally);
        assert(tally.sent + tally.full + tally.refused == was + want);
        free(runs);
        uint32_t stride = 1 + below(1600);
        uint8_t *in = malloc((size_t)stride * BATCH);
        uint32_t *lens = malloc(BATCH * sizeof *lens);
        soup_addr *who = malloc(BATCH * sizeof *who);
        uint64_t *when = malloc(BATCH * sizeof *when);
        for (int n; (n = soup_udp_recv(to, in, stride, lens, who, when)) > 0;) {
            for (int i = 0; i < n; i++) { assert(lens[i] <= stride && who[i].set == 1 && when[i] <= soup_now_us()); got_packets++; }
            if (n < BATCH) break;
        }
        free(in), free(lens), free(who), free(when);
    }
    free(out);
    soup_close(from), soup_close(to);
}

static int connect_to(const soup_addr *a) {
    struct sockaddr_storage ss;
    socklen_t sl = to_sockaddr(a, &ss);
    int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd >= 0 && connect(fd, (void *)&ss, sl) < 0) { close(fd); return -1; }
    return fd;
}

static void connections(void) {
    soup_addr here = parsed("127.0.0.1", 0), near, far;
    int l = soup_tcp_listen(&here, 0, 0, 0), ep = soup_epoll_open();
    assert(l >= 0 && ep >= 0 && soup_epoll_add(ep, l, 7) == 0);
    assert(soup_tcp_accept(l, &near, &far) < 0);
    int peer = connect_to(&here), ours = soup_tcp_accept(l, &near, &far);
    assert(peer >= 0 && ours >= 0 && near.port == here.port && far.port != 0);
    // A peer that does not read fills up without blocking us, and one that is gone reads as gone.
    static uint8_t much[1 << 20];
    int sent = 1;
    for (int i = 0; i < 100 && sent > 0; i++) sent = soup_tcp_send(ours, much, sizeof much);
    assert(sent == 0 && soup_epoll_add(ep, ours, 8) == 0 && soup_epoll_mod(ep, ours, 8, 1) == 0);
    close(peer);
    uint32_t tokens[BATCH];
    assert(soup_epoll_wait(ep, tokens, 1000) >= 1 && tokens[0] == 8);
    assert(soup_read(ours, much, sizeof much) == -1);
    soup_close(ours);

    // Without descriptors a caller is turned away, and the listener is quiet again.
    int waiting[8], filler[1024], n = 0;
    for (int i = 0; i < 8; i++) waiting[i] = connect_to(&here);
    struct rlimit old, low;
    getrlimit(RLIMIT_NOFILE, &old);
    low = (struct rlimit){.rlim_cur = 64, .rlim_max = old.rlim_max};
    setrlimit(RLIMIT_NOFILE, &low);
    while (n < 1024 && (filler[n] = dup(ep)) >= 0) n++;
    assert(soup_tcp_accept(l, &near, &far) < 0);
    assert(soup_epoll_wait(ep, tokens, 0) == 0);
    while (n > 0) close(filler[--n]);
    setrlimit(RLIMIT_NOFILE, &old);
    for (int i = 0; i < 8; i++) close(waiting[i]);
    peer = connect_to(&here);
    ours = soup_tcp_accept(l, &near, &far);
    assert(ours >= 0);
    close(peer), soup_close(ours), soup_close(l), soup_close(ep);
}

static void channel(int rfd, int wfd, int reader, int ep) {
    static uint8_t much[1 << 20], some[1 << 16];
    int n = 1;
    while (n > 0) n = soup_write(wfd, much, sizeof much);
    assert(n == 0 && soup_read(rfd, some, sizeof some) == 0);
    uint32_t tokens[BATCH];
    assert(soup_epoll_room(ep, wfd, 9, 1) == 0 && soup_epoll_wait(ep, tokens, 0) == 0);
    while (recv(reader, some, sizeof some, MSG_DONTWAIT) > 0) {}
    assert(soup_epoll_wait(ep, tokens, 1000) == 1 && tokens[0] == 9 && soup_epoll_room(ep, wfd, 9, 0) == 0);
    assert(soup_epoll_wait(-1, tokens, 0) < 0);
    close(reader);
    assert(soup_write(wfd, much, 10) == -1);
}

int main(int argc, char **argv) {
    uint64_t first = argc > 1 ? strtoull(argv[1], NULL, 10) : 1;
    int in[2], out[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, in) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, out) == 0);
    assert(soup_setup(in[0], out[0]) == 0);
    for (int i = 0; i < 4; i++) {
        seed = (first + (uint64_t)i) * 0x9e3779b97f4a7c15u | 1;
        addresses();
        traffic("127.0.0.1");
        traffic("::1");
        use_gso = i % 2;
    }
    connections();
    int ep = soup_epoll_open();
    channel(in[0], out[0], out[1], ep);
    uint64_t usage[16];
    uint8_t noise[100];
    soup_rusage(usage);
    assert(soup_random(noise, sizeof noise) == 0 && soup_now_us() > 0 && soup_wall_us() > 0 && soup_pid() > 0);
    printf("io.c: %d datagrams received\n", got_packets);
    return got_packets > 1000 ? 0 : 1;
}
