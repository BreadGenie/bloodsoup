// SRTP load generator and sink. Publishers send VP8-shaped frames, packet by packet over the whole
// frame time as browsers pace them, or each frame at once; subscribers count every packet
// and authenticate one in SAMPLE, checking its contents and timing.
// Usage: load <publishers> <subscribers> [own address] [worker's address]
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <linux/sock_diag.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define SAMPLE 16
#define SINKS_MOST 8
typedef struct { uint8_t k[16], salt[12]; EVP_CIPHER_CTX *ctx; } key;
typedef struct { int fd; struct sockaddr_in to; key k; uint32_t ssrc, ts; uint64_t seq; uint8_t pt; } pub;
typedef struct { uint32_t ssrc; uint64_t top; } track;
typedef struct { int fd; key k; track t[64]; int nt; } sub;

static struct in_addr here, there;
static pub *pubs; static sub *subs; static int npub, nsub, sinks;
static atomic_int stop, measuring;
static atomic_ullong got, bytes, good, bad;
static uint32_t *lat[SINKS_MOST]; static size_t nlat[SINKS_MOST];
#define LAT_MAX (1 << 21)

static uint64_t now_ns(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000000000ull + t.tv_nsec; }

static void derive(const uint8_t *m, int label, uint8_t *out, int n) {
    uint8_t iv[16] = {0}, b[32]; int l;
    memcpy(iv, m + 16, 12); iv[7] ^= label;
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(c, EVP_aes_128_ecb(), NULL, m, NULL);
    EVP_EncryptUpdate(c, b, &l, iv, 16); memcpy(out, b, n); EVP_CIPHER_CTX_free(c);
}
static void set_key(key *k, const char *hex, int enc) {
    uint8_t m[28]; for (int i = 0; i < 28; i++) sscanf(hex + 2 * i, "%2hhx", &m[i]);
    derive(m, 0, k->k, 16); derive(m, 2, k->salt, 12);
    k->ctx = EVP_CIPHER_CTX_new(); EVP_CipherInit_ex(k->ctx, EVP_aes_128_gcm(), NULL, k->k, NULL, enc);
}
static void nonce(const key *k, uint32_t ssrc, uint64_t idx, uint8_t *n) {
    memcpy(n, k->salt, 12);
    for (int i = 0; i < 4; i++) n[2 + i] ^= ssrc >> (24 - 8 * i);
    for (int i = 0; i < 6; i++) n[6 + i] ^= idx >> (40 - 8 * i);
}

// Explains the first few failures, because a count alone cannot say whose bug it is.
static void report(const char *why, sub *s, const uint8_t *b, int n, uint64_t top) {
    static atomic_int shown;
    if (getenv("LOAD_DEBUG") && shown++ < 8)
        fprintf(stderr, "bad %s: sub %d len %d pt %d ssrc %u seq %d top %llu tracks %d\n", why, (int)(s - subs), n, b[1] & 127, ntohl(*(uint32_t *)(b + 8)), b[2] << 8 | b[3], (unsigned long long)top, s->nt);
}

static void check(int id, sub *s, uint8_t *b, int n) {
    if (n < 40) { bad++; report("short", s, b, n, 0); return; }
    int cc = 12 + 4 * (b[0] & 15), h = cc; if (b[0] & 16) h += 4 + 4 * (b[cc + 2] << 8 | b[cc + 3]);
    uint32_t ssrc = ntohl(*(uint32_t *)(b + 8)); uint16_t seq = b[2] << 8 | b[3];
    // mediasoup probes bandwidth with its own padding stream, which carries no test pattern.
    if (ssrc == 1234) return;
    track *t = NULL; for (int i = 0; i < s->nt; i++) if (s->t[i].ssrc == ssrc) t = &s->t[i];
    if (!t) { if (s->nt == 64) { bad++; return; } t = &s->t[s->nt++]; t->ssrc = ssrc; t->top = seq; }
    uint64_t idx = (t->top & ~0xffffull) | seq;
    if (idx + 0x8000 < t->top) idx += 0x10000; else if (idx > t->top + 0x8000 && idx >= 0x10000) idx -= 0x10000;
    if (idx > t->top) t->top = idx;
    uint8_t iv[12], out[2048]; int l; nonce(&s->k, ssrc, idx, iv);
    EVP_DecryptInit_ex(s->k.ctx, NULL, NULL, NULL, iv);
    EVP_DecryptUpdate(s->k.ctx, NULL, &l, b, h); EVP_DecryptUpdate(s->k.ctx, out, &l, b + h, n - h - 16);
    EVP_CIPHER_CTX_ctrl(s->k.ctx, EVP_CTRL_AEAD_SET_TAG, 16, b + n - 16);
    int fin, ok = EVP_DecryptFinal_ex(s->k.ctx, out + l, &fin) > 0;
    int clean = ok;
    for (int i = 24; clean && i < l; i++) clean = out[i] == (uint8_t)(i * 7);
    // bloodsoup probes by repeating packets as RTX, which puts two bytes in front.
    if (ok && !clean) { for (int i = 24; ok && i + 2 < l; i++) ok = out[i + 2] == (uint8_t)(i * 7); if (ok) return; }
    if (!ok) { bad++; report("unauthentic", s, b, n, t->top); return; }
    good++;
    uint64_t at; memcpy(&at, out + 12, 8);
    if (measuring && nlat[id] < LAT_MAX) lat[id][nlat[id]++] = (now_ns() - at) / 1000;
}

static void *sink(void *arg) {
    int id = (int)(intptr_t)arg, ep = epoll_create1(0);
    for (int i = id; i < nsub; i += sinks) { struct epoll_event e = {.events = EPOLLIN, .data.ptr = &subs[i]}; epoll_ctl(ep, EPOLL_CTL_ADD, subs[i].fd, &e); }
    static __thread uint8_t buf[64][2048]; struct mmsghdr m[64]; struct iovec iov[64]; uint64_t n = id;
    for (int i = 0; i < 64; i++) { iov[i] = (struct iovec){buf[i], 2048}; m[i] = (struct mmsghdr){.msg_hdr = {.msg_iov = &iov[i], .msg_iovlen = 1}}; }
    while (!stop) {
        struct epoll_event ev[64]; int k = epoll_wait(ep, ev, 64, 50);
        for (int i = 0; i < k; i++) {
            sub *s = ev[i].data.ptr; int r = recvmmsg(s->fd, m, 64, MSG_DONTWAIT, NULL); uint64_t c = 0, by = 0;
            for (int j = 0; j < r; j++) {
                if (buf[j][1] >= 192 && buf[j][1] <= 223) continue;
                c++; by += m[j].msg_len; if (n++ % SAMPLE == 0) check(id, s, buf[j], m[j].msg_len);
            }
            if (measuring) { got += c; bytes += by; }
        }
    }
    return NULL;
}

static int udp(int *port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0), b = 4 << 20; struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr = here}; socklen_t l = sizeof a;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &b, sizeof b); setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &b, sizeof b);
    if (bind(fd, (void *)&a, l)) { perror("bind"); exit(1); }
    getsockname(fd, (void *)&a, &l); *port = ntohs(a.sin_port); return fd;
}

// Sends packets `from` to `to` of a frame that has `per`.
static int frame(pub *p, int from, int to, int per, int size) {
    static uint8_t b[64][2048]; struct mmsghdr m[64]; struct iovec iov[64];
    for (int i = from; i < to; i++) {
        // Real frames end on a short packet.
        int body = i == per - 1 ? size / 2 : size, l; uint8_t pl[2048], *h = b[i], iv[12];
        for (int j = 0; j < body; j++) pl[j] = j * 7;
        // VP8 payload descriptor, then an intra frame header on the first packet.
        memset(pl, 0, 24); pl[0] = i == 0 ? 0x10 : 0; uint64_t t = now_ns(); memcpy(pl + 12, &t, 8);
        h[0] = 0x80; h[1] = p->pt | (i == per - 1 ? 128 : 0); h[2] = p->seq >> 8; h[3] = p->seq;
        *(uint32_t *)(h + 4) = htonl(p->ts); *(uint32_t *)(h + 8) = htonl(p->ssrc); nonce(&p->k, p->ssrc, p->seq, iv);
        EVP_EncryptInit_ex(p->k.ctx, NULL, NULL, NULL, iv); EVP_EncryptUpdate(p->k.ctx, NULL, &l, h, 12);
        EVP_EncryptUpdate(p->k.ctx, h + 12, &l, pl, body); int f; EVP_EncryptFinal_ex(p->k.ctx, h + 12 + l, &f);
        EVP_CIPHER_CTX_ctrl(p->k.ctx, EVP_CTRL_AEAD_GET_TAG, 16, h + 12 + body); p->seq++;
        iov[i] = (struct iovec){h, 12 + body + 16}; m[i] = (struct mmsghdr){.msg_hdr = {.msg_name = &p->to, .msg_namelen = sizeof p->to, .msg_iov = &iov[i], .msg_iovlen = 1}};
    }
    if (to == per) p->ts += 3000;
    int n = sendmmsg(p->fd, m + from, to - from, 0); return n < 0 ? 0 : n;
}

// What subscribers' sockets lost because this program was too slow. The worker is not to blame for it.
static unsigned long long overrun(void) {
    unsigned long long n = 0;
    for (int i = 0; i < nsub; i++) { uint32_t m[SK_MEMINFO_VARS] = {0}; socklen_t l = sizeof m; if (!getsockopt(subs[i].fd, SOL_SOCKET, SO_MEMINFO, m, &l)) n += m[SK_MEMINFO_DROPS]; }
    return n;
}

static int cmp(const void *a, const void *b) { uint32_t x = *(uint32_t *)a, y = *(uint32_t *)b; return (x > y) - (x < y); }

int main(int argc, char **argv) {
    if (argc < 3 || argc > 5) return 2;
    if (!inet_aton(argc > 3 ? argv[3] : "127.0.0.1", &here) || !inet_aton(argc > 4 ? argv[4] : "127.0.0.1", &there)) return 2;
    npub = atoi(argv[1]); nsub = atoi(argv[2]); pubs = calloc(npub, sizeof *pubs); subs = calloc(nsub, sizeof *subs);
    // Enough threads that the worker is what gives in first.
    sinks = nsub / 32 < 2 ? 2 : nsub / 32 > SINKS_MOST ? SINKS_MOST : nsub / 32;
    setvbuf(stdout, NULL, _IOLBF, 0); int port;
    printf("ports"); for (int i = 0; i < npub; i++) { pubs[i].fd = udp(&port); printf(" %d", port); }
    for (int i = 0; i < nsub; i++) { subs[i].fd = udp(&port); printf(" %d", port); } printf("\n");
    char line[512]; int fps = 0, per = 0, size = 0, secs = 0, burst = 0;
    while (fgets(line, sizeof line, stdin)) {
        int i, pt; char hex[64]; unsigned ssrc;
        if (sscanf(line, "pub %d %d %63s %u %d", &i, &port, hex, &ssrc, &pt) == 5) {
            pubs[i].to = (struct sockaddr_in){.sin_family = AF_INET, .sin_port = htons(port), .sin_addr = there};
            pubs[i].ssrc = ssrc; pubs[i].pt = pt; pubs[i].seq = 1000 + i; set_key(&pubs[i].k, hex, 1);
        } else if (sscanf(line, "sub %d %63s", &i, hex) == 2) set_key(&subs[i].k, hex, 0);
        else if (sscanf(line, "run %d %d %d %d %d", &fps, &per, &size, &secs, &burst) == 5) break;
    }
    pthread_t th[SINKS_MOST];
    for (int i = 0; i < sinks; i++) { lat[i] = malloc(LAT_MAX * 4); pthread_create(&th[i], NULL, sink, (void *)(intptr_t)i); }
    int parts = burst ? 1 : per;
    uint64_t start = now_ns(), step = 1000000000ull / fps / npub / parts, sent = 0, warm = start + 1500000000ull, end = warm + secs * 1000000000ull;
    for (uint64_t i = 0;; i++) {
        uint64_t due = start + i * step, t = now_ns();
        if (due >= end) break;
        if (due >= warm && !measuring) { usleep(200000); start += 200000000; end += 200000000; warm += 200000000; measuring = 1; printf("begin\n"); }
        if (due > t) { struct timespec ts = {0, due - t}; if (due - t < 1000000000) nanosleep(&ts, NULL); }
        int part = i / npub % parts, n = frame(&pubs[i % npub], part, burst ? per : part + 1, per, size); if (measuring) sent += n;
    }
    printf("end\n"); usleep(300000); measuring = 0; stop = 1;
    for (int i = 0; i < sinks; i++) pthread_join(th[i], NULL);
    size_t n = 0; for (int i = 0; i < sinks; i++) n += nlat[i];
    uint32_t *all = malloc(n * 4 + 4), *at = all; for (int i = 0; i < sinks; i++) { memcpy(at, lat[i], nlat[i] * 4); at += nlat[i]; }
    qsort(all, n, 4, cmp);
    printf("{\"sent\":%llu,\"got\":%llu,\"bytes\":%llu,\"good\":%llu,\"bad\":%llu,\"overrun\":%llu,\"p50\":%u,\"p99\":%u}\n", (unsigned long long)sent, (unsigned long long)got,
        (unsigned long long)bytes, (unsigned long long)good, (unsigned long long)bad, overrun(), n ? all[n / 2] : 0, n ? all[n * 99 / 100] : 0);
}
