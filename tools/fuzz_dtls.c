// Abuses native/dtls.c under the sanitizers: two ends shake hands over a bad network while their
// owner calls everything in any order. Run it with tools/sanitize.sh.
#include "../native/dtls.c"

static uint64_t seed;
static uint32_t below(uint32_t n) {
    seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
    return (uint32_t)(seed >> 32) % n;
}
static int chance(uint32_t percent) { return below(100) < percent; }

// Exactly as big as its contents, so that reading one byte too far is seen.
typedef struct { uint8_t *data; size_t len; } packet;
static packet copy_of(const uint8_t *data, size_t len) {
    packet p = {malloc(len ? len : 1), len};
    if (len) memcpy(p.data, data, len);
    return p;
}

#define WAITING 64
typedef struct { soup_dtls *s; packet in[WAITING]; int count; } end;

static void arrive(end *e, packet p) {
    if (e->count == WAITING) { free(p.data); return; }
    e->in[e->count++] = p;
}

static packet damaged(packet p) {
    packet q = copy_of(p.data, p.len);
    for (int n = 1 + (int)below(3); n > 0 && q.len; n--) {
        switch (below(5)) {
        case 0: q.data[below((uint32_t)q.len)] ^= (uint8_t)(1u << below(8)); break;
        case 1: q.data[below((uint32_t)(q.len < 40 ? q.len : 40))] = (uint8_t)below(256); break;
        case 2: { packet cut = copy_of(q.data, below((uint32_t)q.len + 1)); free(q.data); q = cut; break; }
        case 3: q.data[below((uint32_t)q.len)] = 0xff; break;
        default: q.data[below((uint32_t)q.len)] = 0;
        }
    }
    return q;
}

static void carry(end *from, end *to, int bad) {
    for (;;) {
        // Sometimes too small, which drops the datagram.
        size_t cap = chance(3) ? below(300) : 4096;
        uint8_t *room = malloc(cap ? cap : 1);
        int32_t n = soup_dtls_next(from->s, room, cap);
        if (n <= 0) { free(room); return; }
        if (!chance((uint32_t)bad)) arrive(to, copy_of(room, (size_t)n));
        if (chance((uint32_t)bad)) arrive(to, copy_of(room, (size_t)n));
        if (chance((uint32_t)bad)) arrive(to, damaged((packet){room, (size_t)n}));
        free(room);
    }
}

static void deliver(end *e) {
    while (e->count) {
        int i = chance(80) ? 0 : (int)below((uint32_t)e->count);
        packet p = e->in[i];
        memmove(&e->in[i], &e->in[i + 1], sizeof(packet) * (size_t)(e->count - i - 1));
        e->count--;
        soup_dtls_feed(e->s, p.data, p.len);
        free(p.data);
    }
}

static int connected, talked;

// Anything the worker could do to a session, whether or not it makes sense now.
static void meddle(end *e, const soup_dtls_ctx *ctx, uint32_t rough) {
    uint8_t buf[2100];
    for (size_t i = 0; i < sizeof buf; i++) buf[i] = (uint8_t)below(256);
    size_t len = below(chance(50) ? 100 : 2100);
    packet exact = copy_of(buf, len);
    switch (below(12)) {
    case 0: case 1: soup_dtls_write(e->s, exact.data, exact.len); break;
    case 2: case 3: if (soup_dtls_read(e->s, exact.data, exact.len) > 0) talked++; break;
    case 4: soup_dtls_wait(e->s); break;
    case 5: soup_dtls_keys(e->s, exact.data, exact.len); break;
    case 6: soup_dtls_peer_pem(e->s, exact.data, exact.len); break;
    case 7: soup_dtls_why(e->s, exact.data, exact.len); break;
    case 8: if (chance(rough)) soup_dtls_feed(e->s, exact.data, exact.len); break;
    case 9: if (chance(rough)) soup_dtls_expect(e->s, exact.data, below(70) <= exact.len ? (exact.len < 64 ? exact.len : 32) : 0); break;
    case 10: if (chance(rough)) soup_dtls_start(e->s, (int)below(2), below(5000)); break;
    default: if (chance(rough)) soup_dtls_close(e->s); soup_dtls_tick(e->s); soup_dtls_ctx_digest(ctx, exact.data, exact.len < 64 ? exact.len : 64);
    }
    free(exact.data);
}

static void session(const soup_dtls_ctx *a, const soup_dtls_ctx *b) {
    end x = {.s = soup_dtls_new(a)}, y = {.s = soup_dtls_new(b)};
    uint8_t digest[32];
    int bad = chance(40) ? 0 : (int)below(40);
    uint32_t rough = chance(50) ? 0 : 20;
    if (chance(90)) { soup_dtls_ctx_digest(b, digest, 32); if (chance(5)) digest[0] ^= 1; soup_dtls_expect(x.s, digest, 32); }
    if (chance(90)) { soup_dtls_ctx_digest(a, digest, 32); soup_dtls_expect(y.s, digest, 32); }
    soup_dtls_start(y.s, 0, 256 + below(1500));
    soup_dtls_start(x.s, 1, 256 + below(1500));
    for (int turn = 0; turn < 30; turn++) {
        carry(&x, &y, bad);
        deliver(&y);
        carry(&y, &x, bad);
        deliver(&x);
        if (chance(30)) meddle(&x, a, rough);
        if (chance(30)) meddle(&y, b, rough);
    }
    if (soup_dtls_state(x.s) == S_CONNECTED && soup_dtls_state(y.s) == S_CONNECTED) connected++;
    if (chance(50)) soup_dtls_close(x.s);
    carry(&x, &y, 0);
    deliver(&y);
    for (int i = 0; i < x.count; i++) free(x.in[i].data);
    for (int i = 0; i < y.count; i++) free(y.in[i].data);
    soup_dtls_free(x.s);
    soup_dtls_free(y.s);
}

int main(int argc, char **argv) {
    int runs = argc > 1 ? atoi(argv[1]) : 2000;
    uint64_t first = argc > 2 ? strtoull(argv[2], NULL, 10) : 1;
    static const uint16_t all[] = {SRTP_AEAD_AES_128_GCM, SRTP_AEAD_AES_256_GCM, SRTP_AES128_CM_SHA1_80, SRTP_AES128_CM_SHA1_32};
    char why[100];
    // Settings that cannot work, and room for the reason that is always too small.
    for (size_t cap = 0; cap < 40; cap++) {
        char *small = malloc(cap ? cap : 1);
        if (soup_dtls_ctx_new("/nowhere", "/nowhere", all, 4, small, cap) || soup_dtls_ctx_new("x", "", all, 4, small, cap)) return 1;
        free(small);
    }
    uint16_t odd[9] = {1, 2, 3, 4, 5, 6, 7, 8, 9};
    if (soup_dtls_ctx_new("", "", odd, 9, why, sizeof why)) return 1;
    const char *cert = argc > 4 ? argv[3] : "", *key = argc > 4 ? argv[4] : "";
    if (*cert && (soup_dtls_ctx_new(key, key, all, 4, why, sizeof why) || soup_dtls_ctx_new(cert, cert, all, 4, why, sizeof why))) return 1;
    soup_dtls_ctx *a = soup_dtls_ctx_new(cert, key, all, 4, why, sizeof why), *b = soup_dtls_ctx_new("", "", all + 1, 3, why, sizeof why);
    if (!a || !b) return printf("%s\n", why), 1;
    for (int i = 0; i < runs; i++) {
        seed = (first + (uint64_t)i) * 0x9e3779b97f4a7c15u | 1;
        for (int k = 0; k < 8; k++) below(2);
        session(a, b);
    }
    soup_dtls_ctx_free(a);
    soup_dtls_ctx_free(b);
    printf("dtls.c: %d sessions, %d connected, %d records read\n", runs, connected, talked);
    return connected > runs / 5 ? 0 : 1;
}
