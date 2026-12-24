// DTLS 1.2 and its SRTP key export, on OpenSSL. Datagrams go in and out through memory: sockets,
// addresses and policy stay with the caller.
#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/srtp.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#define RECORD_MAX 2048          // Largest application record we send. SCTP packets are smaller.
#define OUT_MAX (64u << 10)      // Undrained output beyond this is dropped, as a full socket would.
#define MTU_MIN 256
#define MTU_MAX 4096             // OpenSSL gathers a flight in a 4 KB buffer and would split a bigger datagram.
#define KEY_MAX 44               // Master key and salt of the largest SRTP profile.

enum { S_NEW, S_CONNECTING, S_CONNECTED, S_FAILED, S_CLOSED };

typedef struct {
    SSL_CTX *ssl;
    X509 *cert;
} soup_dtls_ctx;

typedef struct {
    SSL_CTX *ctx;
    SSL *ssl;             // 50 to 65 KB, so only from the first datagram to the end of the session.
    const char *why;      // Static text: why the session failed.
    const uint8_t *in;    // The datagram being fed, until OpenSSL has read it.
    size_t in_len;
    uint8_t *out;         // Datagrams to send, each after its 16-bit length.
    size_t out_at, out_len, out_cap;
    uint8_t want[EVP_MAX_MD_SIZE];
    uint16_t mtu;
    uint8_t want_len, state, verified, client, writes;
} soup_dtls;

static const struct { uint16_t id; uint8_t key, salt; const char *name; } PROFILES[] = {
    {SRTP_AEAD_AES_128_GCM, 16, 12, "SRTP_AEAD_AES_128_GCM"},
    {SRTP_AEAD_AES_256_GCM, 32, 12, "SRTP_AEAD_AES_256_GCM"},
    {SRTP_AES128_CM_SHA1_80, 16, 14, "SRTP_AES128_CM_SHA1_80"},
    {SRTP_AES128_CM_SHA1_32, 16, 14, "SRTP_AES128_CM_SHA1_32"},
};
#define PROFILE_COUNT (sizeof PROFILES / sizeof *PROFILES)

// A digest's length names its algorithm: every fingerprint hash WebRTC uses has a different one.
static const EVP_MD *digest_of(size_t len) {
    switch (len) {
    case 20: return EVP_sha1();
    case 28: return EVP_sha224();
    case 32: return EVP_sha256();
    case 48: return EVP_sha384();
    case 64: return EVP_sha512();
    default: return NULL;
    }
}

// The BIO keeps datagram boundaries, which OpenSSL's memory BIO does not.
static int bio_write(BIO *b, const char *data, int len) {
    soup_dtls *s = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (len <= 0 || len > UINT16_MAX) return len;
    size_t need = s->out_len + 2 + (size_t)len;
    if (need > OUT_MAX) return len;
    if (need > s->out_cap) {
        size_t cap = need < 1024 ? 1024 : need + need / 2;
        uint8_t *grown = realloc(s->out, cap);
        if (!grown) return len;
        s->out = grown;
        s->out_cap = cap;
    }
    s->out[s->out_len] = (uint8_t)(len >> 8);
    s->out[s->out_len + 1] = (uint8_t)len;
    memcpy(s->out + s->out_len + 2, data, (size_t)len);
    s->out_len = need;
    return len;
}

static int bio_read(BIO *b, char *data, int cap) {
    soup_dtls *s = BIO_get_data(b);
    BIO_clear_retry_flags(b);
    if (!s->in) {
        BIO_set_retry_read(b);
        return -1;
    }
    size_t n = cap < 0 ? 0 : (size_t)cap < s->in_len ? (size_t)cap : s->in_len;
    memcpy(data, s->in, n);
    s->in = NULL;
    return (int)n;
}

static long bio_ctrl(BIO *b, int cmd, long num, void *ptr) {
    (void)b, (void)num, (void)ptr;
    return cmd == BIO_CTRL_FLUSH;
}

static CRYPTO_ONCE once = CRYPTO_ONCE_STATIC_INIT;
static BIO_METHOD *bio_method;

static void init_once(void) {
    // The machine's openssl.cnf is written for servers and could rule out what browsers offer.
    if (!OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) return;
    BIO_METHOD *m = BIO_meth_new(BIO_get_new_index() | BIO_TYPE_SOURCE_SINK, "datagram");
    if (!m) return;
    BIO_meth_set_write(m, bio_write);
    BIO_meth_set_read(m, bio_read);
    BIO_meth_set_ctrl(m, bio_ctrl);
    bio_method = m;
}

static int digest_matches(const soup_dtls *s, const X509 *cert) {
    uint8_t got[EVP_MAX_MD_SIZE];
    unsigned n = 0;
    return cert && s->want_len && X509_digest(cert, digest_of(s->want_len), got, &n) && n == s->want_len && !memcmp(got, s->want, n);
}

// WebRTC certificates are self-signed and vouched for by the fingerprint in signalling, so there
// is no chain to check. Refusing here, when we can, tells the peer with an alert.
static int verify_peer(X509_STORE_CTX *store, void *arg) {
    (void)arg;
    SSL *ssl = X509_STORE_CTX_get_ex_data(store, SSL_get_ex_data_X509_STORE_CTX_idx());
    soup_dtls *s = ssl ? SSL_get_app_data(ssl) : NULL;
    if (s && (!s->want_len || digest_matches(s, X509_STORE_CTX_get0_cert(store)))) return 1;
    if (s) s->why = "fingerprint mismatch";
    X509_STORE_CTX_set_error(store, X509_V_ERR_CERT_REJECTED);
    return 0;
}

// Refuses to ask for a passphrase: OpenSSL's default would block on the terminal.
static int no_passphrase(char *buf, int size, int rw, void *arg) {
    (void)buf, (void)size, (void)rw, (void)arg;
    return -1;
}

static int make_certificate(EVP_PKEY **key, X509 **cert) {
    uint64_t serial = 0;
    X509 *x = X509_new();
    EVP_PKEY *k = EVP_EC_gen("P-256");
    X509_NAME *name = X509_NAME_new();
    int ok = x && k && name && RAND_bytes((uint8_t *)&serial, sizeof serial) == 1
        && X509_set_version(x, X509_VERSION_3)
        && ASN1_INTEGER_set_uint64(X509_get_serialNumber(x), serial >> 1 | 1)
        && X509_gmtime_adj(X509_getm_notBefore(x), -86400L)
        && X509_gmtime_adj(X509_getm_notAfter(x), 86400L * 3650)
        && X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const uint8_t *)"WebRTC", -1, -1, 0)
        && X509_set_subject_name(x, name)
        && X509_set_issuer_name(x, name)
        && X509_set_pubkey(x, k)
        && X509_sign(x, k, EVP_sha256()) > 0;
    X509_NAME_free(name);
    if (!ok) {
        X509_free(x);
        EVP_PKEY_free(k);
        return 0;
    }
    *key = k;
    *cert = x;
    return 1;
}

static int say(char *why, size_t cap, const char *what, const char *detail) {
    unsigned long e = ERR_peek_last_error();
    if (!detail && e) detail = ERR_reason_error_string(e);
    if (cap) snprintf(why, cap, "%s%s%s", what, detail ? ": " : "", detail ? detail : "");
    ERR_clear_error();
    return 0;
}

static BIO *open_file(const char *path, char *why, size_t cap) {
    errno = 0;
    BIO *b = BIO_new_file(path, "r");
    if (!b) say(why, cap, path, errno ? strerror(errno) : NULL);
    return b;
}

static int load_certificate(const char *cert_file, const char *key_file, EVP_PKEY **key, X509 **cert, char *why, size_t cap) {
    BIO *c = open_file(cert_file, why, cap);
    if (!c) return 0;
    *cert = PEM_read_bio_X509(c, NULL, no_passphrase, NULL);
    BIO_free(c);
    if (!*cert) return say(why, cap, cert_file, NULL);
    BIO *k = open_file(key_file, why, cap);
    if (!k) return 0;
    *key = PEM_read_bio_PrivateKey(k, NULL, no_passphrase, NULL);
    BIO_free(k);
    if (!*key) return say(why, cap, key_file, NULL);
    if (!X509_check_private_key(*cert, *key)) return say(why, cap, key_file, "does not match the certificate");
    if (!EVP_PKEY_is_a(*key, "RSA") && !EVP_PKEY_is_a(*key, "EC")) return say(why, cap, key_file, "browsers accept only RSA and ECDSA keys");
    return 1;
}

void soup_dtls_ctx_free(soup_dtls_ctx *c) {
    if (!c) return;
    SSL_CTX_free(c->ssl);
    X509_free(c->cert);
    free(c);
}

static int configure(soup_dtls_ctx *c, EVP_PKEY *key, const uint16_t *profiles, size_t count) {
    char list[128] = "";
    size_t at = 0;
    for (size_t i = 0; i < count; i++) {
        size_t p = 0;
        while (p < PROFILE_COUNT && PROFILES[p].id != profiles[i]) p++;
        if (p == PROFILE_COUNT || at + strlen(PROFILES[p].name) + 2 > sizeof list) return 0;
        at += (size_t)sprintf(list + at, "%s%s", at ? ":" : "", PROFILES[p].name);
    }
    SSL_CTX *x = c->ssl;
    // The lists below are the policy. Level 1 only keeps an operator's older RSA key loadable.
    SSL_CTX_set_security_level(x, 1);
    SSL_CTX_set_options(x, SSL_OP_NO_QUERY_MTU | SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION | SSL_OP_NO_COMPRESSION | SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_set_mode(x, SSL_MODE_RELEASE_BUFFERS);
    SSL_CTX_set_session_cache_mode(x, SSL_SESS_CACHE_OFF);
    SSL_CTX_set_max_cert_list(x, 16 << 10);
    SSL_CTX_set_verify(x, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_cert_verify_callback(x, verify_peer, NULL);
    return SSL_CTX_set_min_proto_version(x, DTLS1_2_VERSION) && SSL_CTX_set_max_proto_version(x, DTLS1_2_VERSION)
        && SSL_CTX_set_max_send_fragment(x, RECORD_MAX)
        && SSL_CTX_set_cipher_list(x, "ECDHE+AESGCM+AES128:ECDHE+CHACHA20:ECDHE+AESGCM")
        && SSL_CTX_set1_groups_list(x, "X25519:P-256:P-384")
        && SSL_CTX_set1_sigalgs_list(x, "ECDSA+SHA256:RSA-PSS+SHA256:RSA+SHA256:ECDSA+SHA384:RSA-PSS+SHA384:RSA+SHA384:RSA-PSS+SHA512:RSA+SHA512")
        && !SSL_CTX_set_tlsext_use_srtp(x, list)
        && SSL_CTX_use_certificate(x, c->cert) && SSL_CTX_use_PrivateKey(x, key);
}

// Without file names it makes a new ECDSA P-256 certificate. On failure it returns NULL and
// leaves a zero-terminated reason in `why`.
soup_dtls_ctx *soup_dtls_ctx_new(const char *cert_file, const char *key_file, const uint16_t *profiles, size_t count, char *why, size_t cap) {
    if (cap) *why = 0;
    ERR_clear_error();
    if (!CRYPTO_THREAD_run_once(&once, init_once) || !bio_method) return say(why, cap, "OpenSSL did not start", NULL), NULL;
    soup_dtls_ctx *c = calloc(1, sizeof *c);
    EVP_PKEY *key = NULL;
    if (!c) return NULL;
    int files = *cert_file || *key_file, ok = 0;
    if (files && !(*cert_file && *key_file)) say(why, cap, "DTLS files", "give both a certificate and a private key");
    else if (files ? load_certificate(cert_file, key_file, &key, &c->cert, why, cap) : make_certificate(&key, &c->cert)) {
        c->ssl = SSL_CTX_new(DTLS_method());
        ok = c->ssl && configure(c, key, profiles, count);
    }
    EVP_PKEY_free(key);
    if (!ok) {
        if (cap && !*why) say(why, cap, "cannot set up DTLS", NULL);
        soup_dtls_ctx_free(c);
        c = NULL;
    }
    ERR_clear_error();
    return c;
}

// The local certificate's digest; `cap` picks the hash.
int32_t soup_dtls_ctx_digest(const soup_dtls_ctx *c, uint8_t *out, size_t cap) {
    unsigned n = 0;
    const EVP_MD *md = digest_of(cap);
    int ok = c && md && X509_digest(c->cert, md, out, &n);
    ERR_clear_error();
    return ok ? (int32_t)n : -1;
}

// The first retransmission waits 200 ms, above most round trips, and the wait stops growing at
// 3 s. OpenSSL gives up when the thirteenth wait ends, 30 s after the peer was last heard.
static unsigned next_wait(SSL *ssl, unsigned us) {
    (void)ssl;
    return us == 0 ? 200000 : us >= 1500000 ? 3000000 : us * 2;
}

// Ends the session and returns OpenSSL's memory now, not when the caller lets go of the handle.
static void finish(soup_dtls *s, int state, const char *why) {
    if (!s->why && state == S_FAILED) {
        unsigned long e = ERR_peek_error();
        s->why = why ? why : e ? ERR_reason_error_string(e) : NULL;
        if (!s->why) s->why = "unknown error";
    }
    s->state = (uint8_t)state;
    s->verified = 0;
    SSL_free(s->ssl);
    s->ssl = NULL;
    ERR_clear_error();
}

// Says goodbye if there are keys to say it with.
static void bid_farewell(soup_dtls *s) {
    if (s->ssl && SSL_is_init_finished(s->ssl)) SSL_shutdown(s->ssl);
}

// Decides what a call that returned `r` means. OpenSSL drops bad records without a word, and most
// bad handshake fragments too: those return an error but leave the queue empty and the session fine.
static void judge(soup_dtls *s, int r) {
    if (r > 0) return;
    if (ERR_peek_error()) {
        finish(s, S_FAILED, NULL);
    } else if (SSL_get_shutdown(s->ssl) & SSL_RECEIVED_SHUTDOWN) {
        bid_farewell(s);
        finish(s, S_CLOSED, NULL);
    }
}

static void check_peer(soup_dtls *s) {
    if (!s->ssl || !s->want_len || !SSL_is_init_finished(s->ssl)) return;
    if (digest_matches(s, SSL_get0_peer_certificate(s->ssl))) {
        s->verified = 1;
        s->state = S_CONNECTED;
    } else {
        bid_farewell(s);
        finish(s, S_FAILED, "fingerprint mismatch");
    }
}

static void shake(soup_dtls *s) {
    int r = SSL_do_handshake(s->ssl);
    if (r == 1) check_peer(s);
    else judge(s, r);
}

// Every function below takes a NULL session for one that has been freed.
soup_dtls *soup_dtls_new(const soup_dtls_ctx *c) {
    soup_dtls *s = c ? calloc(1, sizeof *s) : NULL;
    if (!s) return NULL;
    SSL_CTX_up_ref(c->ssl);
    s->ctx = c->ssl;
    return s;
}

void soup_dtls_free(soup_dtls *s) {
    if (!s) return;
    SSL_free(s->ssl);
    SSL_CTX_free(s->ctx);
    free(s->out);
    free(s);
    ERR_clear_error();
}

int32_t soup_dtls_state(const soup_dtls *s) { return s ? s->state : S_CLOSED; }

static void begin(soup_dtls *s) {
    BIO *b = BIO_new(bio_method);
    s->ssl = b ? SSL_new(s->ctx) : NULL;
    if (!s->ssl) {
        BIO_free(b);
        finish(s, S_FAILED, NULL);
        return;
    }
    BIO_set_data(b, s);
    SSL_set_bio(s->ssl, b, b);
    SSL_set_app_data(s->ssl, s);
    SSL_set_mtu(s->ssl, s->mtu);
    DTLS_set_timer_cb(s->ssl, next_wait);
    if (s->client) SSL_set_connect_state(s->ssl);
    else SSL_set_accept_state(s->ssl);
}

int32_t soup_dtls_start(soup_dtls *s, int32_t client, uint32_t mtu) {
    if (!s || s->state != S_NEW || mtu < MTU_MIN || mtu > MTU_MAX) return -1;
    s->state = S_CONNECTING;
    s->client = client != 0;
    s->mtu = (uint16_t)mtu;
    if (!client) return 0;
    ERR_clear_error();
    begin(s);
    if (s->ssl) shake(s);
    ERR_clear_error();
    return 0;
}

// Sets the only certificate digest we accept. It may come after the handshake has finished.
int32_t soup_dtls_expect(soup_dtls *s, const uint8_t *digest, size_t len) {
    if (!s || !digest_of(len)) return -1;
    ERR_clear_error();
    memcpy(s->want, digest, len);
    s->want_len = (uint8_t)len;
    check_peer(s);
    ERR_clear_error();
    return 0;
}

int32_t soup_dtls_feed(soup_dtls *s, const uint8_t *data, size_t len) {
    if (!s || !len || (s->state != S_CONNECTING && s->state != S_CONNECTED)) return soup_dtls_state(s);
    ERR_clear_error();
    if (!s->ssl) begin(s);
    if (!s->ssl) return s->state;
    s->in = data;
    s->in_len = len;
    if (!SSL_is_init_finished(s->ssl)) shake(s);
    // Peeking makes OpenSSL work through the datagram but leaves application data for `read`,
    // unless it is left over from an earlier datagram or from a peer we cannot trust yet.
    uint8_t scrap[SSL3_RT_MAX_PLAIN_LENGTH];
    int unread = 0;
    while (s->ssl && SSL_is_init_finished(s->ssl)) {
        int r = SSL_peek(s->ssl, scrap, 1);
        if (r <= 0) {
            judge(s, r);
            break;
        }
        if (s->verified && !s->in) {
            unread = 1;
            break;
        }
        SSL_read(s->ssl, scrap, sizeof scrap);
    }
    s->in = NULL;
    // `read` does this once it has everything. Until OpenSSL 3.0.14 and 3.3.1 doing it with a record
    // unread left a dangling pointer (CVE-2024-4741).
    if (!unread && s->ssl && SSL_is_init_finished(s->ssl)) SSL_free_buffers(s->ssl);
    ERR_clear_error();
    return s->state;
}

// Takes one application record, or returns 0. A record longer than `cap` is dropped.
int32_t soup_dtls_read(soup_dtls *s, uint8_t *out, size_t cap) {
    uint8_t record[SSL3_RT_MAX_PLAIN_LENGTH];
    int32_t got = 0;
    ERR_clear_error();
    while (s && s->ssl && s->verified && !got) {
        int r = SSL_read(s->ssl, record, sizeof record);
        if (r <= 0) {
            judge(s, r);
            if (s->ssl) SSL_free_buffers(s->ssl);
            break;
        }
        if ((size_t)r > cap) continue;
        memcpy(out, record, (size_t)r);
        got = r;
    }
    ERR_clear_error();
    return got;
}

int32_t soup_dtls_write(soup_dtls *s, const uint8_t *data, size_t len) {
    if (!s || !s->ssl || !s->verified || !len || len > RECORD_MAX) return -1;
    ERR_clear_error();
    s->writes = 1;
    int r = SSL_write(s->ssl, data, (int)len);
    if (r <= 0) judge(s, r);
    ERR_clear_error();
    return r > 0 ? 0 : -1;
}

// Takes one outgoing datagram, or returns 0. A datagram longer than `cap` is dropped.
int32_t soup_dtls_next(soup_dtls *s, uint8_t *out, size_t cap) {
    if (!s) return 0;
    while (s->out_at < s->out_len) {
        size_t n = (size_t)s->out[s->out_at] << 8 | s->out[s->out_at + 1];
        const uint8_t *data = s->out + s->out_at + 2;
        s->out_at += 2 + n;
        if (n > cap) continue;
        memcpy(out, data, n);
        return (int32_t)n;
    }
    s->out_at = s->out_len = 0;
    // Only sessions that carry data keep the buffer: the others are done sending.
    if (!s->writes || !s->ssl) {
        free(s->out);
        s->out = NULL;
        s->out_cap = 0;
    }
    return 0;
}

// Microseconds until `soup_dtls_tick` has something to do, or -1.
int64_t soup_dtls_wait(const soup_dtls *s) {
    struct timeval t;
    if (!s || !s->ssl || !DTLSv1_get_timeout(s->ssl, &t)) return -1;
    return (int64_t)t.tv_sec * 1000000 + t.tv_usec;
}

int32_t soup_dtls_tick(soup_dtls *s) {
    if (!s || !s->ssl) return soup_dtls_state(s);
    ERR_clear_error();
    if (DTLSv1_handle_timeout(s->ssl) < 0) finish(s, S_FAILED, NULL);
    ERR_clear_error();
    return s->state;
}

// Writes our master key and salt at 0 and the peer's at 44. Returns the SRTP profile, or 0 when
// there are no keys to give: the peer is not verified, or did not negotiate SRTP.
int32_t soup_dtls_keys(soup_dtls *s, uint8_t *out, size_t cap) {
    if (!s || !s->ssl || !s->verified || cap < 2 * KEY_MAX) return 0;
    const SRTP_PROTECTION_PROFILE *chosen = SSL_get_selected_srtp_profile(s->ssl);
    size_t p = 0;
    while (chosen && p < PROFILE_COUNT && PROFILES[p].id != chosen->id) p++;
    if (!chosen || p == PROFILE_COUNT) return 0;
    size_t key = PROFILES[p].key, salt = PROFILES[p].salt;
    uint8_t raw[2 * KEY_MAX];  // client key, server key, client salt, server salt (RFC 5764, 4.2)
    static const char label[] = "EXTRACTOR-dtls_srtp";
    ERR_clear_error();
    int ok = SSL_export_keying_material(s->ssl, raw, 2 * (key + salt), label, sizeof label - 1, NULL, 0, 0) == 1;
    for (size_t side = 0; ok && side < 2; side++) {
        uint8_t *to = out + (side == (size_t)!s->client ? 0 : KEY_MAX);
        memcpy(to, raw + side * key, key);
        memcpy(to + key, raw + 2 * key + side * salt, salt);
    }
    OPENSSL_cleanse(raw, sizeof raw);
    ERR_clear_error();
    return ok ? PROFILES[p].id : 0;
}

// The peer's certificate as PEM. Returns its length, and writes it only if it fits.
int32_t soup_dtls_peer_pem(soup_dtls *s, uint8_t *out, size_t cap) {
    X509 *cert = s && s->ssl && s->verified ? SSL_get0_peer_certificate(s->ssl) : NULL;
    BIO *b = cert ? BIO_new(BIO_s_mem()) : NULL;
    char *text = NULL;
    long n = b && PEM_write_bio_X509(b, cert) ? BIO_get_mem_data(b, &text) : 0;
    if (n > 0 && (size_t)n <= cap) memcpy(out, text, (size_t)n);
    BIO_free(b);
    ERR_clear_error();
    return (int32_t)n;
}

int32_t soup_dtls_why(const soup_dtls *s, uint8_t *out, size_t cap) {
    size_t n = s && s->why ? strlen(s->why) : 0;
    if (n > cap) n = cap;
    if (n) memcpy(out, s->why, n);
    return (int32_t)n;
}

// Ends the session. The close_notify, if there is one, is left for `soup_dtls_next`.
void soup_dtls_close(soup_dtls *s) {
    if (!s || s->state == S_FAILED || s->state == S_CLOSED) return;
    ERR_clear_error();
    bid_farewell(s);
    finish(s, S_CLOSED, NULL);
}
