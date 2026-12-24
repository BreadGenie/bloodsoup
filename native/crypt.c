// The ciphers SRTP needs, on OpenSSL. Keys come derived and nonces come made: which packet gets which
// is the caller's to know.
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define GCM_TAG 16
#define SHA1_LEN 20

// One key for one direction. The contexts keep the expanded key, so that a packet costs no set-up.
typedef struct {
    EVP_CIPHER_CTX *cipher;
    EVP_MAC_CTX *mac;     // Only beside AES-CTR.
} soup_key;

// Looked up once: the search takes longer than a packet does.
static EVP_CIPHER *gcm128, *gcm256, *ctr128;
static EVP_MAC *hmac;

static int ready(void) {
    if (hmac) return 1;
    if (!gcm128) gcm128 = EVP_CIPHER_fetch(NULL, "AES-128-GCM", NULL);
    if (!gcm256) gcm256 = EVP_CIPHER_fetch(NULL, "AES-256-GCM", NULL);
    if (!ctr128) ctr128 = EVP_CIPHER_fetch(NULL, "AES-128-CTR", NULL);
    if (gcm128 && gcm256 && ctr128) hmac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    return hmac != NULL;
}

void soup_key_free(soup_key *k) {
    if (!k) return;
    EVP_CIPHER_CTX_free(k->cipher);
    EVP_MAC_CTX_free(k->mac);
    free(k);
}

// Without a `mac` key it is one for AES-GCM, `opens` telling which way. With one it is for AES-CTR and
// HMAC-SHA1, both ways. NULL if a length is wrong or memory is short.
soup_key *soup_key_new(const uint8_t *key, size_t key_len, const uint8_t *mac, size_t mac_len, int32_t opens) {
    if ((key_len != 16 && key_len != 32) || (mac_len && key_len != 16) || !ready()) return NULL;
    soup_key *k = calloc(1, sizeof *k);
    if (!k) return NULL;
    k->cipher = EVP_CIPHER_CTX_new();
    const EVP_CIPHER *kind = mac_len ? ctr128 : key_len == 16 ? gcm128 : gcm256;
    int ok = k->cipher && EVP_CipherInit_ex2(k->cipher, kind, key, NULL, mac_len ? 1 : !opens, NULL) == 1;
    if (ok && mac_len) {
        char sha1[] = "SHA1";
        OSSL_PARAM how[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, sha1, 0), OSSL_PARAM_construct_end()};
        k->mac = EVP_MAC_CTX_new(hmac);
        ok = k->mac && EVP_MAC_init(k->mac, mac, mac_len, how) == 1;
    }
    if (ok) return k;
    soup_key_free(k);
    return NULL;
}

// Writes `len` encrypted bytes and the tag to `out`. Returns 0, or -1 having written nothing of use.
int32_t soup_key_seal(soup_key *k, const uint8_t *nonce, const uint8_t *head, size_t head_len, const uint8_t *in, size_t len, uint8_t *out, size_t out_len) {
    int n, rest;
    if (!k || k->mac || len > INT32_MAX || head_len > INT32_MAX || out_len < len || out_len - len != GCM_TAG) return -1;
    EVP_CIPHER_CTX *c = k->cipher;
    if (EVP_EncryptInit_ex2(c, NULL, NULL, nonce, NULL) != 1) return -1;
    if (head_len && EVP_EncryptUpdate(c, NULL, &n, head, (int)head_len) != 1) return -1;
    if (len && EVP_EncryptUpdate(c, out, &n, in, (int)len) != 1) return -1;
    if (EVP_EncryptFinal_ex(c, out + len, &rest) != 1) return -1;
    return EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, GCM_TAG, out + len) == 1 ? 0 : -1;
}

// Opens `in`, which ends on its tag. What is in `out` counts only if this returns 0.
int32_t soup_key_open(soup_key *k, const uint8_t *nonce, const uint8_t *head, size_t head_len, const uint8_t *in, size_t len, uint8_t *out, size_t out_len) {
    int n, rest;
    uint8_t tag[GCM_TAG], none[GCM_TAG];
    if (!k || k->mac || len > INT32_MAX || head_len > INT32_MAX || len < GCM_TAG || out_len != len - GCM_TAG) return -1;
    EVP_CIPHER_CTX *c = k->cipher;
    memcpy(tag, in + out_len, GCM_TAG);
    if (EVP_DecryptInit_ex2(c, NULL, NULL, nonce, NULL) != 1) return -1;
    if (head_len && EVP_DecryptUpdate(c, NULL, &n, head, (int)head_len) != 1) return -1;
    if (out_len && EVP_DecryptUpdate(c, out, &n, in, (int)out_len) != 1) return -1;
    if (EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, GCM_TAG, tag) != 1) return -1;
    return EVP_DecryptFinal_ex(c, none, &rest) == 1 ? 0 : -1;
}

// XORs `in` with the keystream that starts at counter block `iv`.
int32_t soup_key_xor(soup_key *k, const uint8_t *iv, const uint8_t *in, size_t len, uint8_t *out, size_t out_len) {
    int n;
    if (!k || !k->mac || len > INT32_MAX || out_len != len) return -1;
    if (EVP_EncryptInit_ex2(k->cipher, NULL, NULL, iv, NULL) != 1) return -1;
    return !len || EVP_EncryptUpdate(k->cipher, out, &n, in, (int)len) == 1 ? 0 : -1;
}

// HMAC-SHA1 of `a`, `b` and `c` in a row.
int32_t soup_key_sign(soup_key *k, const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len, const uint8_t *c, size_t c_len, uint8_t *out) {
    size_t n;
    if (!k || !k->mac || EVP_MAC_init(k->mac, NULL, 0, NULL) != 1) return -1;
    if (EVP_MAC_update(k->mac, a, a_len) != 1 || EVP_MAC_update(k->mac, b, b_len) != 1 || EVP_MAC_update(k->mac, c, c_len) != 1) return -1;
    return EVP_MAC_final(k->mac, out, &n, SHA1_LEN) == 1 && n == SHA1_LEN ? 0 : -1;
}

// Encrypts `len` bytes of counter blocks from `iv` on, which is how SRTP derives its keys.
int32_t soup_keystream(const uint8_t *key, size_t key_len, const uint8_t *iv, uint8_t *out, size_t len) {
    int n, ok = 0;
    if ((key_len != 16 && key_len != 32) || len > 4096) return -1;
    memset(out, 0, len);
    EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
    if (c) ok = EVP_EncryptInit_ex2(c, key_len == 16 ? EVP_aes_128_ctr() : EVP_aes_256_ctr(), key, iv, NULL) == 1 && EVP_EncryptUpdate(c, out, &n, out, (int)len) == 1;
    EVP_CIPHER_CTX_free(c);
    return ok ? 0 : -1;
}
