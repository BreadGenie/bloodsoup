// Abuses native/crypt.c under the sanitizers: keys and packets of every length, wrong tags, and keys
// that are none. Run it with tools/sanitize.sh.
#include "../native/crypt.c"
#include <assert.h>
#include <stdio.h>

static uint64_t seed = 88172645463325252u;
static uint32_t below(uint32_t n) {
    seed ^= seed << 13, seed ^= seed >> 7, seed ^= seed << 17;
    return (uint32_t)(seed >> 32) % n;
}

// In memory of just that size, so that a byte too far is noticed.
static uint8_t *noise(size_t len) {
    uint8_t *b = malloc(len ? len : 1);
    for (size_t i = 0; i < len; i++) b[i] = (uint8_t)below(256);
    return b;
}

int main(void) {
    int opened = 0;
    for (int turn = 0; turn < 20000; turn++) {
        size_t key_len = below(4) ? 16u + 16u * below(2) : below(40), mac_len = below(2) ? 20 : 0;
        uint8_t *key = noise(key_len), *mac = noise(mac_len), *nonce = noise(16);
        soup_key *out = soup_key_new(key, key_len, mac, mac_len, 0), *in = soup_key_new(key, key_len, mac, mac_len, 1);
        assert(!out == !in && !!out == ((key_len == 16 || key_len == 32) && !(mac_len && key_len != 16)));
        size_t len = below(1500), head_len = below(80);
        uint8_t *head = noise(head_len), *plain = noise(len), *sealed = noise(len + GCM_TAG), *back = noise(len), digest[SHA1_LEN];
        assert((soup_key_seal(out, nonce, head, head_len, plain, len, sealed, len + GCM_TAG) == 0) == (out && !mac_len));
        assert((soup_key_xor(out, nonce, plain, len, back, len) == 0) == (out && mac_len));
        assert((soup_key_sign(out, head, head_len, plain, len, nonce, 4, digest) == 0) == (out && mac_len));
        if (out && !mac_len) {
            assert(soup_key_open(in, nonce, head, head_len, sealed, len + GCM_TAG, back, len) == 0 && !memcmp(back, plain, len));
            sealed[below((uint32_t)len + GCM_TAG)] ^= 1u << below(8);
            assert(soup_key_open(in, nonce, head, head_len, sealed, len + GCM_TAG, back, len) == -1);
            size_t cut = below(GCM_TAG);
            assert(soup_key_open(in, nonce, head, head_len, sealed, cut, back, 0) == -1);
            opened++;
        }
        assert((soup_keystream(key, key_len, nonce, back, len) == 0) == (key_len == 16 || key_len == 32));
        soup_key_free(out), soup_key_free(in);
        free(key), free(mac), free(nonce), free(head), free(plain), free(sealed), free(back);
    }
    printf("crypt.c: %d packets opened\n", opened);
    EVP_CIPHER_free(gcm128), EVP_CIPHER_free(gcm256), EVP_CIPHER_free(ctr128), EVP_MAC_free(hmac);
    return opened > 1000 ? 0 : 1;
}
