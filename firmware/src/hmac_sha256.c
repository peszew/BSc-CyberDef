/**
 * @file    hmac_sha256.c
 * @brief   HMAC-SHA256 implementation (RFC 2104)
 *
 * ALGORITHM:
 *   HMAC(K, m) = H((K' ⊕ opad) ‖ H((K' ⊕ ipad) ‖ m))
 *
 * Where:
 *   K' = K if |K| <= block_size (64 bytes), else K' = H(K)
 *   ipad = 0x36 repeated 64 times
 *   opad = 0x5C repeated 64 times
 *
 * MEMORY USAGE:
 *   - Stack: ~300 bytes (two SHA256_CTX structs + key buffer)
 *   - No heap allocation
 *   - Safe for bare-metal Cortex-M0+ with 20 KB SRAM
 */

#include "hmac_sha256.h"
#include "sha256.h"
#include <string.h>

/** SHA-256 internal block size (not to be confused with digest size) */
#define SHA256_BLOCK_SIZE_INTERNAL  64

void hmac_sha256(const uint8_t *key,  size_t key_len,
                 const uint8_t *data, size_t data_len,
                 uint8_t *out)
{
    SHA256_CTX ctx;
    uint8_t k_prime[SHA256_BLOCK_SIZE_INTERNAL];
    uint8_t i_key_pad[SHA256_BLOCK_SIZE_INTERNAL];
    uint8_t o_key_pad[SHA256_BLOCK_SIZE_INTERNAL];
    uint8_t inner_hash[SHA256_BLOCK_SIZE]; /* 32 bytes */
    uint8_t i;

    /* Step 1: If key is longer than block size, hash it first.
     *         If shorter, zero-pad to block size. */
    memset(k_prime, 0x00, SHA256_BLOCK_SIZE_INTERNAL);

    if (key_len > SHA256_BLOCK_SIZE_INTERNAL) {
        /* Key too long — hash it to 32 bytes */
        sha256_init(&ctx);
        sha256_update(&ctx, key, key_len);
        sha256_final(&ctx, k_prime);
        /* k_prime is now 32 bytes of hash + 32 bytes of zeros = 64 bytes */
    } else {
        /* Key fits — copy and zero-pad */
        memcpy(k_prime, key, key_len);
    }

    /* Step 2: Create inner and outer padded keys */
    for (i = 0; i < SHA256_BLOCK_SIZE_INTERNAL; i++) {
        i_key_pad[i] = k_prime[i] ^ 0x36;
        o_key_pad[i] = k_prime[i] ^ 0x5C;
    }

    /* Step 3: Inner hash = H(i_key_pad ‖ message) */
    sha256_init(&ctx);
    sha256_update(&ctx, i_key_pad, SHA256_BLOCK_SIZE_INTERNAL);
    sha256_update(&ctx, data, data_len);
    sha256_final(&ctx, inner_hash);

    /* Step 4: Outer hash = H(o_key_pad ‖ inner_hash) */
    sha256_init(&ctx);
    sha256_update(&ctx, o_key_pad, SHA256_BLOCK_SIZE_INTERNAL);
    sha256_update(&ctx, inner_hash, SHA256_BLOCK_SIZE);
    sha256_final(&ctx, out);

    /* Step 5: Scrub sensitive key material from stack */
    memset(k_prime, 0, sizeof(k_prime));
    memset(i_key_pad, 0, sizeof(i_key_pad));
    memset(o_key_pad, 0, sizeof(o_key_pad));
    memset(inner_hash, 0, sizeof(inner_hash));
}

void hmac_sha256_truncated(const uint8_t *key,  size_t key_len,
                           const uint8_t *data, size_t data_len,
                           uint8_t *tag)
{
    uint8_t full_hmac[HMAC_SHA256_DIGEST_SIZE];

    hmac_sha256(key, key_len, data, data_len, full_hmac);

    /* Copy only the first 16 bytes — 128-bit authentication strength.
     * This is cryptographically sound per RFC 2104 Section 5 and RFC 4868. */
    memcpy(tag, full_hmac, HMAC_SHA256_TAG_SIZE);

    /* Scrub full HMAC from stack */
    memset(full_hmac, 0, sizeof(full_hmac));
}
