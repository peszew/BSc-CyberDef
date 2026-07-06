/**
 * @file    hmac_sha256.h
 * @brief   HMAC-SHA256 implementation for STM32L0 (Cortex-M0+)
 *
 * Implements RFC 2104 HMAC using Brad Conte's SHA-256 as the hash primitive.
 * All buffers are stack-allocated — no dynamic memory.
 *
 * POWER TRADE-OFF (Cortex-M0+ @ 2.1 MHz MSI):
 *   - SHA-256 per 64-byte block: ~8,000 cycles → ~3.8 ms
 *   - Full HMAC (2 SHA passes + padding): ~16,000 cycles → ~7.6 ms
 *   - At 5 mA active current: ~0.01 µAh per HMAC computation
 *   - This is negligible compared to LoRa TX time (~100 ms at SF7)
 */

#ifndef HMAC_SHA256_H
#define HMAC_SHA256_H

#include <stdint.h>
#include <stddef.h>

/** Full HMAC-SHA256 output size */
#define HMAC_SHA256_DIGEST_SIZE     32

/** Truncated tag size used in our protocol (128-bit security) */
#define HMAC_SHA256_TAG_SIZE        16

/**
 * @brief   Compute HMAC-SHA256 over a message.
 *
 * @param[in]  key      HMAC key (should be 32 bytes for full security)
 * @param[in]  key_len  Length of key in bytes
 * @param[in]  data     Message to authenticate
 * @param[in]  data_len Length of message in bytes
 * @param[out] out      Output buffer (must be at least HMAC_SHA256_DIGEST_SIZE bytes)
 *
 * @note The output is the full 32-byte HMAC. The caller should truncate
 *       to HMAC_SHA256_TAG_SIZE (16 bytes) before placing into the frame.
 */
void hmac_sha256(const uint8_t *key,  size_t key_len,
                 const uint8_t *data, size_t data_len,
                 uint8_t *out);

/**
 * @brief   Compute HMAC-SHA256 and return only the first 16 bytes (truncated).
 *
 * Convenience wrapper that calls hmac_sha256() and copies only the first
 * HMAC_SHA256_TAG_SIZE bytes into the output buffer.
 *
 * @param[in]  key      HMAC key
 * @param[in]  key_len  Length of key in bytes
 * @param[in]  data     Message to authenticate
 * @param[in]  data_len Length of message in bytes
 * @param[out] tag      Output buffer (must be at least HMAC_SHA256_TAG_SIZE bytes)
 */
void hmac_sha256_truncated(const uint8_t *key,  size_t key_len,
                           const uint8_t *data, size_t data_len,
                           uint8_t *tag);

#endif /* HMAC_SHA256_H */
