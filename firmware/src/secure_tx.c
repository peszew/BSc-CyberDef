/**
 * @file    secure_tx.c
 * @brief   Secure transmission module — the core of the cybersecurity upgrade.
 *
 * This file is the heart of Phase 1. It orchestrates:
 *   1. Sensor data encoding (float → fixed-point)
 *   2. AES-128-CTR encryption
 *   3. HMAC-SHA256 authentication
 *   4. Sequence counter management
 *   5. Frame assembly and transmission
 *
 * SECURITY PROPERTIES PROVIDED:
 *   - Confidentiality:  AES-128-CTR encrypts the sensor payload
 *   - Integrity:        HMAC-SHA256 detects any bit modification
 *   - Authenticity:     HMAC proves the frame came from a key holder
 *   - Anti-replay:      Monotonic sequence counter rejects old frames
 *
 * SECURITY PROPERTY NOT PROVIDED:
 *   - Forward secrecy:  Compromising the PSK compromises all past traffic
 *     (acceptable for a sensor node — no practical alternative on M0+)
 *
 * ENCRYPT-THEN-MAC ORDER:
 *   We encrypt first, then compute HMAC over (header ‖ ciphertext).
 *   This is the cryptographically correct order because:
 *     - The receiver can verify the HMAC before decrypting, rejecting
 *       tampered frames without ever running AES (saves power on attacks)
 *     - MAC-then-encrypt and encrypt-and-MAC have known vulnerabilities
 *       (padding oracle attacks in CBC mode, though not in CTR mode)
 */

#include "secure_tx.h"
#include "secure_frame.h"
#include "hmac_sha256.h"
#include "seq_counter.h"
#include "aes.h"
#include "rfm95.h"
#include <string.h>

/* --------------------------------------------------------------------------
 * Pre-Shared Keys (PSK)
 *
 * WARNING: In a production system, these keys should be:
 *   1. Generated using a CSPRNG (e.g., openssl rand -hex 16)
 *   2. Provisioned during manufacturing (burned into OTP or EEPROM)
 *   3. NEVER committed to version control
 *
 * For this reference implementation, we use fixed example keys.
 * The Python gateway must use the IDENTICAL keys.
 * ----------------------------------------------------------------------- */

/** AES-128 encryption key (16 bytes) */
static const uint8_t aes_key[AES_KEY_SIZE] = {
    0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6,
    0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C
};

/** HMAC-SHA256 authentication key (32 bytes) */
static const uint8_t hmac_key[HMAC_KEY_SIZE] = {
    0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68,
    0x69, 0x6A, 0x6B, 0x6C, 0x6D, 0x6E, 0x6F, 0x70,
    0x71, 0x72, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78,
    0x79, 0x7A, 0x30, 0x31, 0x32, 0x33, 0x34, 0x35
};

/* --------------------------------------------------------------------------
 * AES context — initialized once to avoid repeated key expansion
 * ----------------------------------------------------------------------- */
static struct AES_ctx aes_ctx;

/* --------------------------------------------------------------------------
 * Alert thresholds (matching the original Bachelor's project)
 * ----------------------------------------------------------------------- */
#define BATTERY_LOW_THRESHOLD   20.0f
#define HUMIDITY_HIGH_THRESHOLD 70.0f

/* --------------------------------------------------------------------------
 * Public API
 * ----------------------------------------------------------------------- */

void SecureTX_Init(void)
{
    /* Initialize the EEPROM sequence counter.
     * Reads all wear-leveling slots to find the highest counter value. */
    SEQ_Init();

    /* Pre-compute the AES-128 key schedule.
     * KeyExpansion is ~1,500 cycles — doing it once at startup saves
     * ~1,500 cycles per transmission. */
    AES_init_ctx(&aes_ctx, aes_key);
}

void SecureTX_Send(float temperature, float humidity, float batteryLevel)
{
    SecureFrame_t  frame;
    SensorPayload_t payload;
    uint8_t nonce[AES_CTR_NONCE_SIZE];

    /* ===================================================================
     * STEP 1: Encode sensor data as fixed-point integers
     * =================================================================== */

    /* Scale floats to int16 (×100 for 2 decimal places of precision).
     * Example: 23.45°C → 2345, 65.20% → 6520
     * This avoids IEEE 754 float transmission (endianness issues, 4 bytes each) */
    payload.temperature_x100 = (int16_t)(temperature * 100.0f);
    payload.humidity_x100    = (int16_t)(humidity * 100.0f);
    payload.battery_pct      = (uint8_t)batteryLevel;

    /* Set alert flags — same thresholds as the original project */
    payload.flags = 0;
    if (batteryLevel < BATTERY_LOW_THRESHOLD) {
        payload.flags |= FLAG_LOW_BATTERY;
    }
    if (humidity > HUMIDITY_HIGH_THRESHOLD) {
        payload.flags |= FLAG_HIGH_HUMIDITY;
    }

    /* Zero reserved bytes (important for deterministic encryption) */
    memset(payload.reserved, 0x00, sizeof(payload.reserved));

    /* ===================================================================
     * STEP 2: Get next sequence number (writes to EEPROM)
     * =================================================================== */

    uint32_t seq = SEQ_GetAndIncrement();

    /* ===================================================================
     * STEP 3: Build the frame header (transmitted in cleartext)
     * =================================================================== */

    frame.header.version = SECURE_FRAME_VERSION;
    frame.header.seq_num = seq;

    /* ===================================================================
     * STEP 4: Build AES-CTR nonce and encrypt
     *
     * Nonce structure (16 bytes):
     *   [0]      = DEVICE_ID
     *   [1..4]   = seq_num (little-endian, matching ARM native order)
     *   [5..15]  = 0x00 (zero padding)
     *
     * CRITICAL: The nonce MUST be unique for every encryption with the
     * same key. Since seq_num is monotonically increasing and never
     * repeats (EEPROM-backed), nonce uniqueness is guaranteed.
     *
     * If the same (key, nonce) pair were ever reused with CTR mode,
     * an attacker could XOR two ciphertexts to recover plaintext.
     * =================================================================== */

    memset(nonce, 0x00, AES_CTR_NONCE_SIZE);
    nonce[0] = DEVICE_ID;
    /* Copy seq_num in native byte order (little-endian on ARM) */
    memcpy(&nonce[1], &seq, sizeof(uint32_t));

    /* Copy plaintext payload into the frame's ciphertext buffer.
     * AES_CTR_xcrypt_buffer encrypts in-place. */
    memcpy(frame.ciphertext, &payload, SECURE_FRAME_PAYLOAD_SIZE);

    /* Set the nonce (IV) and encrypt.
     * Note: We don't call AES_init_ctx again — the key schedule is
     * already computed from SecureTX_Init(). We only update the IV. */
    AES_ctx_set_iv(&aes_ctx, nonce);
    AES_CTR_xcrypt_buffer(&aes_ctx, frame.ciphertext, SECURE_FRAME_PAYLOAD_SIZE);

    /* ===================================================================
     * STEP 5: Compute HMAC-SHA256 over (header ‖ ciphertext)
     *
     * ENCRYPT-THEN-MAC: The HMAC covers the encrypted data, not the
     * plaintext. This is the correct order because:
     *   - The receiver verifies the MAC BEFORE decrypting
     *   - Invalid frames are rejected without any AES operations
     *   - This prevents chosen-ciphertext attacks
     * =================================================================== */

    /* The HMAC input is the first 21 bytes of the frame:
     *   header (5 bytes) + ciphertext (16 bytes) */
    hmac_sha256_truncated(
        hmac_key, HMAC_KEY_SIZE,
        (const uint8_t *)&frame,                    /* Start of header */
        SECURE_FRAME_HEADER_SIZE + SECURE_FRAME_PAYLOAD_SIZE,  /* 5 + 16 = 21 bytes */
        frame.hmac_tag                               /* Output: 16-byte truncated tag */
    );

    /* ===================================================================
     * STEP 6: Transmit the complete 37-byte frame over LoRa
     * =================================================================== */

    RFM95_Send((uint8_t *)&frame, SECURE_FRAME_TOTAL_SIZE);

    /* ===================================================================
     * STEP 7: Scrub sensitive data from stack
     *
     * While not strictly necessary on a single-task bare-metal system
     * (no other process can read our stack), this is defense-in-depth
     * and demonstrates good security practice for the project.
     * =================================================================== */

    memset(&payload, 0, sizeof(payload));
    memset(nonce, 0, sizeof(nonce));
}
