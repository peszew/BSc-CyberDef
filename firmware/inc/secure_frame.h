/**
 * @file    secure_frame.h
 * @brief   Secure LoRa frame structure for the cybersecurity-upgraded sensor node.
 *
 * DESIGN RATIONALE
 * ================
 * The original Bachelor's project transmitted plaintext ASCII strings over LoRa:
 *     "T:23.4 H:65.2 B:87%"  (~40-50 bytes)
 *
 * This is vulnerable to:
 *   - Eavesdropping (plaintext → anyone with an SDR can read sensor data)
 *   - Spoofing       (no authentication → forged packets accepted)
 *   - Replay attacks  (no sequence numbering → old packets re-accepted)
 *   - Tampering       (no integrity check → bit flips go undetected)
 *
 * The secured frame uses:
 *   - AES-128-CTR encryption for confidentiality
 *   - HMAC-SHA256 (truncated to 16B) for authenticity & integrity
 *   - Monotonic sequence counter for anti-replay
 *   - Packed binary encoding for efficiency (smaller than the original plaintext!)
 *
 * FRAME LAYOUT (37 bytes total)
 * =============================
 *
 *  Byte offset:  0       1       5              21              37
 *               ┌───────┬───────┬──────────────┬────────────────┐
 *               │version│seq_num│  ciphertext   │   HMAC tag     │
 *               │ (1B)  │ (4B)  │   (16B)       │   (16B)        │
 *               └───────┴───────┴──────────────┴────────────────┘
 *               ◄─ HEADER (5B) ─►◄─ ENCRYPTED ─►◄─── AUTH ─────►
 *
 *  The HMAC is computed over (header ‖ ciphertext) = first 21 bytes.
 *  This is the Encrypt-then-MAC paradigm (the correct order).
 *
 * SENSOR DATA ENCODING
 * ====================
 * Floating-point values are converted to fixed-point integers for the wire:
 *   - Temperature: float × 100 → int16_t  (range: -327.68°C to +327.67°C)
 *   - Humidity:    float × 100 → int16_t  (range: 0.00% to 100.00%)
 *   - Battery:     float → uint8_t        (range: 0% to 255%, practically 0-100)
 *
 * This avoids sending IEEE 754 floats (4 bytes each, endianness issues)
 * and is more compact (5 bytes for 3 values vs. 12 bytes for 3 floats).
 */

#ifndef SECURE_FRAME_H
#define SECURE_FRAME_H

#include <stdint.h>

/* --------------------------------------------------------------------------
 * Protocol Constants
 * ----------------------------------------------------------------------- */

/** Current protocol version. Increment on breaking changes. */
#define SECURE_FRAME_VERSION        0x01

/** Total frame sizes */
#define SECURE_FRAME_HEADER_SIZE    5       /* version(1) + seq_num(4) */
#define SECURE_FRAME_PAYLOAD_SIZE   16      /* one AES block */
#define SECURE_FRAME_HMAC_SIZE      16      /* HMAC-SHA256 truncated */
#define SECURE_FRAME_TOTAL_SIZE     (SECURE_FRAME_HEADER_SIZE + \
                                     SECURE_FRAME_PAYLOAD_SIZE + \
                                     SECURE_FRAME_HMAC_SIZE)  /* = 37 */

/** Device identifier — used as part of the AES-CTR nonce.
 *  In a multi-sensor deployment, each node would have a unique ID. */
#define DEVICE_ID                   0x01

/* --------------------------------------------------------------------------
 * Key Sizes
 * ----------------------------------------------------------------------- */
#define AES_KEY_SIZE                16      /* AES-128 */
#define HMAC_KEY_SIZE               32      /* HMAC-SHA256 key */
#define AES_CTR_NONCE_SIZE          16      /* AES block size = nonce size */

/* --------------------------------------------------------------------------
 * Alert Flags (bit field in the flags byte)
 * ----------------------------------------------------------------------- */
#define FLAG_LOW_BATTERY            (1 << 0)    /* Battery < 20% */
#define FLAG_HIGH_HUMIDITY          (1 << 1)    /* Humidity > 70% */

/* --------------------------------------------------------------------------
 * Plaintext Payload Structure (before encryption)
 *
 * This struct is exactly 16 bytes (one AES block) thanks to the reserved
 * padding. No partial-block handling needed in CTR mode, though CTR mode
 * supports arbitrary lengths — we pad for simplicity and future fields.
 * ----------------------------------------------------------------------- */

#pragma pack(push, 1)

typedef struct {
    int16_t  temperature_x100;  /**< Temperature in °C × 100 (e.g., 2345 = 23.45°C) */
    int16_t  humidity_x100;     /**< Relative humidity in % × 100 (e.g., 6520 = 65.20%) */
    uint8_t  battery_pct;       /**< Battery level 0-100% */
    uint8_t  flags;             /**< Alert flags (see FLAG_* defines) */
    uint8_t  reserved[10];      /**< Reserved for future use, set to 0x00 */
} SensorPayload_t;

/* --------------------------------------------------------------------------
 * Frame Header Structure (transmitted in cleartext)
 *
 * The header is NOT encrypted — the gateway needs to read the version and
 * sequence number before it can set up the AES-CTR nonce for decryption.
 * Confidentiality of seq_num is not required; only the sensor data is secret.
 * ----------------------------------------------------------------------- */

typedef struct {
    uint8_t  version;           /**< Protocol version (SECURE_FRAME_VERSION) */
    uint32_t seq_num;           /**< Monotonically incrementing counter */
} FrameHeader_t;

/* --------------------------------------------------------------------------
 * Complete Secure Frame (as transmitted over LoRa)
 * ----------------------------------------------------------------------- */

typedef struct {
    FrameHeader_t header;                               /**< 5 bytes */
    uint8_t       ciphertext[SECURE_FRAME_PAYLOAD_SIZE]; /**< 16 bytes */
    uint8_t       hmac_tag[SECURE_FRAME_HMAC_SIZE];      /**< 16 bytes */
} SecureFrame_t;

#pragma pack(pop)

/* Compile-time assertion: verify frame is exactly 37 bytes */
_Static_assert(sizeof(SecureFrame_t) == SECURE_FRAME_TOTAL_SIZE,
               "SecureFrame_t must be exactly 37 bytes");
_Static_assert(sizeof(SensorPayload_t) == SECURE_FRAME_PAYLOAD_SIZE,
               "SensorPayload_t must be exactly 16 bytes (one AES block)");

#endif /* SECURE_FRAME_H */
