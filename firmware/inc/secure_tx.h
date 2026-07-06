/**
 * @file    secure_tx.h
 * @brief   Secure transmission module — encrypts and authenticates sensor data.
 *
 * This module replaces the original plaintext sprintf() + RFM95_Send() flow
 * with a cryptographically secured binary frame transmission.
 *
 * USAGE (drop-in replacement in main.c):
 *   // Old code:
 *   //   sprintf(msg, "T:%.1f H:%.1f B:%.0f%%", temp, hum, bat);
 *   //   RFM95_Send((uint8_t*)msg, strlen(msg));
 *
 *   // New code:
 *   SecureTX_Init();  // Once at startup, after RFM95_Init()
 *   SecureTX_Send(temperature, humidity, batteryLevel);
 */

#ifndef SECURE_TX_H
#define SECURE_TX_H

#include <stdint.h>

/**
 * @brief   Initialize the secure transmission module.
 *
 * Must be called once at startup after:
 *   - HAL_Init()
 *   - SystemClock_Config()
 *   - MX_SPI1_Init()
 *   - RFM95_Init()
 *
 * This function:
 *   1. Initializes the EEPROM sequence counter (SEQ_Init)
 *   2. Sets up the AES key schedule (expensive, done once)
 */
void SecureTX_Init(void);

/**
 * @brief   Build a secure frame and transmit it over LoRa.
 *
 * This is the main API — a drop-in replacement for the original
 * sprintf() + RFM95_Send() pattern.
 *
 * Internally it:
 *   1. Scales float sensor values to fixed-point integers
 *   2. Packs them into a SensorPayload_t struct
 *   3. Sets alert flags based on thresholds
 *   4. Gets the next sequence number (EEPROM write)
 *   5. Builds the AES-CTR nonce from (device_id ‖ seq_num)
 *   6. Encrypts the payload with AES-128-CTR
 *   7. Computes HMAC-SHA256 over (header ‖ ciphertext)
 *   8. Assembles the 37-byte SecureFrame_t
 *   9. Calls RFM95_Send() with the frame bytes
 *
 * @param[in] temperature   Temperature in °C (e.g., 23.45)
 * @param[in] humidity      Relative humidity in % (e.g., 65.20)
 * @param[in] batteryLevel  Battery percentage (e.g., 87.0)
 */
void SecureTX_Send(float temperature, float humidity, float batteryLevel);

#endif /* SECURE_TX_H */
