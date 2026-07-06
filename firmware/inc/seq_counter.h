/**
 * @file    seq_counter.h
 * @brief   EEPROM-persisted monotonic sequence counter for anti-replay protection.
 *
 * DESIGN RATIONALE
 * ================
 * A replay attack works by capturing a valid LoRa frame and retransmitting it later.
 * The gateway has no way to distinguish the replayed frame from a fresh one unless
 * each frame carries a unique, ever-increasing identifier.
 *
 * The sequence counter MUST survive power cycles (battery removal, watchdog reset).
 * If it resets to 0, the attacker can:
 *   1. Record a valid frame with seq=N
 *   2. Force a power cycle (e.g., brief battery disconnect)
 *   3. The node restarts at seq=0 and transmits normally
 *   4. The attacker replays the old frame with seq=N — the gateway accepts it
 *      because N > current counter
 *
 * SOLUTION: Store the counter in the STM32L0's Data EEPROM (non-volatile).
 *
 * WEAR LEVELING
 * =============
 * The STM32L071's Data EEPROM is rated for 100,000 write cycles per word.
 * At one write per 15-minute wake cycle:
 *   - Single address: 100,000 / (4 writes/hour × 24 hours) ≈ 1,042 days ≈ 2.85 years
 *   - With 4-address rotation: ≈ 11.4 years (exceeds expected battery life)
 *
 * The implementation uses a simple round-robin across SEQ_NUM_SLOTS addresses.
 * On boot, it reads all slots and picks the highest valid value.
 */

#ifndef SEQ_COUNTER_H
#define SEQ_COUNTER_H

#include <stdint.h>

/**
 * STM32L071 Data EEPROM base address.
 * The L071KB has 6144 bytes of Data EEPROM at 0x0808_0000.
 * We use the first 16 bytes (4 × uint32_t) for wear-leveled counter storage.
 */
#define SEQ_EEPROM_BASE_ADDR    0x08080000UL

/** Number of EEPROM slots for wear leveling */
#define SEQ_NUM_SLOTS           4

/**
 * @brief   Initialize the sequence counter module.
 *
 * Reads all EEPROM slots and determines the current counter value
 * (the maximum value found across all slots).
 * Must be called once at startup, after HAL_Init().
 */
void SEQ_Init(void);

/**
 * @brief   Get the next sequence number and persist it to EEPROM.
 *
 * Atomically increments the counter, writes to the next EEPROM slot
 * (round-robin), and returns the new value.
 *
 * @return  The new sequence number (guaranteed > any previously returned value)
 *
 * @note    This function unlocks/locks the EEPROM internally.
 *          Do NOT call from an ISR context.
 */
uint32_t SEQ_GetAndIncrement(void);

/**
 * @brief   Get the current sequence number without incrementing.
 *
 * @return  The last sequence number that was written to EEPROM.
 */
uint32_t SEQ_GetCurrent(void);

#endif /* SEQ_COUNTER_H */
