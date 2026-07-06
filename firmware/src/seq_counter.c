/**
 * @file    seq_counter.c
 * @brief   EEPROM-persisted monotonic sequence counter with wear leveling.
 *
 * Uses the STM32L0's HAL FLASH/EEPROM API to read/write the Data EEPROM region.
 * The counter rotates across SEQ_NUM_SLOTS addresses to distribute write wear.
 */

#include "seq_counter.h"
#include "stm32l0xx_hal.h"

/* --------------------------------------------------------------------------
 * Private state
 * ----------------------------------------------------------------------- */

/** Current sequence counter value (cached in RAM after init) */
static uint32_t seq_current = 0;

/** Index of the next EEPROM slot to write (round-robin) */
static uint8_t  seq_slot_index = 0;

/* --------------------------------------------------------------------------
 * Private helpers
 * ----------------------------------------------------------------------- */

/**
 * @brief   Read a uint32_t from the Data EEPROM.
 * @param   slot  Slot index (0 to SEQ_NUM_SLOTS-1)
 * @return  Value stored in that EEPROM slot
 */
static uint32_t EEPROM_ReadWord(uint8_t slot)
{
    uint32_t address = SEQ_EEPROM_BASE_ADDR + (slot * sizeof(uint32_t));
    return *(__IO uint32_t *)(address);
}

/**
 * @brief   Write a uint32_t to the Data EEPROM.
 * @param   slot   Slot index (0 to SEQ_NUM_SLOTS-1)
 * @param   value  Value to write
 * @return  HAL_OK on success
 *
 * @note    The STM32L0 Data EEPROM does NOT require a prior erase —
 *          individual words can be overwritten directly.
 *          This is different from Flash program memory which requires
 *          page erase first.
 */
static HAL_StatusTypeDef EEPROM_WriteWord(uint8_t slot, uint32_t value)
{
    HAL_StatusTypeDef status;
    uint32_t address = SEQ_EEPROM_BASE_ADDR + (slot * sizeof(uint32_t));

    /* Unlock the Data EEPROM for writing */
    status = HAL_FLASHEx_DATAEEPROM_Unlock();
    if (status != HAL_OK) {
        return status;
    }

    /* Program the word.
     * FLASH_TYPEPROGRAMDATA_WORD writes a full 32-bit word.
     * The HAL handles the internal write/verify sequence. */
    status = HAL_FLASHEx_DATAEEPROM_Program(
        FLASH_TYPEPROGRAMDATA_WORD,
        address,
        value
    );

    /* Always re-lock, even if programming failed */
    HAL_FLASHEx_DATAEEPROM_Lock();

    return status;
}

/* --------------------------------------------------------------------------
 * Public API
 * ----------------------------------------------------------------------- */

void SEQ_Init(void)
{
    uint32_t max_value = 0;
    uint8_t  max_slot  = 0;
    uint8_t  i;

    /*
     * On first boot (fresh EEPROM), all slots contain 0x00000000 or 0xFFFFFFFF.
     * We treat 0xFFFFFFFF as "uninitialized" and skip it.
     *
     * On subsequent boots, we find the slot with the highest value —
     * that's the most recently written counter.
     */
    for (i = 0; i < SEQ_NUM_SLOTS; i++) {
        uint32_t val = EEPROM_ReadWord(i);

        if (val != 0xFFFFFFFF && val >= max_value) {
            max_value = val;
            max_slot  = i;
        }
    }

    seq_current    = max_value;
    /* Next write goes to the slot AFTER the one with the highest value */
    seq_slot_index = (max_slot + 1) % SEQ_NUM_SLOTS;
}

uint32_t SEQ_GetAndIncrement(void)
{
    /* Increment the counter */
    seq_current++;

    /* Write to the current slot (round-robin) */
    EEPROM_WriteWord(seq_slot_index, seq_current);

    /* Advance to next slot for next write */
    seq_slot_index = (seq_slot_index + 1) % SEQ_NUM_SLOTS;

    return seq_current;
}

uint32_t SEQ_GetCurrent(void)
{
    return seq_current;
}
