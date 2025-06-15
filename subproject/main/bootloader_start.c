/*
 * SPDX-FileCopyrightText: 2015-2021 Espressif Systems (Shanghai) CO LTD
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reads a contiguous block of SRAM,
 * apply 32-bit Temporal Majority Voting (TMV) over 5 boots,
 * store stable data and a mask in flash using EEPROM emulation,
 * and on subsequent boots, only extract data from stable addresses.
 *
 * Uses chunked EEPROM access to reduce RAM usage and avoid
 * dram_seg overflow.
 */

 #include <stdbool.h>
 #include <sys/reent.h>
 #include <sys/types.h>
 #include "sdkconfig.h"
 #include "esp_log.h"
 #include "esp_err.h"
 #include "bootloader_init.h"
 #include "bootloader_utility.h"
 #include "bootloader_common.h"

 #include <stdint.h>
 #include <stdlib.h>
 #include <string.h>
 #include <errno.h>

 static const char* TAG = "boot";

 // The MIN macro explicitly for the bootloader
 #ifndef MIN
 #define MIN(a,b) ((a)<(b)?(a):(b))
 #endif

 //-------------------- Minimal EEPROM Emulation with Chunked Access --------------------
 // Used to store TMV data, stable SRAM data, stable mask, and boot counter/flag in flash.
 // Accesses flash in sector-sized chunks to reduce RAM usage.

 // The contiguous SRAM range to read and process
#define RAW_SRAM_START_ADDRESS 0x3FCEB700
#define RAW_SRAM_END_ADDRESS   0x3FCED70C 

 // Calculate the total size of the SRAM range in bytes
 #define TOTAL_RAW_SRAM_SIZE_BYTES ((RAW_SRAM_END_ADDRESS - RAW_SRAM_START_ADDRESS) + 1)

 // Calculate the number of 32-bit words in the SRAM range
 // Process SRAM data in 32-bit chunks for TMV
 #define NUM_SRAM_WORDS (TOTAL_RAW_SRAM_SIZE_BYTES / sizeof(uint32_t))
 // Handle potential remaining bytes if size is not a multiple of 4
 #define REMAINING_BYTES (TOTAL_RAW_SRAM_SIZE_BYTES % sizeof(uint32_t))

 // TMV parameters
 #define TMV_BOOT_CYCLES       5  // Number of boot cycles for TMV
 #define STABLE_VOTE_THRESHOLD 5  // Vote count required for an address to be considered stable
 // The “refresh” pass begins on the 6th boot:
 #define REFRESH_BOOT_CYCLE    (TMV_BOOT_CYCLES + 1)

 // EEPROM Layout Definitions (Offsets within the EEPROM flash region):
 // Area 1: TMV Data (32-bit baseline + 8-bit vote per word) - Used during TMV_BOOT_CYCLES
 // Area 2: Stable Data (32-bit data from stable addresses) - Stored after TMV_BOOT_CYCLES
 // Area 3: Stable Mask (Bitmask indicating stable addresses) - Stored after TMV_BOOT_CYCLES
 // Area 4: Boot Counter and Initialization Flag

 // Size of the TMV Data Area: NUM_SRAM_WORDS * (sizeof(uint32_t) + sizeof(uint8_t))
 #define TMV_DATA_SIZE (NUM_SRAM_WORDS * (sizeof(uint32_t) + sizeof(uint8_t)))

 // Maximum size of the Stable Data Area: NUM_SRAM_WORDS * sizeof(uint32_t)
 #define STABLE_DATA_SIZE_MAX (NUM_SRAM_WORDS * sizeof(uint32_t))

 // Size of the Stable Mask Area: NUM_SRAM_WORDS bits, rounded up to bytes
 #define STABLE_MASK_SIZE ((NUM_SRAM_WORDS + 7) / 8)

 // Offsets within the EEPROM flash region
 #define EEPROM_OFFSET_TMV_DATA    0
 #define EEPROM_OFFSET_STABLE_DATA (EEPROM_OFFSET_TMV_DATA + TMV_DATA_SIZE)
 #define EEPROM_OFFSET_STABLE_MASK (EEPROM_OFFSET_STABLE_DATA + STABLE_DATA_SIZE_MAX)
 #define EEPROM_COUNTER_OFFSET     (EEPROM_OFFSET_STABLE_MASK + STABLE_MASK_SIZE)
 #define EEPROM_FLAG_OFFSET        (EEPROM_COUNTER_OFFSET + 1)

 // The total size allocated for EEPROM emulation in flash.
 #define EEPROM_SIZE_NEEDED (EEPROM_FLAG_OFFSET + 1)
 #define EEPROM_SECTOR_SIZE 4096
 #define EEPROM_SIZE        ((EEPROM_SIZE_NEEDED + EEPROM_SECTOR_SIZE - 1) / EEPROM_SECTOR_SIZE) * EEPROM_SECTOR_SIZE

 // Flash base address for EEPROM emulation.
 #define EEPROM_BASE            0x100000

 // RAM buffer for chunked flash access (sector size)
 static uint8_t eeprom_sector_buffer[EEPROM_SECTOR_SIZE];
 static int32_t current_sector_addr = -1; // Address of the sector currently in the buffer
 static bool sector_modified = false;    // Flag to indicate if the buffer needs to be written back to flash

 extern esp_err_t esp_rom_spiflash_erase_sector(uint32_t sector);
 extern esp_err_t esp_rom_spiflash_write(uint32_t dest, const void* src, uint32_t size);
 extern esp_err_t esp_rom_spiflash_read(uint32_t src, void* dest, uint32_t size);



 // Helper to load a sector into the buffer if needed
 static esp_err_t load_sector_into_buffer(uint32_t flash_addr) {
     uint32_t sector_addr = (flash_addr / EEPROM_SECTOR_SIZE) * EEPROM_SECTOR_SIZE;

     if (current_sector_addr != (int32_t)sector_addr) {
         // If a different sector is in the buffer and it was modified, commit it first
         if (sector_modified) {
             ESP_LOGW(TAG, "Committing modified sector 0x%08X before loading new sector 0x%08X", current_sector_addr, sector_addr);
             
             if (esp_rom_spiflash_erase_sector(current_sector_addr / EEPROM_SECTOR_SIZE) != ESP_OK) {
                 ESP_LOGE(TAG, "Failed to erase sector 0x%08X before loading new one!", current_sector_addr);
                 return ESP_FAIL;
             }
             if (esp_rom_spiflash_write(current_sector_addr, eeprom_sector_buffer, EEPROM_SECTOR_SIZE) != ESP_OK) {
                 ESP_LOGE(TAG, "Failed to write sector 0x%08X before loading new one!", current_sector_addr);
                 return ESP_FAIL;
             }
             sector_modified = false;
         }

         // Read the new sector into the buffer
         if (esp_rom_spiflash_read(sector_addr, eeprom_sector_buffer, EEPROM_SECTOR_SIZE) != ESP_OK) {
             ESP_LOGE(TAG, "Failed to read sector 0x%08X", sector_addr);
             // Initialize buffer to zero if read fails
             memset(eeprom_sector_buffer, 0, EEPROM_SECTOR_SIZE);
             current_sector_addr = sector_addr; // Still update address to avoid repeated read attempts
             return ESP_FAIL;
         }
         current_sector_addr = sector_addr;
         ESP_LOGD(TAG, "Loaded sector 0x%08X into buffer", sector_addr);
     }
     return ESP_OK;
 }

 // Initialize EEPROM emulation (does not load everything into RAM)
 void EEPROM_begin(size_t size) {
     ESP_LOGI(TAG, "EEPROM_begin called (EEPROM Size: %zu bytes)", size);
     // On begin, don't load the whole EEPROM. Sectors will be loaded on demand.
     // Optionally can load the boot counter and flag here if needed immediately.
     // For this logic, they are read via EEPROM_read when needed.
     current_sector_addr = -1; // Invalidate the buffer
     sector_modified = false;
 }

 // Read a single byte from EEPROM flash
 uint8_t EEPROM_read(int addr) {
     uint32_t flash_addr = EEPROM_BASE + addr;
     if (addr < 0 || addr >= EEPROM_SIZE) {
         ESP_LOGE(TAG, "EEPROM_read out of bounds: addr=%d, EEPROM_SIZE=%d", addr, EEPROM_SIZE);
         return 0;
     }

     if (load_sector_into_buffer(flash_addr) != ESP_OK) {
         return 0; // Return 0 if sector loading failed
     }

     uint32_t offset_in_sector = flash_addr % EEPROM_SECTOR_SIZE;
     return eeprom_sector_buffer[offset_in_sector];
 }

 // Write a single byte to EEPROM flash (staged in buffer)
 void EEPROM_write(int addr, uint8_t v) {
     uint32_t flash_addr = EEPROM_BASE + addr;
      if (addr < 0 || addr >= EEPROM_SIZE) {
         ESP_LOGE(TAG, "EEPROM_write out of bounds: addr=%d, EEPROM_SIZE=%d", addr, EEPROM_SIZE);
         return;
     }

     if (load_sector_into_buffer(flash_addr) != ESP_OK) {
         return; // Abort if sector loading failed
     }

     uint32_t offset_in_sector = flash_addr % EEPROM_SECTOR_SIZE;
     eeprom_sector_buffer[offset_in_sector] = v;
     sector_modified = true;
 }

 // Commit all modified sectors in the buffer to flash
 static bool real_commit(void) {
     if (sector_modified) {
         ESP_LOGI(TAG, "Committing modified sector 0x%08X to flash", current_sector_addr);
         uint32_t sector_num = current_sector_addr / EEPROM_SECTOR_SIZE;
         if (esp_rom_spiflash_erase_sector(sector_num) != ESP_OK) {
             ESP_LOGE(TAG, "Erase failed sector %u (0x%08X)", sector_num, current_sector_addr);
             return false;
         }
         if (esp_rom_spiflash_write(current_sector_addr, eeprom_sector_buffer, EEPROM_SECTOR_SIZE) != ESP_OK) {
             ESP_LOGE(TAG, "EEPROM write failed for sector 0x%08X", current_sector_addr);
             return false;
         }
         sector_modified = false;
         ESP_LOGI(TAG, "Sector 0x%08X commit successful", current_sector_addr);
     } else {
         ESP_LOGI(TAG, "No sectors modified, nothing to commit.");
     }
     return true;
 }

 // Public function to commit EEPROM
 bool EEPROM_commit(void) {
     bool ok = real_commit();
     ESP_LOGI(TAG, "EEPROM_commit() -> %s", ok ? "OK" : "FAIL");
     return ok;
 }

 // Put a block of bytes into EEPROM flash (staged in buffer)
 static void EEPROM_put_bytes(int addr, const void* data, size_t len) {
     uint32_t flash_addr = EEPROM_BASE + addr;
     if (addr < 0 || addr + (int)len > EEPROM_SIZE) {
          ESP_LOGE(TAG, "EEPROM_put_bytes out of bounds: addr=%d, len=%zu, EEPROM_SIZE=%d", addr, len, EEPROM_SIZE);
          return;
     }

     const uint8_t* src = (const uint8_t*)data;
     size_t bytes_written = 0;

     while (bytes_written < len) {
         uint32_t current_flash_addr = flash_addr + bytes_written;
         uint32_t offset_in_sector = current_flash_addr % EEPROM_SECTOR_SIZE;
         size_t bytes_to_copy = MIN(len - bytes_written, EEPROM_SECTOR_SIZE - offset_in_sector);

         if (load_sector_into_buffer(current_flash_addr) != ESP_OK) {
             ESP_LOGE(TAG, "Failed to load sector for EEPROM_put_bytes at addr %d", addr + bytes_written);
             return; // Abort on sector load failure
         }

         memcpy(eeprom_sector_buffer + offset_in_sector, src + bytes_written, bytes_to_copy);
         sector_modified = true;
         bytes_written += bytes_to_copy;

         // If we filled the current sector buffer, commit it immediately
         if (offset_in_sector + bytes_to_copy == EEPROM_SECTOR_SIZE) {
             if (!real_commit()) {
                 ESP_LOGE(TAG, "Failed to commit sector during EEPROM_put_bytes");
                 return; // Abort on commit failure
             }
             // Invalidate buffer after commit to force loading the next sector
             current_sector_addr = -1;
         }
     }
 }

 // Get a block of bytes from EEPROM flash
 static void EEPROM_get_bytes(int addr, void* data, size_t len) {
     uint32_t flash_addr = EEPROM_BASE + addr;
     if (addr < 0 || addr + (int)len > EEPROM_SIZE) {
         ESP_LOGE(TAG, "EEPROM_get_bytes out of bounds: addr=%d, len=%zu, EEPROM_SIZE=%d", addr, len, EEPROM_SIZE);
         memset(data, 0, len); // Return zeros for out-of-bounds reads
         return;
     }

     uint8_t* dest = (uint8_t*)data;
     size_t bytes_read = 0;

     while (bytes_read < len) {
         uint32_t current_flash_addr = flash_addr + bytes_read;
         uint32_t offset_in_sector = current_flash_addr % EEPROM_SECTOR_SIZE;
         size_t bytes_to_copy = MIN(len - bytes_read, EEPROM_SECTOR_SIZE - offset_in_sector);

         if (load_sector_into_buffer(current_flash_addr) != ESP_OK) {
             ESP_LOGE(TAG, "Failed to load sector for EEPROM_get_bytes at addr %d", addr + bytes_read);
             memset(dest + bytes_read, 0, len - bytes_read); // Zero out remaining data
             return; // Abort on sector load failure
         }

         memcpy(dest + bytes_read, eeprom_sector_buffer + offset_in_sector, bytes_to_copy);
         bytes_read += bytes_to_copy;
     }
 }

 //-------------------- End EEPROM Emulation --------------------

 #ifndef CONFIG_EXAMPLE_BOOTLOADER_WELCOME_MESSAGE
 #define CONFIG_EXAMPLE_BOOTLOADER_WELCOME_MESSAGE "Secure Updates Using SRAM Puff"
 #endif

 static int select_partition_number(bootloader_state_t *bs);

 // helpers for the flag & counter (use EEPROM_read/write directly)
 static bool     is_initialized(void)      { return EEPROM_read(EEPROM_FLAG_OFFSET)  == 0xA5; }
 static void     set_initialized(void)     { EEPROM_write(EEPROM_FLAG_OFFSET, 0xA5); }
 static uint8_t get_boot_count(void)      { return EEPROM_read(EEPROM_COUNTER_OFFSET); }
 static void     set_boot_count(uint8_t c) { EEPROM_write(EEPROM_COUNTER_OFFSET, c); }

 //-----------------------------------------------------------------------------
 // Helper to print a 32-bit value in binary
 //-----------------------------------------------------------------------------
 static void print_u32_binary(uint32_t value) {
     for (int bit = 31; bit >= 0; --bit) {
         esp_rom_printf("%c", (value >> bit) & 1 ? '1' : '0');
         if (bit % 8 == 0 && bit > 0) {
             esp_rom_printf(" "); // Space every 8 bits for readability
         }
     }
 }

 //-----------------------------------------------------------------------------
 // Read 32-bit SRAM words and apply TMV
 //-----------------------------------------------------------------------------
 static void process_sram_with_tmv(uint8_t boot_count) {
     ESP_LOGI(TAG, "Processing SRAM with TMV (Boot %u/%u)", boot_count, TMV_BOOT_CYCLES);

     const uint32_t *sram_source = (const uint32_t *)RAW_SRAM_START_ADDRESS;

     for (size_t i = 0; i < NUM_SRAM_WORDS; ++i) {
         uint32_t current_sram_word = sram_source[i];
         uint32_t sram_address = RAW_SRAM_START_ADDRESS + (i * sizeof(uint32_t));

         // Calculate EEPROM address for this word's TMV data (baseline + vote)
         int eeprom_addr = EEPROM_OFFSET_TMV_DATA + (i * (sizeof(uint32_t) + sizeof(uint8_t)));

         uint32_t stored_baseline;
         uint8_t stored_vote;

         // Read existing TMV data from EEPROM flash via chunked access
         EEPROM_get_bytes(eeprom_addr, &stored_baseline, sizeof(uint32_t));
         stored_vote = EEPROM_read(eeprom_addr + sizeof(uint32_t));

         // Log current SRAM value
         esp_rom_printf("SRAM @ 0x%08X: ", sram_address);
         print_u32_binary(current_sram_word);
         esp_rom_printf("\n");

         if (boot_count == 1) {
             // First boot: Initialize baseline and vote
             stored_baseline = current_sram_word;
             stored_vote = 1;
             ESP_LOGI(TAG, "  Boot 1: Initializing baseline to 0x%08X, vote to %u", stored_baseline, stored_vote);
         } else {
             // Subsequent boots (2-5): Apply TMV logic
             uint8_t old_vote = stored_vote;
             if (current_sram_word == stored_baseline) {
                 // Value matches baseline, increment vote (up to STABLE_VOTE_THRESHOLD)
                 if (stored_vote < STABLE_VOTE_THRESHOLD) {
                     stored_vote++;
                 }
                 ESP_LOGI(TAG, "  Sample matches baseline 0x%08X. Vote: %u -> %u", stored_baseline, old_vote, stored_vote);
             } else {
                 // Value does not match baseline, decrement vote (down to 0)
                 if (stored_vote > 0) {
                     stored_vote--;
                 }
                 // If vote drops to 0, the baseline is considered unstable for now.
                 // We don't change the baseline yet, it will be marked unstable after 5 boots if vote < 5.
                 ESP_LOGI(TAG, "  Sample 0x%08X mismatches baseline 0x%08X. Vote: %u -> %u", current_sram_word, stored_baseline, old_vote, stored_vote);
             }
         }

         // Write updated TMV data back to EEPROM flash via chunked access
         EEPROM_put_bytes(eeprom_addr, &stored_baseline, sizeof(uint32_t));
         EEPROM_write(eeprom_addr + sizeof(uint32_t), stored_vote);
     }

     // Handle remaining bytes if any (not part of 32-bit TMV)
     if (REMAINING_BYTES > 0) {
         const uint8_t *sram_source_u8 = (const uint8_t *)RAW_SRAM_START_ADDRESS;
         size_t start_remaining_addr = RAW_SRAM_START_ADDRESS + (NUM_SRAM_WORDS * sizeof(uint32_t));
         esp_rom_printf("Remaining bytes from 0x%08X (%zu bytes): ", start_remaining_addr, REMAINING_BYTES);
         for (size_t i = 0; i < REMAINING_BYTES; ++i) {
             esp_rom_printf("%02x ", sram_source_u8[NUM_SRAM_WORDS * sizeof(uint32_t) + i]);
         }
         esp_rom_printf("\n");
     }
 }



// Called on every boot ≥ TMV_BOOT_CYCLES+1 to rebuild the mask and store fresh SRAM.
static void refresh_stable_sram(void) {
    ESP_LOGI(TAG, "Refreshing stable SRAM (boot ≥ %d)…", TMV_BOOT_CYCLES + 1);

    const uint32_t *sram = (const uint32_t*)RAW_SRAM_START_ADDRESS;
    uint8_t mask[STABLE_MASK_SIZE];
    int     count = 0;
    uint8_t boot_count = get_boot_count();

    if (boot_count == TMV_BOOT_CYCLES) {
        //  ----- First “refresh” (boot 6): rebuild mask *and* write fresh SRAM -----
        memset(mask, 0, sizeof(mask));

        for (size_t i = 0; i < NUM_SRAM_WORDS; ++i) {
            int tv_addr = EEPROM_OFFSET_TMV_DATA + i * (sizeof(uint32_t) + 1);
            uint32_t baseline;
            uint8_t  vote;
            EEPROM_get_bytes(tv_addr, &baseline, sizeof(baseline));
            vote = EEPROM_read(tv_addr + sizeof(baseline));

            if (vote == STABLE_VOTE_THRESHOLD) {
                // mark this word as stable
               mask[i / 8] |= (1 << (i % 8));
                // write its fresh SRAM value
                uint32_t fresh = sram[i];
                int sd_addr = EEPROM_OFFSET_STABLE_DATA + count * sizeof(uint32_t);
                esp_rom_printf("Committing to EEPROM @ 0x%04X : 0x%08X\n", sd_addr, fresh);
                EEPROM_put_bytes(sd_addr, &fresh, sizeof(fresh));
                count++;
            }
        }

        // store the mask just once
        EEPROM_put_bytes(EEPROM_OFFSET_STABLE_MASK, mask, STABLE_MASK_SIZE);
        ESP_LOGI(TAG, "  Mask built and %d fresh stable words stored.", count);

    } else {
        // ----- Subsequent boots (7,8,…): reuse the *existing* mask, only refresh data -----
        ESP_LOGI(TAG, "Reusing stable mask; only refreshing data values.");

        // load previously stored mask
        EEPROM_get_bytes(EEPROM_OFFSET_STABLE_MASK, mask, STABLE_MASK_SIZE);

        for (size_t i = 0; i < NUM_SRAM_WORDS; ++i) {
            if (mask[i/8] & (1 << (i%8))) {
                uint32_t fresh = sram[i];
                int sd_addr = EEPROM_OFFSET_STABLE_DATA + count * sizeof(uint32_t);
                esp_rom_printf("Refreshing EEPROM @ 0x%04X : 0x%08X\n", sd_addr, fresh);
                EEPROM_put_bytes(sd_addr, &fresh, sizeof(fresh));
                count++;
            }
        }
        ESP_LOGI(TAG, "  Refreshed %d stable words.", count);
    }
}



 //================ Bootloader Initialization Hook =================
 // This function is called early in the boot process.

 void bootloader_before_init(void) {
     ESP_LOGI(TAG, "=== bootloader_before_init ===");

     // Initialize EEPROM emulation (does not load everything into RAM)
     EEPROM_begin(EEPROM_SIZE);

     

     // Get current boot count
     uint8_t boot_count = get_boot_count();
     uint8_t raw = EEPROM_read(EEPROM_COUNTER_OFFSET);
     if (raw == 0xFF) {
         set_boot_count(0);
         EEPROM_commit();
         boot_count = 0;
     }
     
     uint8_t next_boot_count = boot_count + 1;

     ESP_LOGI(TAG, "Current boot count: %u", boot_count);

     if (boot_count < TMV_BOOT_CYCLES) {
         // Perform TMV processing for the first TMV_BOOT_CYCLES boots
         process_sram_with_tmv(next_boot_count);

         // Increment boot count and commit any modified sector buffer
         set_boot_count(next_boot_count);
         EEPROM_commit();

         if (next_boot_count == TMV_BOOT_CYCLES) {
            refresh_stable_sram();
            EEPROM_commit();
            ESP_LOGI(TAG, "TMV complete. Fresh stable SRAM stored on boot %u.", REFRESH_BOOT_CYCLE);
        }
        
    } else {
        // boots ≥6: either build mask on boot 6, or reuse it on later boots
        refresh_stable_sram();
        set_boot_count(next_boot_count);
        EEPROM_commit();
    }
    
    

     // Set initialized flag if this is the first boot 
     if (!is_initialized()) {
         set_initialized();
         // Commit the initialized flag (which was staged in the buffer)
         EEPROM_commit();
         ESP_LOGI(TAG, "Bootloader initialized flag set.");
     }

     ESP_LOGI(TAG, "=== bootloader_before_init complete ===");
 }

 //================ Bootloader Entry Point =================
 // The main entry function for the bootloader.

 void __attribute__((noreturn)) call_start_cpu0(void) {
     // Initialize the bootloader environment
     if (bootloader_init() != ESP_OK) {
         bootloader_reset(); // Reset if initialization fails
     }

 #ifdef CONFIG_BOOTLOADER_SKIP_VALIDATE_IN_DEEP_SLEEP
     // Handle deep sleep wake up if configured
     bootloader_utility_load_boot_image_from_deep_sleep();
 #endif

     // Initialize EEPROM emulation (does not load everything into RAM)
     EEPROM_begin(EEPROM_SIZE);
     // Perform our custom initialization (SRAM read and TMV/extraction)
     bootloader_before_init();

     // Select the application partition to boot from
     bootloader_state_t bs = {0};
     int idx = select_partition_number(&bs);
     if (idx == INVALID_INDEX) {
         bootloader_reset(); // Reset if partition selection fails
     }

     // Print a welcome message 
     esp_rom_printf("[%s] %s\n", TAG, CONFIG_EXAMPLE_BOOTLOADER_WELCOME_MESSAGE);

     // Load and jump to the selected application image
     bootloader_utility_load_boot_image(&bs, idx);

     // This loop should theoretically never be reached if the application loads successfully
     while (true) { }
 }

 //================ Partition Selection & sbrk =================
 // Standard bootloader functions for partition table handling and sbrk.

 static int select_partition_number(bootloader_state_t *bs) {
     if (!bootloader_utility_load_partition_table(bs)) {
         ESP_LOGE(TAG, "Partition table load error");
         return INVALID_INDEX;
     }
     return bootloader_utility_get_selected_boot_partition(bs);
 }

 #if CONFIG_LIBC_NEWLIB
 // sbrk implementation for newlib in the bootloader
 struct _reent *__getreent(void) { return _GLOBAL_REENT; }

 #define BOOTLOADER_HEAP_SIZE 4096 //  Bootloader heap size
 static char heap[BOOTLOADER_HEAP_SIZE];
 static char *heap_end = heap;

 caddr_t _sbrk(int incr) {
     char *prev = heap_end;
     if ((heap_end + incr) - heap > BOOTLOADER_HEAP_SIZE) {
         errno = ENOMEM;
         return (caddr_t)-1;
     }
     heap_end += incr;
     return (caddr_t)prev;
 }
 #endif
