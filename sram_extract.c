/*

* SPDX-License-Identifier: Apache-2.0

*/




#include <stdbool.h>

#include "esp_log.h"

#include "esp_rom_sys.h"

#include "bootloader_init.h"

#include "bootloader_utility.h"

#include "bootloader_common.h"

#include "bootloader_hooks.h"




// SRAM partition ranges

#define SRAM1_START_ADDRESS 0x3FC88000

#define SRAM1_END_ADDRESS 0x3FCFFFFF

#define SRAM2_START_ADDRESS 0x40370000

#define SRAM2_END_ADDRESS 0x403DFFFF

#define SRAM_CHUNK_SIZE 0x100 // Adjust this for each read cycle size




static const char *TAG = "boot";




static int select_partition_number(bootloader_state_t *bs);

static int selected_boot_partition(const bootloader_state_t *bs);




// Function to convert an integer to a binary string

static void int_to_binary_str(uint32_t value, char *buffer,
size_t buffer_size) {

for (int i = 31; i >= 0; i--) {

buffer[31 - i] = (value & (1 << i)) ?
'1' : '0';

}

buffer[32] = '\0';

}




// Function to print SRAM content in binary format for a given range

static void print_sram_content(uint32_t start_address, uint32_t end_address)
{

uint32_t *sram_start = (uint32_t *)start_address;

uint32_t *sram_end = (uint32_t *)end_address;

ESP_LOGI(TAG, "Starting to print SRAM content from 0x%08X to 0x%08X:", start_address,
end_address);

 

uint32_t *ptr;

uint32_t chunks_printed = 0;

char binary_str[33];




for (ptr = sram_start; ptr <= sram_end; ptr += SRAM_CHUNK_SIZE / sizeof(uint32_t))
{

uint32_t max_elements = SRAM_CHUNK_SIZE / sizeof(uint32_t);




// Ensure we do not exceed the end address in the final chunk

if ((ptr + max_elements - 1) > sram_end) {

max_elements = sram_end - ptr + 1;

}




for (uint32_t i = 0; i < max_elements; i++) {

int_to_binary_str(*(ptr + i), binary_str, sizeof(binary_str));

ESP_LOGI(TAG, "Address: %p, Content: %s", (void *)(ptr
+ i), binary_str);

}




chunks_printed++;




// Delay between chunks to reduce CPU load

esp_rom_delay_us(50000); // Adjust delay based on desired timing

}




ESP_LOGI(TAG, "Finished printing SRAM content across %d chunks for range 0x%08X to 0x%08X.",

chunks_printed, start_address, end_address);

}




/*

* Initializes bootloader

*/

void __attribute__((noreturn)) call_start_cpu0(void) {

if (bootloader_before_init) {

bootloader_before_init();

}




if (bootloader_init() != ESP_OK) {

bootloader_reset();

}




// Print content of both SRAM partitions

print_sram_content(SRAM1_START_ADDRESS, SRAM1_END_ADDRESS);

print_sram_content(SRAM2_START_ADDRESS, SRAM2_END_ADDRESS);




if (bootloader_after_init) {

bootloader_after_init();

}




bootloader_state_t bs = {0};

int boot_index = select_partition_number(&bs);




if (boot_index == INVALID_INDEX) {

bootloader_reset();

}




bootloader_utility_load_boot_image(&bs, boot_index);

}




// Partition selection

static int select_partition_number(bootloader_state_t *bs) {

if (!bootloader_utility_load_partition_table(bs)) {

ESP_LOGE(TAG, "load partition table error!");

return INVALID_INDEX;

}

return selected_boot_partition(bs);

}




// Boot partition selection logic

static int selected_boot_partition(const bootloader_state_t *bs)
{

int boot_index = bootloader_utility_get_selected_boot_partition(bs);




if (boot_index == INVALID_INDEX) {

return boot_index;

}




if (esp_rom_get_reset_reason(0) != RESET_REASON_CORE_DEEP_SLEEP) {

#ifdef CONFIG_BOOTLOADER_FACTORY_RESET

bool reset_level = CONFIG_BOOTLOADER_FACTORY_RESET_PIN_HIGH;

if (bootloader_common_check_long_hold_gpio_level(

CONFIG_BOOTLOADER_NUM_PIN_FACTORY_RESET, 

CONFIG_BOOTLOADER_HOLD_TIME_GPIO, 

reset_level) == GPIO_LONG_HOLD) {

 

ESP_LOGI(TAG, "Factory reset detected");

bootloader_common_erase_part_type_data(

CONFIG_BOOTLOADER_DATA_FACTORY_RESET, 

CONFIG_BOOTLOADER_OTA_DATA_ERASE);

return bootloader_utility_get_selected_boot_partition(bs);

}

#endif // CONFIG_BOOTLOADER_FACTORY_RESET

}




return boot_index;

}




// Return reent struct if newlib functions are linked to bootloader

struct _reent *__getreent(void) {

return _GLOBAL_REENT;

}
