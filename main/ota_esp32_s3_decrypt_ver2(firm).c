/*
 * Firmware +  secure update system for ESP32-S3 DevKitC-1 WROOM-1 N8R2.
 *
 * This firmware integrates:
 *  Firmware ESP32_Switch_v2 with 2 wifi switchs and a time based kill all switch.
 * 1. Wi-Fi AP mode for local control
 * 2. Web server for relay control 
 * 3. Wi-Fi STA mode for connecting to an external network
 * 4. Secure OTA update logic (receive, decrypt, write firmware)
 * 5. Endpoint to serve stable SRAM data for key enrollment (Over HTTPS)
 *
 * The device will operate as both a Wi-Fi Access Point (for clients to connect and control the relay)
 * and a Wi-Fi Station (to connect to an external network for OTA updates).
 * 
 *  Secure OTA update mechanism:
 * - Uses a unique device fingerprint (stable SRAM data) for key derivation.
 * - Firmware updates are AES-256-CBC encrypted on the PC server side using a key derived from this fingerprint.
 * - The device re-derives the key using its local stable SRAM data and public helper data received with the firmware.
 * - Only if the keys match (implying a valid fingerprint and firmware) is the update decrypted successfully.
 *
 * - Reception and verification of a digital signature from the PC server for OTA updates.
 * - Uses a unique, random IV for AES-256-CBC decryption, received from the PC server.
 * - (Assumes PC server signs the plaintext firmware before encryption and sends the signature.)
 *
 * ********** TO USE ***********
 * Set the Definitions for Wi-Fi STA Mode & OTA @LINES: 168 -169 
 * #define WIFI_STA_SSID     "Your Wi-Fi network SSID"
 * #define WIFI_STA_PASS     "Your Wi-Fi network password"
 *
 * Set the Definitions for Wi-Fi AP Mode (ESP32 switch) @LINES: 73-74
 * #define WIFI_AP_SSID      "ESP32_Switch_v1" (default values)
 *  #define WIFI_AP_PASS      "12345678" (default values)
 *
 * 
 * secure_updates_using_sram_puf\main\certs\ conatiains keys and certificates for secure OTA updates.
 *
 */

 #include <string.h>
 #include <stdio.h>
 #include <stdlib.h>
 #include <stdint.h>
 #include <stdbool.h>
 #include <arpa/inet.h>             // ntohl()

 #include "freertos/FreeRTOS.h"
 #include "freertos/task.h"
 #include "freertos/event_groups.h"
 #include "freertos/timers.h"       // Required for FreeRTOS Timers

 #include "esp_system.h"
 #include "esp_log.h"
 #include "nvs_flash.h"
 #include "esp_netif.h"
 #include "esp_event.h"
 #include "esp_wifi.h"
 #include "esp_http_server.h"
 #include "esp_ota_ops.h"
 #include "esp_flash.h"             // Required for esp_flash_read
 #include "driver/gpio.h"           // For GPIO control (relay)
 #include "esp_mac.h"               // Required for MACSTR and MAC2STR
 #include "esp_https_server.h"      // Required for HTTPS server for OTA

//  MbedTLS includes for signature verification and SHA256
#include "mbedtls/pk.h"      // For public key context
#include "mbedtls/sha256.h"  // For SHA256 hashing
#include "mbedtls/error.h"   // For mbedtls_strerror (helpful for debugging errors)
#include "mbedtls/md.h"      // For generic MD context (optional, but good for algorithm flexibility)
#include "mbedtls/rsa.h"     // Required for mbedtls_rsa_context and mbedtls_rsa_set_padding


 // --- Definitions for Wi-Fi AP Mode  ---
 #define WIFI_AP_SSID      "ESP32_Switch_v2"
 #define WIFI_AP_PASS      "12345678"
 #define MAX_STA_CONN      4

 // Define the GPIO for the relay (or any output device)
 #define RELAY_GPIO     GPIO_NUM_2
 static bool relay_state = false; // Initial state of the relay (will be loaded from NVS)

 // Define the GPIO for the second relay
 #define RELAY_GPIO_2   GPIO_NUM_4 //  GPIO pin
 static bool relay_state_2 = false; // Initial state of the second relay (will be loaded from NVS)

 // --- NVS Definitions for State Persistence ---
 #define NVS_NAMESPACE   "relay_states"
 #define NVS_KEY_RELAY_1 "relay_1_state"
 #define NVS_KEY_RELAY_2 "relay_2_state"

 // HTML content for the web page with a toggle button
 static const char* html_page = \
     "<!DOCTYPE html>\n" \
     "<html>\n" \
     "<head>\n" \
     "<title>ESP32 Relay 1 Control for Wifi Switch 1</title>\n" \
     "<meta charset='utf-8'>\n" \
     "<meta name='viewport' content='width=device-width, initial-scale=1.0'>\n" \
     "<style>\n" \
     "  body { font-family: Arial, sans-serif; margin: 20px; background-color: #f4f4f4; color: #333; text-align: center; }\n" \
     "  h1 { color: #0056b3; }\n" \
     "  p { font-size: 1.2em; }\n" \
     "  button { padding: 15px 30px; font-size: 1.5em; color: white; background-color: #007bff; border: none; border-radius: 8px; cursor: pointer; transition: background-color 0.3s ease; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }\n" \
     "  button:hover { background-color: #0056b3; }\n" \
     "  #relayState, #relayState2 { font-weight: bold; color: #d9534f; }\n" \
     "  #relayState.ON, #relayState2.ON { color: #5cb85c; }\n" \
     "</style>\n" \
     "<script>\n" \
     "function updateRelayStateUI(relayId, state) {\n" \
     "  const relayStateElement = document.getElementById(relayId);\n" \
     "  relayStateElement.innerText = state;\n" \
     "  if (state === 'ON') {\n" \
     "    relayStateElement.classList.add('ON');\n" \
     "  } else {\n" \
     "    relayStateElement.classList.remove('ON');\n" \
     "  }\n" \
     "}\n" \
     "function fetchRelayState(relayNum) {\n" \
     "  fetch('/get_state' + (relayNum === 1 ? '' : '2'))\n" \
     "    .then(response => response.text())\n" \
     "    .then(data => {\n" \
     "      updateRelayStateUI('relayState' + (relayNum === 1 ? '' : '2'), data);\n" \
     "    });\n" \
     "}\n" \
     "function toggleRelay(relayNum) {\n" \
     "  fetch('/switch' + (relayNum === 1 ? '' : '2'))\n" \
     "    .then(response => response.text())\n" \
     "    .then(data => {\n" \
     "      updateRelayStateUI('relayState' + (relayNum === 1 ? '' : '2'), data);\n" \
     "    });\n" \
     "}\n" \
     "function killAllSwitches() {\n" \
     "  const killStatusElement = document.getElementById('killStatus');\n" \
     "  killStatusElement.innerText = 'Timer started. Switches will turn OFF in 1 minute...';\n" \
     "  fetch('/kill_all_switches')\n" \
     "    .then(response => response.text())\n" \
     "    .then(data => {\n" \
     "      console.log(data);\n" \
     "      setTimeout(() => {\n" \
     "          // Directly update UI to OFF, as server-side timer will turn off relays\n" \
     "          updateRelayStateUI('relayState', 'OFF');\n" \
     "          updateRelayStateUI('relayState2', 'OFF');\n" \
     "          killStatusElement.innerText = 'Switches should now be OFF.'; \n" \
     "      }, 61000); // Wait a bit more than 60 seconds for server response and state update\n" \
     "    })\n" \
     "    .catch(error => {\n" \
     "      console.error('Error starting kill switch timer:', error);\n" \
     "      killStatusElement.innerText = 'Error starting timer.';\n" \
     "    });\n" \
     "}\n" \
     "window.onload = () => { fetchRelayState(1); fetchRelayState(2); };\n" \
     "</script>\n" \
     "</head>\n" \
     "<body>\n" \
     "<h1>ESP32 Relay 1 Control for Wifi Switch 1</h1>\n" \
     "<p>Current State: <span id='relayState'>Loading...</span></p>\n" \
     "<button onclick='toggleRelay(1)'>Toggle Switch 1</button>\n" \
     "<h1 style='margin-top: 30px;'>ESP32 Relay 2 Control for Wifi Switch 2</h1>\n" \
     "<p>Current State: <span id='relayState2'>Loading...</span></p>\n" \
     "<button onclick='toggleRelay(2)'>Toggle Switch 2</button>\n" \
     "<h1 style='margin-top: 30px;'>Master Control</h1>\n" \
     "<button onclick='killAllSwitches()' style='background-color: #dc3545;'>Kill All Switches (1 min)</button>\n" \
     "<p id='killStatus' style='font-size: 1em; color: #666; margin-top: 10px;'></p>\n" \
     "</body>\n" \
     "</html>";


 // --- Definitions for Wi-Fi STA Mode & OTA ---
 #define WIFI_STA_SSID     "Cybernet" // Your Wi-Fi network SSID
 #define WIFI_STA_PASS     "cyberghost$6932#" // Your Wi-Fi network password

 #define CONNECTED_BIT    BIT0
 #define AES_BLOCK_SIZE   16
 #define OTA_BUF_SIZE     1024
 #define MIN(a,b)         ((a)<(b)?(a):(b)) // Redefined here to ensure it's available
 #define KEY_SIZE         32
 static bool   key_ready = false;
 static uint8_t derived_key[KEY_SIZE]; // Derived AES-256 key
 // This MUST be a global static variable for CBC mode to work correctly across blocks.
 

 // --- Stable SRAM Data Location in Flash (Matching Bootloader EEPROM Layout) ---
 // These definitions MUST matches bootloader (bootloader_start.c)
 #define EEPROM_FLASH_BASE 0x100000 // Flash base address for EEPROM emulation.
                                    

 // Define the contiguous SRAM range size in 32-bit words used for TMV.
 // This MUST match NUM_SRAM_WORDS from your bootloader code.
 // Range: 0x3FCEB700 to 0x3FCED70C (inclusive)
 // Size in bytes: (0x3FCED70C - 0x3FCEB700) + 1 = 8204 bytes
 // Size in 32-bit words: 8204 / 4 = 2051 words
 #define NUM_SRAM_WORDS_TMV ((((0x3FCED70C - 0x3FCEB700) + 1) / sizeof(uint32_t)))

 // Calculate the size of the Stable Mask Area in bytes.
 #define STABLE_MASK_SIZE_BYTES ((NUM_SRAM_WORDS_TMV + 7) / 8)

 // Define the flash offset where the Stable Data is stored.
 // This MUST match EEPROM_OFFSET_STABLE_DATA from your bootloader code.
 // EEPROM_OFFSET_STABLE_DATA = EEPROM_OFFSET_TMV_DATA + TMV_DATA_SIZE
 // TMV_DATA_SIZE = NUM_SRAM_WORDS * (sizeof(uint32_t) + sizeof(uint8_t))
 #define FLASH_OFFSET_STABLE_DATA (EEPROM_FLASH_BASE + (NUM_SRAM_WORDS_TMV * (sizeof(uint32_t) + sizeof(uint8_t))))

 // FLASH_OFFSET_STABLE_MASK must skip TMV data *and* the full Stable-Data area:
 #define FLASH_OFFSET_STABLE_MASK \
     (EEPROM_FLASH_BASE +                             \
       (NUM_SRAM_WORDS_TMV * (sizeof(uint32_t)+1)) /* TMV_DATA_SIZE */  \
       + (NUM_SRAM_WORDS_TMV * sizeof(uint32_t))     /* STABLE_DATA_SIZE_MAX */)


 static const char *TAG = "COMBINED_FW";
 static EventGroupHandle_t wifi_event_group;

 // FreeRTOS timer handle for "kill all switches" functionality
 static TimerHandle_t kill_switches_timer = NULL;

 // --- Embedded TLS Certificates and Private Key for HTTPS Server---
// Using direct _binary_ symbols generated by objcopy for certs in CMakeLists.txt
extern const unsigned char _binary_servercert_pem_start[];
extern const unsigned char _binary_servercert_pem_end[];
extern const unsigned char _binary_prvtkey_pem_start[];
extern const unsigned char _binary_prvtkey_pem_end[];

// Embedded Public Key for Server Signature Verification
extern const unsigned char _binary_esp32_app_signing_public_key_pem_start[];
extern const unsigned char _binary_esp32_app_signing_public_key_pem_end[];


 // --- Wi-Fi Event Handler for STA Mode ---
 static void on_wifi_event(void* arg, esp_event_base_t event_base, int32_t event_id, void* event_data) {
     if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
         esp_wifi_connect();
     } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
         ESP_LOGW(TAG, "Wi-Fi STA disconnected, reconnecting...");
         esp_wifi_connect();
     } else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
         ip_event_got_ip_t* ip_event_data = (ip_event_got_ip_t*) event_data;
         ESP_LOGI(TAG, "Wi-Fi STA got IP: " IPSTR, IP2STR(&ip_event_data->ip_info.ip));
         xEventGroupSetBits(wifi_event_group, CONNECTED_BIT);
     } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_AP_STACONNECTED) {
         wifi_event_ap_staconnected_t* event_ap_sta_connected_data = (wifi_event_ap_staconnected_t*) event_data;
         ESP_LOGI(TAG, "station "MACSTR" join, AID=%d",
                  MAC2STR(event_ap_sta_connected_data->mac), event_ap_sta_connected_data->aid);
     } else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_AP_STADISCONNECTED) {
         wifi_event_ap_stadisconnected_t* event_ap_sta_disconnected_data = (wifi_event_ap_stadisconnected_t*) event_data;
         ESP_LOGI(TAG, "station "MACSTR" leave, AID=%d",
                  MAC2STR(event_ap_sta_disconnected_data->mac), event_ap_sta_disconnected_data->aid);
     }
 }

 // --- Combined Wi-Fi Initialization (AP + STA) ---
 static void wifi_init_apsta(const char* sta_ssid, const char* sta_pass,
                             const char* ap_ssid, const char* ap_pass) {
     ESP_ERROR_CHECK(esp_netif_init());
     wifi_event_group = xEventGroupCreate();
     ESP_ERROR_CHECK(esp_event_loop_create_default());

     // Register event handlers for both STA and AP events
     ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &on_wifi_event, NULL));
     ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &on_wifi_event, NULL));

     // Default Wi-Fi AP and STA network interfaces
     esp_netif_create_default_wifi_ap();
     esp_netif_create_default_wifi_sta();

     wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
     ESP_ERROR_CHECK(esp_wifi_init(&cfg));

     // Configure STA mode
     wifi_config_t sta_config = {
         .sta = {
             .ssid = "", // Will be set by strncpy
             .password = "", // Will be set by strncpy
             .threshold.authmode = WIFI_AUTH_WPA2_PSK,
             .pmf_cfg = {.capable = true, .required = false},
         },
     };
     strncpy((char*)sta_config.sta.ssid, sta_ssid, sizeof(sta_config.sta.ssid) - 1);
     strncpy((char*)sta_config.sta.password, sta_pass, sizeof(sta_config.sta.password) - 1);

     // Configure AP mode
     wifi_config_t ap_config = {
         .ap = {
             .ssid = "", // Will be set by strncpy
             .ssid_len = 0, // Will be set by strlen
             .channel = 1,
             .password = "", // Will be set by strncpy
             .max_connection = MAX_STA_CONN,
             .authmode = WIFI_AUTH_WPA_WPA2_PSK,
         },
     };
     strncpy((char*)ap_config.ap.ssid, ap_ssid, sizeof(ap_config.ap.ssid) - 1);
     ap_config.ap.ssid_len = strlen(ap_ssid);
     strncpy((char*)ap_config.ap.password, ap_pass, sizeof(ap_config.ap.password) - 1);

     if (strlen(ap_pass) == 0) {
         ap_config.ap.authmode = WIFI_AUTH_OPEN;
     }

     ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
     ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap_config));
     ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &sta_config));
     ESP_ERROR_CHECK(esp_wifi_start());

     ESP_LOGI(TAG, "Wi-Fi AP started. SSID:%s password:%s channel:%d",
              ap_config.ap.ssid, ap_config.ap.password, ap_config.ap.channel);

     ESP_LOGI(TAG, "Wi-Fi STA connecting to SSID: %s...", sta_config.sta.ssid);
     EventBits_t bits = xEventGroupWaitBits(
         wifi_event_group, CONNECTED_BIT, pdFALSE, pdTRUE, pdMS_TO_TICKS(10000) // Wait up to 10 seconds for STA IP
     );
     if (!(bits & CONNECTED_BIT)) {
         ESP_LOGW(TAG, "Failed to connect to Wi-Fi STA within timeout. Continuing without STA IP.");
     }
 }

 // --- Extended Golay + FNV-1a key derivation (Secure Sketch Reproduction) ---
 #define GOLAY_N 24
 #define GOLAY_K 12
 static const uint16_t Gmat[GOLAY_K] = {
     0b111100111010,0b111001110100,0b110011101000,0b100111010000,
     0b001110100001,0b011101000010,0b111010000100,0b110100001000,
     0b101000100001,0b010000100011,0b100001000110,0b000010001101
 };

 static uint32_t fnv_hash;

 static void fnv1a_init(void) {
     fnv_hash = 2166136261u;
 }

 static inline uint32_t fnv1a_update8(uint32_t hash, uint8_t byte) {
     hash ^= byte;
     hash *= 16777619u;
     return hash;
 }

 static void expand_hash_to_key(uint32_t hash_in, uint8_t *key_out) {
     uint32_t current_seed = hash_in;
     for (int i = 0; i < KEY_SIZE / 4; ++i) {
         current_seed = fnv1a_update8(current_seed, (uint8_t)i);
         key_out[i*4 + 0] = (uint8_t)((current_seed >> 24) & 0xFF);
         key_out[i*4 + 1] = (uint8_t)((current_seed >> 16) & 0xFF);
         key_out[i*4 + 2] = (uint8_t)((current_seed >> 8) & 0xFF);
         key_out[i*4 + 3] = (uint8_t)(current_seed & 0xFF);
     }
 }


 static uint16_t compute_syndrome(uint32_t rec) {
     uint16_t data   = rec >> 12;
     uint16_t parity = rec & 0x0FFF;
     uint16_t pcalc  = 0;
     for (int i = 0; i < GOLAY_K; ++i) {
         if (data & (1U<<i)) pcalc ^= Gmat[i];
     }
     return parity ^ pcalc;
 }

 static uint32_t brute_golay(uint32_t rec) {
    uint16_t s = compute_syndrome(rec);
    if (s == 0) {
        return rec;
    }
    // Weight 1 errors
    for (int i = 0; i < GOLAY_N; i++) {
        uint32_t e = 1U << i;
        if (compute_syndrome(e) == s) {
            return rec ^ e;
        }
    }
    // Weight 2 errors
    for (int i = 0; i < GOLAY_N; i++) {
        for (int j = i + 1; j < GOLAY_N; j++) {
            uint32_t e = (1U << i) | (1U << j);
            if (compute_syndrome(e) == s) {
                return rec ^ e;
            }
        }
    }
    // Weight 3 errors
    for (int i = 0; i < GOLAY_N; i++) {
        for (int j = i + 1; j < GOLAY_N; j++) {
            for (int k = j + 1; k < GOLAY_N; k++) {
                uint32_t e = (1U << i) | (1U << j) | (1U << k);
                if (compute_syndrome(e) == s) {
                    return rec ^ e;
                }
            }
        }
    }
    // Weight 4 errors
    for (int i = 0; i < GOLAY_N; i++) {
        for (int j = i + 1; j < GOLAY_N; j++) {
            for (int k = j + 1; k < GOLAY_N; k++) {
                for (int l = k + 1; l < GOLAY_N; l++) {
                    uint32_t e = (1U << i) | (1U << j) | (1U << k) | (1U << l);
                    if (compute_syndrome(e) == s) {
                        return rec ^ e;
                    }
                }
            }
        }
    }
    return rec; // Return unchanged if no correction found
 }


 // Helper function to read a specified number of bits from a byte array (MSB first packed)
 // This function is identical to the one on the PC side.
 static uint16_t read_bits_msb_first(const uint8_t *byte_array, size_t array_len, size_t bit_offset, int num_bits) {
    if (num_bits > 16 || num_bits <= 0) { // Limit to uint16_t return
        ESP_LOGE(TAG, "read_bits_msb_first error: num_bits (%d) out of range (1-16).", num_bits);
        return 0;
    }

    size_t start_byte_idx = bit_offset / 8;
    size_t start_bit_in_byte = bit_offset % 8;

    uint32_t temp_combined_bytes = 0; // Use uint32_t to safely hold up to 3 bytes for extraction

    // Read up to 3 bytes to cover the 'num_bits' value that might span byte boundaries.
    // A 12-bit value can span 2 or 3 bytes (e.g., 1 bit from byte0, 8 from byte1, 3 from byte2).
    // Placing them into a 24-bit window within temp_combined_bytes.
    if (start_byte_idx < array_len) {
        temp_combined_bytes |= (uint32_t)byte_array[start_byte_idx] << 16;
    }
    if (start_byte_idx + 1 < array_len) {
        temp_combined_bytes |= (uint32_t)byte_array[start_byte_idx + 1] << 8;
    }
    if (start_byte_idx + 2 < array_len) {
        temp_combined_bytes |= (uint32_t)byte_array[start_byte_idx + 2];
    }

    // Shift left to align the start of our desired 'num_bits' (which are MSB-first)
    // to the most significant position of the 24-bit window in temp_combined_bytes.
    temp_combined_bytes <<= start_bit_in_byte;

    // Now, the 'num_bits' we want are at the most significant part of 'temp_combined_bytes'.
    // Shift right to move them to the LSB, and mask to get only those bits.
    // The mask (1u << num_bits) - 1 creates a mask like 0x0FFF for 12 bits.
    uint16_t result = (uint16_t)((temp_combined_bytes >> (24 - num_bits)) & ((1u << num_bits) - 1));

    return result;
 }


/**
 * @brief Regenerates the AES key using the received public helper data and stored STABLE SRAM data from flash.
 * Implements the Reproduction phase of the Secure Sketch using only stable bits.
 *
 * @param public_helper The received public helper data (P).
 * @param helper_len The length of the public helper data in bytes.
 * @param challenge_indices Array of indices indicating which 12-bit shares to use for key derivation.
 * @param num_challenge_shares Number of shares in the challenge_indices array.
 * @return ESP_OK on successful key regeneration, ESP_FAIL otherwise.
 */
static esp_err_t derive_key_from(const uint8_t *public_helper, size_t helper_len,
    const uint16_t *challenge_indices, size_t num_challenge_shares) {
ESP_LOGI(TAG, "Regenerating key from %u bytes of helper data and %zu challenge shares...", (unsigned)helper_len, num_challenge_shares);

// 1) Read stable mask from flash
uint8_t stable_mask[STABLE_MASK_SIZE_BYTES];
if (esp_flash_read(NULL, stable_mask, FLASH_OFFSET_STABLE_MASK, STABLE_MASK_SIZE_BYTES) != ESP_OK) {
ESP_LOGE(TAG, "Failed to read stable mask from flash.");
return ESP_FAIL;
}

// 2) Determine the number of stable words from helper length
size_t num_total_stable_words = helper_len / 3; // Total number of stable words used on PC
if (helper_len % 3 != 0) {
ESP_LOGE(TAG, "Helper length %u is not a multiple of 3. Aborting key derivation.", (unsigned)helper_len);
return ESP_FAIL;
}
ESP_LOGI(TAG, "Assuming %zu total stable 32-bit words based on helper data from PC.", num_total_stable_words);

// 3) Allocate buffer for the full reconstructed secret shares (ESP32's equivalent of PC's full_stable_secret)
// This buffer will hold all 12-bit shares derived from all *stable* words.
size_t full_reproduced_secret_bits  = num_total_stable_words * GOLAY_K;
size_t full_reproduced_secret_bytes = (full_reproduced_secret_bits + 7) / 8;
uint8_t *full_reproduced_secret = calloc(1, full_reproduced_secret_bytes);
if (!full_reproduced_secret) {
ESP_LOGE(TAG, "Failed to allocate memory for full reproduced secret buffer.");
return ESP_ERR_NO_MEM;
}

// 4) Process each stable word to build the full_reproduced_secret buffer
size_t helper_off = 0;
size_t full_secret_bit_pack_off = 0; // Bit offset for packing into full_reproduced_secret
size_t stable_word_counter_for_flash_read = 0; // Counter for stable words *read from flash*

// Iterate through all possible TMV words, but only process those marked as stable
for (size_t i = 0; i < NUM_SRAM_WORDS_TMV && stable_word_counter_for_flash_read < num_total_stable_words; ++i) {
// Check if the current word (index i) is marked as stable in the mask
if (!((stable_mask[i >> 3] >> (i & 7)) & 1)) {
continue;  // Skip if not stable
}

// This is the (stable_word_counter_for_flash_read)-th stable word. Read it from flash.
uint8_t word_bytes[4];
// Address in FLASH_OFFSET_STABLE_DATA depends on the sequential stable word count
uint32_t addr = FLASH_OFFSET_STABLE_DATA + stable_word_counter_for_flash_read * sizeof(uint32_t);

if (esp_flash_read(NULL, word_bytes, addr, sizeof(word_bytes)) != ESP_OK) {
ESP_LOGE(TAG, "Failed to read stable word bytes #%u (TMV index %u) from flash.", (unsigned)stable_word_counter_for_flash_read, (unsigned)i);
free(full_reproduced_secret);
return ESP_FAIL;
}
// Reconstruct the 32-bit word in BIG-ENDIAN order (as stored by bootloader and expected by PC)
uint32_t w32_be = ((uint32_t)word_bytes[3] << 24) | ((uint32_t)word_bytes[2] << 16) |
((uint32_t)word_bytes[1] << 8) | (uint32_t)word_bytes[0];

// Take the top 24 bits of the BIG-ENDIAN word (this matches PC's extraction)
uint32_t w24 = w32_be >> 8;

// Read 24-bit public helper block from the received helper data
uint32_t p = (public_helper[helper_off] << 16)
| (public_helper[helper_off+1] << 8)
|  public_helper[helper_off+2];
helper_off += 3;

// Compute received word y = w24 XOR p, and decode y
uint32_t y  = w24 ^ p;
// Error Detection Logging
uint16_t syndrome = compute_syndrome(y);
if (syndrome != 0) {
ESP_LOGW(TAG, "Block %zu: Received word 0x%06lX, Syndrome 0x%04X (Errors Detected)", i, y, syndrome);
} else {
ESP_LOGI(TAG, "Block %zu: Received word 0x%06lX, Syndrome 0x%04X (No Errors Detected)", i, y, syndrome);
}
uint32_t cw = brute_golay(y);
// Errors corrected Logging
ESP_LOGI(TAG, "Block %zu: Decoded codeword 0x%06lX", i, cw);
uint16_t s_prime = (uint16_t)(cw >> GOLAY_K); // Extract the top 12 bits (the reproduced share)

// Pack this 12-bit share into full_reproduced_secret (MSB first)
for (int b = 0; b < GOLAY_K; ++b) {
if (s_prime & (1u << (GOLAY_K - 1 - b))) { // Check bits from MSB to LSB of the 12-bit share
size_t bitpos = full_secret_bit_pack_off + b;
if ((bitpos >> 3) < full_reproduced_secret_bytes) {
full_reproduced_secret[bitpos >> 3] |= (1 << (7 - (bitpos & 7))); // Place bit MSB first within the byte
} else {
ESP_LOGE(TAG, "Warning: Attempted to write bit out of bounds for full_reproduced_secret.");
}
}
}
full_secret_bit_pack_off += GOLAY_K; // Advance bit offset by 12 bits

stable_word_counter_for_flash_read++; // Increment the count of processed stable words
}

// Verify that we processed the expected number of stable words
if (stable_word_counter_for_flash_read != num_total_stable_words) {
ESP_LOGE(TAG, "Processed %u stable words, expected %u based on helper data. Key derivation mismatch.",
(unsigned)stable_word_counter_for_flash_read, (unsigned)num_total_stable_words);
free(full_reproduced_secret);
return ESP_FAIL;
}

ESP_LOGI(TAG, "Full Reproduced Secret Buffer (%zu bytes):", full_reproduced_secret_bytes);
ESP_LOG_BUFFER_HEXDUMP(TAG, full_reproduced_secret, full_reproduced_secret_bytes, ESP_LOG_INFO);


// 5) Allocate buffer for challenge-selected bits (ESP32's challenge_selected_secret)
size_t challenge_secret_bits = num_challenge_shares * GOLAY_K;
size_t challenge_secret_bytes = (challenge_secret_bits + 7) / 8;
uint8_t *challenge_selected_secret = calloc(1, challenge_secret_bytes);
if (!challenge_selected_secret) {
ESP_LOGE(TAG, "Failed to allocate memory for challenge_selected_secret.");
free(full_reproduced_secret);
return ESP_ERR_NO_MEM;
}

// 6) Populate challenge_selected_secret using challenge_indices and full_reproduced_secret
size_t current_bit_offset = 0;
for (size_t i = 0; i < num_challenge_shares; ++i) {
uint16_t share_idx = challenge_indices[i];
size_t source_bit_offset = share_idx * GOLAY_K; // Bit offset in full_reproduced_secret

// Read the 12-bit share from the full_reproduced_secret buffer
uint16_t s_share_extracted = read_bits_msb_first(full_reproduced_secret, full_reproduced_secret_bytes, source_bit_offset, GOLAY_K);

// Pack this 12-bit share into challenge_selected_secret (MSB first)
for (int b = 0; b < GOLAY_K; ++b) {
if (s_share_extracted & (1u << (GOLAY_K - 1 - b))) { // Check bits from MSB to LSB
size_t dest_bit_pos = current_bit_offset + b;
if ((dest_bit_pos >> 3) < challenge_secret_bytes) {
challenge_selected_secret[dest_bit_pos >> 3] |= (1 << (7 - (dest_bit_pos & 7))); // Place bit MSB first within the byte
} else {
ESP_LOGE(TAG, "Warning: Attempted to write bit out of bounds for challenge_selected_secret.");
}
}
}
current_bit_offset += GOLAY_K;
}
free(full_reproduced_secret); // Done with the full buffer

ESP_LOGI(TAG, "Challenge-Selected Secret Buffer (%zu bytes):", challenge_secret_bytes);
ESP_LOG_BUFFER_HEXDUMP(TAG, challenge_selected_secret, challenge_secret_bytes, ESP_LOG_INFO);


// 7) Derive 32-byte AES key via FNV-1a over filtered and truncated bytes of challenge_selected_secret
fnv1a_init(); // Initializes fnv_hash

size_t bytes_processed_for_hash = 0;
for (size_t byte_idx = 0; byte_idx < challenge_secret_bytes; ++byte_idx) {
uint8_t current_byte = challenge_selected_secret[byte_idx];
fnv_hash = fnv1a_update8(fnv_hash, current_byte);
bytes_processed_for_hash++;
}

ESP_LOGI(TAG, "FNV hashing completed over %zu bytes from challenge-selected shares.",
bytes_processed_for_hash);

free(challenge_selected_secret);

// 8) Expand 32-bit hash to 32-byte key
expand_hash_to_key(fnv_hash, derived_key);

key_ready = true;
ESP_LOGI(TAG, "Derived AES Key (32 bytes):");
ESP_LOG_BUFFER_HEXDUMP(TAG, derived_key, KEY_SIZE, ESP_LOG_INFO);

ESP_LOGI(TAG, "Key regeneration successful.");
return ESP_OK;
}

 // --- Tiny-AES-c inline implementation (Decryption) ---

 static const uint8_t sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16
  };

  static const uint8_t inv_sbox[256] = {
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d
  };
   // AES-256 Rcon constants (one byte each round)
   static const uint8_t Rcon[15] = {
       0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,
       0x1B,0x36,0x6C,0xD8,0xAB,0x4D,0x9A
   };

    // Function Prototypes for AES decryption components
    static void KeyExpansion(const uint8_t *key, uint8_t *roundKeys);
    static void aes_add_round_key(uint8_t state[16], const uint8_t *rk);
    static uint8_t xtime(uint8_t x);
    static uint8_t mul(uint8_t a, uint8_t b);
    static void aes_inv_shift_rows(uint8_t st[16]);
    static void aes_inv_sub_bytes(uint8_t st[16]);
    static void aes_inv_mix_columns(uint8_t st[16]);
    static void aes_decrypt_block(const uint8_t *roundKeys, uint8_t state[16]);
    static void AES_CBC_decrypt_buffer(const uint8_t *roundKeys, uint8_t chaining_block[AES_BLOCK_SIZE], uint8_t *buf, size_t length);


   // Function Definitions for AES decryption components
   static void KeyExpansion(const uint8_t *key, uint8_t *roundKeys) {
       memcpy(roundKeys, key, 32);
       for (int i = 32, r = 1; i < 240; ) {
           uint8_t t[4];
           memcpy(t, &roundKeys[i-4], 4);
           if (i % 32 == 0) {
               uint8_t tmp = t[0];
               t[0] = sbox[t[1]] ^ Rcon[r++];
               t[1] = sbox[t[2]];
               t[2] = sbox[t[3]];
               t[3] = sbox[tmp];
           } else if (i % 32 == 16) {
               t[0] = sbox[t[0]]; t[1] = sbox[t[1]];
               t[2] = sbox[t[2]]; t[3] = sbox[t[3]];
           }
           for (int j = 0; j < 4; ++j) {
               roundKeys[i] = roundKeys[i-32] ^ t[j];
               i++;
           }
       }
   }

   static void aes_add_round_key(uint8_t state[16], const uint8_t *rk) {
       for (int i = 0; i < 16; ++i) state[i] ^= rk[i];
   }
   static uint8_t xtime(uint8_t x) {
       return (x<<1) ^ ((x & 0x80) ? 0x1B : 0);
   }
   static uint8_t mul(uint8_t a, uint8_t b) {
       uint8_t res = 0;
       while (b) {
           if (b & 1) res ^= a;
           a = xtime(a);
           b >>= 1;
       }
       return res;
       }


static void aes_inv_shift_rows(uint8_t st[16]) {
    uint8_t t[16];
    memcpy(t, st, 16);

    st[1]  = t[13];
    st[5]  = t[1];
    st[9]  = t[5];
    st[13] = t[9];

    st[2]  = t[10];
    st[6]  = t[14];
    st[10] = t[2];
    st[14] = t[6];

    st[3]  = t[7];
    st[7]  = t[11];
    st[11] = t[15];
    st[15] = t[3];
}
   static void aes_inv_sub_bytes(uint8_t st[16]) {
       for (int i = 0; i < 16; ++i) st[i] = inv_sbox[st[i]];
   }
   static void aes_inv_mix_columns(uint8_t st[16]) {
       for (int i = 0; i < 4; ++i) {
           int idx = 4*i;
           uint8_t a0 = st[idx], a1 = st[idx+1], a2 = st[idx+2], a3 = st[idx+3];
           st[idx]   = mul(a0,0x0e)^mul(a1,0x0b)^mul(a2,0x0d)^mul(a3,0x09);
           st[idx+1] = mul(a0,0x09)^mul(a1,0x0e)^mul(a2,0x0b)^mul(a3,0x0d);
           st[idx+2] = mul(a0,0x0d)^mul(a1,0x09)^mul(a2,0x0e)^mul(a3,0x0b);
           st[idx+3] = mul(a0,0x0b)^mul(a1,0x0d)^mul(a2,0x09)^mul(a3,0x0e);
       }
   }

// Definition for aes_decrypt_block
static void aes_decrypt_block(const uint8_t *roundKeys, uint8_t state[16]) {
    aes_add_round_key(state, roundKeys + 14 * 16); // Last round key
    for (int round = 13; round > 0; --round) { // Adjusted loop from v1
        aes_inv_shift_rows(state);
        aes_inv_sub_bytes(state);
        aes_add_round_key(state, roundKeys + round * 16);
        aes_inv_mix_columns(state);
    }
    aes_inv_shift_rows(state); // Outside loop
    aes_inv_sub_bytes(state);  // Outside loop
    aes_add_round_key(state, roundKeys); // First round key
}

/**
 * @brief Decrypts a buffer using AES-256-CBC, updating the chaining block.
 * @param roundKeys      Expanded AES key.
 * @param chaining_block IN/OUT: The IV for the first block, updated with the last ciphertext block.
 * @param buf            Buffer to decrypt in-place.
 * @param length         Length of the buffer, must be a multiple of AES_BLOCK_SIZE.
 */
static void AES_CBC_decrypt_buffer(const uint8_t *roundKeys,
                                      uint8_t chaining_block[AES_BLOCK_SIZE],
                                      uint8_t *buf, size_t length)
{
    // The buffer must be a multiple of the block size for this function
    if (length % AES_BLOCK_SIZE != 0) {
        ESP_LOGE(TAG, "AES_CBC_decrypt_buffer called with length %zu, not a multiple of %d", length, AES_BLOCK_SIZE);
        return;
    }

    for (size_t off = 0; off < length; off += AES_BLOCK_SIZE) {
        uint8_t *current_block = buf + off;
        uint8_t temp_ciphertext_copy[AES_BLOCK_SIZE];

        // Store the original ciphertext block before decryption. This will become the next chaining block.
        memcpy(temp_ciphertext_copy, current_block, AES_BLOCK_SIZE);

        // Decrypt the block in place
        aes_decrypt_block(roundKeys, current_block);

        // XOR the decrypted block with the current chaining block (from the previous block/IV)
        for (int i = 0; i < AES_BLOCK_SIZE; ++i) {
            current_block[i] ^= chaining_block[i];
        }

        // Update the chaining block for the next iteration using the original ciphertext
        memcpy(chaining_block, temp_ciphertext_copy, AES_BLOCK_SIZE);
    }
}

// --- NVS Helper Functions ---
// Function to save relay state to NVS
static void save_relay_state(bool state, const char* key) {
    nvs_handle_t nvs_handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error (%s) opening NVS handle!", esp_err_to_name(err));
        return;
    }
    err = nvs_set_u8(nvs_handle, key, state ? 1 : 0);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error (%s) writing %s state to NVS!", esp_err_to_name(err), key);
    } else {
        ESP_LOGI(TAG, "Saved %s state: %s", key, state ? "ON" : "OFF");
    }
    nvs_close(nvs_handle);
}

// Function to load relay state from NVS
static bool load_relay_state(const char* key) {
    nvs_handle_t nvs_handle;
    esp_err_t err = nvs_open(NVS_NAMESPACE, NVS_READWRITE, &nvs_handle);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "Error (%s) opening NVS handle! Defaulting to OFF.", esp_err_to_name(err));
        return false;
    }
    uint8_t state_u8 = 0; // Default to OFF
    err = nvs_get_u8(nvs_handle, key, &state_u8);
    nvs_close(nvs_handle);

    if (err == ESP_OK) {
        ESP_LOGI(TAG, "Loaded %s state: %s", key, state_u8 ? "ON" : "OFF");
        return (bool)state_u8;
    } else if (err == ESP_ERR_NVS_NOT_FOUND) {
        ESP_LOGI(TAG, "%s state not found in NVS, defaulting to OFF.", key);
        return false;
    } else {
        ESP_LOGE(TAG, "Error (%s) reading %s state from NVS! Defaulting to OFF.", esp_err_to_name(err), key);
        return false;
    }
}


 // --- HTTP Handlers  ---

 // Handler for serving the HTML page at "/"
 static esp_err_t root_get_handler(httpd_req_t *req) {
     httpd_resp_set_type(req, "text/html");
     httpd_resp_send(req, html_page, HTTPD_RESP_USE_STRLEN);
     return ESP_OK;
 }

 // HTTP GET handler for the /switch URI.
 // This function toggles the relay state, logs the action,
 // and returns the new state as a simple text string.
 static esp_err_t switch_get_handler(httpd_req_t *req) {
     relay_state = !relay_state;
     gpio_set_level(RELAY_GPIO, relay_state);
     save_relay_state(relay_state, NVS_KEY_RELAY_1); // Save the new state to NVS
     ESP_LOGI(TAG, "Relay toggled, Wifi Switch 1 state: %s", relay_state ? "ON" : "OFF");
     const char* resp_str = relay_state ? "ON" : "OFF";
     httpd_resp_set_hdr(req, "Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0"); // Prevent caching
     httpd_resp_send(req, resp_str, HTTPD_RESP_USE_STRLEN);
     return ESP_OK;
 }

 // HTTP GET handler for the /switch2 URI.
 static esp_err_t switch_2_get_handler(httpd_req_t *req) {
     relay_state_2 = !relay_state_2;
     gpio_set_level(RELAY_GPIO_2, relay_state_2);
     save_relay_state(relay_state_2, NVS_KEY_RELAY_2); // Save the new state to NVS
     ESP_LOGI(TAG, "Relay 2 toggled, Wifi Switch 2 state: %s", relay_state_2 ? "ON" : "OFF");
     const char* resp_str = relay_state_2 ? "ON" : "OFF";
     httpd_resp_set_hdr(req, "Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0"); // Prevent caching
     httpd_resp_send(req, resp_str, HTTPD_RESP_USE_STRLEN);
     return ESP_OK;
 }

// Handler to get current state of Relay 1 for UI refresh
static esp_err_t get_state_handler(httpd_req_t *req) {
    const char* resp_str = relay_state ? "ON" : "OFF";
    httpd_resp_set_hdr(req, "Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0"); // Prevent caching
    httpd_resp_send(req, resp_str, HTTPD_RESP_USE_STRLEN);
    return ESP_OK;
}

// Handler to get current state of Relay 2 for UI refresh
static esp_err_t get_state_2_handler(httpd_req_t *req) {
    const char* resp_str = relay_state_2 ? "ON" : "OFF";
    httpd_resp_set_hdr(req, "Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0"); // Prevent caching
    httpd_resp_send(req, resp_str, HTTPD_RESP_USE_STRLEN);
    return ESP_OK;
}


 // Callback function for the "kill all switches" timer
 static void kill_switches_timer_callback(TimerHandle_t xTimer) {
     (void)xTimer; // Unused parameter

     // Turn off Relay 1
     relay_state = false;
     gpio_set_level(RELAY_GPIO, 0);
     save_relay_state(relay_state, NVS_KEY_RELAY_1); // Save the new state to NVS
     ESP_LOGI(TAG, "Relay 1 turned OFF by timer.");

     // Turn off Relay 2
     relay_state_2 = false;
     gpio_set_level(RELAY_GPIO_2, 0);
     save_relay_state(relay_state_2, NVS_KEY_RELAY_2); // Save the new state to NVS
     ESP_LOGI(TAG, "Relay 2 turned OFF by timer.");

     
 }

 // HTTP GET handler for the /kill_all_switches URI.
 static esp_err_t kill_all_switches_get_handler(httpd_req_t *req) {
     ESP_LOGI(TAG, "Received request to kill all switches after 1 minute.");
     // Start the timer to turn off all relays after 60 seconds (60000 ms)
     if (kill_switches_timer != NULL) {
         xTimerStop(kill_switches_timer, 0); // Stop if already running
     }
     kill_switches_timer = xTimerCreate(
         "KillSwitchesTimer",
         pdMS_TO_TICKS(60000), // 60 seconds
         pdFALSE, // Do not auto-reload
         (void *)0, // Timer ID, not used here
         kill_switches_timer_callback
     );
     if (kill_switches_timer != NULL) {
         if (xTimerStart(kill_switches_timer, 0) != pdPASS) {
             ESP_LOGE(TAG, "Failed to start kill_switches_timer.");
             httpd_resp_send_err(req, 500, "Failed to start timer");
             return ESP_FAIL;
         }
         ESP_LOGI(TAG, "Kill all switches timer started for 1 minute.");
         httpd_resp_sendstr(req, "Kill timer started for 1 minute.");
     } else {
         ESP_LOGE(TAG, "Failed to create kill_switches_timer.");
         httpd_resp_send_err(req, 500, "Failed to create timer");
         return ESP_FAIL;
     }
     httpd_resp_set_hdr(req, "Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0"); // Prevent caching
     return ESP_OK;
 }

 // GET /get_sram_data handler
 static esp_err_t get_sram_data_handler(httpd_req_t *req) {
     ESP_LOGI(TAG, "GET /get_sram_data (filtered)");

     // 1) Read the stable mask from flash
     uint8_t stable_mask[STABLE_MASK_SIZE_BYTES];
     if (esp_flash_read(NULL, stable_mask, FLASH_OFFSET_STABLE_MASK, STABLE_MASK_SIZE_BYTES) != ESP_OK) {
         ESP_LOGE(TAG, "Failed to read stable mask from flash.");
         httpd_resp_send_err(req, 500, "Mask read failed");
         return ESP_FAIL;
     }

     // 2) Count how many words are stable
     size_t num_words = 0;
     for (size_t i = 0; i < NUM_SRAM_WORDS_TMV; ++i) {
         if ((stable_mask[i>>3] >> (i&7)) & 1) {
             ++num_words;
         }
     }
     if (num_words == 0) {
         ESP_LOGW(TAG, "No stable SRAM words found in flash.");
         httpd_resp_send_err(req, 404, "No stable data");
         return ESP_FAIL;
     }
     ESP_LOGI(TAG, "Streaming %zu stable words.", num_words);

     // 3) Send headers for binary download
     httpd_resp_set_type(req, "application/octet-stream");
     char disp[64];
     snprintf(disp, sizeof(disp),
              "attachment; filename=\"stable_sram_data_%zu_words.bin\"",
              num_words);
     httpd_resp_set_hdr(req, "Content-Disposition", disp);

     // 4) Iterate through TMV entries, and for each stable bit, read & send that word
     uint32_t word;
     for (size_t idx = 0, sent = 0; idx < NUM_SRAM_WORDS_TMV; ++idx) {
         if (!((stable_mask[idx>>3] >> (idx&7)) & 1)) {
             continue;  // skip unstable
         }
         // Read the 'sent'-th 32-bit word from the Stable Data Area
         uint32_t addr = FLASH_OFFSET_STABLE_DATA + sent * sizeof(uint32_t);

         if (esp_flash_read(NULL, &word, addr, sizeof(word)) != ESP_OK) {
             ESP_LOGE(TAG, "Failed to read stable word #%u from flash.", (unsigned)idx);
             return ESP_FAIL;
         }
         // Stream it out in big-endian form (matching PC server's expectation)
         uint8_t buf[4] = {
             (word >> 24) & 0xFF,
             (word >> 16) & 0xFF,
             (word >> 8) & 0xFF,
             (word      ) & 0xFF
         };
         if (httpd_resp_send_chunk(req, (const char*)buf, 4) != ESP_OK) {
             ESP_LOGE(TAG, "Failed to send word #%u.", (unsigned)idx);
             return ESP_FAIL;
         }
         sent++;
     }

     // 5) Finish response
     httpd_resp_send_chunk(req, NULL, 0);
     ESP_LOGI(TAG, "Sent %u stable words (%zu bytes).", (unsigned)num_words, num_words * 4);
     return ESP_OK;
 }

 // POST /update handler
 static esp_err_t ota_post_handler(httpd_req_t *req) {
     esp_err_t err;
     int mbedtls_ret;
     uint8_t *received_signature = NULL;

     ESP_LOGI(TAG, "POST /update, %u bytes total.", (unsigned)req->content_len);

     // --- 1) Read number of challenge shares ---
     uint32_t num_challenge_shares_be;
     if (httpd_req_recv(req, (char*)&num_challenge_shares_be, 4) != 4) {
         ESP_LOGE(TAG, "Failed to read number of challenge shares from request.");
         httpd_resp_send_err(req, 400, "Failed to read challenge shares count");
         return ESP_FAIL;
     }
     size_t num_challenge_shares = ntohl(num_challenge_shares_be);
     ESP_LOGI(TAG, "Number of challenge shares = %u.", (unsigned)num_challenge_shares);

     // --- 2) Read challenge indices ---
     size_t challenge_indices_len = num_challenge_shares * sizeof(uint16_t);
     uint16_t *challenge_indices = malloc(challenge_indices_len);
     if (!challenge_indices) {
         ESP_LOGE(TAG, "Failed to allocate memory for challenge indices.");
         httpd_resp_send_err(req, 500, "No memory for challenge indices");
         return ESP_ERR_NO_MEM;
     }
     size_t got_indices = 0;
     while (got_indices < challenge_indices_len) {
         int r = httpd_req_recv(req, (char*)challenge_indices + got_indices, challenge_indices_len - got_indices);
         if (r <= 0) {
             free(challenge_indices);
             ESP_LOGE(TAG, "Challenge indices receive error %d.", r);
             httpd_resp_send_err(req, 500, "Challenge indices recv error");
             return ESP_FAIL;
         }
         got_indices += r;
     }
     // Convert challenge indices to host byte order (they were sent big-endian)
     for(size_t i = 0; i < num_challenge_shares; ++i) {
         challenge_indices[i] = ntohs(challenge_indices[i]);
     }
     ESP_LOGI(TAG, "Received %u bytes of challenge indices.", (unsigned)got_indices);


     // --- 3) Read helper length ---
     uint32_t helper_be;
     if (httpd_req_recv(req, (char*)&helper_be, 4) != 4) {
         free(challenge_indices);
         ESP_LOGE(TAG, "Failed to read helper length from request.");
         httpd_resp_send_err(req, 400, "Failed to read helper length");
         return ESP_FAIL;
     }
     size_t helper_len = ntohl(helper_be);
     ESP_LOGI(TAG, "Helper length = %u.", (unsigned)helper_len);

     // --- 4) Read public helper data (P) ---
     uint8_t *public_helper = malloc(helper_len);
     if (!public_helper) {
         free(challenge_indices);
         ESP_LOGE(TAG, "Failed to allocate memory for public helper data.");
         httpd_resp_send_err(req, 500, "No memory for helper data");
         return ESP_ERR_NO_MEM;
     }
     size_t got_helper = 0;
     while (got_helper < helper_len) {
         int r = httpd_req_recv(req, (char*)public_helper + got_helper, helper_len - got_helper);
         if (r <= 0) {
             free(public_helper);
             free(challenge_indices);
             ESP_LOGE(TAG, "Public helper data receive error %d.", r);
             httpd_resp_send_err(req, 500, "Helper data recv error");
             return ESP_FAIL;
         }
         got_helper += r;
     }
     ESP_LOGI(TAG, "Received %u bytes of public helper data.", (unsigned)got_helper);


     // --- 5) Regenerate AES key using received public helper data and SRAM reading from flash ---
     if ((err = derive_key_from(public_helper, helper_len, challenge_indices, num_challenge_shares)) != ESP_OK) {
         free(public_helper);
         free(challenge_indices);
         ESP_LOGE(TAG, "Key regeneration failed. Firmware update aborted.");
         httpd_resp_send_err(req, 500, "Key regeneration failed");
         return err;
     }
     free(public_helper);
     free(challenge_indices);
     ESP_LOGI(TAG, "Key regenerated successfully.");

     // --- 6) Read original firmware length ---
     uint32_t orig_be;
     if (httpd_req_recv(req, (char*)&orig_be, 4) != 4) {
         ESP_LOGE(TAG, "Failed to read original firmware length from request.");
         httpd_resp_send_err(req, 400, "Failed to read original firmware length");
         return ESP_FAIL;
     }
     size_t orig_len = ntohl(orig_be);
     ESP_LOGI(TAG, "Original firmware length = %u.", (unsigned)orig_len);

     // --- 7) Read Initial IV ---
     uint8_t initial_iv[AES_BLOCK_SIZE];
     if (httpd_req_recv(req, (char*)initial_iv, AES_BLOCK_SIZE) != AES_BLOCK_SIZE) {
         ESP_LOGE(TAG, "Failed to read initial IV from request.");
         httpd_resp_send_err(req, 400, "Failed to read IV");
         return ESP_FAIL;
     }
     ESP_LOGI(TAG, "Received initial IV:");
     ESP_LOG_BUFFER_HEXDUMP(TAG, initial_iv, AES_BLOCK_SIZE, ESP_LOG_INFO);


     // --- 8) Begin OTA partition ---
     const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
     if (part == NULL) {
         ESP_LOGE(TAG, "No OTA partition found or next update partition invalid.");
         httpd_resp_send_err(req, 500, "No OTA partition");
         return ESP_FAIL;
     }
     esp_ota_handle_t handle = 0;
     if ((err = esp_ota_begin(part, OTA_SIZE_UNKNOWN, &handle)) != ESP_OK) {
         ESP_LOGE(TAG, "esp_ota_begin failed (%s).", esp_err_to_name(err));
         httpd_resp_send_err(req, 500, "OTA begin");
         return err;
     }
     ESP_LOGI(TAG, "OTA update started on partition: %s.", part->label);

     // --- 9) Prepare AES decrypt and SHA256 hashing ---
     uint8_t roundKeys[240];
     KeyExpansion(derived_key, roundKeys);

     mbedtls_sha256_context sha256_ctx;
     mbedtls_sha256_init(&sha256_ctx);
     // Use 0 for 'is_256strict' which is the default for SHA256 (not SHA224)
     if ((mbedtls_ret = mbedtls_sha256_starts(&sha256_ctx, 0)) != 0) {
        char mbedtls_err_buf[100];
        mbedtls_strerror(mbedtls_ret, mbedtls_err_buf, sizeof(mbedtls_err_buf));
        ESP_LOGE(TAG, "SHA256 starts failed: %s", mbedtls_err_buf);
        esp_ota_end(handle);
        httpd_resp_send_err(req, 500, "SHA256 init failed");
        return ESP_FAIL;
     }

     // --- 10) Receive, decrypt, write, and HASH loop ---
     size_t padded_len = orig_len;
     // PKCS7 padding always adds bytes, even if data is already block-aligned.
     // So if orig_len is already a multiple of AES_BLOCK_SIZE, it needs a full new block of padding.
     if (orig_len % AES_BLOCK_SIZE == 0) {
         padded_len += AES_BLOCK_SIZE;
     } else {
         padded_len = orig_len + (AES_BLOCK_SIZE - (orig_len % AES_BLOCK_SIZE));
     }
     ESP_LOGI(TAG, "Expecting %zu bytes of encrypted firmware (original: %zu).", padded_len, orig_len);

     uint8_t ota_buf[OTA_BUF_SIZE];
     size_t total_received_from_socket = 0;
     size_t total_written_to_flash = 0;
     size_t data_in_ota_buf = 0;
     uint8_t chaining_block[AES_BLOCK_SIZE];
     memcpy(chaining_block, initial_iv, AES_BLOCK_SIZE);

     // Loop until we have received all the encrypted data
     while (total_received_from_socket < padded_len) {
         // Calculate how much more data we expect for the firmware part
         size_t remaining_in_stream = padded_len - total_received_from_socket;
         // Determine how much to read into the buffer
         size_t space_in_buf = OTA_BUF_SIZE - data_in_ota_buf;
         size_t to_read = MIN(space_in_buf, remaining_in_stream);

         if (to_read > 0) {
             int r = httpd_req_recv(req, (char*)ota_buf + data_in_ota_buf, to_read);
             if (r <= 0) {
                 ESP_LOGE(TAG, "Firmware data receive error %d. Aborting.", r);
                 goto signature_fail;
             }
             data_in_ota_buf += r;
             total_received_from_socket += r;
         } else if (remaining_in_stream > 0) {
             // This case means the buffer is full but we still need to read more data.
             // We'll process what's in the buffer and then loop again to read more.
         }

         // Now process the data in the buffer. We process full blocks only.
         size_t processable_len = (data_in_ota_buf / AES_BLOCK_SIZE) * AES_BLOCK_SIZE;

         if (processable_len > 0) {
             // Decrypt the full blocks we have in the buffer
             AES_CBC_decrypt_buffer(roundKeys, chaining_block, ota_buf, processable_len);

             size_t bytes_to_write = processable_len;

             // Check if this chunk contains the final block of the stream
             bool is_final_chunk = (total_received_from_socket >= padded_len);
             if (is_final_chunk) {
                // If it's the end, handle PKCS7 padding
                uint8_t padding_val = ota_buf[processable_len - 1];
                if (padding_val > 0 && padding_val <= AES_BLOCK_SIZE) {
                     // Verify the padding bytes are all correct
                     bool padding_ok = true;
                     // Crucial check: Does the actual data length (after potential padding removal) match original_len?
                     if (total_written_to_flash + bytes_to_write - padding_val != orig_len) {
                        ESP_LOGE(TAG, "Padding verification: Mismatched final length after depadding! Expected %u, actual %u.",
                                (unsigned)orig_len, (unsigned)(total_written_to_flash + bytes_to_write - padding_val));
                        padding_ok = false;
                     } else {
                        for (int i = 1; i <= padding_val; ++i) {
                            if (ota_buf[processable_len - i] != padding_val) {
                                padding_ok = false;
                                break;
                            }
                        }
                     }

                     if (padding_ok) {
                         bytes_to_write -= padding_val;
                         ESP_LOGI(TAG, "PKCS7 padding found and removed. Padding value: %d", padding_val);
                     } else {
                         ESP_LOGE(TAG, "Invalid PKCS7 padding sequence detected (value: %d).", padding_val);
                         goto signature_fail;
                     }
                 } else {
                     ESP_LOGE(TAG, "Invalid padding value in last block: %d (expected 1-16).", padding_val);
                     goto signature_fail;
                 }
             }

             if (bytes_to_write > 0) {
                 if ((mbedtls_ret = mbedtls_sha256_update(&sha256_ctx, ota_buf, bytes_to_write)) != 0) {
                    char mbedtls_err_buf[100];
                    mbedtls_strerror(mbedtls_ret, mbedtls_err_buf, sizeof(mbedtls_err_buf));
                    ESP_LOGE(TAG, "SHA256 update failed: %s", mbedtls_err_buf);
                    goto signature_fail;
                 }
                 if ((err = esp_ota_write(handle, ota_buf, bytes_to_write)) != ESP_OK) {
                     ESP_LOGE(TAG, "esp_ota_write failed (%s).", esp_err_to_name(err));
                     goto signature_fail;
                 }
                 total_written_to_flash += bytes_to_write;
             }

             // Move any leftover data to the start of the buffer
             size_t leftover = data_in_ota_buf - processable_len;
             if (leftover > 0) {
                 memmove(ota_buf, ota_buf + processable_len, leftover);
             }
             data_in_ota_buf = leftover;
         }
     }

     // After the loop, check if all bytes were written correctly
     if (total_written_to_flash != orig_len) {
         ESP_LOGE(TAG, "OTA write size mismatch! Expected %u, wrote %u.", (unsigned)orig_len, (unsigned)total_written_to_flash);
         goto signature_fail;
     }
     ESP_LOGI(TAG, "OTA write successful (%u bytes).", (unsigned)total_written_to_flash);


     // --- 11) Read and Verify Signature ---
     uint32_t sig_len_be;
     if (httpd_req_recv(req, (char*)&sig_len_be, 4) != 4) {
         ESP_LOGE(TAG, "Failed to read signature length.");
         goto signature_fail;
     }
     size_t signature_len = ntohl(sig_len_be);
     ESP_LOGI(TAG, "Expecting signature length = %u.", (unsigned)signature_len);

     received_signature = malloc(signature_len);
     if (!received_signature) {
         ESP_LOGE(TAG, "Failed to allocate memory for signature.");
         goto signature_fail;
     }
     size_t got_signature = 0;
     while (got_signature < signature_len) {
         int r = httpd_req_recv(req, (char*)received_signature + got_signature, signature_len - got_signature);
         if (r <= 0) {
             ESP_LOGE(TAG, "Signature receive error %d.", r);
             goto signature_fail;
         }
         got_signature += r;
     }
     ESP_LOGI(TAG, "Received %u bytes of firmware signature.", (unsigned)got_signature);
     ESP_LOG_BUFFER_HEXDUMP(TAG, received_signature, signature_len, ESP_LOG_INFO);


     uint8_t calculated_hash[32]; // SHA256_DIGEST_LENGTH is typically 32
     if ((mbedtls_ret = mbedtls_sha256_finish(&sha256_ctx, calculated_hash)) != 0) {
         char mbedtls_err_buf[100];
         mbedtls_strerror(mbedtls_ret, mbedtls_err_buf, sizeof(mbedtls_err_buf));
         ESP_LOGE(TAG, "SHA256 finish failed: %s", mbedtls_err_buf);
         goto signature_fail;
     }
     ESP_LOGI(TAG, "Calculated SHA256 hash of decrypted firmware (32 bytes):");
     ESP_LOG_BUFFER_HEXDUMP(TAG, calculated_hash, 32, ESP_LOG_INFO);

     mbedtls_pk_context pk_ctx;
     mbedtls_pk_init(&pk_ctx);
     char mbedtls_err_buf[100];

     mbedtls_ret = mbedtls_pk_parse_public_key(&pk_ctx, _binary_esp32_app_signing_public_key_pem_start,
                                            _binary_esp32_app_signing_public_key_pem_end - _binary_esp32_app_signing_public_key_pem_start);
     if (mbedtls_ret != 0) {
         mbedtls_strerror(mbedtls_ret, mbedtls_err_buf, sizeof(mbedtls_err_buf));
         ESP_LOGE(TAG, "Failed to parse public key: %s", mbedtls_err_buf);
         goto signature_fail_pk;
     }

    // Explicitly set RSA padding mode and expected hash algorithm for PKCS#1 v1.5 verification.
    // This tells mbedTLS to internally construct the DigestInfo for SHA256 and apply PKCS#1 v1.5 padding.
    if (mbedtls_pk_get_type(&pk_ctx) == MBEDTLS_PK_RSA) {
        mbedtls_rsa_context *rsa_ctx = mbedtls_pk_rsa(pk_ctx);
        if (rsa_ctx) {
            mbedtls_rsa_set_padding(rsa_ctx, MBEDTLS_RSA_PKCS_V15, MBEDTLS_MD_SHA256);
            ESP_LOGI(TAG, "Explicitly set RSA padding to PKCS#1 v1.5 and hash to MBEDTLS_MD_SHA256 for verification context.");
        } else {
            ESP_LOGE(TAG, "Failed to get RSA context from public key (unexpected).");
            goto signature_fail_pk;
        }
    } else {
        ESP_LOGE(TAG, "Public key is not an RSA key type (unexpected).");
        goto signature_fail_pk;
    }

    // Perform verification. Pass the raw SHA256 hash and let mbedTLS handle DigestInfo and padding.
    mbedtls_ret = mbedtls_pk_verify(&pk_ctx, MBEDTLS_MD_SHA256, calculated_hash, sizeof(calculated_hash),
                                    received_signature, signature_len);
     if (mbedtls_ret != 0) {
         mbedtls_strerror(mbedtls_ret, mbedtls_err_buf, sizeof(mbedtls_err_buf));
         ESP_LOGE(TAG, "Signature verification FAILED: %s", mbedtls_err_buf);
         goto signature_fail_pk;
     }

     ESP_LOGI(TAG, "Firmware signature VERIFIED successfully.");
     mbedtls_pk_free(&pk_ctx);
     mbedtls_sha256_free(&sha256_ctx);
     free(received_signature);

     // --- 12) Finish OTA ---
     if ((err = esp_ota_end(handle)) != ESP_OK) {
         ESP_LOGE(TAG, "esp_ota_end failed (%s).", esp_err_to_name(err));
         httpd_resp_send_err(req, 500, "OTA end failed");
         return err;
     }

     esp_ota_set_boot_partition(part);
     httpd_resp_sendstr(req, "OK; rebooting\n");
     ESP_LOGI(TAG, "OTA complete; rebooting device.");
     vTaskDelay(pdMS_TO_TICKS(100));
     esp_restart();
     return ESP_OK;

signature_fail_pk:
    mbedtls_pk_free(&pk_ctx);
signature_fail:
    mbedtls_sha256_free(&sha256_ctx);
    if (received_signature) free(received_signature);
    if (handle) esp_ota_end(handle);
    httpd_resp_send_err(req, 403, "Firmware verification failed.");
    return ESP_FAIL;
}


 // Function to initialize all relay GPIOs
 static void init_relay_gpios(void) {
     esp_rom_gpio_pad_select_gpio(RELAY_GPIO);
     gpio_set_direction(RELAY_GPIO, GPIO_MODE_OUTPUT);
     // Initial state will be set by app_main after loading from NVS

     esp_rom_gpio_pad_select_gpio(RELAY_GPIO_2); // Initialize second relay GPIO
     gpio_set_direction(RELAY_GPIO_2, GPIO_MODE_OUTPUT);
     // Initial state will be set by app_main after loading from NVS
 }


 // --- Combined HTTP Server Start (for HTTP endpoints) ---
 static void start_http_webserver(void) {
     httpd_config_t config = HTTPD_DEFAULT_CONFIG();
     config.server_port = 80; // Standard HTTP port
     config.stack_size = 8192; 

     httpd_handle_t server = NULL;
     if (httpd_start(&server, &config) == ESP_OK) {
         // Register handlers for Relay Control
         httpd_uri_t root_uri = {
             .uri       = "/",
             .method    = HTTP_GET,
             .handler   = root_get_handler,
             .user_ctx  = NULL
         };
         httpd_register_uri_handler(server, &root_uri);
         ESP_LOGI(TAG, "Registered handler for / (HTTP).");

         httpd_uri_t switch_uri = {
             .uri       = "/switch",
             .method    = HTTP_GET,
             .handler   = switch_get_handler,
             .user_ctx  = NULL
         };
         httpd_register_uri_handler(server, &switch_uri);
         ESP_LOGI(TAG, "Registered handler for /switch (HTTP).");

         // Register handler for the second switch
         httpd_uri_t switch_2_uri = {
             .uri       = "/switch2",
             .method    = HTTP_GET,
             .handler   = switch_2_get_handler,
             .user_ctx  = NULL
         };
         httpd_register_uri_handler(server, &switch_2_uri);
         ESP_LOGI(TAG, "Registered handler for /switch2 (HTTP).");

         // Register handler for getting relay 1 state
         httpd_uri_t get_state_uri = {
             .uri       = "/get_state",
             .method    = HTTP_GET,
             .handler   = get_state_handler,
             .user_ctx  = NULL
         };
         httpd_register_uri_handler(server, &get_state_uri);
         ESP_LOGI(TAG, "Registered handler for /get_state (HTTP).");

         // Register handler for getting relay 2 state
         httpd_uri_t get_state_2_uri = {
             .uri       = "/get_state2",
             .method    = HTTP_GET,
             .handler   = get_state_2_handler,
             .user_ctx  = NULL
         };
         httpd_register_uri_handler(server, &get_state_2_uri);
         ESP_LOGI(TAG, "Registered handler for /get_state2 (HTTP).");

         // Register handler for the "kill all switches" button
         httpd_uri_t kill_all_switches_uri = {
             .uri       = "/kill_all_switches",
             .method    = HTTP_GET,
             .handler   = kill_all_switches_get_handler,
             .user_ctx  = NULL
         };
         httpd_register_uri_handler(server, &kill_all_switches_uri);
         ESP_LOGI(TAG, "Registered handler for /kill_all_switches (HTTP).");

         ESP_LOGI(TAG, "HTTP server started successfully on port %d.", config.server_port);
     } else {
         ESP_LOGE(TAG, "Failed to start HTTP server: %s.", esp_err_to_name(httpd_start(&server, &config)));
     }
 }


 // --- HTTPS Server Start (for OTA endpoints) ---
 static void start_https_webserver(void) {
     httpd_ssl_config_t conf = HTTPD_SSL_CONFIG_DEFAULT();
     conf.httpd.max_uri_handlers = 10;
     conf.httpd.max_open_sockets = 7;
     conf.httpd.max_req_hdr_len = 1024;
     conf.httpd.max_uri_len = 512;

     // Assign certificates and private key
     conf.servercert = _binary_servercert_pem_start;
     conf.servercert_len = _binary_servercert_pem_end - _binary_servercert_pem_start;
     conf.prvtkey_pem = _binary_prvtkey_pem_start;
     conf.prvtkey_len = _binary_prvtkey_pem_end - _binary_prvtkey_pem_start;

     ESP_LOGI(TAG, "Embedded servercert_pem length: %u bytes", (unsigned int)conf.servercert_len);
     ESP_LOGI(TAG, "Embedded prvtkey_pem length: %u bytes", (unsigned int)conf.prvtkey_len);

     conf.httpd.server_port = 443; // Standard HTTPS port
     conf.httpd.stack_size = 10240; // Increased stack size for HTTPS server

     ESP_LOGI(TAG, "Attempting to start HTTPS server on configured port: %d", conf.httpd.server_port);

     httpd_handle_t server = NULL;
     esp_err_t ret = httpd_ssl_start(&server, &conf); // Start HTTPS server

     if (ret == ESP_OK) {
         // Register handlers for OTA Update with the HTTPS server
         httpd_uri_t ota_post_uri = {
             .uri       = "/update",
             .method    = HTTP_POST,
             .handler   = ota_post_handler,
             .user_ctx  = NULL
         };
         httpd_register_uri_handler(server, &ota_post_uri);
         ESP_LOGI(TAG, "Registered handler for /update (OTA POST via HTTPS).");

         httpd_uri_t get_sram_uri = {
             .uri       = "/get_sram_data",
             .method    = HTTP_GET,
             .handler   = get_sram_data_handler,
             .user_ctx  = NULL
         };
         httpd_register_uri_handler(server, &get_sram_uri);
         ESP_LOGI(TAG, "Registered handler for /get_sram_data (HTTPS).");

         ESP_LOGI(TAG, "HTTPS server started successfully on port %d.", conf.httpd.server_port);
     } else {
         ESP_LOGE(TAG, "Failed to start HTTPS server: %s.", esp_err_to_name(ret));
     }
 }


 // --- Main Application Entry Point ---
 void app_main(void) {
     // Initialize NVS Flash - required for Wi-Fi and storing persistent data
     esp_err_t ret = nvs_flash_init();
     if (ret == ESP_ERR_NVS_NO_FREE_PAGES || ret == ESP_ERR_NVS_NEW_VERSION_FOUND) {
         ESP_ERROR_CHECK(nvs_flash_erase()); // Erase and reinitialize if NVS is not clean
         ret = nvs_flash_init();
     }
     ESP_ERROR_CHECK(ret);

     // Initialize all relay GPIOs
     init_relay_gpios();

     // Load previous relay states from NVS
     relay_state = load_relay_state(NVS_KEY_RELAY_1);
     relay_state_2 = load_relay_state(NVS_KEY_RELAY_2);

     // Set physical relay GPIOs to the loaded states
     gpio_set_level(RELAY_GPIO, relay_state ? 1 : 0);
     gpio_set_level(RELAY_GPIO_2, relay_state_2 ? 1 : 0);

     ESP_LOGI(TAG, "Setting up Wi-Fi in AP+STA mode...");
     // Initialize Wi-Fi in AP+STA mode with both configurations
     wifi_init_apsta(WIFI_STA_SSID, WIFI_STA_PASS, WIFI_AP_SSID, WIFI_AP_PASS);

     // Start the HTTP server for / and /switch endpoints (control)
     ESP_LOGI(TAG, "Starting HTTP web server for relay control and root page...");
     start_http_webserver();

     // Start the HTTPS server for /update and /get_sram_data endpoints (secure OTA)
     ESP_LOGI(TAG, "Starting HTTPS web server for secure OTA updates...");
     start_https_webserver();
 }
