/*
 * ota_server_pc.c
 *
 * Desktop-based OTA update tool (C) using POSIX/WinSock sockets.
 * Cross-platform (Windows & Unix) support for socket and file-upload parsing.
 *
 * AES-256-CBC encryption, HTTP uploads, and ESP32-S3 OTA push (configurable IP).
 *
 * - Digital signing of the firmware on the PC server using a provided private key.
 * - The signature is sent to the ESP32 along with the encrypted firmware.
 * - (ESP32 firmware will verify this signature with the corresponding public key.)
 *
 * Build on Unix:
 * gcc ota_server_pc.c -o ota_server_pc -lpthread -lssl -lcrypto
 * 
 * Build on Windows (Msys2 UCRT64) (MinGW-w64):
 *  gcc ota_server_pc.c -o ota_server_pc.exe -static -lssl -lcrypto -lws2_32 -lGdi32 -lUser32 -lAdvapi32 -lbcrypt -lCrypt32 -liphlpapi -static-libgcc -static-libstdc++

 * Execute:
 * ./ota_server_pc.exe
 * http://localhost:8000/
 * 
 * Extract Sram data for enrollment:
 * curl --insecure https://{ESP32's IP}/get_sram_data -o sram_data.bin
 * 
 * This reuses the 'secure_boot_signing_key.pem'
 * for server-side signing. 
 * 
 * Recommendations *
 * SEPARATE key pairs for hardware secure boot and application-level update signing
 * to enhance security and minimize attack surface.
 */

// Define _WIN32_WINNT and WINVER early to ensure socket headers declare modern
// functions and structures. For WinSock2.h, target Windows XP or later.
#ifdef _WIN32
#define _WIN32_WINNT 0x0501
#define WINVER 0x0501
#include <winsock2.h>
#include <ws2tcpip.h> // For inet_pton
#include <process.h>  // For _beginthreadex, _get_thread_id
#include <windows.h>  // For GetCurrentThreadId
// #pragma comment(lib, "ws2_32.lib") // This pragma is specific to MSVC, can be ignored by GCC
#define CLOSE_SOCKET(s) closesocket(s)
#define SOCKET_ERROR_CODE() WSAGetLastError()
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <pthread.h>
#include <sys/stat.h> // Corrected: Added .h extension
#include <fcntl.h>
#include <netdb.h> // For gethostbyname and getaddrinfo
#define CLOSE_SOCKET(s) close(s)
#define SOCKET_ERROR_CODE() errno
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdbool.h> // For bool type
#include <errno.h>

// OpenSSL includes
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h> // For EVP_PKEY and digital signing
#include <openssl/sha.h> // For SHA256
#include <openssl/rand.h> // For cryptographically secure random IV generation
#include <openssl/rsa.h> // For RSA_PKCS1_PADDING, needed explicitly for EVP_PKEY_CTX_set_rsa_padding


// Secure Sketch Parameters (MUST match ESP32 firmware)
#define GOLAY_K 12                   // Number of secret bits per codeword


// Macro for finding minimum of two values, used for challenge shares limit
#ifndef MIN
#define MIN(a,b) (((a)<(b))?(a):(b))
#endif

// Key sizes
#define AES_KEY_SIZE 32 // AES-256
#define AES_BLOCK_SIZE 16

// Server configuration
#define WEB_SERVER_PORT 8000
#define RECV_BUFFER_SIZE 8192
#define MAX_HTTP_HEADER_SIZE 8192 // Max size for initial header read

// OTA Push Configuration
#define OTA_PATH "/update" // Path on ESP32 for OTA updates
#define SRAM_DATA_PATH "/get_sram_data" // Path on ESP32 to get stable SRAM data
#define OTA_PORT 443 // Port on ESP32 for OTA updates (HTTPS default)

// Global buffers for firmware data and secure sketch data
static uint8_t *firmware_buf = NULL;
static size_t firmware_len = 0;
// public_helper_data_storage will hold the public helper data (P) received from ESP32,
// which is derived from the stable SRAM data. This is what's sent in the OTA payload.
static uint8_t *public_helper_data_storage = NULL;
static size_t public_helper_data_storage_len = 0;

static uint16_t *challenge_indices = NULL;
static size_t num_challenge_shares = 0; // Number of 16-bit indices

// Global flag to indicate if secure sketch data is ready
static bool secure_sketch_data_ready = false;

// Global for PC server's private signing key and signature buffer
static EVP_PKEY *pc_server_signing_private_key = NULL;

// Global for the derived AES key (used for encryption on PC side)
static uint8_t derived_aes_key[AES_KEY_SIZE];

// GLOBAL STATIC VARIABLES FOR ENCRYPTED FIRMWARE STATE
static uint8_t *encrypted_firmware_for_push = NULL;
static size_t encrypted_firmware_for_push_len = 0;

// Global for the IV used in encryption (generated when /encrypt is called)
static uint8_t encryption_iv[AES_BLOCK_SIZE];
static bool iv_generated = false;

// Standard SHA256 hash length
#define SHA256_DIGEST_LENGTH 32


// Function prototypes
// Adjusted for Windows _beginthreadex compatibility
#ifdef _WIN32
unsigned __stdcall handle_client(void *socket_desc);
#else
void *handle_client(void *socket_desc);
#endif
int push_to_esp(const char *esp32_ip, const uint8_t *encrypted_firmware, size_t encrypted_firmware_len,
                 size_t original_firmware_len, const uint16_t *challenge_indices_arr, size_t num_challenge_shares_arr,
                 const uint8_t *public_helper_data_arr, size_t public_helper_data_len_arr);

// Helper function to load a private key from a PEM file
int load_pc_server_private_key(const char *path) {
    printf("[PC] Attempting to open private key file: %s\n", path);
    fflush(stdout);
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "Failed to open private key file: %s (errno: %d, %s)\n", path, errno, strerror(errno));
        fflush(stderr); // Ensure error is visible
        return 1;
    }
    printf("[PC] Private key file opened successfully. Reading PEM...\n");
    fflush(stdout);

    // Check if file is empty
    fseek(fp, 0, SEEK_END);
    long file_size = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (file_size == 0) {
        fprintf(stderr, "[PC] ERROR: Private key file '%s' is empty.\n", path);
        fflush(stderr);
        fclose(fp);
        return 1;
    }
    printf("[PC] File '%s' is not empty (%ld bytes). Attempting PEM_read_PrivateKey...\n", path, file_size);
    fflush(stdout);

    pc_server_signing_private_key = PEM_read_PrivateKey(fp, NULL, NULL, NULL);

    printf("[PC] PEM_read_PrivateKey call completed.\n"); // This line indicates if the function returns
    fflush(stdout);

    fclose(fp);
    if (!pc_server_signing_private_key) {
        fprintf(stderr, "Failed to read private key from %s.\n", path);
        ERR_print_errors_fp(stderr); // OpenSSL error details
        fflush(stderr); // Ensure error is visible
        return 1;
    }
    printf("PC Server Signing Private Key loaded successfully from %s.\n", path);
    fflush(stdout); // Ensure success message is visible
    return 0;
}

// Function to sign data using the loaded private key.
// Now expects the raw hash as input and lets OpenSSL construct DigestInfo.
// Returns a dynamically allocated signature buffer, or NULL on error.
// The caller is responsible for freeing the returned buffer.
uint8_t *sign_data(const uint8_t *raw_hash, size_t raw_hash_len, size_t *signature_len) {
    if (!pc_server_signing_private_key) {
        fprintf(stderr, "Error: Private signing key not loaded.\n");
        fflush(stderr);
        return NULL;
    }
    if (raw_hash_len != SHA256_DIGEST_LENGTH) {
        fprintf(stderr, "Error: Raw hash length (%zu) must be %d bytes for SHA256.\n", raw_hash_len, SHA256_DIGEST_LENGTH);
        fflush(stderr);
        return NULL;
    }

    EVP_PKEY_CTX *pkey_ctx = NULL;
    uint8_t *signature = NULL;
    size_t sig_len_local = 0;

    do {
        // Create a new PKEY context for the private key
        pkey_ctx = EVP_PKEY_CTX_new(pc_server_signing_private_key, NULL);
        if (!pkey_ctx) {
            fprintf(stderr, "Error: Could not create EVP_PKEY_CTX.\n");
            ERR_print_errors_fp(stderr);
            fflush(stderr);
            break;
        }

        // Initialize the signing operation with the SHA256 digest
        // This tells OpenSSL to apply PKCS#1 v1.5 padding and embed the DigestInfo for SHA256.
        if (1 != EVP_PKEY_sign_init(pkey_ctx)) {
            fprintf(stderr, "Error: EVP_PKEY_sign_init failed.\n");
            ERR_print_errors_fp(stderr);
            fflush(stderr);
            break;
        }

        if (1 != EVP_PKEY_CTX_set_rsa_padding(pkey_ctx, RSA_PKCS1_PADDING)) {
             fprintf(stderr, "Error: EVP_PKEY_CTX_set_rsa_padding failed for PKCS1.\n");
             ERR_print_errors_fp(stderr);
             fflush(stderr);
             break;
         }

        // Set the digest algorithm for the signing context
        // This implicitly tells OpenSSL to create the DigestInfo structure.
        if (1 != EVP_PKEY_CTX_set_signature_md(pkey_ctx, EVP_sha256())) {
            fprintf(stderr, "Error: EVP_PKEY_CTX_set_signature_md failed for SHA256.\n");
            ERR_print_errors_fp(stderr);
            fflush(stderr);
            break;
        }

        // Get the signature length (pass NULL for signature buffer initially)
        // Pass the raw hash here. OpenSSL will form the DigestInfo internally.
        if (1 != EVP_PKEY_sign(pkey_ctx, NULL, &sig_len_local, raw_hash, raw_hash_len)) {
            fprintf(stderr, "Error: EVP_PKEY_sign (get length) failed.\n");
            ERR_print_errors_fp(stderr);
            fflush(stderr);
            break;
        }

        signature = (uint8_t *)malloc(sig_len_local);
        if (!signature) {
            fprintf(stderr, "Error: Failed to allocate memory for signature.\n");
            fflush(stderr);
            break;
        }

        // Generate the actual signature
        if (1 != EVP_PKEY_sign(pkey_ctx, signature, &sig_len_local, raw_hash, raw_hash_len)) {
            fprintf(stderr, "Error: EVP_PKEY_sign (generate signature) failed.\n");
            ERR_print_errors_fp(stderr);
            fflush(stderr);
            free(signature);
            signature = NULL;
            break;
        }
        *signature_len = sig_len_local;
        printf("[PC] Signature generated successfully. Length: %zu bytes.\n", *signature_len);
        fflush(stdout);

    } while (0);

    if (pkey_ctx) EVP_PKEY_CTX_free(pkey_ctx);
    return signature;
}


// --- Tiny-AES-c inline implementation for Encryption (MATCHING ESP32) ---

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

// Rcon constants for AES key expansion 
static const uint8_t Rcon[15] = {
    0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,
    0x1B,0x36,0x6C,0xD8,0xAB,0x4D,0x9A
};

// Function Prototypes for AES encryption components
static void aes_key_expansion(const uint8_t *key, uint8_t *roundKeys);
static void aes_add_round_key(uint8_t state[16], const uint8_t *rk);
static void aes_sub_bytes(uint8_t state[16]);
static void aes_shift_rows(uint8_t state[16]);
static uint8_t g_mul_2(uint8_t a);
static uint8_t g_mul_3(uint8_t a);
static void aes_mix_columns(uint8_t state[16]);
static void aes_encrypt_block(const uint8_t *roundKeys, uint8_t state[16]);
static uint8_t *AES_CBC_encrypt_buffer(const uint8_t *rk, uint8_t iv_initial[AES_BLOCK_SIZE],
                                        const uint8_t *buf, size_t length, size_t *out_len);


// Function Definitions for AES encryption components
static void aes_key_expansion(const uint8_t *key, uint8_t *roundKeys) {
    memcpy(roundKeys, key, 32); // Copy initial 32-byte key
    for (int i = 32, r = 1; i < 240; ) { // 240 = 15 rounds * 16 bytes/round (for AES-256)
        uint8_t t[4];
        memcpy(t, &roundKeys[i-4], 4);

        if (i % 32 == 0) { // Apply RotWord, SubWord, Rcon
            uint8_t tmp = t[0];
            t[0] = sbox[t[1]] ^ Rcon[r++];
            t[1] = sbox[t[2]];
            t[2] = sbox[t[3]];
            t[3] = sbox[tmp];
        } else if (i % 32 == 16) { // Apply SubWord only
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

static void aes_sub_bytes(uint8_t state[16]) {
    for (int i = 0; i < 16; ++i) state[i] = sbox[state[i]];
}

static void aes_shift_rows(uint8_t state[16]) {
    uint8_t t[16];
    memcpy(t, state, 16);

    state[1]  = t[5];
    state[5]  = t[9];
    state[9]  = t[13];
    state[13] = t[1];

    state[2]  = t[10];
    state[6]  = t[14];
    state[10] = t[2];
    state[14] = t[6];

    state[3]  = t[15];
    state[7]  = t[3];
    state[11] = t[7];
    state[15] = t[11];
}

// Galois Field multiplication by 2 (used in MixColumns)
static uint8_t g_mul_2(uint8_t a) {
    uint8_t b = a << 1;
    return (a & 0x80) ? (b ^ 0x1B) : b;
}

// Galois Field multiplication by 3 (used in MixColumns)
static uint8_t g_mul_3(uint8_t a) {
    return g_mul_2(a) ^ a;
}

static void aes_mix_columns(uint8_t state[16]) {
    for (int i = 0; i < 4; ++i) {
        int idx = 4 * i;
        uint8_t a0 = state[idx], a1 = state[idx+1], a2 = state[idx+2], a3 = state[idx+3];
        state[idx]   = g_mul_2(a0) ^ g_mul_3(a1) ^ a2 ^ a3;
        state[idx+1] = a0 ^ g_mul_2(a1) ^ g_mul_3(a2) ^ a3;
        state[idx+2] = a0 ^ a1 ^ g_mul_2(a2) ^ g_mul_3(a3);
        state[idx+3] = g_mul_3(a0) ^ a1 ^ a2 ^ g_mul_2(a3);
    }
}

// Core AES block encryption function
static void aes_encrypt_block(const uint8_t *roundKeys, uint8_t state[16]) {
    aes_add_round_key(state, roundKeys); // Initial round key

    for (int round = 1; round < 14; ++round) { // 13 rounds of transformations
        aes_sub_bytes(state);
        aes_shift_rows(state);
        aes_mix_columns(state);
        aes_add_round_key(state, roundKeys + round * 16);
    }

    aes_sub_bytes(state); // Last round, no MixColumns
    aes_shift_rows(state);
    aes_add_round_key(state, roundKeys + 14 * 16); // Final round key
}

// AES-256-CBC encryption for a buffer (with PKCS7 padding)
static uint8_t *AES_CBC_encrypt_buffer(const uint8_t *rk, uint8_t iv_initial[AES_BLOCK_SIZE],
                                        const uint8_t *buf, size_t length, size_t *out_len) {
    // PKCS7 padding: if length is a multiple of block size, add a full block.
    // Otherwise, pad to the next multiple of block size.
    size_t padded_len;
    if (length % AES_BLOCK_SIZE == 0) {
        padded_len = length + AES_BLOCK_SIZE;
    } else {
        padded_len = length + (AES_BLOCK_SIZE - (length % AES_BLOCK_SIZE));
    }

    uint8_t *output_buffer = (uint8_t *)malloc(padded_len);
    if (!output_buffer) {
        fprintf(stderr, "Failed to allocate memory for encrypted buffer.\n");
        return NULL;
    }

    uint8_t block[AES_BLOCK_SIZE];
    uint8_t current_iv[AES_BLOCK_SIZE];
    memcpy(current_iv, iv_initial, AES_BLOCK_SIZE); // Start with the initial IV

    // Perform Key Expansion once
    uint8_t roundKeys[240]; // 15 rounds * 16 bytes/round for AES-256
    aes_key_expansion(rk, roundKeys);

    for (size_t i = 0; i < padded_len; i += AES_BLOCK_SIZE) {
        size_t bytes_to_copy = length - i;
        if (bytes_to_copy > AES_BLOCK_SIZE) {
            bytes_to_copy = AES_BLOCK_SIZE; // Never copy more than a block
        }

        // Copy plaintext block or padding
        memcpy(block, buf + i, bytes_to_copy);

        // Apply PKCS7 padding for the current block if it's the last one
        if (bytes_to_copy < AES_BLOCK_SIZE) {
            uint8_t padding_val = AES_BLOCK_SIZE - bytes_to_copy;
            for (size_t j = bytes_to_copy; j < AES_BLOCK_SIZE; ++j) {
                block[j] = padding_val;
            }
        }

        // XOR with current IV (or previous ciphertext block)
        for (int j = 0; j < AES_BLOCK_SIZE; ++j) {
            block[j] ^= current_iv[j];
        }

        aes_encrypt_block(roundKeys, block); // Encrypt the block

        // Copy encrypted block to output
        memcpy(output_buffer + i, block, AES_BLOCK_SIZE);

        // Update IV for next iteration
        memcpy(current_iv, block, AES_BLOCK_SIZE);
    }

    *out_len = padded_len;
    return output_buffer;
}


// --- FNV-1a for key derivation ---
#define FNV_OFFSET_32 2166136261u
#define FNV_PRIME_32  16777619u

// This helper function for byte-by-byte FNV update (MATCHING ESP32)
static uint32_t fnv1a_hash_byte(uint32_t hash, uint8_t byte) {
    hash ^= byte;
    hash *= FNV_PRIME_32;
    return hash;
}

// Function to expand a 32-bit FNV hash into a 32-byte (256-bit) key
// This MUST match the ESP32's expand_hash_to_key function exactly.
static void expand_hash_to_key(uint32_t hash_in, uint8_t *key_out) {
    uint32_t current_seed = hash_in;
    for (int i = 0; i < AES_KEY_SIZE / 4; ++i) {
        //  Simple derivation to expand the 32-bit hash
        // Incorporate a counter 'i' to ensure each 4-byte segment is unique
        current_seed = fnv1a_hash_byte(current_seed, (uint8_t)i); 
        key_out[i*4 + 0] = (uint8_t)((current_seed >> 24) & 0xFF);
        key_out[i*4 + 1] = (uint8_t)((current_seed >> 16) & 0xFF);
        key_out[i*4 + 2] = (uint8_t)((current_seed >> 8) & 0xFF);
        key_out[i*4 + 3] = (uint8_t)(current_seed & 0xFF);
    }
}


// Golay (24,12) code implementation for secure sketch
static const uint16_t Gmat_encoder[GOLAY_K] = {
    0b111100111010,0b111001110100,0b110011101000,0b100111010000,
    0b001110100001,0b011101000010,0b111010000100,0b110100001000,
    0b101000100001,0b010000100011,0b100001000110,0b000010001101
};

// Function to read a specified number of bits from a byte array (MSB first packed)
// This function is identical to the one on the ESP32 side.
static uint16_t read_bits_msb_first_pc(const uint8_t *byte_array, size_t array_len, size_t bit_offset, int num_bits) {
    if (num_bits > 16 || num_bits <= 0) { // Limit to uint16_t return
        fprintf(stderr, "read_bits_msb_first error: num_bits (%d) out of range (1-16).\n", num_bits);
        return 0;
    }

    size_t start_byte_idx = bit_offset / 8;
    size_t start_bit_in_byte = bit_offset % 8; // Bit offset from MSB of the start byte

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
 * @brief Generates public helper data (P) and challenge indices (C) from raw SRAM data.
 * Implements the Enrollment phase of the Secure Sketch.
 * This is meant to be run on the PC.
 *
 * @param raw_sram_data The raw SRAM data received from the ESP32's bootloader.
 * @param raw_sram_len The length of the raw SRAM data in bytes (should be multiple of 4).
 * @param public_helper_out Buffer to store the generated public helper data.
 * @param public_helper_len_out Pointer to store the length of the public helper data.
 * @param challenge_indices_out Buffer to store the generated challenge indices.
 * @param num_challenge_shares_out Pointer to store the number of challenge shares.
 * @return 0 on success, 1 on error.
 */
int generate_secure_sketch_data(const uint8_t *raw_sram_data, size_t raw_sram_len,
                                uint8_t **public_helper_out, size_t *public_helper_len_out,
                                uint16_t **challenge_indices_out, size_t *num_challenge_shares_out) {

    if (raw_sram_len % 4 != 0) {
        fprintf(stderr, "Raw SRAM data length must be a multiple of 4 bytes.\n");
        return 1;
    }

    size_t num_sram_words = raw_sram_len / 4;
    if (num_sram_words == 0) {
        fprintf(stderr, "No SRAM words provided.\n");
        return 1;
    }

    // 1. Generate full_stable_secret: Extract 12-bit shares (s) from each stable 32-bit word.
    // Assuming each 32-bit word will yield 12 bits of secret.
    size_t full_secret_bits = num_sram_words * GOLAY_K;
    size_t full_secret_bytes = (full_secret_bits + 7) / 8;
    uint8_t *full_stable_secret = calloc(1, full_secret_bytes);
    if (!full_stable_secret) {
        fprintf(stderr, "Failed to allocate memory for full_stable_secret.\n");
        return 1;
    }

    // Allocate public helper data buffer (3 bytes per 24-bit codeword)
    *public_helper_len_out = num_sram_words * 3;
    *public_helper_out = (uint8_t *)malloc(*public_helper_len_out);
    if (!(*public_helper_out)) {
        fprintf(stderr, "Failed to allocate memory for public_helper_out.\n");
        free(full_stable_secret);
        return 1;
    }

    
    // Calculate minimum and maximum challenge shares based on available SRAM words
    size_t min_challenge_shares = (num_sram_words + 1) / 2; // Minimum half of available SRAM words (rounded up)
    size_t max_challenge_shares = num_sram_words;

    // Select a random number of shares between min_challenge_shares and max_challenge_shares (inclusive)
    // Since num_sram_words is guaranteed to be > 0 by an earlier check, min_challenge_shares will be >= 1.
    // Thus (max_challenge_shares - min_challenge_shares + 1) will be >= 1.
    *num_challenge_shares_out = (uint16_t)(rand() % (max_challenge_shares - min_challenge_shares + 1)) + min_challenge_shares;
    

    *challenge_indices_out = (uint16_t *)malloc(*num_challenge_shares_out * sizeof(uint16_t));
    if (!(*challenge_indices_out)) {
        fprintf(stderr, "Failed to allocate memory for challenge_indices_out.\n");
        free(full_stable_secret);
        free(*public_helper_out);
        return 1;
    }

    srand(time(NULL)); // For random challenge selection later

    size_t public_helper_offset = 0;
    size_t full_secret_bit_pack_offset = 0;

    for (size_t i = 0; i < num_sram_words; ++i) {
        // Read 32-bit word in Big-Endian order
        uint32_t word_be = ((uint32_t)raw_sram_data[i*4+0] << 24) |
                           ((uint32_t)raw_sram_data[i*4+1] << 16) |
                           ((uint32_t)raw_sram_data[i*4+2] << 8)  |
                           ((uint32_t)raw_sram_data[i*4+3]);

        // Take the top 24 bits (noisy word)
        uint32_t w24_noisy = word_be >> 8;

        // Log the raw 32-bit word and extracted noisy word 
        fprintf(stderr, "[PC] DEBUG: Word %zu: Raw SRAM bytes (from ESP32 GET): %02X %02X %02X %02X -> Reconstructed w32_be: 0x%08X\n",
                i, raw_sram_data[i*4+0], raw_sram_data[i*4+1], raw_sram_data[i*4+2], raw_sram_data[i*4+3], word_be);
        fprintf(stderr, "[PC] DEBUG: Word %zu: w24_noisy (extracted 24 MSBs): 0x%06X\n", i, w24_noisy);
        fflush(stderr);


        

        uint16_t s_target = 0;
        // Generate a random 12-bit target secret
        if (1 != RAND_bytes((unsigned char*)&s_target, sizeof(s_target))) {
            fprintf(stderr, "[PC] Failed to generate random s_target.\n");
            ERR_print_errors_fp(stderr);
            free(full_stable_secret);
            free(*public_helper_out);
            free(*challenge_indices_out);
            return 1;
        }
        s_target &= 0x0FFF; // Ensure it's 12 bits

        // Log the generated s_target (this is the value we expect ESP32 to derive)
        fprintf(stderr, "[PC] DEBUG: SRAM word %zu: Generated target secret share (s_target): 0x%03X\n", i, s_target);
        fflush(stderr);

        // Encode the s_target into a 24-bit Golay codeword
        uint32_t c_target = 0;
        uint16_t parity_from_s_target = 0;
        for (int k = 0; k < GOLAY_K; ++k) {
            if (s_target & (1U << k)) parity_from_s_target ^= Gmat_encoder[k];
        }
        c_target = ((uint32_t)s_target << GOLAY_K) | parity_from_s_target;
        fprintf(stderr, "[PC] DEBUG: SRAM word %zu: Golay encoded s_target (c_target): 0x%06X\n", i, c_target);
        fflush(stderr);


        // Calculate the public helper data (P) that needs to be sent to ESP32
        // P = w24_noisy XOR c_target
        uint32_t p_helper = w24_noisy ^ c_target;
        p_helper &= 0x00FFFFFF; // Ensure it's 24 bits

        fprintf(stderr, "[PC] DEBUG: SRAM word %zu: Calculated public helper (p_helper): 0x%06X\n", i, p_helper);
        fflush(stderr);


        // Store P_helper in public_helper_out (3 bytes per block)
        (*public_helper_out)[public_helper_offset++] = (p_helper >> 16) & 0xFF;
        (*public_helper_out)[public_helper_offset++] = (p_helper >> 8) & 0xFF;
        (*public_helper_out)[public_helper_offset++] = p_helper & 0xFF;

        // Store the *target secret* (s_target) in full_stable_secret for later FNV hashing
        for (int b = 0; b < GOLAY_K; ++b) {
             if (s_target & (1u << (GOLAY_K - 1 - b))) { // Check bits from MSB to LSB of the 12-bit share
                size_t bitpos = full_secret_bit_pack_offset + b;
                
                if ((bitpos >> 3) < full_secret_bytes) {
                    full_stable_secret[bitpos >> 3] |= (1 << (7 - (bitpos & 7))); // Place bit MSB first within the byte
                } else {
                    fprintf(stderr, "Warning: Attempted to write bit out of bounds for full_stable_secret.\n");
                    fflush(stderr);
                }
            }
        }
        full_secret_bit_pack_offset += GOLAY_K;
    }

    printf("[PC] Generated public helper data (%zu bytes).\n", *public_helper_len_out);
    printf("[PC] Full stable secret buffer (PC side, %zu bytes) after packing s_target values:\n", full_secret_bytes);
    for(size_t i = 0; i < full_secret_bytes; ++i) {
        printf("%02x ", full_stable_secret[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    printf("\n");
    fflush(stdout);


    // 2. Select random challenge indices (these indices select which s_target values to use)
    for (size_t i = 0; i < *num_challenge_shares_out; ++i) {
        // Ensure random selection within bounds of available stable words
        (*challenge_indices_out)[i] = (uint16_t)(rand() % num_sram_words);
        printf("[PC] Challenge index %zu: %u\n", i, (*challenge_indices_out)[i]);
    }
    printf("[PC] Generated %zu challenge shares.\n", *num_challenge_shares_out);
    fflush(stdout);

    // 3. Derive AES key from challenge-selected shares (the s_target values)
    // Create an intermediate buffer to hold the challenge-selected secret bytes,
    // identical to how ESP32's `challenge_selected_secret` is constructed.
    size_t challenge_secret_bits_pc = (*num_challenge_shares_out) * GOLAY_K;
    size_t challenge_secret_bytes_pc = (challenge_secret_bits_pc + 7) / 8;
    uint8_t *challenge_selected_secret_pc = calloc(1, challenge_secret_bytes_pc);
    if (!challenge_selected_secret_pc) {
        fprintf(stderr, "Failed to allocate memory for challenge_selected_secret_pc.\n");
        free(full_stable_secret);
        free(*public_helper_out);
        free(*challenge_indices_out);
        return 1;
    }

    size_t current_bit_offset_pc = 0;
    for (size_t i = 0; i < *num_challenge_shares_out; ++i) {
        uint16_t share_idx = (*challenge_indices_out)[i];
        size_t source_bit_offset = share_idx * GOLAY_K;

        uint16_t s_share_extracted = read_bits_msb_first_pc(full_stable_secret, full_secret_bytes, source_bit_offset, GOLAY_K);
        printf("[PC] Share %zu (idx %u): Extracted s_target from full_stable_secret: 0x%03X\n", i, share_idx, s_share_extracted);
        fflush(stdout);

        // Pack this 12-bit share into challenge_selected_secret_pc (MSB first)
        for (int b = 0; b < GOLAY_K; ++b) {
             if (s_share_extracted & (1u << (GOLAY_K - 1 - b))) { // Check bits from MSB to LSB
                size_t dest_bit_pos = current_bit_offset_pc + b;
                if ((dest_bit_pos >> 3) < challenge_secret_bytes_pc) {
                    challenge_selected_secret_pc[dest_bit_pos >> 3] |= (1 << (7 - (dest_bit_pos & 7))); // Place bit MSB first within the byte
                } else {
                    fprintf(stderr, "Warning: Attempted to write bit out of bounds for challenge_selected_secret_pc.\n");
                    fflush(stderr);
                }
            }
        }
        current_bit_offset_pc += GOLAY_K;
    }

    printf("[PC] Challenge-Selected Secret Buffer (PC Side, %zu bytes):\n", challenge_secret_bytes_pc);
    for(size_t i = 0; i < challenge_secret_bytes_pc; ++i) {
        if (i > 0 && i % 16 == 0) printf("\n"); // Format: new line every 16 bytes
        printf("%02x ", challenge_selected_secret_pc[i]);
    }
    printf("\n");
    fflush(stdout);


    uint32_t fnv_final_hash = FNV_OFFSET_32; // Initialize once

    for (size_t byte_idx = 0; byte_idx < challenge_secret_bytes_pc; ++byte_idx) {
        // Use the consistent fnv1a_hash_byte
        fnv_final_hash = fnv1a_hash_byte(fnv_final_hash, challenge_selected_secret_pc[byte_idx]);
    }
    printf("[PC] FNV hashing completed over %zu bytes from challenge-selected shares. Final FNV Hash: 0x%08X\n", challenge_secret_bytes_pc, fnv_final_hash);
    fflush(stdout);

    expand_hash_to_key(fnv_final_hash, derived_aes_key);

    printf("[PC] Derived AES Key (32 bytes):\n");
    for(int i = 0; i < AES_KEY_SIZE; ++i) {
        printf("%02x ", derived_aes_key[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    printf("\n");
    fflush(stdout);

    free(full_stable_secret);
    free(challenge_selected_secret_pc); // Free the new buffer

    printf("[PC] Derived AES key using challenge and prepared %zu-byte helper blob.\n", *public_helper_len_out);
    fflush(stdout);

    return 0;
}

// Helper to convert byte array to hex string
void bytes_to_hex_string(const uint8_t *bytes, size_t len, char *hex_string_out) {
    for (size_t i = 0; i < len; ++i) {
        sprintf(&hex_string_out[i * 2], "%02x", bytes[i]);
    }
    hex_string_out[len * 2] = '\0';
}

// Helper to convert uint16_t array to hex string (for challenge shares)
// Each 16-bit value will be formatted as "XXXX "
void uint16_array_to_hex_string(const uint16_t *arr, size_t len, char *hex_string_out) {
    size_t offset = 0;
    for (size_t i = 0; i < len; ++i) {
        offset += sprintf(&hex_string_out[offset], "%04x ", arr[i]);
    }
    if (len > 0) {
        hex_string_out[offset - 1] = '\0'; // Remove trailing space
    } else {
        hex_string_out[offset] = '\0';
    }
}


// Helper function for length-limited memory search (safe with null bytes)
char *mem_search(const char *haystack, size_t haystack_len, const char *needle, size_t needle_len) {
    if (needle_len == 0) return (char *)haystack;
    if (needle_len > haystack_len) return NULL;

    for (size_t i = 0; i <= haystack_len - needle_len; ++i) {
        if (memcmp(haystack + i, needle, needle_len) == 0) {
            return (char *)(haystack + i);
        }
    }
    return NULL;
}


// Function to parse a multipart/form-data request body
// Returns the length of the extracted data, or -1 on error.
// The extracted data is copied into the provided out_buf.
long parse_multipart(const char *boundary_raw, const uint8_t *full_multipart_body, long full_multipart_body_len,
                     const char *field_name, uint8_t *out_buf, long max_out_len) {

    char boundary_delimiter[256];
    // The browser usually sends "--BOUNDARY" for intermediate boundaries and "--BOUNDARY--" for the final one.
    // Search for "--BOUNDARY" and then handle the trailing "--" for the final boundary if needed.
    snprintf(boundary_delimiter, sizeof(boundary_delimiter), "--%s", boundary_raw);
    size_t boundary_len = strlen(boundary_delimiter);

    printf("[PC] parse_multipart: Raw boundary from header: \"%s\"\n", boundary_raw);
    fflush(stdout);
    printf("[PC] parse_multipart: Constructed boundary delimiter: \"%s\" (len %zu)\n", boundary_delimiter, boundary_len);
    fflush(stdout);
    printf("[PC] parse_multipart: Searching in total body of %ld bytes.\n", full_multipart_body_len);
    fflush(stdout);

    char *current_search_pos = (char *)full_multipart_body;
    long current_search_len = full_multipart_body_len;

    // 1. Find the first boundary
    char *start_boundary = mem_search(current_search_pos, current_search_len, boundary_delimiter, boundary_len);
    if (!start_boundary) {
        fprintf(stderr, "parse_multipart: Start boundary not found in multipart body.\n");
        fflush(stderr);
        return -1;
    }
    printf("[PC] parse_multipart: Found first boundary at offset %ld.\n", (long)(start_boundary - (char*)full_multipart_body));
    fflush(stdout);

    // Move past the found boundary and its CRLF (usually boundary is followed by \r\n)
    current_search_pos = start_boundary + boundary_len;
    current_search_len = full_multipart_body_len - (current_search_pos - (char*)full_multipart_body);

    // If there's a CRLF immediately after the boundary, skip it.
    if (current_search_len >= 2 && memcmp(current_search_pos, "\r\n", 2) == 0) {
        current_search_pos += 2;
        current_search_len -= 2;
    } else if (current_search_len >= 1 && memcmp(current_search_pos, "\n", 1) == 0) {
        current_search_pos += 1;
        current_search_len -= 1;
    }


    // 2. Find Content-Disposition for the desired field
    char content_disposition_header[512]; 
    snprintf(content_disposition_header, sizeof(content_disposition_header), "Content-Disposition: form-data; name=\"%s\"", field_name);
    size_t content_disposition_len = strlen(content_disposition_header);

    char *field_header_start = mem_search(current_search_pos, current_search_len, content_disposition_header, content_disposition_len);
    if (!field_header_start) {
        fprintf(stderr, "parse_multipart: Field '%s' header not found after initial boundary.\n", field_name);
        fflush(stderr);
        return -1;
    }
    printf("[PC] parse_multipart: Found field header for '%s' at offset %ld.\n", field_name, (long)(field_header_start - (char*)full_multipart_body));
    fflush(stdout);


    // 3. Find the end of headers for this part (double CRLF or LF after headers)
    char *data_start = NULL;
    char *headers_end_crlf_crlf = mem_search(field_header_start, full_multipart_body_len - (field_header_start - (char*)full_multipart_body), "\r\n\r\n", 4);

    if (headers_end_crlf_crlf) {
        data_start = headers_end_crlf_crlf + 4;
    } else {
        char *headers_end_lf_lf = mem_search(field_header_start, full_multipart_body_len - (field_header_start - (char*)full_multipart_body), "\n\n", 2);
        if (headers_end_lf_lf) {
            data_start = headers_end_lf_lf + 2;
        } else {
            fprintf(stderr, "parse_multipart: End of headers (double CRLF/LF) not found for field '%s'.\n", field_name);
            fflush(stderr);
            return -1;
        }
    }
    printf("[PC] parse_multipart: Identified data start for '%s' at offset %ld.\n", field_name, (long)(data_start - (char*)full_multipart_body));
    fflush(stdout);


    // 4. Find the next boundary to determine data length
    // The next boundary (or final boundary) indicates the end of the current part's data.
    // Search from data_start till the end of the total multipart body.
    char *next_boundary_occurrence = mem_search(data_start, full_multipart_body_len - (data_start - (char*)full_multipart_body), boundary_delimiter, boundary_len);
    if (!next_boundary_occurrence) {
        fprintf(stderr, "parse_multipart: Next boundary not found after data_start for field '%s'. Malformed multipart?\n", field_name);
        fflush(stderr);
        return -1;
    }
    printf("[PC] parse_multipart: Found next boundary at offset %ld.\n", (long)(next_boundary_occurrence - (char*)full_multipart_body));
    fflush(stdout);


    // Calculate data length (excluding the trailing CRLF/LF before the boundary)
    long data_len = next_boundary_occurrence - data_start;

    // Adjust for trailing CRLF/LF before the boundary
    // The data itself is followed by \r\n (or \n) before the boundary.
    if (data_len >= 2 && data_start[data_len - 1] == '\n' && data_start[data_len - 2] == '\r') {
        data_len -= 2;
    } else if (data_len >= 1 && data_start[data_len - 1] == '\n') {
        data_len -= 1;
    }

    printf("[PC] parse_multipart: Calculated data length (out_len) = %ld for field '%s'.\n", data_len, field_name);
    fflush(stdout);

    if (data_len < 0) {
        fprintf(stderr, "parse_multipart: Calculated negative data length for field '%s'.\n");
        fflush(stderr);
        return -1;
    }

    if (data_len > max_out_len) {
        fprintf(stderr, "parse_multipart: Data too large for buffer. Expected %ld, Max %ld for field '%s'.\n", data_len, max_out_len, field_name);
        fflush(stderr);
        return -1;
    }

    memcpy(out_buf, data_start, data_len);
    printf("[PC] parse_multipart: Data copied to buffer for field '%s'.\n", field_name);
    fflush(stdout);
    return data_len;
}


// --- HTTP Request Handler ---
#ifdef _WIN32
unsigned __stdcall handle_client(void *socket_desc) {
#else
void *handle_client(void *socket_desc) {
#endif
    SOCKET client_sock = *(SOCKET*)socket_desc;
    free(socket_desc);

    // Seed RNG for general random numbers (e.g., for secure sketch P, but not crypto IV)
    unsigned int seed;
#ifdef _WIN32
    seed = (unsigned int)time(NULL) ^ (unsigned int)GetCurrentThreadId() ^ (unsigned int)rand();
#else
    seed = (unsigned int)time(NULL) ^ (unsigned int)pthread_self() ^ (unsigned int)rand();
#endif
    srand(seed);
    printf("[PC] Thread %lu seeded random number generator with: %u (time: %ld, counter: %d)\n",
           #ifdef _WIN32
           GetCurrentThreadId(),
           #else
           (unsigned long)pthread_self(),
           #endif
           seed, (long)time(NULL), rand());
    fflush(stdout);


    char *full_request_buffer = NULL;
    long total_read_size = 0;
    long content_length_from_header = 0;
    char boundary_val[256] = {0};
    char *method_ptr = NULL;
    char *uri_ptr = NULL;

    size_t initial_buffer_size = 64 * 1024; // 64KB for initial read
    full_request_buffer = (char*)malloc(initial_buffer_size);
    if (!full_request_buffer) {
        fprintf(stderr, "[PC] Failed to allocate initial request buffer.\n");
        fflush(stderr);
        const char *response = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
        send(client_sock, response, strlen(response), 0);
        CLOSE_SOCKET(client_sock);
        return 0;
    }
    memset(full_request_buffer, 0, initial_buffer_size);

    struct timeval tv;
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    setsockopt(client_sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);

    int bytes_received = recv(client_sock, full_request_buffer, initial_buffer_size - 1, 0);
    if (bytes_received <= 0) {
        #ifdef _WIN32
        if (bytes_received == 0) {
            fprintf(stderr, "[PC] Client disconnected during initial read.\n");
        } else if (WSAGetLastError() == WSAETIMEDOUT) {
             fprintf(stderr, "[PC] recv initial timed out.\n");
        } else {
            fprintf(stderr, "[PC] recv initial failed: %d\n", WSAGetLastError());
        }
        #else
        if (bytes_received == 0) {
            fprintf(stderr, "[PC] Client disconnected during initial read.\n");
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            fprintf(stderr, "[PC] recv initial timed out.\n");
        } else {
            perror("[PC] recv initial failed");
        }
        #endif
        fflush(stderr);
        free(full_request_buffer);
        CLOSE_SOCKET(client_sock);
        fprintf(stderr, "[PC] Connection closed by thread.\n");
        fflush(stderr);
        return 0;
    }
    full_request_buffer[bytes_received] = '\0';
    total_read_size = bytes_received;

    printf("[PC] Received initial %ld bytes:\n", total_read_size);
    char *first_newline = strstr(full_request_buffer, "\n");
    if (first_newline && (first_newline - full_request_buffer < 200)) {
         printf("%.*s\n", (int)(first_newline - full_request_buffer + 1), full_request_buffer);
    } else {
        printf("%.*s\n", 200, full_request_buffer);
    }
    printf("...\n");
    fflush(stdout);

    char *headers_end = strstr(full_request_buffer, "\r\n\r\n");
    if (!headers_end) {
        fprintf(stderr, "[PC] Malformed HTTP request: Headers end not found.\n");
        fflush(stderr);
        const char *response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        send(client_sock, response, strlen(response), 0);
        free(full_request_buffer);
        CLOSE_SOCKET(client_sock);
        fprintf(stderr, "[PC] Connection closed by thread.\n");
        fflush(stderr);
        return 0;
    }
    long headers_len = headers_end - full_request_buffer + 4;

    char *cl_header_start = mem_search(full_request_buffer, headers_len, "\r\nContent-Length: ", strlen("\r\nContent-Length: "));
    if (cl_header_start) {
        content_length_from_header = atol(cl_header_start + strlen("\r\nContent-Length: "));
    }
    printf("[PC] Parsed Content-Length from header: %ld\n", content_length_from_header);
    fflush(stdout);

    char *ct_header_start = mem_search(full_request_buffer, headers_len, "\r\nContent-Type: ", strlen("\r\nContent-Type: "));
    if (ct_header_start) {
        char *boundary_param_start = mem_search(ct_header_start, headers_len - (ct_header_start - full_request_buffer), "boundary=", strlen("boundary="));
        if (boundary_param_start) {
            boundary_param_start += strlen("boundary=");
            size_t i = 0;
            while (boundary_param_start[i] != '\r' && boundary_param_start[i] != '\n' && i < sizeof(boundary_val) - 1) {
                boundary_val[i] = boundary_param_start[i];
                i++;
            }
            boundary_val[i] = '\0';
            printf("[PC] Parsed Content-Type boundary: \"%s\"\n", boundary_val);
            fflush(stdout);
        }
    }

    char first_line_copy[256];
    char *line_break_ptr = mem_search(full_request_buffer, headers_len, "\r\n", 2);
    if (!line_break_ptr) { // Also check for only LF
        line_break_ptr = mem_search(full_request_buffer, headers_len, "\n", 1);
    }

    if (!line_break_ptr) {
        fprintf(stderr, "[PC] Malformed HTTP request: First line end not found.\n");
        fflush(stderr);
        const char *response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        send(client_sock, response, strlen(response), 0);
        free(full_request_buffer);
        CLOSE_SOCKET(client_sock);
        fprintf(stderr, "[PC] Connection closed by thread.\n");
        fflush(stderr);
        return 0;
    }
    size_t first_line_len = line_break_ptr - full_request_buffer;
    if (first_line_len >= sizeof(first_line_copy)) {
        fprintf(stderr, "[PC] First line of request too long.\n");
        fflush(stderr);
        const char *response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        send(client_sock, response, strlen(response), 0);
        free(full_request_buffer);
        CLOSE_SOCKET(client_sock);
        fprintf(stderr, "[PC] Connection closed by thread.\n");
        fflush(stderr);
        return 0;
    }
    strncpy(first_line_copy, full_request_buffer, first_line_len);
    first_line_copy[first_line_len] = '\0';

    method_ptr = strtok(first_line_copy, " ");
    uri_ptr = strtok(NULL, " ");

    if (!method_ptr || !uri_ptr) {
        fprintf(stderr, "[PC] Malformed HTTP request: Method or URI missing.\n");
        fflush(stderr);
        const char *response = "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        send(client_sock, response, strlen(response), 0);
        free(full_request_buffer);
        CLOSE_SOCKET(client_sock);
        fprintf(stderr, "[PC] Connection closed by thread.\n");
        fflush(stderr);
        return 0;
    }

    printf("[PC] Routing to %s %s\n", method_ptr, uri_ptr);
    fflush(stdout);

    uint8_t *request_body_data = NULL;
    long request_body_len = 0;

    if (content_length_from_header > 0) {
        long already_read_body_bytes = total_read_size - headers_len;

        if (content_length_from_header > (initial_buffer_size - headers_len)) {
            char *temp_realloc_buffer = (char*)realloc(full_request_buffer, headers_len + content_length_from_header + 1);
            if (!temp_realloc_buffer) {
                fprintf(stderr, "[PC] Failed to reallocate request buffer for full body.\n");
                fflush(stderr);
                const char *response = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
                send(client_sock, response, strlen(response), 0);
                free(full_request_buffer);
                CLOSE_SOCKET(client_sock);
                fprintf(stderr, "[PC] Connection closed by thread.\n");
                fflush(stderr);
                return 0;
            }
            full_request_buffer = temp_realloc_buffer;
            printf("[PC] Reallocated buffer to %ld bytes for full body.\n", headers_len + content_length_from_header + 1);
            fflush(stdout);
        }

        tv.tv_sec = 60;
        setsockopt(client_sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&tv, sizeof tv);

        while (already_read_body_bytes < content_length_from_header) {
            int current_recv_size = recv(client_sock, full_request_buffer + headers_len + already_read_body_bytes,
                                         content_length_from_header - already_read_body_bytes, 0);
            if (current_recv_size <= 0) {
                #ifdef _WIN32
                if (current_recv_size == 0) {
                    fprintf(stderr, "[PC] Client disconnected during body read.\n");
                } else if (WSAGetLastError() == WSAETIMEDOUT) {
                     fprintf(stderr, "[PC] recv body timed out.\n");
                } else {
                    fprintf(stderr, "[PC] recv body failed: %d\n", WSAGetLastError());
                }
                #else
                if (current_recv_size == 0) {
                    fprintf(stderr, "[PC] Client disconnected during body read.\n");
                } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    fprintf(stderr, "[PC] recv body timed out.\n");
                } else {
                    perror("[PC] recv body failed");
                }
                #endif
                fflush(stderr);
                free(full_request_buffer);
                CLOSE_SOCKET(client_sock);
                fprintf(stderr, "[PC] Connection closed by thread.\n");
                fflush(stderr);
                return 0;
            }
            already_read_body_bytes += current_recv_size;
        }
        full_request_buffer[headers_len + content_length_from_header] = '\0';
        printf("[PC] Finished receiving full request body (%ld bytes).\n", content_length_from_header);
        fflush(stdout);

        request_body_data = (uint8_t*)(full_request_buffer + headers_len);
        request_body_len = content_length_from_header;

    } else {
        printf("[PC] No Content-Length or Content-Length is 0. Request body is empty.\n");
        fflush(stdout);
        request_body_data = NULL;
        request_body_len = 0;
    }

    const char *response_ok = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    const char *response_internal_error = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n";
    const char *response_not_found = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";

    if (strcmp(method_ptr, "GET") == 0) {
        if (strcmp(uri_ptr, "/") == 0) {
            const char *html_form =
                "<!DOCTYPE html><html><head><title>ESP32 OTA Server</title>"
                "<meta name='viewport' content='width=device-width, initial-scale=1.0'>"
                "<style>"
                "body { font-family: Arial, sans-serif; margin: 0; padding: 20px; background-color: #f4f4f4; color: #333; display: flex; flex-direction: column; align-items: center; }"
                ".container { width: 90%; max-width: 800px; }" 
                "h1, h2 { color: #0056b3; text-align: center; }"
                "form { background-color: white; padding: 20px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; width: 100%; box-sizing: border-box; }"
                "input[type='file'], input[type='text'], button { display: block; margin: 10px 0; padding: 10px; border-radius: 4px; border: 1px solid #ddd; width: 100%; box-sizing: border-box; }"
                "button { background-color: #28a745; color: white; border: none; cursor: pointer; font-size: 1em; }"
                "button:hover { background-color: #218838; }"
                "#status { margin-top: 20px; padding: 10px; border-radius: 4px; background-color: #e9ecef; border: 1px solid #ced4da; min-height: 50px; white-space: pre-wrap; word-wrap: break-word; }"
                "</style>"
                "<script>"
                "function showAlert(message) {"
                "  const statusDiv = document.getElementById('status');"
                "  const alertBox = document.createElement('div');"
                "  alertBox.style.cssText = 'background-color: #ffdddd; color: #d8000c; padding: 10px; margin-bottom: 10px; border-radius: 4px; border: 1px solid #d8000c;';"
                "  alertBox.innerHTML = message + ' <span style=\"float:right; cursor:pointer;\" onclick=\"this.parentNode.remove();\">&times;</span>';"
                "  statusDiv.prepend(alertBox);" 
                "}"
                "function formatHexData(hexString, bytesPerLine = 16) {"
                "    let formatted = '';"
                "    for (let i = 0; i < hexString.length; i += 2) {" // Iterate by 2 characters (1 byte)
                "        if (i > 0 && (i / 2) % bytesPerLine === 0) {" // Add newline every bytesPerLine
                "            formatted += '\\n  ';" // Add leading spaces for indentation
                "        } else if (i > 0) {"
                "            formatted += ' ';" // Add space between bytes
                "        }"
                "        formatted += hexString.substring(i, i + 2);"
                "    }"
                "    return formatted.trim();" // Remove any leading/trailing whitespace
                "}"
                "function formatChallengeShares(sharesArray, sharesPerLine = 8) {"
                "    let formatted = '';"
                "    for (let i = 0; i < sharesArray.length; ++i) {"
                "        if (i > 0 && i % sharesPerLine === 0) {"
                "            formatted += '\\n  ';" // Add newline and indentation
                "        } else if (i > 0) {"
                "            formatted += ' ';" // Add space between shares
                "        }"
                "        formatted += ('0000' + sharesArray[i].toString(16)).slice(-4);" // Format as 4-digit hex
                "    }"
                "    return formatted.trim();"
                "}"
                "async function uploadBits() {"
                "  const fileInput = document.getElementById('sramBitsFile');"
                "  if (!fileInput.files.length) { showAlert('Please select an SRAM bits file.'); return; }"
                "  const file = fileInput.files[0];"
                "  const formData = new FormData();"
                "  formData.append('sram_data', file);"
                "  document.getElementById('status').innerText = 'Uploading SRAM bits...';"
                "  try {"
                "    const response = await fetch('/upload_bits', {"
                "      method: 'POST',"
                "      body: formData"
                "    });"
                "    const result = await response.text();"
                "    if (response.ok) {"
                "        document.getElementById('status').innerText = 'SRAM bits uploaded successfully. Key derived.';\n"
                "    } else {\n"
                "        document.getElementById('status').innerText = 'Error uploading SRAM bits: ' + result;\n"
                "        showAlert('Error uploading SRAM bits: ' + result);\n"
                "    }"
                "  } catch (error) {"
                "    showAlert('Error uploading SRAM bits: ' + error);"
                "  }"
                "}"
                "async function uploadFirmware() {"
                "  const fileInput = document.getElementById('firmwareFile');"
                "  if (!fileInput.files.length) { showAlert('Please select a firmware file.'); return; }"
                "  const file = fileInput.files[0];"
                "  const formData = new FormData();"
                "  formData.append('firmware', file);"
                "  document.getElementById('status').innerText = 'Uploading firmware...';"
                "  try {"
                "    const response = await fetch('/upload_firmware', {"
                "      method: 'POST',"
                "      body: formData"
                "    });"
                "    const result = await response.text();"
                "    if (response.ok) {\n"
                "        document.getElementById('status').innerText = 'Firmware uploaded successfully.';\n"
                "    } else {\n"
                "        document.getElementById('status').innerText = 'Error uploading firmware: ' + result;\n"
                "        showAlert('Error uploading firmware: ' + result);\n"
                "    }"
                "  } catch (error) {"
                "    showAlert('Error uploading firmware: ' + error);"
                "  }"
                "}"
                "async function encryptFirmware() {"
                "  document.getElementById('status').innerText = 'Encrypting firmware...';"
                "  try {"
                "    const response = await fetch('/encrypt');\n"
                "    if (response.ok) {"
                "        const result = await response.json();\n"
                "        const formattedIv = formatHexData(result.iv, 16); // IV is 16 bytes\n" 
                "        const formattedPublicHelperData = formatHexData(result.publicHelperData);\n" 
                "        const formattedChallengeShares = formatChallengeShares(result.challengeShares);\n" 
                "        document.getElementById('status').innerText = \n" 
                "            `Encryption successful. Details:\\n` +\n" 
                "            `  IV: ${formattedIv}\\n` +\n" 
                "            `  Public Helper Data Length: ${result.publicHelperDataLength} bytes\\n` +\n"
                "            `  Number of Challenge Shares: ${result.numChallengeShares}\\n` +\n"
                "            `  Challenge Shares (hex):\\n${formattedChallengeShares}\\n` +\n"
                "            `  Public Helper Data (hex):\\n${formattedPublicHelperData}`;\n"
                "    } else {\n"
                "        const result = await response.text();\n"
                "        document.getElementById('status').innerText = 'Error encrypting firmware: ' + result;\n"
                "        showAlert('Error encrypting firmware: ' + result);\n"
                "    }"
                "  } catch (error) {"
                "    showAlert('Error encrypting firmware: ' + error);"
                "  }"
                "}"
                "async function pushOta() {"
                "    const espIp = document.getElementById('espIp').value;"
                "    if (!espIp) {"
                "        showAlert('Please enter ESP32 IP address.');"
                "        return;"
                "    }"
                "    document.getElementById('status').innerText = 'Initiating OTA push...';"
                "  try {"
                "        const response = await fetch('/push_ota?ip=' + espIp);\n"
                "        const result = await response.text();\n"
                "        if (response.ok) {\n"
                "            document.getElementById('status').innerText = 'OTA Push Status: Success!\\n' + result;\n"
                "        } else {\n"
                "            document.getElementById('status').innerText = 'OTA Push Status: Failed.\\n' + result;\n"
                "            showAlert('OTA Push Failed: ' + result);\n"
                "        }"
                "    } catch (error) {"
                "        showAlert('Error pushing OTA: ' + error);"
                "  }"
                "}"
                "</script>"
                "</head>"
                "<body>"
                "<div class='container'>" 
                "<h1>ESP32 Secure OTA Server (PC Side)</h1>"

                "<h2>1. Upload SRAM Bits (from ESP32 /get_sram_data)</h2>"
                "<form onsubmit='event.preventDefault();'>"
                "  <input type='file' id='sramBitsFile' accept='.bin'>"
                "  <button onclick='uploadBits()'>Upload & Derive Key</button>"
                "</form>"

                "<h2>2. Upload Firmware Binary</h2>"
                "<form onsubmit='event.preventDefault();'>"
                "  <input type='file' id='firmwareFile' accept='.bin'>"
                "  <button onclick='uploadFirmware()'>Upload Firmware</button>"
                "</form>"

                "<h2>3. Encrypt Firmware</h2>"
                "<form onsubmit='event.preventDefault();'>"
                "  <button onclick='encryptFirmware()'>Encrypt Firmware</button>"
                "</form>"

                "<h2>4. Push OTA to ESP32</h2>"
                "<form onsubmit='event.preventDefault();'>"
                "  <label for='espIp'>ESP32 IP Address:</label>"
                "  <input type='text' id='espIp' value='192.168.1.105' placeholder='e.g., 192.168.4.1 or 192.168.1.100'>"
                "  <button onclick='pushOta()'>Push OTA Now</button>"
                "</form>"

                "<h2>Status/Log:</h2>"
                "<pre id='status'></pre>"
                "</div>" 
                "</body></html>";
            int content_len = strlen(html_form);
            char http_response[MAX_HTTP_HEADER_SIZE];
            snprintf(http_response, MAX_HTTP_HEADER_SIZE, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n", content_len);
            send(client_sock, http_response, strlen(http_response), 0);
            send(client_sock, html_form, content_len, 0);
        } else if (strcmp(uri_ptr, "/encrypt") == 0) {
            if (!firmware_buf || firmware_len == 0) {
                const char *error_msg = "No firmware uploaded yet.";
                char response[256];
                snprintf(response, sizeof(response), "HTTP/1.1 400 Bad Request\r\nContent-Length: %zu\r\n\r\n%s", strlen(error_msg), error_msg);
                send(client_sock, response, strlen(response), 0);
            } else if (!secure_sketch_data_ready) {
                const char *error_msg = "SRAM bits not uploaded/key not derived yet.";
                char response[256];
                snprintf(response, sizeof(response), "HTTP/1.1 400 Bad Request\r\nContent-Length: %zu\r\n\r\n%s", strlen(error_msg), error_msg);
                send(client_sock, response, strlen(response), 0);
            } else {
                if (encrypted_firmware_for_push) free(encrypted_firmware_for_push);
                encrypted_firmware_for_push = NULL;
                encrypted_firmware_for_push_len = 0;

                // Generate cryptographically secure random IV
                if (1 != RAND_bytes(encryption_iv, AES_BLOCK_SIZE)) {
                    fprintf(stderr, "[PC] Failed to generate random IV.\n");
                    fflush(stderr);
                    ERR_print_errors_fp(stderr);
                    const char *error_msg = "Failed to generate IV!";
                    char response[256];
                    snprintf(response, sizeof(response), "HTTP/1.1 500 Internal Server Error\r\nContent-Length: %zu\r\n\r\n%s", strlen(error_msg), error_msg);
                    send(client_sock, response, strlen(response), 0);
                    return 0;
                }
                iv_generated = true;

                printf("[PC] Generated random IV: ");
                for(int i=0; i<AES_BLOCK_SIZE; ++i) printf("%02x ", encryption_iv[i]);
                printf("\n");
                fflush(stdout);


                printf("[PC] Encrypting firmware (Original: %zu bytes)....\n", firmware_len);
                fflush(stdout);
                // Call the Tiny-AES-c based encryption function
                encrypted_firmware_for_push = AES_CBC_encrypt_buffer(derived_aes_key, encryption_iv,
                                                                      firmware_buf, firmware_len, &encrypted_firmware_for_push_len);
                if (encrypted_firmware_for_push == NULL) {
                    const char *error_msg = "Firmware encryption failed!";
                    char response[256];
                    snprintf(response, sizeof(response), "HTTP/1.1 500 Internal Server Error\r\nContent-Length: %zu\r\n\r\n%s", strlen(error_msg), error_msg);
                    send(client_sock, response, strlen(response), 0);
                } else {
                    // Construct JSON response for /encrypt endpoint
                    char iv_hex_str[AES_BLOCK_SIZE * 2 + 1];
                    bytes_to_hex_string(encryption_iv, AES_BLOCK_SIZE, iv_hex_str);

                    char public_helper_hex_str[public_helper_data_storage_len * 2 + 1];
                    bytes_to_hex_string(public_helper_data_storage, public_helper_data_storage_len, public_helper_hex_str);

                    // Allocate buffer for challenge shares hex string
                    // Each uint16_t is 4 hex chars + 1 space = 5 chars. Plus a null terminator.
                    char challenge_shares_json_array_str[num_challenge_shares * 8 + 2]; // Max 8 chars per uint16 (e.g., "65535, ") + 2 for brackets
                    int current_pos = 0;
                    current_pos += snprintf(challenge_shares_json_array_str + current_pos, sizeof(challenge_shares_json_array_str) - current_pos, ""); // Empty string to start
                    for(size_t i = 0; i < num_challenge_shares; ++i) {
                        current_pos += snprintf(challenge_shares_json_array_str + current_pos, sizeof(challenge_shares_json_array_str) - current_pos, "%u%s", challenge_indices[i], (i == num_challenge_shares - 1 ? "" : ","));
                    }

                    char json_response[1024 + (public_helper_data_storage_len * 2) + (num_challenge_shares * 8)]; 
                    int json_len = snprintf(json_response, sizeof(json_response),
                                            "{\"status\": \"Encryption successful. Details:\", "
                                            "\"iv\": \"%s\", "
                                            "\"publicHelperDataLength\": %zu, "
                                            "\"numChallengeShares\": %zu, "
                                            "\"challengeShares\": [%s], " 
                                            "\"publicHelperData\": \"%s\"}",
                                            iv_hex_str, public_helper_data_storage_len, num_challenge_shares,
                                            challenge_shares_json_array_str, 
                                            public_helper_hex_str);

                    char http_response[MAX_HTTP_HEADER_SIZE];
                    snprintf(http_response, MAX_HTTP_HEADER_SIZE,
                             "HTTP/1.1 200 OK\r\n"
                             "Content-Type: application/json\r\n"
                             "Content-Length: %d\r\n"
                             "\r\n", json_len);
                    send(client_sock, http_response, strlen(http_response), 0);
                    send(client_sock, json_response, json_len, 0);
                }
            }
        } else if (strcmp(uri_ptr, "/helper_bits") == 0) {
            if (secure_sketch_data_ready && public_helper_data_storage && public_helper_data_storage_len > 0) {
                char response_hdr[256];
                snprintf(response_hdr, sizeof(response_hdr), "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %zu\r\n\r\n", public_helper_data_storage_len);
                send(client_sock, response_hdr, strlen(response_hdr), 0);
                send(client_sock, (const char *)public_helper_data_storage, public_helper_data_storage_len, 0);
                printf("[PC] Helper data available (%zu bytes). Sending...\n", public_helper_data_storage_len);
                fflush(stdout);
            } else {
                const char *error_msg = "Helper data not ready or invalid.";
                char response[256];
                snprintf(response, sizeof(response), "HTTP/1.1 400 Bad Request\r\nContent-Length: %zu\r\n\r\n%s", strlen(error_msg), error_msg);
                send(client_sock, response, strlen(response), 0);
            }
            printf("[PC] Finished sending /helper_bits response.\n");
            fflush(stdout);
        }
        else if (strncmp(uri_ptr, "/push_ota", strlen("/push_ota")) == 0) {
            char ip_addr_str[64] = {0};
            char *ip_param = strstr(uri_ptr, "ip=");
            if (ip_param) {
                strncpy(ip_addr_str, ip_param + 3, sizeof(ip_addr_str) - 1);
                char *ampersand = strchr(ip_addr_str, '&');
                if (ampersand) *ampersand = '\0';
            }

            if (strlen(ip_addr_str) == 0) {
                const char *error_msg = "ESP32 IP address not provided.";
                char response[256];
                snprintf(response, sizeof(response), "HTTP/1.1 400 Bad Request\r\nContent-Length: %zu\r\n\r\n%s", strlen(error_msg), error_msg);
                send(client_sock, response, strlen(response), 0);
                return 0;
            }
            printf("[PC] Extracted target IP for OTA: %s\n", ip_addr_str);
            fflush(stdout);


            if (!firmware_buf || firmware_len == 0 || !secure_sketch_data_ready ||
                !public_helper_data_storage || public_helper_data_storage_len == 0 ||
                !encrypted_firmware_for_push || encrypted_firmware_for_push_len == 0 || !iv_generated) {
                const char *error_msg = "Firmware not uploaded/encrypted, or SRAM bits not processed, or IV not generated.";
                char response[256];
                snprintf(response, sizeof(response), "HTTP/1.1 400 Bad Request\r\nContent-Length: %zu\r\n\r\n%s", strlen(error_msg), error_msg);
                send(client_sock, response, strlen(response), 0);
                return 0;
            } else {
                printf("[PC] Data ready for OTA. Initiating push_to_esp...\n");
                fflush(stdout);

                int push_result = push_to_esp(ip_addr_str,
                                              encrypted_firmware_for_push, encrypted_firmware_for_push_len,
                                              firmware_len,
                                              challenge_indices, num_challenge_shares,
                                              public_helper_data_storage, public_helper_data_storage_len);
                if (push_result == 0) {
                    const char *success_msg = "OTA Push Status: Success!";
                    char response[256];
                    snprintf(response, sizeof(response), "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s", strlen(success_msg), success_msg);
                    send(client_sock, response, strlen(response), 0);
                } else {
                    const char *error_msg = "OTA Push Status: Failed. Check console for details.";
                    char response[256];
                    snprintf(response, sizeof(response), "HTTP/1.1 500 Internal Server Error\r\nContent-Length: %zu\r\n\r\n%s", strlen(error_msg), error_msg);
                    send(client_sock, response, strlen(response), 0);
                }
            }
        }
        else {
            send(client_sock, response_not_found, strlen(response_not_found), 0);
        }
    } else if (strcmp(method_ptr, "POST") == 0) {
        if (content_length_from_header <= 0) {
            fprintf(stderr, "[PC] POST request with Content-Length: 0. No body to parse.\n");
            fflush(stderr);
            send(client_sock, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", strlen("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"), 0);
            free(full_request_buffer);
            CLOSE_SOCKET(client_sock);
            fprintf(stderr, "[PC] Connection closed by thread.\n");
            fflush(stderr);
            return 0;
        }

        if (strlen(boundary_val) == 0) {
            fprintf(stderr, "[PC] POST request missing multipart/form-data boundary.\n");
            fflush(stderr);
            send(client_sock, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", strlen("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"), 0);
            free(full_request_buffer);
            CLOSE_SOCKET(client_sock);
            fprintf(stderr, "[PC] Connection closed by thread.\n");
            fflush(stderr);
            return 0;
        }


        if (strcmp(uri_ptr, "/upload_firmware") == 0) {
            if (firmware_buf) free(firmware_buf);
            firmware_buf = NULL;
            firmware_len = 0;

            uint8_t *temp_firmware_buf = (uint8_t *)malloc(request_body_len);
            if (!temp_firmware_buf) {
                fprintf(stderr, "[PC] Failed to allocate temporary firmware buffer.\n");
                fflush(stderr);
                send(client_sock, response_internal_error, strlen(response_internal_error), 0);
                free(full_request_buffer);
                CLOSE_SOCKET(client_sock);
                fprintf(stderr, "[PC] Connection closed by thread.\n");
                fflush(stderr);
                return 0;
            }

            long extracted_len = parse_multipart(boundary_val, request_body_data, request_body_len,
                                                 "firmware", temp_firmware_buf, request_body_len);

            if (extracted_len > 0) {
                firmware_buf = (uint8_t *)realloc(temp_firmware_buf, extracted_len);
                if (!firmware_buf) {
                    fprintf(stderr, "[PC] Failed to reallocate firmware buffer to actual size.\n");
                    fflush(stderr);
                    free(temp_firmware_buf);
                    send(client_sock, response_internal_error, strlen(response_internal_error), 0);
                    free(full_request_buffer);
                    CLOSE_SOCKET(client_sock);
                    fprintf(stderr, "[PC] Connection closed by thread.\n");
                    fflush(stderr);
                    return 0;
                }
                firmware_len = extracted_len;
                printf("[UPLOAD FW] Received firmware data, length %zu bytes.\n", firmware_len);
                fflush(stdout);
                const char *success_msg = "Firmware uploaded successfully.";
                char response[256];
                snprintf(response, sizeof(response), "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s", strlen(success_msg), success_msg);
                send(client_sock, response, strlen(response), 0);
            } else {
                fprintf(stderr, "[PC] Failed to parse firmware upload multipart data or no data extracted.\n");
                fflush(stderr);
                send(client_sock, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", strlen("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"), 0);
                free(temp_firmware_buf);
            }
        } else if (strcmp(uri_ptr, "/upload_bits") == 0) {
            if (public_helper_data_storage) free(public_helper_data_storage);
            if (challenge_indices) free(challenge_indices);
            public_helper_data_storage = NULL;
            public_helper_data_storage_len = 0;
            challenge_indices = NULL;
            num_challenge_shares = 0;
            secure_sketch_data_ready = false;


            uint8_t *sram_data_raw = (uint8_t *)malloc(request_body_len);
            if (!sram_data_raw) {
                fprintf(stderr, "[PC] Failed to allocate SRAM data buffer.\n");
                fflush(stderr);
                send(client_sock, response_internal_error, strlen(response_internal_error), 0);
                free(full_request_buffer);
                CLOSE_SOCKET(client_sock);
                fprintf(stderr, "[PC] Connection closed by thread.\n");
                fflush(stderr);
                return 0;
            }

            long extracted_len = parse_multipart(boundary_val, request_body_data, request_body_len,
                                                 "sram_data", sram_data_raw, request_body_len);

            if (extracted_len > 0) {
                printf("[PC] Received SRAM data, length %ld bytes. Generating secure sketch data...\n", extracted_len);
                fflush(stdout);
                int gen_result = generate_secure_sketch_data(sram_data_raw, extracted_len,
                                                             &public_helper_data_storage, &public_helper_data_storage_len,
                                                             &challenge_indices, &num_challenge_shares);
                free(sram_data_raw);

                if (gen_result == 0) {
                    secure_sketch_data_ready = true;
                    printf("[PC] Secure sketch data generated successfully.\n");
                    fflush(stdout);
                    const char *success_msg = "SRAM bits uploaded successfully. Key derived.";
                    char response[256];
                    snprintf(response, sizeof(response), "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%s", strlen(success_msg), success_msg);
                    send(client_sock, response, strlen(response), 0);
                } else {
                    fprintf(stderr, "[PC] Failed to generate secure sketch data.\n");
                    fflush(stderr);
                    send(client_sock, response_internal_error, strlen(response_internal_error), 0);
                }
            } else {
                fprintf(stderr, "[PC] Failed to parse SRAM data upload multipart data or no data extracted.\n");
                fflush(stderr);
                send(client_sock, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", strlen("HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n"), 0);
                free(sram_data_raw);
            }
        }
        else {
            fprintf(stderr, "[PC] Unknown POST URI: %s\n", uri_ptr);
            fflush(stderr);
            send(client_sock, response_not_found, strlen(response_not_found), 0);
        }
    } else {
        fprintf(stderr, "[PC] Unknown HTTP Method: %s\n", method_ptr);
        fflush(stderr);
        send(client_sock, response_not_found, strlen(response_not_found), 0);
    }

    free(full_request_buffer);
    CLOSE_SOCKET(client_sock);
    fprintf(stderr, "[PC] Connection closed by thread.\n");
    fflush(stderr);
    return 0;
}


// --- Main OTA Push Function ---
int push_to_esp(const char *esp32_ip, const uint8_t *encrypted_firmware, size_t encrypted_firmware_len,
                 size_t original_firmware_len, const uint16_t *challenge_indices_arr, size_t num_challenge_shares_arr,
                 const uint8_t *public_helper_data_arr, size_t public_helper_data_len_arr) {

    SOCKET sock = (SOCKET)INVALID_SOCKET;
    struct sockaddr_in server;
    SSL_CTX *ssl_ctx = NULL;
    SSL *ssl = NULL;
    int ret = -1;
    uint8_t *signature = NULL; 

    printf("[PC] Attempting to push OTA to %s:%d...\n", esp32_ip, OTA_PORT);
    fflush(stdout);

    // Initialize WinSock on Windows
#ifdef _WIN32
    WSADATA wsa;
    printf("Initialising Winsock...\n");
    fflush(stdout);
    if (WSAStartup(MAKEWORD(2,2),&wsa) != 0) {
        fprintf(stderr,"WSAStartup failed. Error Code : %d\n", WSAGetLastError());
        fflush(stderr);
        return 1;
    }
    printf("Initialised.\n");
    fflush(stdout);
#endif

    // Create socket
    sock = socket(AF_INET , SOCK_STREAM , 0);
    if (sock == INVALID_SOCKET) {
        fprintf(stderr, "Could not create socket : %d\n" ,
        #ifdef _WIN32
            WSAGetLastError()
        #else
            errno
        #endif
        );
        fflush(stderr);
        goto cleanup;
    }

    server.sin_addr.s_addr = inet_addr(esp32_ip);
    server.sin_family = AF_INET;
    server.sin_port = htons(OTA_PORT);

    // Connect to remote server
    if (connect(sock , (struct sockaddr *)&server , sizeof(server)) < 0) {
        fprintf(stderr, "connect failed: ");
        #ifdef _WIN32
            fprintf(stderr, "%d\n", WSAGetLastError());
        #else
            perror("");
        #endif
        fflush(stderr);
        goto cleanup;
    }
    printf("[PC] Connected to ESP32.\n");
    fflush(stdout);

    // Initialize SSL context
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_all_algorithms();
    ssl_ctx = SSL_CTX_new(TLS_client_method());
    if (!ssl_ctx) {
        fprintf(stderr, "Unable to create SSL context.\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        goto cleanup;
    }

    SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_NONE, NULL); 

    // Create SSL object
    ssl = SSL_new(ssl_ctx);
    if (!ssl) {
        fprintf(stderr, "Unable to create SSL object.\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        goto cleanup;
    }

    // Attach SSL to socket
    if (!SSL_set_fd(ssl, sock)) {
        fprintf(stderr, "SSL_set_fd failed.\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        goto cleanup;
    }

    // Perform SSL Handshake
    if (SSL_connect(ssl) <= 0) {
        fprintf(stderr, "SSL handshake failed.\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        goto cleanup;
    }
    printf("[PC] SSL/TLS handshake successful.\n");
    fflush(stdout);


    // --- 1. Calculate SHA256 hash of the *original* firmware ---
    unsigned char original_firmware_sha256[SHA256_DIGEST_LENGTH];
    SHA256_CTX sha256_ctx;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations" // For SHA256_Init/Update/Final
    SHA256_Init(&sha256_ctx);
    SHA256_Update(&sha256_ctx, firmware_buf, firmware_len); // Hash the original, unencrypted firmware
    SHA256_Final(original_firmware_sha256, &sha256_ctx);
#pragma GCC diagnostic pop

    printf("[PC] SHA256 hash of original firmware: ");
    for(int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
        printf("%02x", original_firmware_sha256[i]);
    }
    printf("\n");
    fflush(stdout);

    // --- 2. Sign the raw SHA256 hash ---
    // The sign_data function handles DigestInfo creation internally.
    size_t signature_len = 0;
    signature = sign_data(original_firmware_sha256, SHA256_DIGEST_LENGTH, &signature_len);
    if (!signature) {
        fprintf(stderr, "[PC] Failed to sign firmware hash.\n");
        fflush(stderr);
        goto cleanup;
    }
    printf("[PC] Firmware hash signed successfully. Signature length: %zu bytes.\n", signature_len);
    printf("[PC] Generated Signature Bytes:\n");
    for(size_t i = 0; i < signature_len; i++) {
        printf("%02x ", signature[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    printf("\n");
    fflush(stdout);


    // --- Construct the OTA Payload ---
    // Payload Order:
    // uint32_t num_challenge_shares_be
    // uint16_t challenge_indices_arr[num_challenge_shares_arr] (each element big-endian)
    // uint32_t public_helper_data_len_be
    // uint8_t public_helper_data_arr[public_helper_data_len_arr]
    // uint32_t original_firmware_len_be
    // uint8_t initial_iv[AES_BLOCK_SIZE]
    // uint8_t encrypted_firmware[encrypted_firmware_len]
    // uint32_t signature_len_be
    // uint8_t signature[signature_len]


    size_t payload_header_len = 4 + (num_challenge_shares_arr * sizeof(uint16_t)) + 4 + public_helper_data_len_arr + 4 + AES_BLOCK_SIZE + 4;
    size_t total_payload_len = payload_header_len + encrypted_firmware_len + signature_len;
    uint8_t *ota_payload = (uint8_t *)malloc(total_payload_len);
    if (!ota_payload) {
        fprintf(stderr, "[PC] Failed to allocate OTA payload buffer.\n");
        fflush(stderr);
        goto cleanup;
    }
    uint8_t *ptr = ota_payload;

    // a. num_challenge_shares (uint32_t, big-endian)
    uint32_t num_challenge_shares_be = htonl(num_challenge_shares_arr);
    memcpy(ptr, &num_challenge_shares_be, 4); ptr += 4;
    printf("[PC] Payload: num_challenge_shares_arr = %u (BE: %08X)\n", (unsigned int)num_challenge_shares_arr, num_challenge_shares_be);


    // b. challenge_indices (uint16_t array, each big-endian)
    printf("[PC] Payload: Challenge Indices (Original/BE):\n");
    for (size_t i = 0; i < num_challenge_shares_arr; ++i) {
        uint16_t idx_be = htons(challenge_indices_arr[i]);
        memcpy(ptr, &idx_be, sizeof(uint16_t)); ptr += sizeof(uint16_t);
        printf("  [%zu]: %u (BE: %04X)\n", i, challenge_indices_arr[i], idx_be);
    }
    printf("\n");

    // c. public_helper_data_len (uint32_t, big-endian)
    uint32_t public_helper_data_len_be = htonl(public_helper_data_len_arr);
    memcpy(ptr, &public_helper_data_len_be, 4); ptr += 4;
    printf("[PC] Payload: public_helper_data_len_arr = %zu (BE: %08X)\n", public_helper_data_len_arr, public_helper_data_len_be);

    // d. public_helper_data (bytes)
    memcpy(ptr, public_helper_data_arr, public_helper_data_len_arr); ptr += public_helper_data_len_arr;
    printf("[PC] Payload: Public Helper Data (%zu bytes):\n", public_helper_data_len_arr);
    for(size_t i = 0; i < public_helper_data_len_arr; ++i) {
        printf("%02x ", public_helper_data_arr[i]);
        if ((i + 1) % 16 == 0) printf("\n");
    }
    printf("\n");


    // e. original_firmware_len (uint32_t, big-endian)
    uint32_t original_firmware_len_be = htonl(original_firmware_len);
    memcpy(ptr, &original_firmware_len_be, 4); ptr += 4;
    printf("[PC] Payload: original_firmware_len = %zu (BE: %08X)\n", original_firmware_len, original_firmware_len_be);

    // f. initial_iv (AES_BLOCK_SIZE bytes) - using the IV from encryption
    if (!iv_generated) {
        fprintf(stderr, "[PC] Error: Encryption IV not generated before OTA push. Encrypt firmware first!\n");
        fflush(stderr);
        free(ota_payload);
        goto cleanup;
    }
    memcpy(ptr, encryption_iv, AES_BLOCK_SIZE); ptr += AES_BLOCK_SIZE;
    printf("[PC] Payload: Encryption IV:\n");
    for(int i=0; i<AES_BLOCK_SIZE; ++i) printf("%02x ", encryption_iv[i]);
    printf("\n");

    // g. encrypted_firmware (bytes)
    memcpy(ptr, encrypted_firmware, encrypted_firmware_len); ptr += encrypted_firmware_len;
    printf("[PC] Payload: Encrypted Firmware (first 32 bytes):\n");
    for(size_t i=0; i<MIN(encrypted_firmware_len, 32); ++i) printf("%02x ", encrypted_firmware[i]);
    printf("\n");


    // h. signature_len (uint32_t, big-endian)
    uint32_t signature_len_be = htonl(signature_len);
    memcpy(ptr, &signature_len_be, 4); ptr += 4;
    printf("[PC] Payload: signature_len = %zu (BE: %08X)\n", signature_len, signature_len_be);

    // i. signature (bytes)
    memcpy(ptr, signature, signature_len); ptr += signature_len;
    printf("[PC] Payload: Signature (first 32 bytes):\n");
    for(size_t i=0; i<MIN(signature_len, 32); ++i) printf("%02x ", signature[i]);
    printf("\n");
    fflush(stdout);


    printf("[PC] Total OTA payload size: %zu bytes.\n", total_payload_len);
    fflush(stdout);

    // --- Send HTTPS POST Request ---
    char http_request_header[512];
    snprintf(http_request_header, sizeof(http_request_header),
             "POST %s HTTP/1.1\r\n"
             "Host: %s:%d\r\n"
             "Content-Type: application/octet-stream\r\n"
             "Content-Length: %zu\r\n"
             "Connection: close\r\n" // Close connection after one request
             "\r\n",
             OTA_PATH, esp32_ip, OTA_PORT, total_payload_len);

    // Send header
    if (SSL_write(ssl, http_request_header, strlen(http_request_header)) <= 0) {
        fprintf(stderr, "[PC] SSL_write header failed.\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        goto cleanup;
    }
    printf("[PC] HTTP header sent. Sending payload...\n");
    fflush(stdout);

    // Send payload
    if (SSL_write(ssl, ota_payload, total_payload_len) <= 0) {
        fprintf(stderr, "[PC] SSL_write payload failed.\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
        goto cleanup;
    }
    printf("[PC] OTA Payload sent. Waiting for response...\n");
    fflush(stdout);

    // Read response from ESP32
    char response_buf[512];
    int bytes_read = SSL_read(ssl, response_buf, sizeof(response_buf) - 1);
    if (bytes_read > 0) {
        response_buf[bytes_read] = '\0';
        printf("[PC] ESP32 Response:\n%s\n", response_buf);
        fflush(stdout);
        // Relax the success condition to only check for "HTTP/1.1 200 OK"
        if (strstr(response_buf, "HTTP/1.1 200 OK")) {
            ret = 0; // Success
        } else {
            fprintf(stderr, "[PC] Unexpected response from ESP32.\n");
            fflush(stderr);
        }
    } else if (bytes_read == 0) {
        fprintf(stderr, "[PC] ESP32 closed connection unexpectedly.\n");
        fflush(stderr);
    } else {
        fprintf(stderr, "[PC] SSL_read failed.\n");
        ERR_print_errors_fp(stderr);
        fflush(stderr);
    }

cleanup:
    if (signature) free(signature);
    if (ota_payload) free(ota_payload);
    if (ssl) SSL_free(ssl);
    if (ssl_ctx) SSL_CTX_free(ssl_ctx);
    if (sock != INVALID_SOCKET) CLOSE_SOCKET(sock);
#ifdef _WIN32
    WSACleanup();
#endif
    return ret;
}


// --- Main Server Loop ---
int main(int argc, char *argv[]) {
    SOCKET server_sock = INVALID_SOCKET;
    struct sockaddr_in server, client;
    socklen_t c; // Correct type for accept third argument

    printf("[PC] Starting main server loop...\n");
    fflush(stdout);

    // Initialize OpenSSL libraries globally
    SSL_library_init();
    SSL_load_error_strings();
OpenSSL_add_all_algorithms(); // This function was deprecated for a while but is back in newer OpenSSL versions.
    printf("[PC] OpenSSL libraries initialized.\n");
    fflush(stdout);

    // Load PC server's private signing key once at startup
    if (load_pc_server_private_key("keys/secure_boot_signing_key.pem") != 0) {
        fprintf(stderr, "[PC] ERROR: Failed to load PC server signing key. Aborting startup.\n");
        fflush(stderr); // Ensure this error is visible
        return 1;
    }

#ifdef _WIN32
    WSADATA wsa;
    printf("[PC] Initialising Winsock...\n");
    fflush(stdout);
    if (WSAStartup(MAKEWORD(2,2),&wsa) != 0) {
        fprintf(stderr,"[PC] ERROR: WSAStartup failed. Error Code : %d\n",WSAGetLastError());
        fflush(stderr); //  fflush
        return 1;
    }
    printf("[PC] Winsock Initialised.\n");
    fflush(stdout);
#endif

    // Create socket
    server_sock = socket(AF_INET , SOCK_STREAM , 0);
    if (server_sock == INVALID_SOCKET) {
        fprintf(stderr, "[PC] ERROR: Could not create server socket : %d\n" ,
        #ifdef _WIN32
            WSAGetLastError()
        #else
            errno
        #endif
        );
        fflush(stderr); // fflush
        return 1;
    }
    printf("[PC] Server socket created.\n");
    fflush(stdout);

    // Prepare the sockaddr_in structure
    server.sin_family = AF_INET;
    server.sin_addr.s_addr = INADDR_ANY;
    server.sin_port = htons(WEB_SERVER_PORT);

    // Bind
    if (bind(server_sock ,(struct sockaddr *)&server , sizeof(server)) == SOCKET_ERROR) {
        fprintf(stderr, "[PC] ERROR: Bind failed with error code : %d\n" ,
        #ifdef _WIN32
            WSAGetLastError()
        #else
            errno
        #endif
        );
        fflush(stderr); // fflush
        CLOSE_SOCKET(server_sock);
        return 1;
    }
    printf("[PC] Bind done.\n");
    fflush(stdout);

    // Listen to incoming connections
    listen(server_sock , 3);

    printf("[PC] Server listening on port %d...\n", WEB_SERVER_PORT);
    fflush(stdout);

    c = sizeof(struct sockaddr_in);
    SOCKET *client_socket_ptr; // Pointer to dynamically allocate socket for thread


    while( (client_socket_ptr = (SOCKET*)malloc(sizeof(SOCKET))) &&
           ((*client_socket_ptr = accept(server_sock , (struct sockaddr *)&client, &c)) != INVALID_SOCKET) ) {
        printf("Accepted connection from %s:%d\n", inet_ntoa(client.sin_addr), ntohs(client.sin_port));
        fflush(stdout);

#ifdef _WIN32
        
        uintptr_t tid = _beginthreadex(NULL, 0, handle_client, client_socket_ptr, 0, NULL);
        if (tid == 0) {
            fprintf(stderr, "Failed to create thread: %lu\n", GetLastError());
            fflush(stderr);
            CLOSE_SOCKET(*client_socket_ptr);
            free(client_socket_ptr);
        } else {
            CloseHandle((HANDLE)tid); // Close handle, thread will clean itself up
        }
#else
        pthread_t tid;
        if (pthread_create(&tid, NULL, handle_client, client_socket_ptr) != 0) {
            perror("Failed to create POSIX thread");
            fflush(stderr);
            CLOSE_SOCKET(*client_socket_ptr);
            free(client_socket_ptr);
        } else {
            pthread_detach(tid); // Detach thread so resources are automatically reclaimed
        }
#endif
    }

    if (client_socket_ptr) free(client_socket_ptr); // In case malloc succeeded but accept failed immediately
    if (*client_socket_ptr == INVALID_SOCKET) { // Only if accept itself failed
        fprintf(stderr, "Accept failed with error code : %d\n" ,
        #ifdef _WIN32
            WSAGetLastError()
        #else
            errno
        #endif
        );
        fflush(stderr);
    }

    CLOSE_SOCKET(server_sock);
    printf("[PC] Server socket closed.\n");
    fflush(stdout);

    // Clean up global buffers
    if(firmware_buf) free(firmware_buf);
    if(public_helper_data_storage) free(public_helper_data_storage);
    if(challenge_indices) free(challenge_indices);
    if(encrypted_firmware_for_push) free(encrypted_firmware_for_push); // Cleanup for encrypted firmware

    // Free the PC server's private signing key
    if (pc_server_signing_private_key) {
        EVP_PKEY_free(pc_server_signing_private_key);
    }

    // OpenSSL global cleanup (important for memory hygiene) - Only for crypto and error strings now
    EVP_cleanup();
    ERR_free_strings();

#ifdef _WIN32
WSACleanup();
#endif
    return 0;
}
