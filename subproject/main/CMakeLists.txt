idf_component_register(
    SRCS "bootloader_start.c"
    INCLUDE_DIRS "."
                "${IDF_PATH}/components/mbedtls/mbedtls/include"
                "${IDF_PATH}/components/bootloader_support/include"
                "${IDF_PATH}/components/bootloader_support/private_include"
                "${IDF_PATH}/components/mbedtls/port/include"
                "${IDF_PATH}/components/hal/include"
                "${IDF_PATH}/components/freertos/FreeRTOS-Kernel/include"
		"${IDF_PATH}/components/freertos/config/include/freertos"
		"${IDF_PATH}/components/freertos/config/riscv/include"
		"${IDF_PATH}/components/freertos/FreeRTOS-Kernel/portable/xtensa/include/freertos"
		"${IDF_PATH}/components/esp_system/include"
		"${IDF_PATH}/components/heap/include"
    REQUIRES mbedtls
)

idf_build_get_property(scripts BOOTLOADER_LINKER_SCRIPT)
target_linker_script(${COMPONENT_LIB} INTERFACE "${scripts}")

target_link_libraries(${COMPONENT_LIB} INTERFACE "-u bootloader_hooks_include")
