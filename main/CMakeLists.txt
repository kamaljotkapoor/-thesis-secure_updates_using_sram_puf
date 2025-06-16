idf_component_register(SRCS "ota_esp32_s3_decrypt_ver1(firm).c" "ota_esp32_s3_decrypt_ver2(firm).c"
                       INCLUDE_DIRS ""
                      EMBED_TXTFILES
    			"servercert.pem"
    			"prvtkey.pem"
    			"esp32_app_signing_public_key.pem"

                      )
