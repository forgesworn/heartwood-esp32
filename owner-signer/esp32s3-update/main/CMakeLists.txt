idf_component_register(SRCS "update_fixture.c"
                       REQUIRES app_update bootloader_support efuse esp_app_format nvs_flash nvs_sec_provider)
