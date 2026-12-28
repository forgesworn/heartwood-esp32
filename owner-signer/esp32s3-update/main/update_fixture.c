#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>

#include "esp_app_desc.h"
#include "esp_efuse.h"
#include "esp_flash_encrypt.h"
#include "esp_ota_ops.h"
#include "esp_secure_boot.h"
#include "nvs_flash.h"

enum {
    SECTOR = 4096,
    REQUEST_MAGIC = 0x48575550,
    TEST_MARKER = 0x4e505542,
};

typedef enum {
    PROVISION = 1,
    CUT_AFTER_ERASE,
    CUT_AFTER_BLOCK,
    CUT_AFTER_VERIFY,
    INSTALL,
    CONFIRM,
} action_t;

typedef struct {
    uint32_t magic;
    uint32_t action;
    uint32_t image_size;
} request_t;

static void checkpoint(const char *name)
{
    printf("CHECKPOINT %s\n", name);
    fflush(stdout);
}

static uint32_t load_marker(bool provision)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    nvs_handle_t store;
    ESP_ERROR_CHECK(nvs_open("update-test", provision ? NVS_READWRITE : NVS_READONLY, &store));
    if (provision) {
        ESP_ERROR_CHECK(nvs_set_u32(store, "marker", TEST_MARKER));
        ESP_ERROR_CHECK(nvs_commit(store));
    }
    uint32_t marker;
    ESP_ERROR_CHECK(nvs_get_u32(store, "marker", &marker));
    nvs_close(store);
    return marker;
}

static void install(const esp_partition_t *source, request_t request)
{
    const esp_partition_t *target = esp_ota_get_next_update_partition(NULL);
    if (target == NULL || request.image_size <= SECTOR ||
        request.image_size > source->size - SECTOR || request.image_size > target->size) {
        abort();
    }

    esp_ota_handle_t update;
    ESP_ERROR_CHECK(esp_ota_begin(target, request.image_size, &update));
    if (request.action == CUT_AFTER_ERASE) {
        checkpoint("erased");
        return;
    }

    static uint8_t block[SECTOR];
    for (size_t offset = 0; offset < request.image_size; offset += sizeof(block)) {
        size_t length = request.image_size - offset;
        if (length > sizeof(block)) {
            length = sizeof(block);
        }
        ESP_ERROR_CHECK(esp_partition_read(source, SECTOR + offset, block, length));
        ESP_ERROR_CHECK(esp_ota_write(update, block, length));
        if (request.action == CUT_AFTER_BLOCK) {
            checkpoint("one-block-written");
            return;
        }
    }

    esp_err_t result = esp_ota_end(update);
    if (result == ESP_ERR_OTA_VALIDATE_FAILED) {
        checkpoint("image-rejected");
        return;
    }
    ESP_ERROR_CHECK(result);
    if (request.action == CUT_AFTER_VERIFY) {
        checkpoint("verified-unselected");
        return;
    }

    result = esp_ota_set_boot_partition(target);
    if (result == ESP_ERR_OTA_SMALL_SEC_VER) {
        checkpoint("older-update-rejected");
        return;
    }
    ESP_ERROR_CHECK(result);
    checkpoint("selected");
}

void app_main(void)
{
    const esp_partition_t *source = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_ANY, "fixture");
    if (source == NULL || !esp_secure_boot_enabled()) {
        abort();
    }
#ifdef CONFIG_SECURE_FLASH_ENC_ENABLED
    if (esp_get_flash_encryption_mode() != ESP_FLASH_ENC_MODE_RELEASE) {
        abort();
    }
    puts("FLASH_ENCRYPTION release");
#endif
    request_t request;
    ESP_ERROR_CHECK(esp_partition_read(source, 0, &request, sizeof(request)));
    if (request.magic == REQUEST_MAGIC) {
        ESP_ERROR_CHECK(esp_partition_erase_range(source, 0, SECTOR));
    } else {
        request.action = 0;
    }

    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t state;
    ESP_ERROR_CHECK(esp_ota_get_state_partition(running, &state));
    uint32_t marker = load_marker(request.action == PROVISION);
    printf("BOOT slot=%s version=%" PRIu32 " state=%d floor=%" PRIu32 " marker=%08" PRIx32 "\n",
           running->label, esp_app_get_description()->secure_version, (int)state,
           esp_efuse_read_secure_version(), marker);
    fflush(stdout);

    switch (request.action) {
    case CUT_AFTER_ERASE:
    case CUT_AFTER_BLOCK:
    case CUT_AFTER_VERIFY:
    case INSTALL:
        install(source, request);
        break;
    case CONFIRM:
        if (state != ESP_OTA_IMG_PENDING_VERIFY || marker != TEST_MARKER) {
            abort();
        }
        ESP_ERROR_CHECK(esp_ota_mark_app_valid_cancel_rollback());
        printf("CONFIRMED floor=%" PRIu32 "\n", esp_efuse_read_secure_version());
        fflush(stdout);
        break;
    }
}
