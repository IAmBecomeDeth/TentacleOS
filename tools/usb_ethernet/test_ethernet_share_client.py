#!/usr/bin/env python3
# Copyright (c) 2025 HIGH CODE LLC
#
# TentacleOS is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# TentacleOS is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with TentacleOS. If not, see <https://www.gnu.org/licenses/>.

"""Test P4 ethernet_share client & hotspot modes under ASan/UBSan."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTO_DIR = ROOT / "firmware_p4/components/Service/spi_bridge/include"
SHARE_DIR = ROOT / "firmware_p4/components/Service/ethernet_share"

share_src = (SHARE_DIR / "ethernet_share.c").read_text()
share_body = share_src[share_src.index("#define WORKER_STACK") :]

preamble = r"""
#include <assert.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int32_t esp_err_t;
typedef int BaseType_t;
typedef void *TaskHandle_t;
typedef void (*TaskFunction_t)(void *);
typedef int portMUX_TYPE;

#define portMUX_INITIALIZER_UNLOCKED 0
#define portENTER_CRITICAL(x) ((void)(x))
#define portEXIT_CRITICAL(x) ((void)(x))
#define pdPASS 1
#define pdMS_TO_TICKS(ms) (ms)
#define MALLOC_CAP_SPIRAM 1
#define MALLOC_CAP_INTERNAL 2
#define SYS_PRIO_SERVICE_LO 4
#define SYS_CORE_RADIO 0

#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERR_NO_MEM 0x101
#define ESP_ERR_INVALID_ARG 0x102
#define ESP_ERR_INVALID_STATE 0x103
#define ESP_ERR_NOT_SUPPORTED 0x106
#define ESP_ERR_TIMEOUT 0x107
#define ESP_ERR_INVALID_RESPONSE 0x108
#define ESP_ERR_NOT_FINISHED 0x109

__attribute__((format(printf, 2, 3))) static inline void mock_log_sink(const char *tag,
                                                                       const char *fmt,
                                                                       ...) {
  (void)tag;
  (void)fmt;
}
#define ESP_LOGE(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)

static const char *esp_err_to_name(esp_err_t err) {
  (void)err;
  return "ERR";
}

#include "spi_protocol.h"
#include "ethernet_share.h"
#include "ethernet_power_profiles.h"

#define WIFI_HOTSPOT_PRESET_SSID "HighBoy_AP"
#define WIFI_HOTSPOT_PRESET_PASSWORD ""
#define WIFI_HOTSPOT_PRESET_MAX_CLIENTS 8
#define WIFI_HOTSPOT_PRESET_IP "192.168.4.1"

typedef struct {
  bool vbus_present;
} battery_snapshot_t;

typedef struct {
  bool valid;
  const char *status;
  struct {
    bool adc_valid;
    uint16_t vbat_mv;
    bool boost_fault;
    bool thermal_regulation;
    bool otg_enabled;
    uint8_t fault_latched;
    uint8_t fault_live;
  } charger;
} battery_charge_snapshot_t;

typedef struct {
  uint32_t token;
  const uint8_t *tx_data;
  size_t tx_length;
  uint8_t *rx_data;
  size_t rx_capacity;
  size_t rx_length;
  bool tx_accepted;
} spi_bridge_ethernet_exchange_t;

// Mock state
static bool m_wifi_active = false;
static int m_save_ap_calls = 0;
static int m_usb_claim_calls = 0;
static int m_start_calls = 0;
static uint8_t m_last_start_mode = 0xFF;
static uint8_t m_status_state = SPI_ETHERNET_STATE_CLIENT;
static int32_t m_status_error = ESP_OK;
static uint32_t m_status_ip = 0x3704a8c0u;
static uint32_t m_status_mask = 0x00ffffffu;
static uint32_t m_status_gw = 0x0104a8c0u;
static uint32_t m_status_dns1 = 0x01010101u;
static uint32_t m_status_dns2 = 0x08080808u;
static uint8_t m_status_has_dns = 1;
static bool m_link_up = true;
static int m_drop_link_after_exchanges = 0;
static bool m_stopped_on_link_drop = false;
static ethernet_share_snapshot_t m_post_drop_snapshot = {0};
static bool m_captured_post_drop = false;
static int m_exchange_count = 0;
static int m_max_exchanges = 2;
static int64_t m_now_us = 1000000;
static TaskFunction_t m_worker_fn = NULL;
static void *m_worker_arg = NULL;
static atomic_bool *m_stop_ptr = NULL;
static ethernet_share_snapshot_t m_online_snapshot = {0};
static bool m_captured_online = false;

static void reset_mocks(void) {
  m_wifi_active = false;
  m_save_ap_calls = 0;
  m_usb_claim_calls = 0;
  m_start_calls = 0;
  m_last_start_mode = 0xFF;
  m_status_state = SPI_ETHERNET_STATE_CLIENT;
  m_status_error = ESP_OK;
  m_status_ip = 0x3704a8c0u;
  m_status_mask = 0x00ffffffu;
  m_status_gw = 0x0104a8c0u;
  m_status_dns1 = 0x01010101u;
  m_status_dns2 = 0x08080808u;
  m_status_has_dns = 1;
  m_link_up = true;
  m_drop_link_after_exchanges = 0;
  m_stopped_on_link_drop = false;
  memset(&m_post_drop_snapshot, 0, sizeof(m_post_drop_snapshot));
  m_captured_post_drop = false;
  m_exchange_count = 0;
  m_max_exchanges = 2;
  m_now_us = 1000000;
  m_worker_fn = NULL;
  m_worker_arg = NULL;
  memset(&m_online_snapshot, 0, sizeof(m_online_snapshot));
  m_captured_online = false;
}

static esp_err_t power_manager_no_sleep_acquire(void) {
  return ESP_OK;
}
static void power_manager_no_sleep_release(void) {
}
static bool wifi_service_is_active(void) {
  return m_wifi_active;
}
static esp_err_t
wifi_service_save_ap_config(const char *s, const char *p, uint8_t m, const char *ip, bool en) {
  (void)s;
  (void)p;
  (void)m;
  (void)ip;
  (void)en;
  m_save_ap_calls++;
  return ESP_OK;
}
static bool busb_host_claim(void) {
  m_usb_claim_calls++;
  return true;
}
static void busb_host_release(void) {
}
static bool battery_service_get(battery_snapshot_t *out) {
  out->vbus_present = false;
  return true;
}
static bool battery_service_get_charge(battery_charge_snapshot_t *out) {
  memset(out, 0, sizeof(*out));
  out->valid = true;
  out->charger.adc_valid = true;
  out->charger.vbat_mv = 4000;
  return true;
}
static esp_err_t husb320_set_host_mode(bool en) {
  (void)en;
  return ESP_OK;
}
static bool husb320_host_mode(void) {
  return true;
}
static esp_err_t husb320_host_attached(bool *out) {
  *out = true;
  return ESP_OK;
}
static esp_err_t bq25896_host_power_with_limit(bool en, uint16_t ma) {
  (void)en;
  (void)ma;
  return ESP_OK;
}
static esp_err_t bq25896_host_power(bool en) {
  (void)en;
  return ESP_OK;
}
static esp_err_t bq25896_host_set_current_limit(uint16_t ma) {
  (void)ma;
  return ESP_OK;
}
static esp_err_t usb_ethernet_start(void) {
  return ESP_OK;
}
static esp_err_t usb_ethernet_stop(void) {
  return ESP_OK;
}
static esp_err_t usb_ethernet_poll(void) {
  if (m_stopped_on_link_drop && !m_captured_post_drop) {
    ethernet_share_get(&m_post_drop_snapshot);
    m_captured_post_drop = true;
    if (m_stop_ptr != NULL) {
      atomic_store(m_stop_ptr, true);
    }
  }
  return ESP_OK;
}
static bool usb_ethernet_identity(uint16_t *vid, uint16_t *pid) {
  *vid = 0x0b95;
  *pid = 0x1790;
  return true;
}
static bool usb_ethernet_link(uint8_t mac[6]) {
  static const uint8_t m[6] = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee};
  memcpy(mac, m, 6);
  return m_link_up;
}
static size_t usb_ethernet_receive(uint8_t *buf) {
  (void)buf;
  return 0;
}
static esp_err_t usb_ethernet_transmit(const uint8_t *buf, size_t len) {
  (void)buf;
  (void)len;
  return ESP_OK;
}
static esp_err_t usb_mux_set_host(bool en) {
  (void)en;
  return ESP_OK;
}
static bool usb_mux_is_native(void) {
  return true;
}
static void led_signal_info(void) {
}
static void led_signal_warning(void) {
}
static void led_signal_error(void) {
}
static uint32_t esp_random(void) {
  return 0xCAFEBABEu;
}
static int64_t esp_timer_get_time(void) {
  m_now_us += 1000;
  return m_now_us;
}
static void *heap_caps_malloc(size_t sz, int caps) {
  (void)caps;
  return malloc(sz);
}
static size_t heap_caps_get_free_size(int caps) {
  (void)caps;
  return 65536;
}
static void vTaskDelay(uint32_t t) {
  (void)t;
}
static void vTaskDelete(TaskHandle_t h) {
  (void)h;
}
static BaseType_t xTaskCreatePinnedToCore(
    TaskFunction_t fn, const char *n, int st, void *arg, int p, TaskHandle_t *h, int core) {
  (void)n;
  (void)st;
  (void)p;
  (void)h;
  (void)core;
  m_worker_fn = fn;
  m_worker_arg = arg;
  return pdPASS;
}

static esp_err_t spi_bridge_send_command(spi_id_t id,
                                         const void *data,
                                         size_t len,
                                         spi_header_t *header,
                                         void *out,
                                         size_t capacity,
                                         uint32_t timeout) {
  (void)timeout;
  if (header) {
    memset(header, 0, sizeof(*header));
    header->type = SPI_TYPE_RESP;
    spi_header_set_cmd(header, id);
  }
  if (id == SPI_ID_ETHERNET_CAPABILITIES) {
    uint32_t caps = SPI_ETHERNET_CAP_PACKET;
    assert(capacity >= sizeof(caps));
    memcpy(out, &caps, sizeof(caps));
    header->length = sizeof(caps);
    return ESP_OK;
  }
  if (id == SPI_ID_ETHERNET_START) {
    assert(len == sizeof(spi_ethernet_start_t));
    spi_ethernet_start_t req;
    memcpy(&req, data, sizeof(req));
    m_start_calls++;
    m_last_start_mode = req.mode;
    return ESP_OK;
  }
  if (id == SPI_ID_ETHERNET_STATUS) {
    uint32_t tok;
    memcpy(&tok, data, sizeof(tok));
    spi_ethernet_status_t st = {
        .token = tok,
        .state = m_status_state,
        .error = m_status_error,
        .ip = m_status_ip,
        .mask = m_status_mask,
        .gateway = m_status_gw,
        .mode = m_last_start_mode,
        .link_up = 1,
        .dhcp_bound = 1,
        .has_dns = m_status_has_dns,
        .dns1 = m_status_dns1,
        .dns2 = m_status_dns2,
        .mac = {0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee},
    };
    if (m_last_start_mode == SPI_ETHERNET_MODE_HOTSPOT) {
      memcpy(st.ssid, "HighBoy_AP", 11);
    }
    assert(capacity >= sizeof(st));
    memcpy(out, &st, sizeof(st));
    header->length = sizeof(st);
    return ESP_OK;
  }
  if (id == SPI_ID_ETHERNET_STOP) {
    if (!m_link_up) {
      m_stopped_on_link_drop = true;
    }
    return ESP_OK;
  }
  return ESP_ERR_NOT_SUPPORTED;
}

static esp_err_t spi_bridge_ethernet_exchange(spi_bridge_ethernet_exchange_t *ex, uint32_t timeout) {
  (void)timeout;
  ex->tx_accepted = false;
  ex->rx_length = 0;
  m_exchange_count++;
  if (!m_captured_online && m_exchange_count == 1) {
    ethernet_share_get(&m_online_snapshot);
    m_captured_online = true;
  }
  if (m_drop_link_after_exchanges > 0 && m_exchange_count >= m_drop_link_after_exchanges) {
    m_link_up = false;
  } else if (m_exchange_count >= m_max_exchanges && m_stop_ptr != NULL) {
    atomic_store(m_stop_ptr, true);
  }
  return ESP_OK;
}
"""

tests_c = r"""
int main(void) {
  m_stop_ptr = &s_stop;

  // 1. Client mode: allows active Wi-Fi, does NOT overwrite AP preset, sends CLIENT mode, reaches ONLINE.
  reset_mocks();
  m_wifi_active = true;
  m_status_state = SPI_ETHERNET_STATE_CLIENT;
  m_status_has_dns = 0;
  m_status_dns1 = 0;
  m_status_dns2 = 0;
  assert(ethernet_share_start_client() == ESP_OK);
  assert(ethernet_share_start_client() == ESP_ERR_INVALID_STATE);
  m_worker_fn(m_worker_arg);
  assert(m_save_ap_calls == 0);
  assert(m_usb_claim_calls == 1);
  assert(m_start_calls == 1 && m_last_start_mode == SPI_ETHERNET_MODE_CLIENT);
  assert(m_captured_online);
  assert(m_online_snapshot.state == ETHERNET_SHARE_ONLINE);
  assert(m_online_snapshot.mode == ETHERNET_SHARE_MODE_CLIENT);
  assert(m_online_snapshot.ip == m_status_ip);
  assert(m_online_snapshot.mask == m_status_mask);
  assert(m_online_snapshot.gateway == m_status_gw);
  assert(m_online_snapshot.link_up == true && m_online_snapshot.dhcp_bound == true);
  assert(m_online_snapshot.has_dns == false);
  assert(m_online_snapshot.mac[0] == 0x02 && m_online_snapshot.mac[5] == 0xee);

  // 2. Hotspot mode rejects active Wi-Fi before claiming USB.
  reset_mocks();
  m_wifi_active = true;
  assert(ethernet_share_start() == ESP_OK);
  m_worker_fn(m_worker_arg);
  ethernet_share_snapshot_t snap = {0};
  ethernet_share_get(&snap);
  assert(snap.state == ETHERNET_SHARE_ERROR && snap.error == ESP_ERR_INVALID_STATE);
  assert(m_usb_claim_calls == 0 && m_save_ap_calls == 0);

  // 3. Hotspot mode with Wi-Fi off saves AP preset, sends HOTSPOT mode, reaches ONLINE on SHARING.
  reset_mocks();
  m_wifi_active = false;
  m_status_state = SPI_ETHERNET_STATE_SHARING;
  assert(ethernet_share_start() == ESP_OK);
  m_worker_fn(m_worker_arg);
  assert(m_save_ap_calls == 1);
  assert(m_start_calls == 1 && m_last_start_mode == SPI_ETHERNET_MODE_HOTSPOT);
  assert(m_captured_online);
  assert(m_online_snapshot.state == ETHERNET_SHARE_ONLINE);
  assert(m_online_snapshot.mode == ETHERNET_SHARE_MODE_HOTSPOT);
  assert(strcmp(m_online_snapshot.ssid, "HighBoy_AP") == 0);

  // 4. Link drop clears L3 snapshot fields (has_dns, ip, mask, gateway, dns1, dns2).
  reset_mocks();
  m_status_state = SPI_ETHERNET_STATE_CLIENT;
  m_status_has_dns = 1;
  m_drop_link_after_exchanges = 1;
  m_max_exchanges = 10;
  assert(ethernet_share_start_client() == ESP_OK);
  m_worker_fn(m_worker_arg);
  assert(m_captured_online);
  assert(m_online_snapshot.has_dns == true && m_online_snapshot.ip == m_status_ip);
  assert(m_captured_post_drop);
  assert(m_post_drop_snapshot.state == ETHERNET_SHARE_WAIT_LINK);
  assert(!m_post_drop_snapshot.link_up && !m_post_drop_snapshot.dhcp_bound);
  assert(!m_post_drop_snapshot.has_dns);
  assert(m_post_drop_snapshot.ip == 0 && m_post_drop_snapshot.mask == 0 &&
         m_post_drop_snapshot.gateway == 0 && m_post_drop_snapshot.dns1 == 0 &&
         m_post_drop_snapshot.dns2 == 0);

  // 5. SPI_ETHERNET_STATE_ERROR with error == ESP_OK transitions to ETHERNET_SHARE_ERROR.
  reset_mocks();
  m_status_state = SPI_ETHERNET_STATE_ERROR;
  m_status_error = ESP_OK;
  assert(ethernet_share_start_client() == ESP_OK);
  m_worker_fn(m_worker_arg);
  memset(&snap, 0, sizeof(snap));
  ethernet_share_get(&snap);
  assert(snap.state == ETHERNET_SHARE_ERROR && snap.error == ESP_ERR_INVALID_RESPONSE);

  puts("PASS: ethernet_share client & hotspot modes verified");
  return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="eth-share-client-") as tmp:
  p = Path(tmp)
  (p / "esp_rom_crc.h").write_text(
      "#pragma once\n"
      "#include <stdint.h>\n"
      "static inline uint16_t esp_rom_crc16_le(uint16_t crc, const uint8_t *b, uint32_t l) {\n"
      "  (void)b; (void)l; return crc;\n"
      "}\n"
  )
  (p / "esp_err.h").write_text("#pragma once\n")
  (p / "test.c").write_text(preamble + share_body + tests_c)
  cc = shlex.split(os.environ.get("CC", "cc"))
  subprocess.run(
      [
          *cc,
          "-std=c11",
          "-Wall",
          "-Wextra",
          "-Werror",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all",
          "-I",
          str(p),
          "-I",
          str(PROTO_DIR),
          "-I",
          str(SHARE_DIR / "include"),
          str(p / "test.c"),
          "-o",
          str(p / "test"),
      ],
      check=True,
  )
  subprocess.run([str(p / "test")], check=True, timeout=15)
