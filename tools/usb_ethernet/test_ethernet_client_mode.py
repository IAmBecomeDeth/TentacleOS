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

"""Test C5 ethernet_router hotspot and client modes under ASan/UBSan."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROTO_DIR = ROOT / "firmware_c5/components/Service/spi_bridge/include"
ROUTER_DIR = ROOT / "firmware_c5/components/Service/ethernet_router"

router_src = (ROUTER_DIR / "ethernet_router.c").read_text()
router_body = router_src[router_src.index("#define PACKET_DEPTH") :]

preamble = r"""
#include <assert.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "spi_protocol.h"
#include "ethernet_router.h"

typedef int32_t esp_err_t;
typedef int BaseType_t;
typedef void *SemaphoreHandle_t;
typedef void *QueueHandle_t;
typedef void *TaskHandle_t;
typedef int StaticSemaphore_t;
typedef int StaticQueue_t;
typedef void (*TaskFunction_t)(void *);

#define pdTRUE 1
#define pdPASS 1
#define pdFALSE 0
#define portMAX_DELAY 0xFFFFFFFFu
#define pdMS_TO_TICKS(ms) (ms)
#define MALLOC_CAP_SPIRAM 1
#define SYS_PRIO_SERVICE_LO 4
#define SYS_CORE_MAIN 0

#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERR_NO_MEM 0x101
#define ESP_ERR_INVALID_ARG 0x102
#define ESP_ERR_INVALID_STATE 0x103
#define ESP_ERR_INVALID_RESPONSE 0x108
#define ESP_ERR_TIMEOUT 0x107
#define ESP_ERR_ESP_NETIF_DHCP_ALREADY_STARTED 0x5001

__attribute__((format(printf, 2, 3))) static inline void mock_log_sink(const char *tag,
                                                                       const char *fmt,
                                                                       ...) {
  (void)tag;
  (void)fmt;
}
#define ESP_LOGE(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)

typedef enum {
  WIFI_MODE_NULL = 0,
  WIFI_MODE_STA = 1,
  WIFI_MODE_AP = 2,
} wifi_mode_t;

typedef enum {
  WIFI_IF_STA = 0,
  WIFI_IF_AP = 1,
} wifi_interface_t;

typedef struct {
  struct {
    uint8_t ssid[32];
  } ap;
} wifi_config_t;

typedef struct esp_netif_obj {
  int kind;
} esp_netif_t;

typedef struct {
  struct {
    uint32_t addr;
  } ip;
  struct {
    uint32_t addr;
  } netmask;
  struct {
    uint32_t addr;
  } gw;
} esp_netif_ip_info_t;

typedef struct {
  struct {
    struct {
      struct {
        uint32_t addr;
      } ip4;
    } u_addr;
  } ip;
} esp_netif_dns_info_t;

typedef enum {
  ESP_NETIF_DNS_MAIN = 0,
  ESP_NETIF_DNS_BACKUP = 1,
} esp_netif_dns_type_t;

typedef enum {
  ESP_NETIF_OP_SET = 1,
} esp_netif_dhcp_option_mode_t;

#define ESP_NETIF_DOMAIN_NAME_SERVER 6

typedef struct {
  const char *if_key;
  const char *if_desc;
  int route_prio;
} esp_netif_inherent_config_t;

typedef struct {
  void *handle;
  esp_err_t (*transmit)(void *handle, void *buffer, size_t length);
  void (*driver_free_rx_buffer)(void *handle, void *buffer);
} esp_netif_driver_ifconfig_t;

typedef struct {
  const esp_netif_inherent_config_t *base;
  const esp_netif_driver_ifconfig_t *driver;
  int stack;
} esp_netif_config_t;

#define ESP_NETIF_INHERENT_DEFAULT_ETH() \
  (esp_netif_inherent_config_t) { 0 }
#define ESP_NETIF_NETSTACK_DEFAULT_ETH 1

#define esp_err_to_name(err) ((void)(err), "ERR")

// Mock state and counters
static bool m_wifi_active = false;
static bool m_wifi_busy = false;
static bool m_grok_active = false;
static bool m_session_active = false;
static bool m_scan_busy = false;
static bool m_ap_exists = true;
static wifi_mode_t m_wifi_mode = WIFI_MODE_NULL;
static wifi_mode_t m_last_set_mode = WIFI_MODE_NULL;
static uint32_t m_ap_ip = 0x0104a8c0u;   // 192.168.4.1
static uint32_t m_ap_mask = 0x00ffffffu; // 255.255.255.0
static uint32_t m_eth_ip = 0;
static uint32_t m_eth_mask = 0;
static uint32_t m_eth_gw = 0;
static uint32_t m_eth_dns1 = 0;
static uint32_t m_eth_dns2 = 0;
static int64_t m_now_us = 1000;
static int m_polls_until_lease = 1;
static int m_polls_before_stop = 2;
static int m_poll_iter = 0;

static int m_set_default_calls = 0;
static int m_wifi_set_mode_calls = 0;
static int m_wifi_start_calls = 0;
static int m_wifi_stop_calls = 0;
static int m_dhcps_start_calls = 0;
static int m_dhcps_stop_calls = 0;
static int m_napt_enable_calls = 0;
static int m_napt_disable_calls = 0;
static int m_netif_disconnect_calls = 0;
static int m_netif_stop_calls = 0;
static int m_netif_destroy_calls = 0;

static esp_netif_t m_ap_netif = {.kind = 1};
static esp_netif_t m_sta_netif = {.kind = 2};
static esp_netif_t m_eth_netif = {.kind = 3};
static esp_netif_t *m_default_netif = &m_sta_netif;

static TaskFunction_t m_worker_fn = NULL;
static void *m_worker_arg = NULL;
static atomic_bool *m_stop_ptr = NULL;

static void reset_mocks(void) {
  m_wifi_active = false;
  m_wifi_busy = false;
  m_grok_active = false;
  m_session_active = false;
  m_scan_busy = false;
  m_ap_exists = true;
  m_wifi_mode = WIFI_MODE_NULL;
  m_last_set_mode = WIFI_MODE_NULL;
  m_ap_ip = 0x0104a8c0u;
  m_ap_mask = 0x00ffffffu;
  m_eth_ip = 0;
  m_eth_mask = 0;
  m_eth_gw = 0;
  m_eth_dns1 = 0;
  m_eth_dns2 = 0;
  m_now_us = 1000;
  m_polls_until_lease = 1;
  m_polls_before_stop = 2;
  m_poll_iter = 0;
  m_set_default_calls = 0;
  m_wifi_set_mode_calls = 0;
  m_wifi_start_calls = 0;
  m_wifi_stop_calls = 0;
  m_dhcps_start_calls = 0;
  m_dhcps_stop_calls = 0;
  m_napt_enable_calls = 0;
  m_napt_disable_calls = 0;
  m_netif_disconnect_calls = 0;
  m_netif_stop_calls = 0;
  m_netif_destroy_calls = 0;
  m_default_netif = &m_sta_netif;
  m_worker_fn = NULL;
  m_worker_arg = NULL;
}

static bool wifi_service_is_active(void) {
  return m_wifi_active;
}
static bool wifi_service_is_busy(void) {
  return m_wifi_busy;
}
static void wifi_service_start(void) {
  m_wifi_start_calls++;
  m_wifi_active = true;
}
static void wifi_service_stop(void) {
  m_wifi_stop_calls++;
  m_wifi_active = false;
}
static bool grok_wifi_is_active(void) {
  return m_grok_active;
}
static bool session_manager_is_active(void) {
  return m_session_active;
}
static bool spi_bridge_async_scan_busy(void) {
  return m_scan_busy;
}

static void *heap_caps_malloc(size_t sz, int caps) {
  (void)caps;
  return malloc(sz);
}
static void *heap_caps_calloc(size_t n, size_t sz, int caps) {
  (void)caps;
  return calloc(n, sz);
}
static int64_t esp_timer_get_time(void) {
  return m_now_us;
}
static SemaphoreHandle_t xSemaphoreCreateMutexStatic(StaticSemaphore_t *s) {
  return (SemaphoreHandle_t)s;
}
static BaseType_t xSemaphoreTake(SemaphoreHandle_t s, uint32_t t) {
  (void)s;
  (void)t;
  return pdTRUE;
}
static void xSemaphoreGive(SemaphoreHandle_t s) {
  (void)s;
}
static QueueHandle_t xQueueCreateStatic(int d, size_t sz, uint8_t *buf, StaticQueue_t *q) {
  (void)d;
  (void)sz;
  (void)buf;
  return (QueueHandle_t)q;
}
static void vQueueDelete(QueueHandle_t q) {
  (void)q;
}
static BaseType_t xQueueSend(QueueHandle_t q, const void *item, uint32_t t) {
  (void)q;
  (void)item;
  (void)t;
  return pdTRUE;
}
static BaseType_t xQueueReceive(QueueHandle_t q, void *item, uint32_t t) {
  (void)q;
  (void)item;
  (void)t;
  return pdFALSE;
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
static void vTaskDelay(uint32_t t) {
  (void)t;
  if (m_stop_ptr != NULL) {
    atomic_store(m_stop_ptr, true);
  }
}
static void vTaskDelete(TaskHandle_t h) {
  (void)h;
}

static esp_netif_t *esp_netif_get_handle_from_ifkey(const char *key) {
  if (strcmp(key, "WIFI_AP_DEF") == 0) {
    return m_ap_exists ? &m_ap_netif : NULL;
  }
  return NULL;
}
static esp_netif_t *esp_netif_get_default_netif(void) {
  return m_default_netif;
}
static esp_err_t esp_netif_set_default_netif(esp_netif_t *netif) {
  m_set_default_calls++;
  m_default_netif = netif;
  return ESP_OK;
}
static esp_netif_t *esp_netif_new(const esp_netif_config_t *cfg) {
  assert(strcmp(cfg->base->if_key, "USB_ETHERNET") == 0);
  return &m_eth_netif;
}
static esp_err_t esp_netif_set_mac(esp_netif_t *netif, uint8_t mac[6]) {
  (void)netif;
  (void)mac;
  return ESP_OK;
}
static void esp_netif_action_start(esp_netif_t *n, void *b, int32_t id, void *d) {
  (void)n;
  (void)b;
  (void)id;
  (void)d;
}
static void esp_netif_action_connected(esp_netif_t *n, void *b, int32_t id, void *d) {
  (void)n;
  (void)b;
  (void)id;
  (void)d;
}
static void esp_netif_action_disconnected(esp_netif_t *n, void *b, int32_t id, void *d) {
  (void)n;
  (void)b;
  (void)id;
  (void)d;
  m_netif_disconnect_calls++;
}
static void esp_netif_action_stop(esp_netif_t *n, void *b, int32_t id, void *d) {
  (void)n;
  (void)b;
  (void)id;
  (void)d;
  m_netif_stop_calls++;
}
static void esp_netif_destroy(esp_netif_t *n) {
  (void)n;
  m_netif_destroy_calls++;
}
static esp_err_t esp_netif_receive(esp_netif_t *n, void *buf, size_t len, void *eb) {
  (void)n;
  (void)len;
  (void)eb;
  free(buf);
  return ESP_OK;
}
static esp_err_t esp_netif_get_ip_info(esp_netif_t *n, esp_netif_ip_info_t *info) {
  if (n == &m_ap_netif) {
    info->ip.addr = m_ap_ip;
    info->netmask.addr = m_ap_mask;
    info->gw.addr = m_ap_ip;
    return ESP_OK;
  }
  m_poll_iter++;
  if (m_poll_iter <= m_polls_until_lease) {
    memset(info, 0, sizeof(*info));
    return ESP_OK;
  }
  info->ip.addr = m_eth_ip;
  info->netmask.addr = m_eth_mask;
  info->gw.addr = m_eth_gw;
  if (m_poll_iter >= m_polls_before_stop && m_stop_ptr != NULL) {
    atomic_store(m_stop_ptr, true);
  }
  return ESP_OK;
}
static esp_err_t
esp_netif_get_dns_info(esp_netif_t *n, esp_netif_dns_type_t t, esp_netif_dns_info_t *dns) {
  memset(dns, 0, sizeof(*dns));
  if (n == &m_ap_netif) {
    return ESP_OK;
  }
  if (t == ESP_NETIF_DNS_MAIN) {
    dns->ip.u_addr.ip4.addr = m_eth_dns1;
    return ESP_OK;
  }
  if (t == ESP_NETIF_DNS_BACKUP) {
    dns->ip.u_addr.ip4.addr = m_eth_dns2;
    return ESP_OK;
  }
  return ESP_ERR_INVALID_ARG;
}
static esp_err_t
esp_netif_set_dns_info(esp_netif_t *n, esp_netif_dns_type_t t, esp_netif_dns_info_t *dns) {
  (void)n;
  (void)t;
  (void)dns;
  return ESP_OK;
}
static esp_err_t esp_netif_dhcps_start(esp_netif_t *n) {
  (void)n;
  m_dhcps_start_calls++;
  return ESP_OK;
}
static esp_err_t esp_netif_dhcps_stop(esp_netif_t *n) {
  (void)n;
  m_dhcps_stop_calls++;
  return ESP_OK;
}
static esp_err_t esp_netif_dhcps_option(
    esp_netif_t *n, esp_netif_dhcp_option_mode_t m, int id, void *val, uint32_t len) {
  (void)n;
  (void)m;
  (void)id;
  (void)val;
  (void)len;
  return ESP_OK;
}
static esp_err_t esp_netif_napt_enable(esp_netif_t *n) {
  (void)n;
  m_napt_enable_calls++;
  return ESP_OK;
}
static esp_err_t esp_netif_napt_disable(esp_netif_t *n) {
  (void)n;
  m_napt_disable_calls++;
  return ESP_OK;
}
static esp_err_t esp_wifi_get_mode(wifi_mode_t *m) {
  *m = m_wifi_mode;
  return ESP_OK;
}
static esp_err_t esp_wifi_set_mode(wifi_mode_t m) {
  m_wifi_set_mode_calls++;
  m_last_set_mode = m;
  m_wifi_mode = m;
  return ESP_OK;
}
static esp_err_t esp_wifi_get_config(wifi_interface_t iface, wifi_config_t *cfg) {
  (void)iface;
  memset(cfg, 0, sizeof(*cfg));
  memcpy(cfg->ap.ssid, "HighBoy_AP", 11);
  return ESP_OK;
}
"""

tests_c = r"""
static spi_status_t query_status(uint32_t token, spi_ethernet_status_t *out_status) {
  uint8_t out_len = 0;
  return ethernet_router_execute(
      SPI_ID_ETHERNET_STATUS, (const uint8_t *)&token, sizeof(token), (uint8_t *)out_status, &out_len);
}

int main(void) {
  m_stop_ptr = &s_stop;
  uint8_t out[SPI_MAX_PAYLOAD];
  uint8_t out_len = 0;

  assert(!ethernet_router_is_active());
  assert(!ethernet_router_is_hotspot_active());
  assert(!ethernet_router_is_client_active());

  // 1. Client mode: Wi-Fi active, no WIFI_AP_DEF, overlapping 192.168.4.x subnet, dns == 0 allowed.
  reset_mocks();
  m_wifi_active = true;
  m_ap_exists = false;
  m_eth_ip = 0x3704a8c0u;   // 192.168.4.55
  m_eth_mask = 0x00ffffffu; // 255.255.255.0
  m_eth_gw = 0x0104a8c0u;   // 192.168.4.1
  m_eth_dns1 = 0;
  m_eth_dns2 = 0;

  spi_ethernet_start_t req = {
      .token = 0x11223344u,
      .mac = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55},
      .mode = SPI_ETHERNET_MODE_CLIENT,
  };
  assert(ethernet_router_execute(SPI_ID_ETHERNET_START, (const uint8_t *)&req, sizeof(req), out, &out_len) ==
         SPI_STATUS_OK);
  assert(ethernet_router_is_active());
  assert(ethernet_router_is_client_active());
  assert(!ethernet_router_is_hotspot_active());

  m_worker_fn(m_worker_arg);
  assert(!ethernet_router_is_active());
  assert(!ethernet_router_is_client_active());
  assert(!ethernet_router_is_hotspot_active());
  assert(s_status.state == SPI_ETHERNET_STATE_CLIENT);
  assert(s_status.mode == SPI_ETHERNET_MODE_CLIENT);
  assert(s_status.link_up == 1 && s_status.dhcp_bound == 1 && s_status.has_dns == 0);
  assert(s_status.dns1 == 0 && s_status.dns2 == 0);
  assert(s_status.ip == m_eth_ip && s_status.mask == m_eth_mask && s_status.gateway == m_eth_gw);
  assert(memcmp(s_status.mac, req.mac, 6) == 0);
  assert(s_status.ssid[0] == '\0');
  assert(m_set_default_calls == 0);
  assert(m_default_netif == &m_sta_netif);
  assert(m_wifi_set_mode_calls == 0);
  assert(m_wifi_start_calls == 0 && m_wifi_stop_calls == 0);
  assert(m_dhcps_start_calls == 0 && m_napt_enable_calls == 0);
  assert(m_netif_disconnect_calls == 1 && m_netif_stop_calls == 1 && m_netif_destroy_calls == 1);

  // 2. Client mode captures DNS1 + DNS2 when offered.
  reset_mocks();
  m_eth_ip = 0x6401a8c0u;
  m_eth_mask = 0x00ffffffu;
  m_eth_gw = 0x0101a8c0u;
  m_eth_dns1 = 0x01010101u;
  m_eth_dns2 = 0x08080808u;
  req.token = 0x22334455u;
  assert(ethernet_router_execute(SPI_ID_ETHERNET_START, (const uint8_t *)&req, sizeof(req), out, &out_len) ==
         SPI_STATUS_OK);
  m_worker_fn(m_worker_arg);
  assert(s_status.state == SPI_ETHERNET_STATE_CLIENT);
  assert(s_status.has_dns == 1 && s_status.dns1 == m_eth_dns1 && s_status.dns2 == m_eth_dns2);

  // 3. Client mode rejected if wifi_service_is_busy() (promiscuous active).
  reset_mocks();
  m_wifi_busy = true;
  assert(ethernet_router_execute(SPI_ID_ETHERNET_START, (const uint8_t *)&req, sizeof(req), out, &out_len) ==
         SPI_STATUS_BUSY);

  // 4. Hotspot mode rejects active Wi-Fi, 192.168.4.x overlap, and dns == 0.
  reset_mocks();
  m_wifi_active = true;
  req.mode = SPI_ETHERNET_MODE_HOTSPOT;
  assert(ethernet_router_execute(SPI_ID_ETHERNET_START, (const uint8_t *)&req, sizeof(req), out, &out_len) ==
         SPI_STATUS_BUSY);

  // Legacy 10-byte start payload defaults to HOTSPOT.
  reset_mocks();
  m_eth_ip = 0x3704a8c0u; // overlaps 192.168.4.0/24
  m_eth_mask = 0x00ffffffu;
  m_eth_gw = 0x0104a8c0u;
  m_eth_dns1 = 0x08080808u;
  assert(ethernet_router_execute(
             SPI_ID_ETHERNET_START, (const uint8_t *)&req, SPI_ETHERNET_START_V1_SIZE, out, &out_len) ==
         SPI_STATUS_OK);
  assert(ethernet_router_is_hotspot_active());
  assert(!ethernet_router_is_client_active());
  m_worker_fn(m_worker_arg);
  assert(s_status.state == SPI_ETHERNET_STATE_ERROR && s_status.error == ESP_ERR_INVALID_ARG);

  // Hotspot rejects dns1 == 0.
  reset_mocks();
  m_eth_ip = 0x0200000au; // 10.0.0.2
  m_eth_mask = 0x00ffffffu;
  m_eth_gw = 0x0100000au;
  m_eth_dns1 = 0;
  assert(ethernet_router_execute(SPI_ID_ETHERNET_START, (const uint8_t *)&req, sizeof(req), out, &out_len) ==
         SPI_STATUS_OK);
  m_worker_fn(m_worker_arg);
  assert(s_status.state == SPI_ETHERNET_STATE_ERROR && s_status.error == ESP_ERR_INVALID_RESPONSE);

  // 5. Hotspot valid uplink runs AP + DHCPS + NAPT and restores AP on cleanup.
  reset_mocks();
  m_eth_ip = 0x0200000au;
  m_eth_mask = 0x00ffffffu;
  m_eth_gw = 0x0100000au;
  m_eth_dns1 = 0x08080808u;
  req.token = 0x33445566u;
  assert(ethernet_router_execute(SPI_ID_ETHERNET_START, (const uint8_t *)&req, sizeof(req), out, &out_len) ==
         SPI_STATUS_OK);
  spi_ethernet_status_t live_st = {0};
  assert(query_status(req.token, &live_st) == SPI_STATUS_OK);
  assert(live_st.state == SPI_ETHERNET_STATE_DHCP);
  m_worker_fn(m_worker_arg);
  assert(s_status.state == SPI_ETHERNET_STATE_SHARING);
  assert(strcmp(s_status.ssid, "HighBoy_AP") == 0);
  assert(m_set_default_calls == 2); // set s_netif, then restore previous_default
  assert(m_default_netif == &m_sta_netif);
  assert(m_wifi_set_mode_calls == 2);
  assert(m_dhcps_start_calls == 1 && m_napt_enable_calls == 1 && m_napt_disable_calls == 1);
  assert(m_wifi_start_calls == 1 && m_wifi_stop_calls == 1);

  // 6. Invalid start lengths, mode, multicast MAC.
  assert(ethernet_router_execute(SPI_ID_ETHERNET_START, (const uint8_t *)&req, 9, out, &out_len) ==
         SPI_STATUS_INVALID_ARG);
  req.mode = SPI_ETHERNET_MODE_COUNT;
  assert(ethernet_router_execute(SPI_ID_ETHERNET_START, (const uint8_t *)&req, sizeof(req), out, &out_len) ==
         SPI_STATUS_INVALID_ARG);
  req.mode = SPI_ETHERNET_MODE_CLIENT;
  req.mac[0] = 0x01;
  assert(ethernet_router_execute(SPI_ID_ETHERNET_START, (const uint8_t *)&req, sizeof(req), out, &out_len) ==
         SPI_STATUS_INVALID_ARG);

  puts("PASS: ethernet_router client & hotspot modes verified");
  return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="eth-client-mode-") as tmp:
  p = Path(tmp)
  (p / "esp_rom_crc.h").write_text(
      "#pragma once\n"
      "#include <stdint.h>\n"
      "static inline uint16_t esp_rom_crc16_le(uint16_t crc, const uint8_t *b, uint32_t l) {\n"
      "  (void)b; (void)l; return crc;\n"
      "}\n"
  )
  (p / "test.c").write_text(preamble + router_body + tests_c)
  cc = shlex.split(os.environ.get("CC", "cc"))
  subprocess.run(
      [
          *cc,
          "-std=c11",
          "-Wall",
          "-Wextra",
          "-Werror",
          "-Wno-sign-compare",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all",
          "-I",
          str(p),
          "-I",
          str(PROTO_DIR),
          "-I",
          str(ROUTER_DIR / "include"),
          str(p / "test.c"),
          "-o",
          str(p / "test"),
      ],
      check=True,
  )
  subprocess.run([str(p / "test")], check=True, timeout=15)
