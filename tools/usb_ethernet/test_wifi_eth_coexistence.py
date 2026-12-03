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

"""Test C5 Wi-Fi/Ethernet 3-tier coexistence, wifi_service_is_busy, and sleep block."""
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/nfc_api"))
from test_emu_tx import extract

PROTO_DIR = ROOT / "firmware_c5/components/Service/spi_bridge/include"
DISPATCH_SRC = (ROOT / "firmware_c5/components/Service/spi_bridge/wifi_dispatcher.c").read_text()
WIFI_SVC_SRC = (ROOT / "firmware_c5/components/Service/wifi/wifi_service.c").read_text()
PM_SRC = (ROOT / "firmware_c5/components/Service/power_manager/power_manager.c").read_text()

coex_fn = extract(DISPATCH_SRC, "static bool allows_ethernet_coexistence(spi_id_t id) {")
busy_fn = extract(WIFI_SVC_SRC, "bool wifi_service_is_busy(void) {")
sleep_fn = extract(PM_SRC, "bool power_manager_can_sleep(void) {")

# Also check that wifi_dispatcher_execute calls allows_ethernet_coexistence(id).
exec_head = DISPATCH_SRC[
    DISPATCH_SRC.index("spi_status_t wifi_dispatcher_execute(") : DISPATCH_SRC.index(
        "if (grok_wifi_is_active())"
    )
]
assert "allows_ethernet_coexistence(id)" in exec_head, "wifi_dispatcher_execute must gate via allows_ethernet_coexistence"

test_c = (
    r"""
#include <assert.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "spi_protocol.h"

static bool m_eth_active = false;
static uint8_t m_eth_mode = SPI_ETHERNET_MODE_HOTSPOT;
static bool s_promiscuous_active = false;
static atomic_bool s_is_ready = true;

static bool ethernet_router_is_active(void) {
  return m_eth_active;
}
static bool ethernet_router_is_hotspot_active(void) {
  return m_eth_active && m_eth_mode == SPI_ETHERNET_MODE_HOTSPOT;
}
static bool wifi_service_is_active(void) {
  return false;
}
static bool bluetooth_service_is_initialized(void) {
  return false;
}
static bool session_manager_is_active(void) {
  return false;
}
static bool grok_wifi_is_active(void) {
  return false;
}
static bool service_esp_now_is_active(void) {
  return false;
}
static bool spi_bridge_async_scan_busy(void) {
  return false;
}
static bool ir_remote_can_sleep(void) {
  return true;
}
static bool board_service_can_sleep(void) {
  return true;
}
static void ota_service_get_status(spi_ota_status_t *st) {
  st->state = SPI_OTA_STATE_IDLE;
}

bool wifi_service_is_busy(void);
"""
    + coex_fn
    + "\n"
    + busy_fn
    + "\n"
    + sleep_fn
    + r"""
int main(void) {
  // 1. Inactive Ethernet: all Wi-Fi commands allowed, not busy, sleep allowed.
  m_eth_active = false;
  assert(!wifi_service_is_busy());
  assert(power_manager_can_sleep());
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_APP_DEAUTHER));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_SAVE_AP_CONFIG));

  // 2. Active Ethernet Client mode:
  m_eth_active = true;
  m_eth_mode = SPI_ETHERNET_MODE_CLIENT;
  assert(!wifi_service_is_busy());
  assert(!power_manager_can_sleep());

  // Tier A: always allowed
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_GET_STA_INFO));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_GET_MAC));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_GET_IP_INFO));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_SCAN_STATUS));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_SCAN_STEP_STATUS));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_SCAN_STEP_RECORD));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_QUICK_STATUS));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_QUICK_RECORD));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_WARD_STATUS));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_WARD_RECORD));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_TARGET_SCAN_STATUS));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_DEAUTH_STATUS));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_EVIL_TWIN_HAS_PASSWORD));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_EVIL_TWIN_GET_PASSWORD));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_HOST_PROBE_STATUS));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_HOST_PROBE_BATCH_STATUS));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_UDP_SCAN_STATUS));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_PORT_SCAN_STOP));

  // Tier B: allowed in Client mode
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_CONNECT));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_DISCONNECT));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_SCAN));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_SCAN_STEP));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_APP_SCAN_AP));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_APP_SCAN_AP_DETAIL));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_HOST_PROBE_START));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_HOST_PROBE_BATCH_START));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_UDP_SCAN_START));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_PORT_SCAN_TARGET_RANGE));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_PORT_SCAN_TARGET_LIST));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_PORT_SCAN_NETWORK));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_PORT_SCAN_CIDR));

  // Tier C: blocked in Client mode
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_PROMISC_START));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_CH_HOP_START));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_APP_DEAUTHER));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_APP_EVIL_TWIN));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_START));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_STOP));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_SET_AP));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_SAVE_AP_CONFIG));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_SET_ENABLED));
  assert(!allows_ethernet_coexistence(SPI_ID_MESH_WIFI_INIT));
  assert(!allows_ethernet_coexistence(SPI_ID_MESH_WIFI_STOP));

  // 3. Active Ethernet Hotspot mode:
  m_eth_mode = SPI_ETHERNET_MODE_HOTSPOT;
  assert(wifi_service_is_busy());
  assert(!power_manager_can_sleep());

  // Tier A still allowed
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_GET_IP_INFO));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_GET_STA_INFO));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_GET_MAC));
  assert(allows_ethernet_coexistence(SPI_ID_WIFI_PORT_SCAN_STOP));

  // Tier B blocked in Hotspot mode
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_CONNECT));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_SCAN));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_HOST_PROBE_START));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_PORT_SCAN_TARGET_RANGE));

  // Tier C blocked in Hotspot mode
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_SAVE_AP_CONFIG));
  assert(!allows_ethernet_coexistence(SPI_ID_WIFI_APP_DEAUTHER));

  // 4. Promiscuous active still sets wifi_service_is_busy() in Client mode.
  m_eth_mode = SPI_ETHERNET_MODE_CLIENT;
  s_promiscuous_active = true;
  assert(wifi_service_is_busy());

  puts("PASS: Wi-Fi/Ethernet 3-tier coexistence, busy state, and sleep guard verified");
  return 0;
}
"""
)

with tempfile.TemporaryDirectory(prefix="wifi-eth-coex-") as tmp:
  p = Path(tmp)
  (p / "esp_rom_crc.h").write_text(
      "#pragma once\n"
      "#include <stdint.h>\n"
      "static inline uint16_t esp_rom_crc16_le(uint16_t crc, const uint8_t *b, uint32_t l) {\n"
      "  (void)b; (void)l; return crc;\n"
      "}\n"
  )
  (p / "test.c").write_text(test_c)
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
          str(p / "test.c"),
          "-o",
          str(p / "test"),
      ],
      check=True,
  )
  subprocess.run([str(p / "test")], check=True, timeout=15)
