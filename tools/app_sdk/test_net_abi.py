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

"""Verify tos_api.h ABI 1.30 layout, TOS_CAP_NET gating, and tos_api_net.c forwarding."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APP_RUNTIME = ROOT / "firmware_p4/components/Service/app_runtime"
SPI_BRIDGE = ROOT / "firmware_p4/components/Service/spi_bridge"

tos_api_src = (APP_RUNTIME / "tos_api.c").read_text()
assert "extern const tos_net_api_t tos_net_api_impl;" in tos_api_src
assert ".net = &tos_net_api_impl," in tos_api_src

app_registry_src = (
    ROOT / "firmware_p4/components/Applications/ui/screens/apps/app_registry.c"
).read_text()
cmd_apprun_src = (
    ROOT / "firmware_p4/components/Service/console/commands/cmd_apprun.c"
).read_text()
assert '{TOS_CAP_NET, "net"}' in app_registry_src, "app_registry.c missing TOS_CAP_NET"
assert '{TOS_CAP_NET, "net"}' in cmd_apprun_src, "cmd_apprun.c missing TOS_CAP_NET"

caps_str_fn = app_registry_src[
    app_registry_src.index("static void caps_str(") : app_registry_src.index("// Decode a .hb")
]
consent_msg_block = app_registry_src[
    app_registry_src.index("  char caps[") : app_registry_src.index("  msgbox_open(")
]
print_caps_fn = cmd_apprun_src[
    cmd_apprun_src.index("static void print_caps(") : cmd_apprun_src.index("static int cmd_apprun(")
]

headers = {
    "esp_err.h": r"""
#pragma once
#include <stdint.h>
typedef int32_t esp_err_t;
#define ESP_OK                   0
#define ESP_FAIL                 -1
#define ESP_ERR_NO_MEM           0x101
#define ESP_ERR_INVALID_ARG      0x102
#define ESP_ERR_INVALID_STATE    0x103
#define ESP_ERR_INVALID_SIZE     0x104
#define ESP_ERR_NOT_FOUND        0x105
#define ESP_ERR_NOT_SUPPORTED    0x106
#define ESP_ERR_TIMEOUT          0x107
#define ESP_ERR_INVALID_RESPONSE 0x108
#define ESP_ERR_INVALID_VERSION  0x10A
""",
    "esp_rom_crc.h": r"""
#pragma once
#include <stdint.h>
static inline uint16_t esp_rom_crc16_le(uint16_t crc, const uint8_t *buf, uint32_t len) {
  (void)buf;
  (void)len;
  return crc;
}
""",
    "host_link_dispatch.h": r"""
#pragma once
typedef struct host_link_handler host_link_handler_t;
""",
    "tos_app_ctx.h": r"""
#pragma once
#include <stdbool.h>
#include <stdint.h>
bool tos_app_cap_check(uint32_t cap);
""",
    "ethernet_share.h": r"""
#pragma once
#include "esp_err.h"
esp_err_t ethernet_share_start_client(void);
void ethernet_share_stop(void);
""",
    "spi_netdiag.h": r"""
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "spi_protocol.h"
esp_err_t spi_netdiag_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info);
esp_err_t spi_netdiag_udp_send(uint8_t if_id,
                               uint32_t dst_ip_be,
                               uint16_t dst_port,
                               const void *data,
                               size_t len,
                               uint32_t flags,
                               spi_netdiag_udp_send_res_t *out_res);
""",
}

test_c = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "ethernet_share.h"
#include "spi_netdiag.h"
#include "tos_api.h"

extern const tos_net_api_t tos_net_api_impl;

static bool s_cap_allowed = false;
static int s_should_stop = 0;
static bool s_return_null_api = false;
static uint32_t s_last_checked_cap = 0;
static int s_get_if_calls = 0;
static int s_udp_calls = 0;
static int s_eth_start_calls = 0;
static int s_eth_stop_calls = 0;

static int mock_should_stop(void) {
  return s_should_stop;
}

static const tos_api_t s_mock_api = {
    .should_stop = mock_should_stop,
};

const tos_api_t *tos_api_get(void) {
  return s_return_null_api ? NULL : &s_mock_api;
}

static spi_netdiag_if_info_t s_mock_if_info = {0};
static esp_err_t s_mock_if_ret = ESP_OK;
static esp_err_t s_mock_udp_ret = ESP_OK;
static esp_err_t s_mock_eth_start_ret = ESP_OK;

static uint8_t s_last_if_id = 0;
static uint32_t s_last_dst_ip = 0;
static uint16_t s_last_dst_port = 0;
static size_t s_last_len = 0;
static uint32_t s_last_flags = 0;
static uint8_t s_last_data[TOS_NET_UDP_MAX_PAYLOAD] = {0};

bool tos_app_cap_check(uint32_t cap) {
  s_last_checked_cap = cap;
  return s_cap_allowed;
}

esp_err_t spi_netdiag_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info) {
  s_get_if_calls++;
  s_last_if_id = if_id;
  if (s_mock_if_ret != ESP_OK) {
    return s_mock_if_ret;
  }
  *out_info = s_mock_if_info;
  out_info->if_id = if_id;
  return ESP_OK;
}

esp_err_t spi_netdiag_udp_send(uint8_t if_id,
                               uint32_t dst_ip_be,
                               uint16_t dst_port,
                               const void *data,
                               size_t len,
                               uint32_t flags,
                               spi_netdiag_udp_send_res_t *out_res) {
  (void)out_res;
  s_udp_calls++;
  s_last_if_id = if_id;
  s_last_dst_ip = dst_ip_be;
  s_last_dst_port = dst_port;
  s_last_len = len;
  s_last_flags = flags;
  memcpy(s_last_data, data, len);
  return s_mock_udp_ret;
}

esp_err_t ethernet_share_start_client(void) {
  s_eth_start_calls++;
  return s_mock_eth_start_ret;
}

void ethernet_share_stop(void) {
  s_eth_stop_calls++;
}

int main(void) {
  assert(TOS_ABI_VERSION_MAJOR == 1);
  assert(TOS_ABI_VERSION_MINOR == 30);
  assert(TOS_CAP_NET_DIAG == (1u << 10));
  assert(TOS_CAP_NET == (1u << 11));
  assert(TOS_NET_UDP_MAX_PAYLOAD == 240u);
  assert(TOS_NET_UDP_F_BROADCAST == 0x01u);
  assert(TOS_NET_IF_WIFI_STA == 0);
  assert(TOS_NET_IF_USB_ETH == 1);

  assert(offsetof(tos_api_t, net) > offsetof(tos_api_t, netdiag));
  assert(offsetof(tos_api_t, net) + sizeof(((tos_api_t *)0)->net) == sizeof(tos_api_t));
#if defined(__SIZEOF_POINTER__) && (__SIZEOF_POINTER__ == 8)
  assert(sizeof(tos_api_t) == 216);
  assert(offsetof(tos_api_t, abi_major) == 0);
  assert(offsetof(tos_api_t, abi_minor) == 4);
  assert(offsetof(tos_api_t, log) == 8);
  assert(offsetof(tos_api_t, mem_alloc) == 16);
  assert(offsetof(tos_api_t, mem_free) == 24);
  assert(offsetof(tos_api_t, delay_ms) == 32);
  assert(offsetof(tos_api_t, yield) == 40);
  assert(offsetof(tos_api_t, should_stop) == 48);
  assert(offsetof(tos_api_t, resource_lost) == 56);
  assert(offsetof(tos_api_t, host_link_register) == 64);
  assert(offsetof(tos_api_t, host_link_unregister) == 72);
  assert(offsetof(tos_api_t, console_register) == 80);
  assert(offsetof(tos_api_t, console_unregister) == 88);
  assert(offsetof(tos_api_t, led_set) == 96);
  assert(offsetof(tos_api_t, wifi) == 104);
  assert(offsetof(tos_api_t, ble) == 112);
  assert(offsetof(tos_api_t, ui) == 120);
  assert(offsetof(tos_api_t, fs) == 128);
  assert(offsetof(tos_api_t, nfc) == 136);
  assert(offsetof(tos_api_t, rfid) == 144);
  assert(offsetof(tos_api_t, ir) == 152);
  assert(offsetof(tos_api_t, subghz) == 160);
  assert(offsetof(tos_api_t, lora) == 168);
  assert(offsetof(tos_api_t, header) == 176);
  assert(offsetof(tos_api_t, sdr) == 184);
  assert(offsetof(tos_api_t, usb_host) == 192);
  assert(offsetof(tos_api_t, netdiag) == 200);
  assert(offsetof(tos_api_t, net) == 208);
#endif

  const tos_net_api_t *net = &tos_net_api_impl;
  tos_net_if_info_t info;
  uint8_t payload[TOS_NET_UDP_MAX_PAYLOAD + 1];
  memset(payload, 0x5A, sizeof(payload));

  // Denied capability: all 4 calls fail with ESP_ERR_NOT_SUPPORTED and 0 backend calls
  s_cap_allowed = false;
  assert(net->get_if_info(TOS_NET_IF_WIFI_STA, &info) == ESP_ERR_NOT_SUPPORTED);
  assert(s_last_checked_cap == TOS_CAP_NET);
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0x0101A8C0u, 3520, payload, 10, 0) ==
         ESP_ERR_NOT_SUPPORTED);
  assert(net->eth_client_start() == ESP_ERR_NOT_SUPPORTED);
  assert(net->eth_client_stop() == ESP_ERR_NOT_SUPPORTED);
  /* Cap-denied precedence over invalid args */
  assert(net->get_if_info(99, NULL) == ESP_ERR_NOT_SUPPORTED);
  assert(net->udp_send(99, 0, 0, NULL, 0, 0xFFu) == ESP_ERR_NOT_SUPPORTED);
  assert(s_get_if_calls == 0 && s_udp_calls == 0 && s_eth_start_calls == 0 &&
         s_eth_stop_calls == 0);

  // Granted capability: parameter validation & forwarding
  s_cap_allowed = true;

  assert(net->get_if_info(2, &info) == ESP_ERR_INVALID_ARG);
  assert(net->get_if_info(TOS_NET_IF_WIFI_STA, NULL) == ESP_ERR_INVALID_ARG);
  assert(s_get_if_calls == 0);

  s_mock_if_info.link_up = 1;
  s_mock_if_info.netif_up = 1;
  s_mock_if_info.ip = 0x3201A8C0u;
  s_mock_if_info.netmask = 0x00FFFFFFu;
  s_mock_if_info.gw = 0x0101A8C0u;
  assert(net->get_if_info(TOS_NET_IF_WIFI_STA, &info) == ESP_OK);
  assert(s_get_if_calls == 1 && info.link_up && info.ready);
  assert(info.ip == 0x3201A8C0u && info.netmask == 0x00FFFFFFu && info.gw == 0x0101A8C0u);

  s_mock_if_info.ip = 0;
  assert(net->get_if_info(TOS_NET_IF_USB_ETH, &info) == ESP_OK);
  assert(s_get_if_calls == 2 && info.link_up && !info.ready && info.ip == 0);

  /* Partial link/netif states + spi_netdiag_get_if_info() error propagation */
  s_mock_if_info.link_up = 1;
  s_mock_if_info.netif_up = 0;
  s_mock_if_info.ip = 0x3201A8C0u;
  assert(net->get_if_info(TOS_NET_IF_WIFI_STA, &info) == ESP_OK);
  assert(info.link_up && !info.ready);

  s_mock_if_info.link_up = 0;
  s_mock_if_info.netif_up = 1;
  s_mock_if_info.ip = 0x3201A8C0u;
  assert(net->get_if_info(TOS_NET_IF_WIFI_STA, &info) == ESP_OK);
  assert(!info.link_up && !info.ready);

  s_mock_if_ret = ESP_ERR_TIMEOUT;
  assert(net->get_if_info(TOS_NET_IF_WIFI_STA, &info) == ESP_ERR_TIMEOUT);
  s_mock_if_ret = ESP_OK;

  // udp_send validation
  assert(net->udp_send(2, 0x0101A8C0u, 3520, payload, 10, 0) == ESP_ERR_INVALID_ARG);
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0, 3520, payload, 10, 0) == ESP_ERR_INVALID_ARG);
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0x0101A8C0u, 0, payload, 10, 0) == ESP_ERR_INVALID_ARG);
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0x0101A8C0u, 3520, NULL, 10, 0) == ESP_ERR_INVALID_ARG);
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0x0101A8C0u, 3520, payload, 0, 0) == ESP_ERR_INVALID_ARG);
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0x0101A8C0u, 3520, payload, TOS_NET_UDP_MAX_PAYLOAD + 1,
                       0) == ESP_ERR_INVALID_ARG);
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0x0101A8C0u, 3520, payload, 10, 0x02u) ==
         ESP_ERR_INVALID_ARG);
  assert(net->udp_send(TOS_NET_IF_USB_ETH, 0xFFFFFFFFu, 3520, payload, 10, 0) ==
         ESP_ERR_INVALID_ARG);
  assert(s_udp_calls == 0);

  // Valid unicast & broadcast forwarding
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0x6401A8C0u, 3520, payload, 1, 0) == ESP_OK);
  assert(s_udp_calls == 1 && s_last_if_id == TOS_NET_IF_WIFI_STA &&
         s_last_dst_ip == 0x6401A8C0u && s_last_dst_port == 3520 && s_last_len == 1 &&
         s_last_flags == 0);

  assert(net->udp_send(TOS_NET_IF_USB_ETH, 0xFFFFFFFFu, 3520, payload, TOS_NET_UDP_MAX_PAYLOAD,
                       TOS_NET_UDP_F_BROADCAST) == ESP_OK);
  assert(s_udp_calls == 2 && s_last_if_id == TOS_NET_IF_USB_ETH &&
         s_last_dst_ip == 0xFFFFFFFFu && s_last_len == TOS_NET_UDP_MAX_PAYLOAD &&
         s_last_flags == TOS_NET_UDP_F_BROADCAST);
  assert(memcmp(s_last_data, payload, TOS_NET_UDP_MAX_PAYLOAD) == 0);

  // Error propagation & Ethernet client control
  s_mock_udp_ret = ESP_ERR_INVALID_STATE;
  assert(net->udp_send(TOS_NET_IF_USB_ETH, 0x64002A0Au, 3520, payload, 8, 0) ==
         ESP_ERR_INVALID_STATE);

  s_mock_eth_start_ret = ESP_OK;
  assert(net->eth_client_start() == ESP_OK && s_eth_start_calls == 1);
  assert(net->eth_client_stop() == ESP_OK && s_eth_stop_calls == 1);
  s_mock_eth_start_ret = ESP_ERR_INVALID_STATE;
  assert(net->eth_client_start() == ESP_ERR_INVALID_STATE && s_eth_start_calls == 2);
  s_mock_eth_start_ret = ESP_OK;

  // should_stop() blocks udp_send & eth_client_start while allowing get_if_info & eth_client_stop
  s_mock_udp_ret = ESP_OK;
  s_should_stop = 1;
  int udp_calls_before = s_udp_calls;
  int eth_start_calls_before = s_eth_start_calls;
  int get_if_calls_before = s_get_if_calls;
  int eth_stop_calls_before = s_eth_stop_calls;
  /* should_stop() precedence over invalid args */
  assert(net->udp_send(99, 0, 0, NULL, 0, 0xFFu) == ESP_ERR_INVALID_STATE);
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0x6401A8C0u, 3520, payload, 8, 0) ==
         ESP_ERR_INVALID_STATE);
  assert(s_udp_calls == udp_calls_before);
  assert(net->eth_client_start() == ESP_ERR_INVALID_STATE);
  assert(s_eth_start_calls == eth_start_calls_before);
  assert(net->get_if_info(TOS_NET_IF_WIFI_STA, &info) == ESP_OK);
  assert(s_get_if_calls == get_if_calls_before + 1);
  assert(net->eth_client_stop() == ESP_OK);
  assert(s_eth_stop_calls == eth_stop_calls_before + 1);
  s_should_stop = 0;

  /* Defensive tos_api_get() == NULL path in net_gate(true) */
  s_return_null_api = true;
  assert(net->udp_send(TOS_NET_IF_WIFI_STA, 0x6401A8C0u, 3520, payload, 4, 0) == ESP_OK);
  assert(net->eth_client_start() == ESP_OK);
  s_return_null_api = false;

  puts("PASS: ABI 1.30 tos_net_api_t layout, TOS_CAP_NET gating, and forwarding verified");
  return 0;
}
"""

standalone_c = r"""
#include <assert.h>
#include <stddef.h>
#include "tos_api.h"
int main(void) {
  assert(TOS_ABI_VERSION_MAJOR == 1);
  assert(TOS_ABI_VERSION_MINOR == 30);
  assert(TOS_CAP_NET_DIAG == (1u << 10));
  assert(TOS_CAP_NET == (1u << 11));
  assert(offsetof(tos_api_t, net) > offsetof(tos_api_t, netdiag));
  return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="tos-net-abi-") as tmp:
  p = Path(tmp)
  for name, content in headers.items():
    (p / name).write_text(content)
  (p / "test.c").write_text(test_c)
  (p / "standalone.c").write_text(standalone_c)
  cc = shlex.split(os.environ.get("CC", "cc"))
  subprocess.run(
      [
          *cc,
          "-std=c11",
          "-DESP_PLATFORM=1",
          "-Wall",
          "-Wextra",
          "-Werror",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all",
          "-I",
          str(p),
          "-I",
          str(APP_RUNTIME / "include"),
          "-I",
          str(SPI_BRIDGE / "include"),
          str(APP_RUNTIME / "tos_api_net.c"),
          str(p / "test.c"),
          "-o",
          str(p / "test"),
      ],
      check=True,
  )
  subprocess.run([str(p / "test")], check=True, timeout=15)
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
          str(APP_RUNTIME / "include"),
          str(p / "standalone.c"),
          "-o",
          str(p / "standalone"),
      ],
      check=True,
  )
  subprocess.run([str(p / "standalone")], check=True, timeout=15)

  # C++17 syntax checks (standalone and with -DESP_PLATFORM=1)
  cpp_check = p / "cpp_check.cpp"
  cpp_check.write_text('#include "tos_api.h"\nint main() { return TOS_ABI_VERSION_MINOR == 30 ? 0 : 1; }\n')
  subprocess.run(
      [
          *cc,
          "-x",
          "c++",
          "-std=c++17",
          "-Wall",
          "-Wextra",
          "-Werror",
          "-fsyntax-only",
          "-I",
          str(APP_RUNTIME / "include"),
          str(cpp_check),
      ],
      check=True,
  )
  subprocess.run(
      [
          *cc,
          "-x",
          "c++",
          "-std=c++17",
          "-DESP_PLATFORM=1",
          "-Wall",
          "-Wextra",
          "-Werror",
          "-fsyntax-only",
          "-I",
          str(p),
          "-I",
          str(APP_RUNTIME / "include"),
          str(cpp_check),
      ],
      check=True,
  )

  # Runtime check for app_registry.c caps_str() / consent msg & cmd_apprun.c print_caps()
  caps_test_c = p / "caps_test.c"
  caps_test_c.write_text(
      """
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "tos_api.h"

static size_t test_strlcat(char *dst, const char *src, size_t size) {
  size_t dlen = strlen(dst);
  size_t slen = strlen(src);
  if (dlen >= size) return size + slen;
  size_t copy = size - dlen - 1;
  if (slen < copy) copy = slen;
  memcpy(dst + dlen, src, copy);
  dst[dlen + copy] = '\\0';
  return dlen + slen;
}
#define strlcat test_strlcat
"""
      + caps_str_fn
      + print_caps_fn
      + """
int main(void) {
  char single[32];
  caps_str(TOS_CAP_NET, single, sizeof(single));
  assert(strcmp(single, "net") == 0);

  uint32_t missing = 0xFFFu;
  char disp[64];
  memset(disp, 'A', 63);
  disp[63] = '\\0';
"""
      + consent_msg_block
      + """
  assert(strstr(caps, "net") != NULL);
  const char *tail = "usb-host, net-diag, net";
  size_t clen = strlen(caps), tlen = strlen(tail);
  assert(clen >= tlen && strcmp(caps + clen - tlen, tail) == 0);
  assert(strlen(msg) < sizeof(msg));
  assert(strstr(msg, "usb-host, net-diag, net") != NULL);

  print_caps(TOS_CAP_NET);
  putchar('\\n');
  print_caps(0xFFFu);
  putchar('\\n');
  return 0;
}
"""
  )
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
          str(APP_RUNTIME / "include"),
          str(caps_test_c),
          "-o",
          str(p / "caps_test"),
      ],
      check=True,
  )
  caps_res = subprocess.run([str(p / "caps_test")], check=True, capture_output=True, text=True, timeout=15)
  caps_lines = [ln.strip() for ln in caps_res.stdout.splitlines() if ln.strip()]
  assert caps_lines == [
      "net",
      "fs-read fs-write radio-tx radio-rx hid ui hostlink console header-spi/gpio usb-host net-diag net",
  ], f"Unexpected print_caps output: {caps_lines}"
