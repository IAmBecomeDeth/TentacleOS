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

"""Test P4 spi_netdiag RPC wrappers and spi_bridge_get_timeout under ASan/UBSan."""
import os
import shlex
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/nfc_api"))
from test_emu_tx import extract

BRIDGE_DIR = ROOT / "firmware_p4/components/Service/spi_bridge"
C5_BRIDGE_DIR = ROOT / "firmware_c5/components/Service/spi_bridge"
bridge_src = (BRIDGE_DIR / "spi_bridge.c").read_text()
c5_bridge_src = (C5_BRIDGE_DIR / "spi_bridge.c").read_text()
timeout_fn = extract(bridge_src, "uint32_t spi_bridge_get_timeout(spi_id_t id) {")

helpers_snip = bridge_src[
    bridge_src.index("// All transport state") : bridge_src.index("typedef struct {\n  spi_id_t id;")
]
classifier_snip = c5_bridge_src[
    c5_bridge_src.index("typedef enum {\n  SPI_TRANSPORT_DROP") : c5_bridge_src.index(
        "static void bridge_task(void *pvParameters) {"
    )
]
diag_snip = bridge_src[
    bridge_src.index("typedef struct {\n  uint32_t serial") : bridge_src.index(
        "typedef struct {\n  unsigned headers"
    )
]
receiver_snip = bridge_src[
    bridge_src.rindex("static esp_err_t recv_frame(uint8_t *tx_buf,") : bridge_src.index(
        "void spi_bridge_register_stream_cb("
    )
]

# Ensure SPI_CAT_NETDIAG is never auto-retried by P4 transport.
retry_block = bridge_src[
    bridge_src.index("s_can_retry_request =") : bridge_src.index("s_cached_request_size =")
]
assert "SPI_CAT_NETDIAG" not in retry_block, "SPI_CAT_NETDIAG must not be in s_can_retry_request"
assert "SPI_ID_NETDIAG_UDP_SEND" not in retry_block, "UDP send must not be retryable"

headers = {
    "esp_err.h": r"""
#pragma once
#include <stdint.h>
typedef int32_t esp_err_t;
#define ESP_OK                    0
#define ESP_FAIL                  -1
#define ESP_ERR_NO_MEM            0x101
#define ESP_ERR_INVALID_ARG       0x102
#define ESP_ERR_INVALID_STATE     0x103
#define ESP_ERR_INVALID_SIZE      0x104
#define ESP_ERR_NOT_FOUND         0x105
#define ESP_ERR_NOT_SUPPORTED     0x106
#define ESP_ERR_TIMEOUT           0x107
#define ESP_ERR_INVALID_RESPONSE  0x108
static inline const char *esp_err_to_name(esp_err_t err) {
  (void)err;
  return "ERR";
}
""",
    "esp_log.h": r"""
#pragma once
__attribute__((format(printf, 2, 3))) static inline void mock_log_sink(const char *tag,
                                                                       const char *fmt,
                                                                       ...) {
  (void)tag;
  (void)fmt;
}
#define ESP_LOGE(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)
""",
    "esp_rom_crc.h": r"""
#pragma once
#include <stdint.h>
static inline uint16_t esp_rom_crc16_le(uint16_t crc, const uint8_t *bytes, uint32_t length) {
  crc = (uint16_t)~crc;
  for (uint32_t i = 0; i < length; i++) {
    crc ^= bytes[i];
    for (unsigned bit = 0; bit < 8; bit++) {
      crc = (uint16_t)((crc >> 1) ^ ((crc & 1) ? 0x8408 : 0));
    }
  }
  return (uint16_t)~crc;
}
""",
    "esp_timer.h": r"""
#pragma once
#include <stdint.h>
int64_t mock_esp_timer_get_time(void);
#define esp_timer_get_time mock_esp_timer_get_time
""",
    "freertos/FreeRTOS.h": r"""
#pragma once
#include <stdint.h>
#define pdMS_TO_TICKS(ms) (ms)
""",
    "freertos/task.h": r"""
#pragma once
#include <stdint.h>
void mock_vTaskDelay(uint32_t ticks);
#define vTaskDelay mock_vTaskDelay
""",
    "spi_bridge.h": r"""
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"
#include "spi_protocol.h"
uint32_t spi_bridge_get_timeout(spi_id_t id);
esp_err_t spi_bridge_send_command(spi_id_t id,
                                  const uint8_t *payload,
                                  uint8_t len,
                                  spi_header_t *out_header,
                                  uint8_t *out_payload,
                                  size_t out_capacity,
                                  uint32_t timeout_ms);
""",
}

test_c = (
    r"""
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "spi_protocol.h"
#include "spi_timeouts.h"
#include "spi_netdiag.h"
"""
    + timeout_fn
    + r"""

static int64_t s_now_us = 1000000;
static int s_delay_calls = 0;
static int s_abort_after_polls = -1;
static int s_poll_count = 0;
static int s_cancel_calls = 0;
static uint32_t s_last_cancel_job = 0;
static uint32_t s_next_job_id = 100;

typedef enum {
  SCENARIO_DONE = 0,
  SCENARIO_ERROR,
  SCENARIO_CANCELLED,
  SCENARIO_HANG,
  SCENARIO_BAD_LEN,
  SCENARIO_WRONG_CMD,
} scenario_t;

static scenario_t s_scenario = SCENARIO_DONE;
static spi_id_t s_active_cmd = 0;
static uint32_t s_active_job = 0;
static int s_udp_calls = 0;
static spi_netdiag_udp_send_req_t s_last_udp_req = {0};
static uint8_t s_last_udp_payload[SPI_NETDIAG_UDP_MAX_PAYLOAD] = {0};
static int32_t s_udp_mock_errno = 0;
static esp_err_t s_udp_mock_transport_ret = ESP_OK;
static bool s_udp_override_bytes = false;
static uint16_t s_udp_mock_bytes_sent = 0;

int64_t mock_esp_timer_get_time(void) {
  return s_now_us;
}

void mock_vTaskDelay(uint32_t ticks) {
  s_delay_calls++;
  s_now_us += (int64_t)ticks * 1000LL;
}

static bool test_abort_cb(void *ctx) {
  int *flag = (int *)ctx;
  if (s_abort_after_polls >= 0 && s_poll_count >= s_abort_after_polls) {
    return true;
  }
  return flag != NULL && *flag != 0;
}

esp_err_t spi_bridge_send_command(spi_id_t id,
                                  const uint8_t *payload,
                                  uint8_t len,
                                  spi_header_t *out_header,
                                  uint8_t *out_payload,
                                  size_t out_capacity,
                                  uint32_t timeout_ms) {
  assert(timeout_ms == spi_bridge_get_timeout(id));
  if (id == SPI_ID_NETDIAG_GET_IF_INFO) {
    assert(len == sizeof(spi_netdiag_if_req_t));
    spi_netdiag_if_req_t req;
    memcpy(&req, payload, sizeof(req));
    if (s_scenario == SCENARIO_BAD_LEN) {
      out_header->length = 4;
      return ESP_OK;
    }
    spi_netdiag_if_info_t info = {
        .if_id = req.if_id,
        .link_up = 1,
        .netif_up = 1,
        .dhcp_state = SPI_NETDIAG_DHCP_BOUND,
        .has_dns = 0,
        .ip = 0x3704a8c0u,
        .netmask = 0x00ffffffu,
        .gw = 0x0104a8c0u,
        .mtu = 1500,
    };
    assert(out_capacity >= sizeof(info));
    memcpy(out_payload, &info, sizeof(info));
    out_header->length = sizeof(info);
    return ESP_OK;
  }
  if (id == SPI_ID_NETDIAG_PING || id == SPI_ID_NETDIAG_TRACE_HOPS ||
      id == SPI_ID_NETDIAG_DNS_QUERY || id == SPI_ID_NETDIAG_PMTU_PROBE) {
    s_active_cmd = id;
    s_active_job = ++s_next_job_id;
    s_poll_count = 0;
    spi_netdiag_job_req_t resp = {.job_id = (s_scenario == SCENARIO_BAD_LEN) ? 0 : s_active_job};
    memcpy(out_payload, &resp, sizeof(resp));
    out_header->length = sizeof(resp);
    return ESP_OK;
  }
  if (id == SPI_ID_NETDIAG_STATUS) {
    spi_netdiag_job_req_t req;
    memcpy(&req, payload, sizeof(req));
    assert(req.job_id == s_active_job);
    s_poll_count++;
    spi_netdiag_status_t st = {
        .job_id = req.job_id,
        .cmd = (s_scenario == SCENARIO_WRONG_CMD) ? (uint16_t)SPI_ID_SYSTEM_PING : (uint16_t)s_active_cmd,
        .state = SPI_NETDIAG_JOB_RUNNING,
    };
    if (s_scenario == SCENARIO_DONE && s_poll_count >= 2) {
      st.state = SPI_NETDIAG_JOB_DONE;
      if (s_active_cmd == SPI_ID_NETDIAG_PING) {
        st.result.ping.sent = 3;
        st.result.ping.received = 3;
        st.result.ping.rtt_avg_us = 1234;
      } else if (s_active_cmd == SPI_ID_NETDIAG_TRACE_HOPS) {
        st.result.trace.hop_count = 2;
        st.result.trace.target_reached = 1;
        st.result.trace.hops[0].hop_ttl = 1;
        st.result.trace.hops[1].hop_ttl = 2;
      } else if (s_active_cmd == SPI_ID_NETDIAG_DNS_QUERY) {
        st.result.dns.addr_count = 1;
        st.result.dns.addrs[0] = 0x01010101u;
      } else if (s_active_cmd == SPI_ID_NETDIAG_PMTU_PROBE) {
        st.result.pmtu.pmtu = 1480;
        st.result.pmtu.if_mtu = 1500;
      }
    } else if (s_scenario == SCENARIO_ERROR) {
      st.state = SPI_NETDIAG_JOB_ERROR;
      st.error = ESP_ERR_TIMEOUT;
    } else if (s_scenario == SCENARIO_CANCELLED) {
      st.state = SPI_NETDIAG_JOB_CANCELLED;
    }
    memcpy(out_payload, &st, sizeof(st));
    out_header->length = sizeof(st);
    return ESP_OK;
  }
  if (id == SPI_ID_NETDIAG_CANCEL) {
    spi_netdiag_job_req_t req;
    memcpy(&req, payload, sizeof(req));
    s_cancel_calls++;
    s_last_cancel_job = req.job_id;
    return ESP_OK;
  }
  if (id == SPI_ID_NETDIAG_UDP_SEND) {
    s_udp_calls++;
    assert(len >= sizeof(spi_netdiag_udp_send_req_t));
    memcpy(&s_last_udp_req, payload, sizeof(s_last_udp_req));
    assert(s_last_udp_req.payload_len >= 1 &&
           s_last_udp_req.payload_len <= SPI_NETDIAG_UDP_MAX_PAYLOAD);
    assert(len == sizeof(spi_netdiag_udp_send_req_t) + s_last_udp_req.payload_len);
    memcpy(s_last_udp_payload, payload + sizeof(spi_netdiag_udp_send_req_t),
           s_last_udp_req.payload_len);
    if (s_udp_mock_transport_ret != ESP_OK) {
      if (s_scenario == SCENARIO_ERROR) {
        spi_netdiag_udp_send_res_t res = {.errno_val = s_udp_mock_errno, .bytes_sent = 0};
        memcpy(out_payload, &res, sizeof(res));
        out_header->length = sizeof(res);
      } else if (s_scenario == SCENARIO_BAD_LEN) {
        out_header->length = 4;
      } else {
        out_header->length = 0;
      }
      return s_udp_mock_transport_ret;
    }
    if (s_scenario == SCENARIO_BAD_LEN) {
      out_header->length = 2;
      return ESP_OK;
    }
    spi_netdiag_udp_send_res_t res = {
        .errno_val = s_udp_mock_errno,
        .bytes_sent = s_udp_override_bytes
                          ? s_udp_mock_bytes_sent
                          : ((s_udp_mock_errno == 0) ? s_last_udp_req.payload_len : 0),
        .reserved = 0,
    };
    assert(out_capacity >= sizeof(res));
    memcpy(out_payload, &res, sizeof(res));
    out_header->length = sizeof(res);
    return ESP_OK;
  }
  return ESP_ERR_NOT_SUPPORTED;
}

int main(void) {
  assert(spi_bridge_get_timeout(SPI_ID_NETDIAG_GET_IF_INFO) == SPI_TIMEOUT_NETDIAG_MS);
  assert(spi_bridge_get_timeout(SPI_ID_NETDIAG_PING) == SPI_TIMEOUT_NETDIAG_MS);
  assert(spi_bridge_get_timeout(SPI_ID_NETDIAG_TRACE_HOPS) == SPI_TIMEOUT_NETDIAG_MS);
  assert(spi_bridge_get_timeout(SPI_ID_NETDIAG_DNS_QUERY) == SPI_TIMEOUT_NETDIAG_MS);
  assert(spi_bridge_get_timeout(SPI_ID_NETDIAG_PMTU_PROBE) == SPI_TIMEOUT_NETDIAG_MS);
  assert(spi_bridge_get_timeout(SPI_ID_NETDIAG_STATUS) == SPI_TIMEOUT_NETDIAG_MS);
  assert(spi_bridge_get_timeout(SPI_ID_NETDIAG_CANCEL) == SPI_TIMEOUT_NETDIAG_MS);
  assert(spi_bridge_get_timeout(SPI_ID_NETDIAG_UDP_SEND) == SPI_TIMEOUT_NETDIAG_MS);
  assert(spi_bridge_get_timeout(SPI_ID_WIFI_SCAN) == SPI_TIMEOUT_WIFI_MS);
  assert(spi_bridge_get_timeout(SPI_ID_BT_INIT) == SPI_TIMEOUT_BLE_LIFECYCLE_MS);
  assert(spi_bridge_get_timeout(SPI_ID_SYSTEM_PING) == SPI_TIMEOUT_DEFAULT_MS);

  spi_netdiag_if_info_t info;
  assert(spi_netdiag_get_if_info(SPI_NETDIAG_IF_COUNT, &info) == ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_get_if_info(SPI_NETDIAG_IF_USB_ETH, NULL) == ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_get_if_info(SPI_NETDIAG_IF_USB_ETH, &info) == ESP_OK);
  assert(info.if_id == SPI_NETDIAG_IF_USB_ETH && info.mtu == 1500 && info.has_dns == 0);

  s_scenario = SCENARIO_BAD_LEN;
  assert(spi_netdiag_get_if_info(SPI_NETDIAG_IF_WIFI_STA, &info) == ESP_ERR_INVALID_RESPONSE);

  uint32_t jid = 99;
  assert(spi_netdiag_start_job(SPI_ID_NETDIAG_STATUS, &jid, sizeof(jid), &jid) == ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_poll_job(0, NULL) == ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_cancel(0) == ESP_ERR_INVALID_ARG);

  s_scenario = SCENARIO_DONE;
  spi_netdiag_ping_req_t ping_req = {
      .if_id = SPI_NETDIAG_IF_USB_ETH, .count = 3, .target_ip = 0x01010101u, .timeout_ms = 500};
  spi_netdiag_ping_res_t ping_res;
  assert(spi_netdiag_ping(&ping_req, NULL, NULL, &ping_res) == ESP_OK);
  assert(ping_res.sent == 3 && ping_res.received == 3 && ping_res.rtt_avg_us == 1234);

  spi_netdiag_trace_req_t trace_req = {
      .if_id = SPI_NETDIAG_IF_USB_ETH, .max_hops = 4, .timeout_ms = 400, .target_ip = 0x08080808u};
  spi_netdiag_trace_res_t trace_res;
  assert(spi_netdiag_trace_hops(&trace_req, NULL, NULL, &trace_res) == ESP_OK);
  assert(trace_res.hop_count == 2 && trace_res.target_reached == 1);

  spi_netdiag_dns_req_t dns_req = {
      .if_id = SPI_NETDIAG_IF_WIFI_STA, .timeout_ms = 1000, .dns_server_ip = 0x01010101u, .domain = "example.com"};
  spi_netdiag_dns_res_t dns_res;
  assert(spi_netdiag_dns_query(&dns_req, NULL, NULL, &dns_res) == ESP_OK);
  assert(dns_res.addr_count == 1 && dns_res.addrs[0] == 0x01010101u);

  spi_netdiag_pmtu_req_t pmtu_req = {
      .if_id = SPI_NETDIAG_IF_USB_ETH, .min_mtu = 576, .max_mtu = 1500, .timeout_ms = 500, .target_ip = 0x01010101u};
  spi_netdiag_pmtu_res_t pmtu_res;
  assert(spi_netdiag_pmtu_probe(&pmtu_req, NULL, NULL, &pmtu_res) == ESP_OK);
  assert(pmtu_res.pmtu == 1480 && pmtu_res.if_mtu == 1500);

  // Validation failures on ping/trace/dns/pmtu
  ping_req.count = 0;
  assert(spi_netdiag_ping(&ping_req, NULL, NULL, &ping_res) == ESP_ERR_INVALID_ARG);
  ping_req.count = 3;
  ping_req.size = 1473;
  assert(spi_netdiag_ping(&ping_req, NULL, NULL, &ping_res) == ESP_ERR_INVALID_ARG);
  ping_req.size = 0;
  trace_req.max_hops = SPI_NETDIAG_MAX_HOPS + 1;
  assert(spi_netdiag_trace_hops(&trace_req, NULL, NULL, &trace_res) == ESP_ERR_INVALID_ARG);
  dns_req.domain[0] = '\0';
  assert(spi_netdiag_dns_query(&dns_req, NULL, NULL, &dns_res) == ESP_ERR_INVALID_ARG);
  pmtu_req.min_mtu = 1600;
  assert(spi_netdiag_pmtu_probe(&pmtu_req, NULL, NULL, &pmtu_res) == ESP_ERR_INVALID_ARG);
  pmtu_req.min_mtu = 576;

  // Error & cancel propagation
  s_scenario = SCENARIO_ERROR;
  assert(spi_netdiag_ping(&ping_req, NULL, NULL, &ping_res) == ESP_ERR_TIMEOUT);
  assert(s_cancel_calls == 0);

  s_scenario = SCENARIO_CANCELLED;
  assert(spi_netdiag_ping(&ping_req, NULL, NULL, &ping_res) == ESP_ERR_INVALID_STATE);
  assert(s_cancel_calls == 0);

  // Abort callback triggers SPI_ID_NETDIAG_CANCEL via goto cleanup
  s_scenario = SCENARIO_HANG;
  s_abort_after_polls = 1;
  assert(spi_netdiag_ping(&ping_req, test_abort_cb, NULL, &ping_res) == ESP_ERR_INVALID_STATE);
  assert(s_cancel_calls == 1 && s_last_cancel_job == s_active_job);

  // Timeout triggers SPI_ID_NETDIAG_CANCEL via goto cleanup
  s_abort_after_polls = -1;
  assert(spi_netdiag_ping(&ping_req, NULL, NULL, &ping_res) == ESP_ERR_TIMEOUT);
  assert(s_cancel_calls == 2 && s_last_cancel_job == s_active_job);

  // Command mismatch triggers cancel
  s_scenario = SCENARIO_WRONG_CMD;
  assert(spi_netdiag_ping(&ping_req, NULL, NULL, &ping_res) == ESP_ERR_INVALID_RESPONSE);
  assert(s_cancel_calls == 3);

  // Bounded UDP send validation and RPC forwarding
  s_scenario = SCENARIO_DONE;
  s_udp_calls = 0;
  s_udp_mock_errno = 0;
  s_udp_mock_transport_ret = ESP_OK;

  uint8_t udp_buf[SPI_NETDIAG_UDP_MAX_PAYLOAD + 1];
  for (size_t i = 0; i < sizeof(udp_buf); i++) {
    udp_buf[i] = (uint8_t)(i & 0xFFu);
  }
  spi_netdiag_udp_send_res_t udp_res = {.errno_val = 99, .bytes_sent = 99, .reserved = 99};

  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_COUNT, 0x0A000001u, 3520, udp_buf, 10, 0, &udp_res) ==
         ESP_ERR_INVALID_ARG);
  assert(udp_res.errno_val == 0 && udp_res.bytes_sent == 0);
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x0A000001u, 3520, udp_buf, 10, 0x02u,
                              &udp_res) == ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x0A000001u, 0, udp_buf, 10, 0, &udp_res) ==
         ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0, 3520, udp_buf, 10, 0, &udp_res) ==
         ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x0A000001u, 3520, NULL, 10, 0, &udp_res) ==
         ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x0A000001u, 3520, udp_buf, 0, 0,
                              &udp_res) == ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x0A000001u, 3520, udp_buf,
                              SPI_NETDIAG_UDP_MAX_PAYLOAD + 1, 0, &udp_res) == ESP_ERR_INVALID_ARG);
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_USB_ETH, 0xFFFFFFFFu, 3520, udp_buf, 10, 0,
                              &udp_res) == ESP_ERR_INVALID_ARG);
  assert(s_udp_calls == 0);

  // Valid 1-byte unicast over WIFI_STA
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x3704a8c0u, 3520, udp_buf, 1, 0,
                              &udp_res) == ESP_OK);
  assert(s_udp_calls == 1 && s_last_udp_req.if_id == SPI_NETDIAG_IF_WIFI_STA &&
         s_last_udp_req.flags == 0 && s_last_udp_req.dst_port == 3520 &&
         s_last_udp_req.dst_ip == 0x3704a8c0u && s_last_udp_req.payload_len == 1);
  assert(udp_res.errno_val == 0 && udp_res.bytes_sent == 1);

  // Valid 240-byte broadcast over USB_ETH
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_USB_ETH, 0xFFFFFFFFu, 3520, udp_buf,
                              SPI_NETDIAG_UDP_MAX_PAYLOAD, SPI_NETDIAG_UDP_FLAG_BROADCAST,
                              &udp_res) == ESP_OK);
  assert(s_udp_calls == 2 && s_last_udp_req.if_id == SPI_NETDIAG_IF_USB_ETH &&
         s_last_udp_req.flags == SPI_NETDIAG_UDP_FLAG_BROADCAST &&
         s_last_udp_req.payload_len == SPI_NETDIAG_UDP_MAX_PAYLOAD);
  assert(memcmp(s_last_udp_payload, udp_buf, SPI_NETDIAG_UDP_MAX_PAYLOAD) == 0);
  assert(udp_res.bytes_sent == SPI_NETDIAG_UDP_MAX_PAYLOAD);

  // Bad response length
  s_scenario = SCENARIO_BAD_LEN;
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x3704a8c0u, 3520, udp_buf, 4, 0, NULL) ==
         ESP_ERR_INVALID_RESPONSE);

  // Non-zero C5 errno_val propagation
  s_scenario = SCENARIO_DONE;
  s_udp_mock_errno = 113;
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x3704a8c0u, 3520, udp_buf, 4, 0,
                              &udp_res) == ESP_FAIL);
  assert(udp_res.errno_val == 113 && udp_res.bytes_sent == 0);

  // Transport error with response payload
  s_scenario = SCENARIO_ERROR;
  s_udp_mock_errno = 101;
  s_udp_mock_transport_ret = ESP_FAIL;
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_USB_ETH, 0x3704a8c0u, 3520, udp_buf, 4, 0,
                              &udp_res) == ESP_FAIL);
  assert(udp_res.errno_val == 101);

  // Partial bytes_sent with errno_val == 0 must fail and populate *out_res
  s_scenario = SCENARIO_DONE;
  s_udp_mock_errno = 0;
  s_udp_mock_transport_ret = ESP_OK;
  s_udp_override_bytes = true;
  s_udp_mock_bytes_sent = 2;
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x3704a8c0u, 3520, udp_buf, 4, 0,
                              &udp_res) == ESP_FAIL);
  assert(udp_res.errno_val == 0 && udp_res.bytes_sent == 2);
  s_udp_override_bytes = false;

  // Non-zero errno_val with out_res == NULL must return ESP_FAIL
  s_udp_mock_errno = 113;
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_WIFI_STA, 0x3704a8c0u, 3520, udp_buf, 4, 0, NULL) ==
         ESP_FAIL);

  // Transport error (ESP_ERR_TIMEOUT) with hdr.length != sizeof(res) must leave *out_res zeroed
  s_scenario = SCENARIO_BAD_LEN;
  s_udp_mock_errno = 0;
  s_udp_mock_transport_ret = ESP_ERR_TIMEOUT;
  udp_res.errno_val = 77;
  udp_res.bytes_sent = 77;
  assert(spi_netdiag_udp_send(SPI_NETDIAG_IF_USB_ETH, 0x3704a8c0u, 3520, udp_buf, 4, 0,
                              &udp_res) == ESP_ERR_TIMEOUT);
  assert(udp_res.errno_val == 0 && udp_res.bytes_sent == 0 && udp_res.reserved == 0);

  puts("PASS: spi_netdiag RPC wrappers, validation, timeouts, and abort cancellation verified");
  return 0;
}
"""
)

transport_probe_c = (
    r"""
#include <assert.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "spi_protocol.h"

#define EXT_RAM_BSS_ATTR
#define DMA_ATTR
#define ESP_OK                0
#define ESP_FAIL              -1
#define ESP_ERR_TIMEOUT       -2
#define ESP_ERR_INVALID_STATE -3
#define SPI_POLL_SLOW_MS              2
#define SPI_POLL_FAST_TRIES           4
#define SPI_POLL_FAST_US              150
#define SPI_POLL_PREWAIT_US           400
#define SPI_CACHED_REQUEST_RETRY_US   20000
#define SPI_CACHED_REQUEST_RETRY_LIMIT 3
#define SPI_BRIDGE_MODE_IRQ           1
static int s_bridge_mode = 0; /* POLL mode */
static unsigned last_wrong_id = 0;
#define pdMS_TO_TICKS(x) (x)
typedef int esp_err_t;
static int64_t clock_us = 1000000;
static uint64_t random_value = 100, peer_boot = 200, peer_master = 0;
static uint32_t peer_seq = 0;
static unsigned executions = 0, commands_sent = 0, syncs = 0;
static size_t peer_cached_size = 0;
static uint8_t peer_cache[SPI_TRANSPORT_STREAM_SIZE], peer_response[SPI_TRANSPORT_STREAM_SIZE];
static bool pending = false, drop_request = false;
static int64_t esp_timer_get_time(void) { return clock_us; }
static void esp_fill_random(void *out, size_t n) {
  assert(n == 8);
  random_value++;
  memcpy(out, &random_value, n);
}
static void vTaskDelay(uint32_t ms) { clock_us += (int64_t)ms * 1000; }
static esp_err_t spi_bridge_phy_transmit(const uint8_t *tx, uint8_t *rx, size_t n);
static void esp_rom_delay_us(unsigned us) { clock_us += us; }
static esp_err_t spi_bridge_phy_wait_irq(uint32_t ms) { (void)ms; return ESP_FAIL; }
static bool muse_response_realign(uint8_t *p, size_t n, uint16_t cmd) {
  (void)p; (void)n; (void)cmd; return false;
}
"""
    + classifier_snip
    + helpers_snip
    + diag_snip
    + """
static uint32_t s_rx_serial = 0, s_rx_success = 0;
static void log_rx_failure(const rx_diag_t *d, uint16_t cmd, esp_err_t error) {
  (void)cmd; (void)error;
  last_wrong_id = d->wrong_id;
}
"""
    + receiver_snip
    + r"""
static esp_err_t spi_bridge_phy_transmit(const uint8_t *tx, uint8_t *rx, size_t n) {
  clock_us += 100;
  if (rx) memset(rx, 0, n);
  if (pending) {
    if (rx) {
      size_t count = SPI_TRANSPORT_HEADER_SIZE + peer_cached_size;
      memcpy(rx, peer_response, count < n ? count : n);
    }
    pending = false;
    return ESP_OK;
  }
  if (n != SPI_TRANSPORT_FRAME_SIZE && n != SPI_TRANSPORT_STREAM_SIZE) return ESP_OK;
  spi_transport_header_t request;
  spi_transport_action_t action = transport_classify(
      tx, n, peer_master, peer_boot, peer_seq, peer_cache, peer_cached_size, &request);
  if (action == SPI_TRANSPORT_DROP) return ESP_OK;
  if (action == SPI_TRANSPORT_CACHED) { pending = true; return ESP_OK; }
  if (action == SPI_TRANSPORT_EXECUTE) {
    commands_sent++;
    if (drop_request) {
      drop_request = false;
      return ESP_OK;
    }
    executions++;
  } else {
    peer_master = request.master_session;
    syncs++;
  }
  peer_seq = request.sequence;
  memcpy(peer_cache, tx, request.frame_size + SPI_TRANSPORT_HEADER_SIZE);
  peer_cached_size = SPI_FRAME_SIZE;
  memset(peer_response, 0, sizeof(peer_response));
  memcpy(peer_response + SPI_TRANSPORT_HEADER_SIZE, tx + SPI_TRANSPORT_HEADER_SIZE, SPI_FRAME_SIZE);
  spi_header_t *reply = (spi_header_t *)(peer_response + SPI_TRANSPORT_HEADER_SIZE);
  reply->type = SPI_TYPE_RESP;
  reply->length = 1;
  peer_response[SPI_TRANSPORT_HEADER_SIZE + sizeof(*reply)] = SPI_STATUS_OK;
  spi_frame_seal(reply, 1);
  spi_transport_seal(peer_response, (uint16_t)peer_cached_size, SPI_TRANSPORT_RESPONSE,
                     peer_master, peer_boot, peer_seq);
  pending = true;
  return ESP_OK;
}

static void make_cmd_frame(uint8_t *frame, spi_id_t id) {
  memset(frame, 0, SPI_FRAME_SIZE);
  spi_header_t *h = (spi_header_t *)frame;
  h->sync = SPI_SYNC_BYTE;
  h->type = SPI_TYPE_CMD;
  h->category = SPI_CMD_CAT(id);
  h->op = SPI_CMD_OP(id);
  spi_frame_seal(h, 0);
}

int main(void) {
  uint8_t frame[SPI_FRAME_SIZE], tx_buf[SPI_FRAME_SIZE], rx_buf[SPI_FRAME_SIZE];

  /* 1. Dropped SPI_ID_NETDIAG_UDP_SEND must NOT retransmit (s_can_retry_request == false) */
  make_cmd_frame(frame, SPI_ID_NETDIAG_UDP_SEND);
  drop_request = true;
  assert(transport_send_frame(frame, SPI_FRAME_SIZE, clock_us + 100000) == ESP_OK);
  assert(s_can_retry_request == false);
  assert(commands_sent == 1 && executions == 0);
  assert(recv_frame(tx_buf, rx_buf, SPI_FRAME_SIZE, SPI_ID_NETDIAG_UDP_SEND, true,
                    clock_us + 100000) == ESP_ERR_TIMEOUT);
  assert(commands_sent == 1 && executions == 0);

  /* 2. Non-dropped SPI_ID_NETDIAG_UDP_SEND succeeds once (via transport_send wrapper) */
  assert(transport_send(frame, clock_us + 100000) == ESP_OK);
  assert(s_can_retry_request == false);
  assert(recv_frame(tx_buf, rx_buf, SPI_FRAME_SIZE, SPI_ID_NETDIAG_UDP_SEND, true,
                    clock_us + 100000) == ESP_OK);
  assert(commands_sent == 2 && executions == 1);

  /* 3. Contrast with retryable SPI_ID_HOST_TX: dropped request is retried via s_cached_request */
  make_cmd_frame(frame, SPI_ID_HOST_TX);
  drop_request = true;
  assert(transport_send_frame(frame, SPI_FRAME_SIZE, clock_us + 100000) == ESP_OK);
  assert(s_can_retry_request == true);
  assert(recv_frame(tx_buf, rx_buf, SPI_FRAME_SIZE, SPI_ID_HOST_TX, true,
                    clock_us + 100000) == ESP_OK);
  assert(commands_sent == 4 && executions == 2);

  puts("PASS: SPI_ID_NETDIAG_UDP_SEND non-retryability empirically verified");
  return 0;
}
"""
)

with tempfile.TemporaryDirectory(prefix="spi-netdiag-") as tmp:
  p = Path(tmp)
  (p / "freertos").mkdir()
  for name, content in headers.items():
    (p / name).write_text(content)
  (p / "test.c").write_text(test_c)
  (p / "transport_probe.c").write_text(transport_probe_c)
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
          str(BRIDGE_DIR / "include"),
          str(BRIDGE_DIR / "spi_netdiag.c"),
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
          "-Wno-sign-compare",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all",
          "-I",
          str(p),
          "-I",
          str(BRIDGE_DIR / "include"),
          str(p / "transport_probe.c"),
          "-o",
          str(p / "transport_probe"),
      ],
      check=True,
  )
  subprocess.run([str(p / "transport_probe")], check=True, timeout=15)
