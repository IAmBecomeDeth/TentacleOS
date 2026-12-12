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

"""Verify P4/C5 spi_protocol.h twin parity, struct bounds, and client-mode defaults."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
P4_HDR = ROOT / "firmware_p4/components/Service/spi_bridge/include/spi_protocol.h"
C5_HDR = ROOT / "firmware_c5/components/Service/spi_bridge/include/spi_protocol.h"

assert P4_HDR.read_bytes() == C5_HDR.read_bytes(), "P4 and C5 spi_protocol.h differ"

test_c = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "spi_protocol.h"

int main(void) {
  assert(SPI_PROTOCOL_VERSION == 2);
  assert(SPI_TRANSPORT_REVISION == 1);
  assert(SPI_CAT_NETDIAG == 0x16);
  assert(SPI_ID_NETDIAG_GET_IF_INFO == SPI_CMD(SPI_CAT_NETDIAG, 0x01));
  assert(SPI_ID_NETDIAG_PING == SPI_CMD(SPI_CAT_NETDIAG, 0x02));
  assert(SPI_ID_NETDIAG_TRACE_HOPS == SPI_CMD(SPI_CAT_NETDIAG, 0x03));
  assert(SPI_ID_NETDIAG_DNS_QUERY == SPI_CMD(SPI_CAT_NETDIAG, 0x04));
  assert(SPI_ID_NETDIAG_PMTU_PROBE == SPI_CMD(SPI_CAT_NETDIAG, 0x05));
  assert(SPI_ID_NETDIAG_STATUS == SPI_CMD(SPI_CAT_NETDIAG, 0x06));
  assert(SPI_ID_NETDIAG_CANCEL == SPI_CMD(SPI_CAT_NETDIAG, 0x07));
  assert(SPI_ID_NETDIAG_UDP_SEND == SPI_CMD(SPI_CAT_NETDIAG, 0x08));
  assert(SPI_NETDIAG_UDP_FLAG_BROADCAST == 0x01u);
  assert(SPI_NETDIAG_UDP_MAX_PAYLOAD == 240u);

  assert(SPI_ETHERNET_MODE_HOTSPOT == 0);
  assert(SPI_ETHERNET_MODE_CLIENT == 1);
  assert(SPI_ETHERNET_MODE_COUNT == 2);
  assert(SPI_ETHERNET_STATE_CLIENT == 4);
  assert(SPI_ETHERNET_START_V1_SIZE == 10);
  assert(SPI_ETHERNET_STATUS_V1_SIZE == 58);

  spi_ethernet_start_t zero_start = {0};
  assert(zero_start.mode == SPI_ETHERNET_MODE_HOTSPOT);
  assert(sizeof(spi_ethernet_start_t) == 11);
  assert(sizeof(spi_ethernet_status_t) == 76);
  assert(sizeof(spi_ethernet_status_t) <= (SPI_MAX_PAYLOAD - SPI_RESP_STATUS_SIZE));

  assert(sizeof(spi_netdiag_if_req_t) == 1);
  assert(sizeof(spi_netdiag_if_info_t) == 33);
  assert(sizeof(spi_netdiag_ping_req_t) == 12);
  assert(sizeof(spi_netdiag_ping_res_t) == 28);
  assert(sizeof(spi_netdiag_trace_req_t) == 8);
  assert(sizeof(spi_netdiag_hop_t) == 12);
  assert(sizeof(spi_netdiag_trace_res_t) == 104);
  assert(sizeof(spi_netdiag_dns_req_t) == 72);
  assert(sizeof(spi_netdiag_dns_res_t) == 28);
  assert(sizeof(spi_netdiag_pmtu_req_t) == 12);
  assert(sizeof(spi_netdiag_pmtu_res_t) == 12);
  assert(sizeof(spi_netdiag_job_req_t) == 4);
  assert(sizeof(spi_netdiag_status_t) == 116);
  assert(sizeof(spi_netdiag_status_t) <= (SPI_MAX_PAYLOAD - SPI_RESP_STATUS_SIZE));
  assert(sizeof(spi_netdiag_udp_send_req_t) == 10);
  assert(sizeof(spi_netdiag_udp_send_req_t) + SPI_NETDIAG_UDP_MAX_PAYLOAD <= SPI_MAX_PAYLOAD);
  assert(sizeof(spi_netdiag_udp_send_res_t) == 8);
  assert(sizeof(spi_netdiag_udp_send_res_t) <= (SPI_MAX_PAYLOAD - SPI_RESP_STATUS_SIZE));

  spi_netdiag_udp_send_req_t zero_udp = {0};
  assert(zero_udp.if_id == 0);
  assert(zero_udp.flags == 0);
  assert(zero_udp.dst_port == 0);
  assert(zero_udp.dst_ip == 0);
  assert(zero_udp.payload_len == 0);

  puts("PASS: spi_protocol.h twin equality, bounds, and zero-init defaults verified");
  return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="spi-proto-twin-") as tmp:
  p = Path(tmp)
  (p / "esp_rom_crc.h").write_text(
      "#pragma once\n"
      "#include <stdint.h>\n"
      "static inline uint16_t esp_rom_crc16_le(uint16_t crc, const uint8_t *buf, uint32_t len) {\n"
      "  (void)buf;\n"
      "  (void)len;\n"
      "  return crc;\n"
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
          str(P4_HDR.parent),
          str(p / "test.c"),
          "-o",
          str(p / "test"),
      ],
      check=True,
  )
  subprocess.run([str(p / "test")], check=True, timeout=15)
