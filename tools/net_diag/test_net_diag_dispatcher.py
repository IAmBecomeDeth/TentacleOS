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

"""Compile and run netdiag_dispatcher.c + net_diag_job.c under C11 ASan/UBSan + pthread."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BRIDGE_DIR = ROOT / "firmware_c5/components/Service/spi_bridge"
NETDIAG_DIR = ROOT / "firmware_c5/components/Service/net_diag"

SHIMS = {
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
}

with tempfile.TemporaryDirectory(prefix="net-diag-disp-") as tmp:
  p = Path(tmp)
  for name, content in SHIMS.items():
    (p / name).write_text(content)
  out_bin = p / "test_dispatcher"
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
          "-pthread",
          "-I",
          str(p),
          "-I",
          str(BRIDGE_DIR / "include"),
          "-I",
          str(NETDIAG_DIR / "include"),
          str(BRIDGE_DIR / "netdiag_dispatcher.c"),
          str(NETDIAG_DIR / "net_diag_job.c"),
          str(Path(__file__).with_name("test_net_diag_dispatcher.c")),
          "-o",
          str(out_bin),
      ],
      check=True,
  )
  subprocess.run([str(out_bin)], check=True, timeout=15)
