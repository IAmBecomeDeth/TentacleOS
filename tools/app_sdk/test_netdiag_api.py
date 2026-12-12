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

"""Verify ABI 1.29 standalone SDK headers, netdiag gating/ownership, and fs sandbox."""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
SERVICE = ROOT / "firmware_p4/components/Service"
APP_RUNTIME = SERVICE / "app_runtime"
APP_RUNTIME_INC = APP_RUNTIME / "include"
TEST_C = ROOT / "tools/app_sdk/tests/test_netdiag_api.c"


def cc_cmd():
    return shlex.split(os.environ.get("CC", "cc"))


def run_sdk_else_header_test(work: Path):
    order_a = work / "sdk_order_a.c"
    order_b = work / "sdk_order_b.c"

    common_checks = r"""
#include <stddef.h>
#include <stdio.h>

_Static_assert(TOS_ABI_VERSION_MAJOR == 1, "ABI major must remain 1");
_Static_assert(TOS_ABI_VERSION_MINOR >= 29, "ABI minor must be at least 29");
_Static_assert(TOS_CAP_NET_DIAG == (1u << 10), "TOS_CAP_NET_DIAG bit");
_Static_assert(offsetof(tos_api_t, abi_major) == 0, "abi_major offset");
_Static_assert(offsetof(tos_api_t, usb_host) == offsetof(tos_api_t, sdr) + sizeof(void *),
               "usb_host offset preserved");
_Static_assert(offsetof(tos_api_t, netdiag) == offsetof(tos_api_t, usb_host) + sizeof(void *),
               "netdiag appended at end of tos_api_t");
_Static_assert(offsetof(tos_fs_api_t, write_file) == offsetof(tos_fs_api_t, close) + sizeof(void *),
               "write_file appended after close");
_Static_assert(offsetof(tos_fs_api_t, remove_file) ==
                   offsetof(tos_fs_api_t, write_file) + sizeof(void *),
               "remove_file appended after write_file");
"""

    order_a.write_text(
        '#include "tos_netdiag.h"\n#include "tos_api.h"\n'
        + common_checks
        + r"""
static esp_err_t dummy_start(void) { return ESP_OK; }
static esp_err_t dummy_stop(void) { return ESP_OK; }
static esp_err_t dummy_if(tos_netdiag_if_t i, tos_netdiag_if_info_t *o) {
  (void)i;
  (void)o;
  return ESP_OK;
}
static esp_err_t dummy_ping(const tos_netdiag_ping_cfg_t *c, tos_netdiag_ping_res_t *r) {
  (void)c;
  (void)r;
  return ESP_OK;
}
static esp_err_t dummy_hops(const tos_netdiag_trace_cfg_t *c, tos_netdiag_trace_res_t *r) {
  (void)c;
  (void)r;
  return ESP_OK;
}
static esp_err_t dummy_dns(const tos_netdiag_dns_cfg_t *c, tos_netdiag_dns_res_t *r) {
  (void)c;
  (void)r;
  return ESP_OK;
}
static esp_err_t dummy_pmtu(const tos_netdiag_pmtu_cfg_t *c, tos_netdiag_pmtu_res_t *r) {
  (void)c;
  (void)r;
  return ESP_OK;
}
static esp_err_t dummy_write(const char *p, const void *b, size_t n) {
  (void)p;
  (void)b;
  (void)n;
  return ESP_OK;
}
static esp_err_t dummy_remove(const char *p) {
  (void)p;
  return ESP_OK;
}

void verify_order_b(const tos_api_t *api);

static int app_main(const tos_api_t *api, int argc, char **argv) {
  (void)argc;
  (void)argv;
  tos_netdiag_if_info_t info = {0};
  tos_netdiag_ping_cfg_t pcfg = {.iface = TOS_NETDIAG_IF_WIFI_STA, .count = 1, .timeout_ms = 100};
  tos_netdiag_ping_res_t pres = {0};
  tos_netdiag_trace_cfg_t tcfg = {.iface = TOS_NETDIAG_IF_USB_ETH, .max_hops = 2, .timeout_ms = 100};
  tos_netdiag_trace_res_t tres = {0};
  tos_netdiag_dns_cfg_t dcfg = {.iface = TOS_NETDIAG_IF_WIFI_STA, .timeout_ms = 100};
  tos_netdiag_dns_res_t dres = {0};
  tos_netdiag_pmtu_cfg_t mcfg = {.iface = TOS_NETDIAG_IF_WIFI_STA, .min_mtu = 576, .max_mtu = 1500};
  tos_netdiag_pmtu_res_t mres = {0};

  if (api->netdiag->eth_client_start() != ESP_OK || api->netdiag->eth_client_stop() != ESP_OK ||
      api->netdiag->get_if_info(TOS_NETDIAG_IF_WIFI_STA, &info) != ESP_OK ||
      api->netdiag->ping(&pcfg, &pres) != ESP_OK ||
      api->netdiag->discover_hops(&tcfg, &tres) != ESP_OK ||
      api->netdiag->dns_lookup(&dcfg, &dres) != ESP_OK ||
      api->netdiag->probe_pmtu(&mcfg, &mres) != ESP_OK ||
      api->fs->write_file("/sdcard/apps_data/x", "a", 1) != ESP_OK ||
      api->fs->remove_file("/sdcard/apps_data/x") != ESP_OK) {
    return 1;
  }
  return 0;
}

int main(void) {
  const tos_netdiag_api_t nd = {
      .eth_client_start = dummy_start,
      .eth_client_stop = dummy_stop,
      .get_if_info = dummy_if,
      .ping = dummy_ping,
      .discover_hops = dummy_hops,
      .dns_lookup = dummy_dns,
      .probe_pmtu = dummy_pmtu,
  };
  const tos_fs_api_t fs = {
      .write_file = dummy_write,
      .remove_file = dummy_remove,
  };
  const tos_api_t api = {
      .abi_major = TOS_ABI_VERSION_MAJOR,
      .abi_minor = TOS_ABI_VERSION_MINOR,
      .fs = &fs,
      .netdiag = &nd,
  };
  if (app_main(&api, 0, NULL) != 0) {
    return 1;
  }
  verify_order_b(&api);
  puts("PASS: standalone #else SDK headers compile cleanly in both include orders");
  return 0;
}
"""
    )

    order_b.write_text(
        '#include "tos_api.h"\n#include "tos_netdiag.h"\n'
        + common_checks
        + r"""
void verify_order_b(const tos_api_t *api) {
  (void)api->netdiag;
  (void)api->fs->write_file;
  (void)api->fs->remove_file;
}
"""
    )

    exe = work / "test_sdk_else"
    subprocess.run(
        [
            *cc_cmd(),
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-I",
            str(APP_RUNTIME_INC),
            str(order_a),
            str(order_b),
            "-o",
            str(exe),
        ],
        check=True,
        timeout=60,
    )
    subprocess.run([str(exe)], check=True, timeout=30)


def write_runtime_stubs(stub_dir: Path):
    (stub_dir / "esp_err.h").write_text(
        "#pragma once\n"
        "typedef int esp_err_t;\n"
        "#define ESP_OK                  0\n"
        "#define ESP_FAIL                -1\n"
        "#define ESP_ERR_NO_MEM          0x101\n"
        "#define ESP_ERR_INVALID_ARG     0x102\n"
        "#define ESP_ERR_INVALID_STATE   0x103\n"
        "#define ESP_ERR_INVALID_SIZE    0x104\n"
        "#define ESP_ERR_NOT_FOUND       0x105\n"
        "#define ESP_ERR_NOT_SUPPORTED   0x106\n"
        "#define ESP_ERR_TIMEOUT         0x107\n"
        "#define ESP_ERR_INVALID_RESPONSE 0x108\n"
        "#define ESP_ERR_INVALID_VERSION 0x10A\n"
        "static inline const char *esp_err_to_name(esp_err_t err) {\n"
        "  (void)err;\n"
        '  return "ERR";\n'
        "}\n"
    )
    (stub_dir / "esp_log.h").write_text(
        "#pragma once\n"
        "#define ESP_LOGE(tag, fmt, ...) ((void)(tag))\n"
        "#define ESP_LOGW(tag, fmt, ...) ((void)(tag))\n"
        "#define ESP_LOGI(tag, fmt, ...) ((void)(tag))\n"
        "#define ESP_LOGD(tag, fmt, ...) ((void)(tag))\n"
    )
    (stub_dir / "esp_timer.h").write_text(
        "#pragma once\n"
        "#include <stdint.h>\n"
        "int64_t esp_timer_get_time(void);\n"
    )
    (stub_dir / "esp_console.h").write_text(
        "#pragma once\n"
        "#include \"esp_err.h\"\n"
        "esp_err_t esp_console_cmd_deregister(const char *cmd);\n"
    )
    (stub_dir / "esp_rom_crc.h").write_text(
        "#pragma once\n"
        "#include <stdint.h>\n"
        "static inline uint16_t esp_rom_crc16_le(uint16_t crc, const uint8_t *buf, uint32_t len) {\n"
        "  (void)crc;\n"
        "  (void)buf;\n"
        "  (void)len;\n"
        "  return 0;\n"
        "}\n"
    )
    (stub_dir / "host_link_dispatch.h").write_text(
        "#pragma once\n"
        "#include <stdint.h>\n"
        "#include \"esp_err.h\"\n"
        "typedef struct host_link_handler host_link_handler_t;\n"
        "esp_err_t host_link_unregister(uint8_t cat, uint8_t op);\n"
    )
    (stub_dir / "host_link_local_rf.h").write_text(
        "#pragma once\n"
        "#include <stdbool.h>\n"
        "#include <stdint.h>\n"
        "bool host_local_rf_lock(uint32_t timeout_ms);\n"
        "void host_local_rf_unlock(void);\n"
    )

    freertos = stub_dir / "freertos"
    freertos.mkdir(parents=True, exist_ok=True)
    (freertos / "FreeRTOS.h").write_text(
        "#pragma once\n"
        "#include <pthread.h>\n"
        "#include <stdint.h>\n"
        "typedef int BaseType_t;\n"
        "typedef uint32_t TickType_t;\n"
        "typedef pthread_mutex_t portMUX_TYPE;\n"
        "#define portMUX_INITIALIZER_UNLOCKED PTHREAD_MUTEX_INITIALIZER\n"
        "#ifdef TEST_NETDIAG_API\n"
        "void test_port_enter_critical(portMUX_TYPE *lock);\n"
        "void test_port_exit_critical(portMUX_TYPE *lock);\n"
        "#define portENTER_CRITICAL(lock) test_port_enter_critical(lock)\n"
        "#define portEXIT_CRITICAL(lock)  test_port_exit_critical(lock)\n"
        "#else\n"
        "#define portENTER_CRITICAL(lock) pthread_mutex_lock(lock)\n"
        "#define portEXIT_CRITICAL(lock)  pthread_mutex_unlock(lock)\n"
        "#endif\n"
        "#define pdTRUE                   1\n"
        "#define portMAX_DELAY            UINT32_MAX\n"
        "#define pdMS_TO_TICKS(ms)        (ms)\n"
    )
    (freertos / "task.h").write_text(
        "#pragma once\n"
        "#include \"freertos/FreeRTOS.h\"\n"
        "typedef void *TaskHandle_t;\n"
        "void *xTaskGetCurrentTaskHandle(void);\n"
        "void vTaskDelay(TickType_t ticks);\n"
    )

    for hdr, fn in [
        ("tos_api_subghz.h", "tos_api_subghz_cancel_owner"),
        ("tos_api_nfc_session.h", "tos_api_nfc_session_cancel_owner"),
        ("tos_api_lora.h", "tos_api_lora_cancel_owner"),
        ("tos_api_header.h", "tos_api_header_cancel_owner"),
        ("sdr_spectrum.h", "sdr_spectrum_cancel_owner"),
        ("usb_app_session.h", "usb_app_session_cancel_owner"),
    ]:
        (stub_dir / hdr).write_text(f"#pragma once\nvoid {fn}(void *task);\n")


def run_netdiag_api_test(work: Path):
    stub_dir = work / "stubs_api"
    stub_dir.mkdir(parents=True, exist_ok=True)
    write_runtime_stubs(stub_dir)

    exe = work / "test_netdiag_api"
    subprocess.run(
        [
            *cc_cmd(),
            "-std=c11",
            "-D_DEFAULT_SOURCE",
            "-DESP_PLATFORM",
            "-DTEST_NETDIAG_API",
            "-pthread",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-I",
            str(stub_dir),
            "-I",
            str(APP_RUNTIME_INC),
            "-I",
            str(APP_RUNTIME),
            "-I",
            str(SERVICE / "ethernet_share/include"),
            "-I",
            str(SERVICE / "spi_bridge/include"),
            str(APP_RUNTIME / "tos_app_ctx.c"),
            str(APP_RUNTIME / "tos_api_netdiag.c"),
            str(TEST_C),
            "-o",
            str(exe),
        ],
        check=True,
        timeout=60,
    )
    subprocess.run([str(exe)], check=True, timeout=30)


def run_fs_sandbox_test(work: Path):
    stub_dir = work / "stubs_fs"
    stub_dir.mkdir(parents=True, exist_ok=True)
    write_runtime_stubs(stub_dir)
    sd_dir = work / "sdcard"
    sd_dir.mkdir(parents=True, exist_ok=True)

    exe = work / "test_netdiag_fs"
    subprocess.run(
        [
            *cc_cmd(),
            "-std=c11",
            "-D_POSIX_C_SOURCE=200809L",
            "-D_DEFAULT_SOURCE",
            "-DTEST_NETDIAG_FS",
            f'-DTOS_FS_SD_ROOT="{sd_dir}"',
            "-Wall",
            "-Wextra",
            "-Werror",
            "-fsanitize=address,undefined",
            "-fno-sanitize-recover=all",
            "-I",
            str(stub_dir),
            "-I",
            str(APP_RUNTIME_INC),
            str(APP_RUNTIME / "tos_api_fs.c"),
            str(TEST_C),
            "-o",
            str(exe),
        ],
        check=True,
        timeout=60,
    )
    subprocess.run([str(exe)], check=True, timeout=30)


def main():
    with tempfile.TemporaryDirectory(prefix="tos-netdiag-abi-") as tmp:
        work = Path(tmp)
        run_sdk_else_header_test(work)
        run_netdiag_api_test(work)
        run_fs_sandbox_test(work)


if __name__ == "__main__":
    main()
