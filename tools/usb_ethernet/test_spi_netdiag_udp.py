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

"""Test C5 netdiag_dispatcher + net_diag_udp (UDP_SEND) under ASan/UBSan."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
C5_BRIDGE = ROOT / "firmware_c5/components/Service/spi_bridge"
C5_NETDIAG = ROOT / "firmware_c5/components/Service/net_diag"

bridge_src = (C5_BRIDGE / "spi_bridge.c").read_text()
assert '#include "netdiag_dispatcher.h"' in bridge_src, (
    "firmware_c5 spi_bridge.c must include netdiag_dispatcher.h"
)
assert "case SPI_CAT_NETDIAG:" in bridge_src, (
    "firmware_c5 spi_bridge.c must dispatch case SPI_CAT_NETDIAG:"
)
assert "netdiag_dispatcher_execute(" in bridge_src, (
    "firmware_c5 spi_bridge.c must call netdiag_dispatcher_execute()"
)

dispatch_snip = bridge_src[
    bridge_src.index("        case SPI_CAT_NETDIAG:") : bridge_src.index("        case 0x11:")
]
seal_snip = bridge_src[
    bridge_src.index("    if (!tx_ready) {") : bridge_src.index("publish_response:")
]
c5_bridge_roundtrip_fn = (
    """
static void c5_bridge_netdiag_roundtrip(const uint8_t *rx_frame, uint8_t *tx_buf) {
  const spi_header_t *header = (const spi_header_t *)rx_frame;
  assert(spi_frame_valid(header, header->length));
  const uint8_t *cmd_payload = rx_frame + sizeof(spi_header_t);
  spi_id_t cmd = spi_header_cmd(header);
  uint8_t resp_payload[SPI_MAX_PAYLOAD] = {0};
  uint8_t resp_len = 0;
  spi_status_t status = SPI_STATUS_UNSUPPORTED;
  bool tx_ready = false;
  switch (header->category) {
"""
    + dispatch_snip
    + """
    default:
      status = SPI_STATUS_UNSUPPORTED;
      break;
  }
"""
    + seal_snip
    + """
}
"""
)

headers = {
    "esp_err.h": r"""
#pragma once
#include <stdint.h>
typedef int32_t esp_err_t;
#define ESP_OK                 0
#define ESP_FAIL               -1
#define ESP_ERR_INVALID_ARG    0x102
#define ESP_ERR_INVALID_STATE  0x103
#define ESP_ERR_NOT_FOUND      0x105
#define ESP_ERR_NOT_SUPPORTED  0x106
""",
    "esp_log.h": r"""
#pragma once
__attribute__((format(printf, 2, 3))) static inline void mock_log_sink(const char *tag,
                                                                       const char *fmt,
                                                                       ...) {
  (void)tag;
  (void)fmt;
}
#define ESP_LOGW(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)
#define ESP_LOGE(tag, fmt, ...) mock_log_sink(tag, "%s: " fmt, tag, ##__VA_ARGS__)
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
    "net/if.h": r"""
#pragma once
#define IFNAMSIZ 16
struct ifreq {
  char ifr_name[IFNAMSIZ];
};
""",
    "esp_netif.h": r"""
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"

typedef struct esp_netif_obj esp_netif_t;

typedef struct {
  uint32_t addr;
} esp_ip4_addr_t;

typedef struct {
  esp_ip4_addr_t ip;
  esp_ip4_addr_t netmask;
  esp_ip4_addr_t gw;
} esp_netif_ip_info_t;

typedef enum {
  ESP_NETIF_DHCP_INIT = 0,
  ESP_NETIF_DHCP_STARTED,
  ESP_NETIF_DHCP_STOPPED,
} esp_netif_dhcp_status_t;

typedef enum {
  ESP_NETIF_DNS_MAIN = 0,
  ESP_NETIF_DNS_BACKUP,
  ESP_NETIF_DNS_FALLBACK,
} esp_netif_dns_type_t;

typedef enum {
  ESP_IPADDR_TYPE_V4 = 0,
  ESP_IPADDR_TYPE_V6 = 6,
} esp_ip_addr_type_t;

typedef struct {
  struct {
    uint8_t type;
    union {
      esp_ip4_addr_t ip4;
    } u_addr;
  } ip;
} esp_netif_dns_info_t;

esp_netif_t *esp_netif_get_handle_from_ifkey(const char *if_key);
bool esp_netif_is_netif_up(esp_netif_t *esp_netif);
esp_err_t esp_netif_get_mac(esp_netif_t *esp_netif, uint8_t mac[6]);
esp_err_t esp_netif_get_ip_info(esp_netif_t *esp_netif, esp_netif_ip_info_t *ip_info);
esp_err_t esp_netif_dhcpc_get_status(esp_netif_t *esp_netif, esp_netif_dhcp_status_t *status);
esp_err_t esp_netif_get_dns_info(esp_netif_t *esp_netif,
                                 esp_netif_dns_type_t type,
                                 esp_netif_dns_info_t *dns);
esp_err_t esp_netif_get_netif_impl_name(esp_netif_t *esp_netif, char *name);
""",
    "esp_netif_net_stack.h": r"""
#pragma once
#include "esp_netif.h"
void *esp_netif_get_netif_impl(esp_netif_t *esp_netif);
""",
    "lwip/netif.h": r"""
#pragma once
#include <stdint.h>
struct netif {
  uint16_t mtu;
};
""",
    "lwip/inet.h": r"""
#pragma once
#include <stdint.h>
static inline uint16_t fake_htons(uint16_t x) {
  return (uint16_t)((x >> 8) | (x << 8));
}
#define htons fake_htons
""",
    "lwip/sockets.h": r"""
#pragma once
#include <net/if.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define AF_INET        2
#define SOCK_DGRAM     2
#define IPPROTO_UDP    17
#define SOL_SOCKET     1
#define SO_BROADCAST   6
#define SO_BINDTODEVICE 25

struct in_addr {
  uint32_t s_addr;
};

struct sockaddr {
  uint16_t sa_family;
  char sa_data[14];
};

struct sockaddr_in {
  uint16_t sin_family;
  uint16_t sin_port;
  struct in_addr sin_addr;
  uint8_t sin_zero[8];
};

typedef uint32_t socklen_t;

int fake_socket(int domain, int type, int protocol);
int fake_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen);
int fake_bind(int fd, const struct sockaddr *addr, socklen_t addrlen);
ssize_t fake_sendto(int fd,
                    const void *dataptr,
                    size_t size,
                    int flags,
                    const struct sockaddr *to,
                    socklen_t tolen);
int fake_close(int fd);

#define socket     fake_socket
#define setsockopt fake_setsockopt
#define bind       fake_bind
#define sendto     fake_sendto
#define close      fake_close
""",
    "ethernet_router.h": r"""
#pragma once
#include <stdbool.h>
bool ethernet_router_is_active(void);
""",
    "wifi_service.h": r"""
#pragma once
#include <stdbool.h>
bool wifi_service_is_connected(void);
""",
}

test_c = r"""
#include <assert.h>
#include <errno.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "lwip/inet.h"
#include "lwip/netif.h"
#include "lwip/sockets.h"
#include "netdiag_dispatcher.h"

struct esp_netif_obj {
  bool present;
  bool up;
  uint8_t mac[6];
  esp_netif_ip_info_t ip_info;
  bool ip_info_fail;
  esp_netif_dhcp_status_t dhcp_status;
  uint32_t dns1;
  uint32_t dns2;
  esp_ip_addr_type_t dns1_type;
  esp_ip_addr_type_t dns2_type;
  char impl_name[IFNAMSIZ];
  bool impl_name_fail;
  bool impl_name_empty;
  bool impl_null;
  struct netif lwip_netif;
};

static struct esp_netif_obj s_wifi_netif;
static struct esp_netif_obj s_eth_netif;
static bool s_eth_active = false;
static bool s_wifi_connected = false;

// Socket mock state
static int s_open_fds = 0;
static int s_next_fd = 10;
static int s_socket_calls = 0;
static int s_close_calls = 0;
static int s_broadcast_opt = 0;
static char s_bound_device[IFNAMSIZ];
static uint32_t s_bound_ip = 0;
static uint32_t s_sent_dst_ip = 0;
static uint16_t s_sent_dst_port = 0;
static size_t s_sent_len = 0;
static uint8_t s_sent_buf[SPI_NETDIAG_UDP_MAX_PAYLOAD];

static int s_fail_socket_errno = 0;
static int s_fail_bcast_errno = 0;
static int s_fail_binddev_errno = 0;
static int s_fail_bind_errno = 0;
static int s_fail_sendto_errno = 0;
static ssize_t s_partial_sendto = -1;

static void reset_socket_mock(void) {
  s_socket_calls = 0;
  s_close_calls = 0;
  s_broadcast_opt = 0;
  memset(s_bound_device, 0, sizeof(s_bound_device));
  s_bound_ip = 0;
  s_sent_dst_ip = 0;
  s_sent_dst_port = 0;
  s_sent_len = 0;
  memset(s_sent_buf, 0, sizeof(s_sent_buf));
  s_fail_socket_errno = 0;
  s_fail_bcast_errno = 0;
  s_fail_binddev_errno = 0;
  s_fail_bind_errno = 0;
  s_fail_sendto_errno = 0;
  s_partial_sendto = -1;
}

static void reset_netifs(void) {
  memset(&s_wifi_netif, 0, sizeof(s_wifi_netif));
  s_wifi_netif.present = true;
  s_wifi_netif.up = true;
  s_wifi_netif.mac[0] = 0xAA;
  s_wifi_netif.mac[5] = 0x01;
  s_wifi_netif.ip_info.ip.addr = 0x3201A8C0u;      // 192.168.1.50
  s_wifi_netif.ip_info.netmask.addr = 0x00FFFFFFu; // 255.255.255.0
  s_wifi_netif.ip_info.gw.addr = 0x0101A8C0u;      // 192.168.1.1
  s_wifi_netif.dhcp_status = ESP_NETIF_DHCP_STARTED;
  s_wifi_netif.dns1 = 0x01010101u;
  s_wifi_netif.dns2 = 0x08080808u;
  snprintf(s_wifi_netif.impl_name, sizeof(s_wifi_netif.impl_name), "st0");
  s_wifi_netif.lwip_netif.mtu = 1500;
  s_wifi_connected = true;

  memset(&s_eth_netif, 0, sizeof(s_eth_netif));
  s_eth_netif.present = true;
  s_eth_netif.up = true;
  s_eth_netif.mac[0] = 0xBB;
  s_eth_netif.mac[5] = 0x02;
  s_eth_netif.ip_info.ip.addr = 0x16002A0Au;      // 10.42.0.22
  s_eth_netif.ip_info.netmask.addr = 0x00FFFFFFu; // 255.255.255.0
  s_eth_netif.ip_info.gw.addr = 0x01002A0Au;      // 10.42.0.1
  s_eth_netif.dhcp_status = ESP_NETIF_DHCP_STARTED;
  s_eth_netif.dns1 = 0x01002A0Au;
  s_eth_netif.dns2 = 0;
  snprintf(s_eth_netif.impl_name, sizeof(s_eth_netif.impl_name), "en0");
  s_eth_netif.lwip_netif.mtu = 1480;
  s_eth_active = true;
}

bool ethernet_router_is_active(void) {
  return s_eth_active;
}

bool wifi_service_is_connected(void) {
  return s_wifi_connected;
}

esp_netif_t *esp_netif_get_handle_from_ifkey(const char *if_key) {
  assert(if_key != NULL);
  if (strcmp(if_key, "WIFI_STA_DEF") == 0) {
    return s_wifi_netif.present ? &s_wifi_netif : NULL;
  }
  if (strcmp(if_key, "USB_ETHERNET") == 0) {
    return s_eth_netif.present ? &s_eth_netif : NULL;
  }
  return NULL;
}

bool esp_netif_is_netif_up(esp_netif_t *esp_netif) {
  return esp_netif != NULL && esp_netif->up;
}

esp_err_t esp_netif_get_mac(esp_netif_t *esp_netif, uint8_t mac[6]) {
  if (esp_netif == NULL || mac == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memcpy(mac, esp_netif->mac, 6);
  return ESP_OK;
}

esp_err_t esp_netif_get_ip_info(esp_netif_t *esp_netif, esp_netif_ip_info_t *ip_info) {
  if (esp_netif == NULL || ip_info == NULL || esp_netif->ip_info_fail) {
    return ESP_ERR_INVALID_ARG;
  }
  *ip_info = esp_netif->ip_info;
  return ESP_OK;
}

esp_err_t esp_netif_dhcpc_get_status(esp_netif_t *esp_netif, esp_netif_dhcp_status_t *status) {
  if (esp_netif == NULL || status == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  *status = esp_netif->dhcp_status;
  return ESP_OK;
}

esp_err_t esp_netif_get_dns_info(esp_netif_t *esp_netif,
                                 esp_netif_dns_type_t type,
                                 esp_netif_dns_info_t *dns) {
  if (esp_netif == NULL || dns == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memset(dns, 0, sizeof(*dns));
  if (type == ESP_NETIF_DNS_MAIN && esp_netif->dns1 != 0) {
    dns->ip.type = (uint8_t)esp_netif->dns1_type;
    dns->ip.u_addr.ip4.addr = esp_netif->dns1;
    return ESP_OK;
  }
  if (type == ESP_NETIF_DNS_BACKUP && esp_netif->dns2 != 0) {
    dns->ip.type = (uint8_t)esp_netif->dns2_type;
    dns->ip.u_addr.ip4.addr = esp_netif->dns2;
    return ESP_OK;
  }
  return ESP_ERR_INVALID_STATE;
}

esp_err_t esp_netif_get_netif_impl_name(esp_netif_t *esp_netif, char *name) {
  if (esp_netif == NULL || name == NULL || esp_netif->impl_name_fail) {
    return ESP_ERR_INVALID_STATE;
  }
  if (esp_netif->impl_name_empty) {
    name[0] = '\0';
    return ESP_OK;
  }
  snprintf(name, IFNAMSIZ, "%s", esp_netif->impl_name);
  return ESP_OK;
}

void *esp_netif_get_netif_impl(esp_netif_t *esp_netif) {
  if (esp_netif == NULL || esp_netif->impl_null) {
    return NULL;
  }
  return &esp_netif->lwip_netif;
}

int fake_socket(int domain, int type, int protocol) {
  assert(domain == AF_INET && type == SOCK_DGRAM && protocol == IPPROTO_UDP);
  s_socket_calls++;
  if (s_fail_socket_errno != 0) {
    errno = s_fail_socket_errno;
    return -1;
  }
  s_open_fds++;
  return s_next_fd++;
}

int fake_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
  assert(fd >= 10);
  assert(level == SOL_SOCKET);
  if (optname == SO_BROADCAST) {
    assert(optlen == sizeof(int));
    if (s_fail_bcast_errno != 0) {
      errno = s_fail_bcast_errno;
      return -1;
    }
    memcpy(&s_broadcast_opt, optval, sizeof(int));
    return 0;
  }
  if (optname == SO_BINDTODEVICE) {
    assert(optlen == sizeof(struct ifreq));
    if (s_fail_binddev_errno != 0) {
      errno = s_fail_binddev_errno;
      return -1;
    }
    const struct ifreq *ifr = (const struct ifreq *)optval;
    snprintf(s_bound_device, sizeof(s_bound_device), "%s", ifr->ifr_name);
    return 0;
  }
  assert(0 && "unexpected setsockopt");
  return -1;
}

int fake_bind(int fd, const struct sockaddr *addr, socklen_t addrlen) {
  assert(fd >= 10);
  assert(addrlen == sizeof(struct sockaddr_in));
  if (s_fail_bind_errno != 0) {
    errno = s_fail_bind_errno;
    return -1;
  }
  const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
  assert(sin->sin_family == AF_INET);
  assert(sin->sin_port == 0);
  s_bound_ip = sin->sin_addr.s_addr;
  return 0;
}

ssize_t fake_sendto(int fd,
                    const void *dataptr,
                    size_t size,
                    int flags,
                    const struct sockaddr *to,
                    socklen_t tolen) {
  assert(fd >= 10);
  assert(flags == 0);
  assert(tolen == sizeof(struct sockaddr_in));
  if (s_fail_sendto_errno != 0) {
    errno = s_fail_sendto_errno;
    return -1;
  }
  if (s_partial_sendto >= 0) {
    return s_partial_sendto;
  }
  const struct sockaddr_in *dst = (const struct sockaddr_in *)to;
  assert(dst->sin_family == AF_INET);
  s_sent_dst_ip = dst->sin_addr.s_addr;
  s_sent_dst_port = fake_htons(dst->sin_port);
  s_sent_len = size;
  assert(size <= sizeof(s_sent_buf));
  memcpy(s_sent_buf, dataptr, size);
  return (ssize_t)size;
}

int fake_close(int fd) {
  assert(fd >= 10);
  s_close_calls++;
  s_open_fds--;
  return 0;
}

static uint8_t build_udp_frame(uint8_t *buf,
                               uint8_t if_id,
                               uint8_t flags,
                               uint16_t dst_port,
                               uint32_t dst_ip,
                               uint16_t payload_len,
                               const uint8_t *data) {
  spi_netdiag_udp_send_req_t req = {
      .if_id = if_id,
      .flags = flags,
      .dst_port = dst_port,
      .dst_ip = dst_ip,
      .payload_len = payload_len,
  };
  memcpy(buf, &req, sizeof(req));
  if (data != NULL && payload_len > 0 && payload_len <= SPI_NETDIAG_UDP_MAX_PAYLOAD) {
    memcpy(buf + sizeof(req), data, payload_len);
  }
  return (uint8_t)(sizeof(req) + payload_len);
}

#include "net_diag.h"

esp_err_t net_diag_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info) {
  (void)if_id;
  (void)out_info;
  return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t net_diag_start_job(const net_diag_job_req_t *req, uint32_t *out_job_id) {
  (void)req;
  (void)out_job_id;
  return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t net_diag_get_status(uint32_t job_id, spi_netdiag_status_t *out_status) {
  (void)job_id;
  (void)out_status;
  return ESP_ERR_NOT_SUPPORTED;
}

esp_err_t net_diag_cancel(uint32_t job_id) {
  (void)job_id;
  return ESP_ERR_NOT_SUPPORTED;
}

static spi_status_t dispatch_call(spi_id_t id,
                                  const uint8_t *payload,
                                  uint8_t len,
                                  uint8_t *out_payload,
                                  uint8_t *out_len) {
  netdiag_dispatcher_req_t req = {
      .id = id,
      .payload = payload,
      .len = len,
      .out_payload = out_payload,
      .out_len = out_len,
  };
  return netdiag_dispatcher_execute(&req);
}
""" + c5_bridge_roundtrip_fn + r"""

int main(void) {
  uint8_t resp[SPI_MAX_PAYLOAD];
  uint8_t resp_len = 99;

  // Null output guards & invalid args
  assert(netdiag_dispatcher_execute(NULL) == SPI_STATUS_INVALID_ARG);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, NULL, 0, NULL, &resp_len) ==
         SPI_STATUS_INVALID_ARG);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, NULL, 0, resp, NULL) ==
         SPI_STATUS_INVALID_ARG);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, NULL, 0, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);
  assert(resp_len == 0);

  // UDP_SEND valid 1B unicast over WIFI_STA_DEF
  reset_netifs();
  reset_socket_mock();
  uint8_t tx_data[SPI_NETDIAG_UDP_MAX_PAYLOAD];
  for (size_t i = 0; i < sizeof(tx_data); i++) {
    tx_data[i] = (uint8_t)(0xA0u + (i & 0x3Fu));
  }
  uint8_t frame[SPI_MAX_PAYLOAD];
  uint8_t frame_len = build_udp_frame(frame,
                                      SPI_NETDIAG_IF_WIFI_STA,
                                      0,
                                      3520,
                                      0x6401A8C0u,
                                      1,
                                      tx_data);
  assert(dispatch_call(
             SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) == SPI_STATUS_OK);
  assert(resp_len == sizeof(spi_netdiag_udp_send_res_t));
  spi_netdiag_udp_send_res_t res;
  memcpy(&res, resp, sizeof(res));
  assert(res.errno_val == 0 && res.bytes_sent == 1 && res.reserved == 0);
  assert(s_socket_calls == 1 && s_close_calls == 1 && s_open_fds == 0);
  assert(s_broadcast_opt == 0);
  assert(strcmp(s_bound_device, "st0") == 0);
  assert(s_bound_ip == s_wifi_netif.ip_info.ip.addr);
  assert(s_sent_dst_ip == 0x6401A8C0u && s_sent_dst_port == 3520 && s_sent_len == 1);
  assert(s_sent_buf[0] == tx_data[0]);

  // UDP_SEND valid 240B broadcast over USB_ETHERNET (even while WIFI_STA_DEF is also up)
  reset_socket_mock();
  frame_len = build_udp_frame(frame,
                              SPI_NETDIAG_IF_USB_ETH,
                              SPI_NETDIAG_UDP_FLAG_BROADCAST,
                              3520,
                              0xFFFFFFFFu,
                              SPI_NETDIAG_UDP_MAX_PAYLOAD,
                              tx_data);
  assert(frame_len == 250);
  assert(dispatch_call(
             SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) == SPI_STATUS_OK);
  memcpy(&res, resp, sizeof(res));
  assert(res.errno_val == 0 && res.bytes_sent == SPI_NETDIAG_UDP_MAX_PAYLOAD);
  assert(s_socket_calls == 1 && s_close_calls == 1 && s_open_fds == 0);
  assert(s_broadcast_opt == 1);
  assert(strcmp(s_bound_device, "en0") == 0);
  assert(s_bound_ip == s_eth_netif.ip_info.ip.addr);
  assert(s_sent_dst_ip == 0xFFFFFFFFu && s_sent_dst_port == 3520 &&
         s_sent_len == SPI_NETDIAG_UDP_MAX_PAYLOAD);
  assert(memcmp(s_sent_buf, tx_data, SPI_NETDIAG_UDP_MAX_PAYLOAD) == 0);

  // Input bounds & validation matrix (must open 0 sockets)
  reset_socket_mock();
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, NULL, 10, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, 9, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);

  // payload_len = 0
  frame_len = build_udp_frame(frame, SPI_NETDIAG_IF_WIFI_STA, 0, 3520, 0x6401A8C0u, 0, NULL);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);

  // payload_len = 241 (oversized)
  spi_netdiag_udp_send_req_t bad_req = {
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .flags = 0,
      .dst_port = 3520,
      .dst_ip = 0x6401A8C0u,
      .payload_len = 241,
  };
  memcpy(frame, &bad_req, sizeof(bad_req));
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, 251, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);

  // Truncated frame (header says 5 bytes, SPI len is 10)
  frame_len = build_udp_frame(frame, SPI_NETDIAG_IF_WIFI_STA, 0, 3520, 0x6401A8C0u, 5, tx_data);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, 10, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);
  // Overlong SPI frame (header says 5 bytes, SPI len is 20)
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, 20, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);

  // Invalid if_id, unknown flags, dst_port == 0, dst_ip == 0, 255.255.255.255 without flag
  frame_len = build_udp_frame(frame, SPI_NETDIAG_IF_COUNT, 0, 3520, 0x6401A8C0u, 4, tx_data);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);
  frame_len = build_udp_frame(frame, SPI_NETDIAG_IF_WIFI_STA, 0x02u, 3520, 0x6401A8C0u, 4, tx_data);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);
  frame_len = build_udp_frame(frame, SPI_NETDIAG_IF_WIFI_STA, 0, 0, 0x6401A8C0u, 4, tx_data);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);
  frame_len = build_udp_frame(frame, SPI_NETDIAG_IF_WIFI_STA, 0, 3520, 0, 4, tx_data);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);
  frame_len = build_udp_frame(frame, SPI_NETDIAG_IF_WIFI_STA, 0, 3520, 0xFFFFFFFFu, 4, tx_data);
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);
  assert(s_socket_calls == 0 && s_open_fds == 0);

  // Netif readiness failures
  frame_len = build_udp_frame(frame, SPI_NETDIAG_IF_USB_ETH, 0, 3520, 0x64002A0Au, 4, tx_data);
  s_eth_netif.present = false;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_NOT_FOUND);
  reset_netifs();
  s_eth_active = false;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_NOT_FOUND);
  reset_netifs();
  s_eth_netif.up = false;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_BUSY);
  reset_netifs();
  s_eth_netif.ip_info.ip.addr = 0;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_BUSY);
  reset_netifs();
  s_eth_netif.impl_name_fail = true;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_BUSY);
  assert(s_socket_calls == 0 && s_open_fds == 0);

  // Socket / setsockopt / bind / sendto failure paths must never leak fds
  reset_netifs();
  reset_socket_mock();
  s_fail_socket_errno = EMFILE;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_ERROR);
  memcpy(&res, resp, sizeof(res));
  assert(res.errno_val == EMFILE && s_open_fds == 0);

  reset_socket_mock();
  frame_len = build_udp_frame(frame,
                              SPI_NETDIAG_IF_USB_ETH,
                              SPI_NETDIAG_UDP_FLAG_BROADCAST,
                              3520,
                              0xFFFFFFFFu,
                              4,
                              tx_data);
  s_fail_bcast_errno = EACCES;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_ERROR);
  memcpy(&res, resp, sizeof(res));
  assert(res.errno_val == EACCES && s_close_calls == 1 && s_open_fds == 0);

  reset_socket_mock();
  s_fail_binddev_errno = ENODEV;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_ERROR);
  memcpy(&res, resp, sizeof(res));
  assert(res.errno_val == ENODEV && s_close_calls == 1 && s_open_fds == 0);

  reset_socket_mock();
  s_fail_bind_errno = EADDRNOTAVAIL;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_ERROR);
  memcpy(&res, resp, sizeof(res));
  assert(res.errno_val == EADDRNOTAVAIL && s_close_calls == 1 && s_open_fds == 0);

  reset_socket_mock();
  s_fail_sendto_errno = ENETUNREACH;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_ERROR);
  memcpy(&res, resp, sizeof(res));
  assert(res.errno_val == ENETUNREACH && s_close_calls == 1 && s_open_fds == 0);

  reset_socket_mock();
  s_partial_sendto = 2;
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) ==
         SPI_STATUS_ERROR);
  memcpy(&res, resp, sizeof(res));
  assert(res.errno_val == EMSGSIZE && res.bytes_sent == 2 && s_close_calls == 1 && s_open_fds == 0);

  // Tier 5 adversarial C5 branches: UDP_SEND WIFI_STA readiness, wraparound, sent==0, subnet bcast
  reset_netifs();
  reset_socket_mock();
  s_eth_active = false;
  frame_len = build_udp_frame(frame, SPI_NETDIAG_IF_WIFI_STA, 0, 3520, 0x6401A8C0u, 4, tx_data);
  assert(dispatch_call(
             SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) == SPI_STATUS_OK);

  reset_netifs();
  reset_socket_mock();
  s_wifi_netif.present = false;
  assert(dispatch_call(
             SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) == SPI_STATUS_NOT_FOUND);
  reset_netifs();
  s_wifi_netif.up = false;
  assert(dispatch_call(
             SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) == SPI_STATUS_BUSY);
  reset_netifs();
  s_wifi_netif.ip_info_fail = true;
  assert(dispatch_call(
             SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) == SPI_STATUS_BUSY);
  reset_netifs();
  s_wifi_netif.impl_name_empty = true;
  assert(dispatch_call(
             SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) == SPI_STATUS_BUSY);
  assert(s_socket_calls == 0 && s_open_fds == 0);

  // sendto() returning 0
  reset_netifs();
  reset_socket_mock();
  s_partial_sendto = 0;
  assert(dispatch_call(
             SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) == SPI_STATUS_ERROR);
  memcpy(&res, resp, sizeof(res));
  assert(res.errno_val == EMSGSIZE && res.bytes_sent == 0 && s_close_calls == 1 && s_open_fds == 0);

  // uint8_t len wraparound check: 10 + 246 == 256 (0 in uint8_t)
  reset_netifs();
  reset_socket_mock();
  spi_netdiag_udp_send_req_t wrap_req = {
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .flags = 0,
      .dst_port = 3520,
      .dst_ip = 0x6401A8C0u,
      .payload_len = 246,
  };
  memcpy(frame, &wrap_req, sizeof(wrap_req));
  assert(dispatch_call(SPI_ID_NETDIAG_UDP_SEND, frame, 0, resp, &resp_len) ==
         SPI_STATUS_INVALID_ARG);

  // Directed subnet broadcast (192.168.1.255 with SO_BROADCAST)
  reset_netifs();
  reset_socket_mock();
  frame_len = build_udp_frame(frame,
                              SPI_NETDIAG_IF_WIFI_STA,
                              SPI_NETDIAG_UDP_FLAG_BROADCAST,
                              3520,
                              0xFF01A8C0u,
                              4,
                              tx_data);
  assert(dispatch_call(
             SPI_ID_NETDIAG_UDP_SEND, frame, frame_len, resp, &resp_len) == SPI_STATUS_OK);
  assert(s_broadcast_opt == 1 && s_sent_dst_ip == 0xFF01A8C0u);

  // C5 spi_bridge.c SPI_CAT_NETDIAG dispatch + SPI_TYPE_RESP CRC-16/CCITT round-trip
  reset_netifs();
  reset_socket_mock();
  uint8_t rx_wire_frame[SPI_FRAME_SIZE] = {0};
  uint8_t tx_wire_frame[SPI_FRAME_SIZE] = {0};
  spi_header_t *req_hdr = (spi_header_t *)rx_wire_frame;
  req_hdr->sync = SPI_SYNC_BYTE;
  req_hdr->type = SPI_TYPE_CMD;
  req_hdr->category = SPI_CAT_NETDIAG;
  req_hdr->op = SPI_CMD_OP(SPI_ID_NETDIAG_UDP_SEND);
  uint8_t wire_len = build_udp_frame(rx_wire_frame + sizeof(*req_hdr),
                                     SPI_NETDIAG_IF_WIFI_STA,
                                     0,
                                     3520,
                                     0x6401A8C0u,
                                     4,
                                     tx_data);
  req_hdr->length = wire_len;
  spi_frame_seal(req_hdr, wire_len);
  c5_bridge_netdiag_roundtrip(rx_wire_frame, tx_wire_frame);
  const spi_header_t *resp_hdr = (const spi_header_t *)tx_wire_frame;
  assert(resp_hdr->sync == SPI_SYNC_BYTE && resp_hdr->type == SPI_TYPE_RESP);
  assert(resp_hdr->category == SPI_CAT_NETDIAG &&
         resp_hdr->op == SPI_CMD_OP(SPI_ID_NETDIAG_UDP_SEND));
  assert(resp_hdr->length == SPI_RESP_STATUS_SIZE + sizeof(spi_netdiag_udp_send_res_t));
  assert(spi_frame_valid(resp_hdr, resp_hdr->length));
  assert(tx_wire_frame[sizeof(*resp_hdr)] == SPI_STATUS_OK);
  memcpy(&res, tx_wire_frame + sizeof(*resp_hdr) + SPI_RESP_STATUS_SIZE, sizeof(res));
  assert(res.errno_val == 0 && res.bytes_sent == 4);

  // Error round-trip through C5 spi_bridge.c sealing
  reset_socket_mock();
  s_fail_sendto_errno = EHOSTUNREACH;
  c5_bridge_netdiag_roundtrip(rx_wire_frame, tx_wire_frame);
  assert(resp_hdr->length == SPI_RESP_STATUS_SIZE + sizeof(spi_netdiag_udp_send_res_t));
  assert(spi_frame_valid(resp_hdr, resp_hdr->length));
  assert(tx_wire_frame[sizeof(*resp_hdr)] == SPI_STATUS_ERROR);
  memcpy(&res, tx_wire_frame + sizeof(*resp_hdr) + SPI_RESP_STATUS_SIZE, sizeof(res));
  assert(res.errno_val == EHOSTUNREACH && res.bytes_sent == 0 && s_open_fds == 0);

  puts("PASS: C5 netdiag_dispatcher GET_IF_INFO, UDP_SEND bounds, SO_BROADCAST, and netif binding verified");
  return 0;
}
"""

with tempfile.TemporaryDirectory(prefix="c5-netdiag-udp-") as tmp:
  p = Path(tmp)
  (p / "net").mkdir()
  (p / "lwip").mkdir()
  for name, content in headers.items():
    (p / name).write_text(content)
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
          str(C5_BRIDGE / "include"),
          "-I",
          str(C5_NETDIAG / "include"),
          str(C5_BRIDGE / "netdiag_dispatcher.c"),
          str(C5_NETDIAG / "net_diag_job.c"),
          str(C5_NETDIAG / "net_diag_udp.c"),
          str(p / "test.c"),
          "-o",
          str(p / "test"),
      ],
      check=True,
  )
  subprocess.run([str(p / "test")], check=True, timeout=15)
