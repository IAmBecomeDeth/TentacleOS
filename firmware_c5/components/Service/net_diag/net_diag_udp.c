// Copyright (c) 2025 HIGH CODE LLC
//
// TentacleOS is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// TentacleOS is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with TentacleOS. If not, see <https://www.gnu.org/licenses/>.

#include "net_diag.h"

#include <errno.h>
#include <net/if.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "esp_log.h"
#include "esp_netif.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"

#include "ethernet_router.h"

#define NETDIAG_IFKEY_WIFI_STA "WIFI_STA_DEF"
#define NETDIAG_IFKEY_USB_ETH  "USB_ETHERNET"
#define NETDIAG_BCAST_IP_BE    UINT32_C(0xFFFFFFFF)

static const char *TAG = "NET_DIAG_UDP";

static const char *resolve_netif_key(uint8_t if_id) {
  switch (if_id) {
    case SPI_NETDIAG_IF_WIFI_STA:
      return NETDIAG_IFKEY_WIFI_STA;
    case SPI_NETDIAG_IF_USB_ETH:
      return NETDIAG_IFKEY_USB_ETH;
    default:
      return NULL;
  }
}

spi_status_t net_diag_udp_send(const uint8_t *payload,
                               uint8_t len,
                               uint8_t *out_resp_payload,
                               uint8_t *out_resp_len) {
  if (out_resp_payload == NULL || out_resp_len == NULL) {
    return SPI_STATUS_INVALID_ARG;
  }
  *out_resp_len = 0;

  if (payload == NULL || len < sizeof(spi_netdiag_udp_send_req_t)) {
    return SPI_STATUS_INVALID_ARG;
  }

  spi_netdiag_udp_send_req_t req = {0};
  memcpy(&req, payload, sizeof(req));

  const char *if_key = resolve_netif_key(req.if_id);
  if (if_key == NULL) {
    return SPI_STATUS_INVALID_ARG;
  }
  if ((req.flags & ~SPI_NETDIAG_UDP_FLAG_BROADCAST) != 0) {
    return SPI_STATUS_INVALID_ARG;
  }
  if (req.dst_port == 0 || req.dst_ip == 0) {
    return SPI_STATUS_INVALID_ARG;
  }
  if (req.payload_len == 0 || req.payload_len > SPI_NETDIAG_UDP_MAX_PAYLOAD) {
    return SPI_STATUS_INVALID_ARG;
  }
  if ((size_t)len != sizeof(spi_netdiag_udp_send_req_t) + (size_t)req.payload_len) {
    return SPI_STATUS_INVALID_ARG;
  }
  if (req.dst_ip == NETDIAG_BCAST_IP_BE && (req.flags & SPI_NETDIAG_UDP_FLAG_BROADCAST) == 0) {
    return SPI_STATUS_INVALID_ARG;
  }

  esp_netif_t *netif = esp_netif_get_handle_from_ifkey(if_key);
  if (netif == NULL || (req.if_id == SPI_NETDIAG_IF_USB_ETH && !ethernet_router_is_active())) {
    return SPI_STATUS_NOT_FOUND;
  }
  if (!esp_netif_is_netif_up(netif)) {
    return SPI_STATUS_BUSY;
  }

  esp_netif_ip_info_t ip_info = {0};
  if (esp_netif_get_ip_info(netif, &ip_info) != ESP_OK || ip_info.ip.addr == 0) {
    return SPI_STATUS_BUSY;
  }

  char ifname[IFNAMSIZ] = {0};
  if (esp_netif_get_netif_impl_name(netif, ifname) != ESP_OK || ifname[0] == '\0') {
    return SPI_STATUS_BUSY;
  }

  spi_netdiag_udp_send_res_t res = {0};
  spi_status_t status = SPI_STATUS_ERROR;
  int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  if (sock < 0) {
    res.errno_val = (int32_t)errno;
    ESP_LOGW(TAG, "UDP socket failed on %s: errno=%d", if_key, (int)res.errno_val);
    goto cleanup;
  }

  if ((req.flags & SPI_NETDIAG_UDP_FLAG_BROADCAST) != 0) {
    int broadcast = 1;
    if (setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &broadcast, sizeof(broadcast)) != 0) {
      res.errno_val = (int32_t)errno;
      ESP_LOGW(TAG, "SO_BROADCAST failed on %s: errno=%d", if_key, (int)res.errno_val);
      goto cleanup;
    }
  }

  // Bind egress device + local IP so 255.255.255.255 never leaks onto default netif.
  struct ifreq ifr = {0};
  snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
  if (setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, &ifr, sizeof(ifr)) != 0) {
    res.errno_val = (int32_t)errno;
    ESP_LOGW(TAG, "SO_BINDTODEVICE(%s) failed: errno=%d", ifname, (int)res.errno_val);
    goto cleanup;
  }

  struct sockaddr_in local_addr = {0};
  local_addr.sin_family = AF_INET;
  local_addr.sin_port = 0;
  local_addr.sin_addr.s_addr = ip_info.ip.addr;
  if (bind(sock, (const struct sockaddr *)&local_addr, sizeof(local_addr)) != 0) {
    res.errno_val = (int32_t)errno;
    ESP_LOGW(TAG, "bind(%s) failed: errno=%d", if_key, (int)res.errno_val);
    goto cleanup;
  }

  struct sockaddr_in dst_addr = {0};
  dst_addr.sin_family = AF_INET;
  dst_addr.sin_port = htons(req.dst_port);
  dst_addr.sin_addr.s_addr = req.dst_ip;

  ssize_t sent = sendto(sock,
                        payload + sizeof(req),
                        req.payload_len,
                        0,
                        (const struct sockaddr *)&dst_addr,
                        sizeof(dst_addr));
  if (sent < 0 || (size_t)sent != (size_t)req.payload_len) {
    res.errno_val = (sent < 0) ? (int32_t)errno : (int32_t)EMSGSIZE;
    res.bytes_sent = (sent > 0) ? (uint16_t)sent : 0;
    ESP_LOGW(
        TAG, "sendto(%s:%u) failed: errno=%d", if_key, (unsigned)req.dst_port, (int)res.errno_val);
    goto cleanup;
  }

  res.errno_val = 0;
  res.bytes_sent = (uint16_t)sent;
  status = SPI_STATUS_OK;

cleanup:
  if (sock >= 0) {
    (void)close(sock);
  }
  memcpy(out_resp_payload, &res, sizeof(res));
  *out_resp_len = sizeof(res);
  return status;
}
