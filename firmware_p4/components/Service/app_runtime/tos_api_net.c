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

#include "tos_api.h"

#include <string.h>

#include "ethernet_share.h"
#include "spi_netdiag.h"
#include "spi_protocol.h"
#include "tos_app_ctx.h"

#define NET_BCAST_IP_BE UINT32_C(0xFFFFFFFF)

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert((int)TOS_NET_IF_WIFI_STA == (int)SPI_NETDIAG_IF_WIFI_STA,
               "TOS_NET_IF_WIFI_STA mismatch");
_Static_assert((int)TOS_NET_IF_USB_ETH == (int)SPI_NETDIAG_IF_USB_ETH,
               "TOS_NET_IF_USB_ETH mismatch");
_Static_assert(TOS_NET_UDP_MAX_PAYLOAD == SPI_NETDIAG_UDP_MAX_PAYLOAD,
               "TOS_NET_UDP_MAX_PAYLOAD mismatch");
_Static_assert(TOS_NET_UDP_F_BROADCAST == SPI_NETDIAG_UDP_FLAG_BROADCAST,
               "TOS_NET_UDP_F_BROADCAST mismatch");
#endif

static esp_err_t net_gate(bool check_stop) {
  if (!tos_app_cap_check(TOS_CAP_NET)) {
    return ESP_ERR_NOT_SUPPORTED;
  }
  if (check_stop) {
    const tos_api_t *api = tos_api_get();
    if (api != NULL && api->should_stop != NULL && api->should_stop()) {
      return ESP_ERR_INVALID_STATE;
    }
  }
  return ESP_OK;
}

static esp_err_t net_get_if_info(uint8_t if_id, tos_net_if_info_t *out_info) {
  esp_err_t gate = net_gate(false);
  if (gate != ESP_OK) {
    return gate;
  }
  if (if_id >= SPI_NETDIAG_IF_COUNT || out_info == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  memset(out_info, 0, sizeof(*out_info));
  spi_netdiag_if_info_t raw = {0};
  esp_err_t ret = spi_netdiag_get_if_info(if_id, &raw);
  if (ret != ESP_OK) {
    return ret;
  }

  out_info->link_up = (raw.link_up != 0);
  out_info->ready = (raw.link_up != 0 && raw.netif_up != 0 && raw.ip != 0);
  out_info->ip = raw.ip;
  out_info->netmask = raw.netmask;
  out_info->gw = raw.gw;
  return ESP_OK;
}

static esp_err_t net_udp_send(uint8_t if_id,
                              uint32_t dst_ip_be,
                              uint16_t dst_port,
                              const void *data,
                              size_t len,
                              uint32_t flags) {
  esp_err_t gate = net_gate(true);
  if (gate != ESP_OK) {
    return gate;
  }
  if (if_id >= SPI_NETDIAG_IF_COUNT || dst_port == 0 || dst_ip_be == 0 || data == NULL ||
      len == 0 || len > TOS_NET_UDP_MAX_PAYLOAD || (flags & ~TOS_NET_UDP_F_BROADCAST) != 0) {
    return ESP_ERR_INVALID_ARG;
  }
  if (dst_ip_be == NET_BCAST_IP_BE && (flags & TOS_NET_UDP_F_BROADCAST) == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  return spi_netdiag_udp_send(if_id, dst_ip_be, dst_port, data, len, flags, NULL);
}

static esp_err_t net_eth_client_start(void) {
  esp_err_t gate = net_gate(true);
  if (gate != ESP_OK) {
    return gate;
  }
  return ethernet_share_start_client();
}

static esp_err_t net_eth_client_stop(void) {
  esp_err_t gate = net_gate(false);
  if (gate != ESP_OK) {
    return gate;
  }
  ethernet_share_stop();
  return ESP_OK;
}

const tos_net_api_t tos_net_api_impl = {
    .get_if_info = net_get_if_info,
    .udp_send = net_udp_send,
    .eth_client_start = net_eth_client_start,
    .eth_client_stop = net_eth_client_stop,
};
