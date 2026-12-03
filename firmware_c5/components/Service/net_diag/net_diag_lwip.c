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

#include "net_diag_lwip.h"

#include <errno.h>
#include <net/if.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "lwip/ip.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcpip_priv.h"
#include "lwip/raw.h"
#include "lwip/sockets.h"

#include "ethernet_router.h"
#include "net_diag_dns.h"
#include "net_diag_pmtu.h"
#include "net_diag_proto.h"
#include "wifi_service.h"

static const char *TAG = "NET_DIAG_LWIP";

#define NET_DIAG_POLL_SLICE_US   INT64_C(50000)
#define NET_DIAG_US_PER_MS       INT64_C(1000)
#define NET_DIAG_US_PER_S        INT64_C(1000000)
#define NET_DIAG_IFNAME_LEN      16u
#define NET_DIAG_DEFAULT_MTU     1500u
#define NET_DIAG_RX_BUF_BYTES    1600u
#define NET_DIAG_TX_BUF_BYTES    1600u
#define NET_DIAG_TRACE_PAY_BYTES 24u
#define NET_DIAG_IFKEY_WIFI_STA  "WIFI_STA_DEF"
#define NET_DIAG_IFKEY_USB_ETH   "USB_ETHERNET"
#define NET_DIAG_ICMP_ID_MASK    0xFFFFu

typedef struct {
  uint32_t local_ip_net;
  uint16_t if_mtu;
  char impl_name[NET_DIAG_IFNAME_LEN];
} net_diag_if_handle_t;

typedef struct {
  int type;
  int protocol;
  const net_diag_if_handle_t *ifh;
} net_diag_sock_cfg_t;

typedef struct {
  int fd;
  uint8_t if_id;
  int64_t deadline_us;
  const net_diag_exec_ctx_t *ctx;
} net_diag_wait_cfg_t;

typedef struct {
  struct tcpip_api_call_data call;
  char if_name[NET_DIAG_IFNAME_LEN];
  uint32_t src_ip_net;
  uint32_t dst_ip_net;
  const uint8_t *pkt;
  size_t pkt_len;
  err_t out_err;
} net_diag_raw_tx_call_t;

static const char *if_key_for_id(uint8_t if_id);
static bool is_cancelled(const net_diag_exec_ctx_t *ctx);
static esp_err_t resolve_active_netif(uint8_t if_id, net_diag_if_handle_t *out_handle);
static esp_err_t open_bound_socket(const net_diag_sock_cfg_t *cfg, int *out_fd);
static esp_err_t wait_rx_slice(const net_diag_wait_cfg_t *cfg);
static err_t lwip_raw_send_df_cb(struct tcpip_api_call_data *call_data);
static esp_err_t send_df_ipv4_icmp(const net_diag_if_handle_t *ifh,
                                   const net_diag_ipv4_cfg_t *cfg,
                                   uint8_t *scratch_tx,
                                   size_t scratch_cap);
static esp_err_t wait_icmp_reply(const net_diag_wait_cfg_t *wait_cfg,
                                 const net_diag_icmp_match_t *match,
                                 uint8_t *rx_buf,
                                 net_diag_icmp_reply_t *out_reply);
static esp_err_t run_ping(const spi_netdiag_ping_req_t *req,
                          const net_diag_exec_ctx_t *ctx,
                          spi_netdiag_ping_res_t *out_res);
static esp_err_t run_trace_hops(const spi_netdiag_trace_req_t *req,
                                const net_diag_exec_ctx_t *ctx,
                                spi_netdiag_trace_res_t *out_res);
static esp_err_t run_dns_query(const spi_netdiag_dns_req_t *req,
                               const net_diag_exec_ctx_t *ctx,
                               spi_netdiag_dns_res_t *out_res);
static esp_err_t run_pmtu_probe(const spi_netdiag_pmtu_req_t *req,
                                const net_diag_exec_ctx_t *ctx,
                                spi_netdiag_pmtu_res_t *out_res);

esp_err_t net_diag_lwip_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info) {
  if (if_id >= SPI_NETDIAG_IF_COUNT || out_info == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  memset(out_info, 0, sizeof(*out_info));
  out_info->if_id = if_id;
  out_info->dhcp_state = SPI_NETDIAG_DHCP_STOPPED;

  if (if_id == SPI_NETDIAG_IF_USB_ETH && !ethernet_router_is_active()) {
    return ESP_OK;
  }

  const char *if_key = if_key_for_id(if_id);
  esp_netif_t *netif = esp_netif_get_handle_from_ifkey(if_key);
  if (netif == NULL) {
    return ESP_OK;
  }

  bool is_up = esp_netif_is_netif_up(netif);
  out_info->netif_up = is_up ? 1u : 0u;
  if (if_id == SPI_NETDIAG_IF_WIFI_STA) {
    out_info->link_up = (wifi_service_is_connected() || is_up) ? 1u : 0u;
  } else {
    out_info->link_up = (ethernet_router_is_active() && is_up) ? 1u : 0u;
  }

  uint8_t mac[SPI_ETHERNET_MAC_SIZE] = {0};
  if (esp_netif_get_mac(netif, mac) == ESP_OK) {
    memcpy(out_info->mac, mac, sizeof(out_info->mac));
  }

  esp_netif_ip_info_t ip_info = {0};
  if (esp_netif_get_ip_info(netif, &ip_info) == ESP_OK) {
    out_info->ip = ip_info.ip.addr;
    out_info->netmask = ip_info.netmask.addr;
    out_info->gw = ip_info.gw.addr;
  }

  esp_netif_dns_info_t dns_main = {0};
  esp_netif_dns_info_t dns_bak = {0};
  if (esp_netif_get_dns_info(netif, ESP_NETIF_DNS_MAIN, &dns_main) == ESP_OK &&
      dns_main.ip.type == ESP_IPADDR_TYPE_V4) {
    out_info->dns1 = dns_main.ip.u_addr.ip4.addr;
  }
  if (esp_netif_get_dns_info(netif, ESP_NETIF_DNS_BACKUP, &dns_bak) == ESP_OK &&
      dns_bak.ip.type == ESP_IPADDR_TYPE_V4) {
    out_info->dns2 = dns_bak.ip.u_addr.ip4.addr;
  }
  out_info->has_dns = (out_info->dns1 != 0u || out_info->dns2 != 0u) ? 1u : 0u;

  esp_netif_dhcp_status_t dhcp_status = ESP_NETIF_DHCP_INIT;
  if (esp_netif_dhcpc_get_status(netif, &dhcp_status) == ESP_OK) {
    if (dhcp_status == ESP_NETIF_DHCP_STARTED) {
      out_info->dhcp_state =
          (out_info->ip != 0u) ? SPI_NETDIAG_DHCP_BOUND : SPI_NETDIAG_DHCP_DISCOVERING;
    } else {
      out_info->dhcp_state = SPI_NETDIAG_DHCP_STOPPED;
    }
  }

  uint16_t mtu = 0u;
  if (esp_netif_get_mtu(netif, &mtu) == ESP_OK) {
    out_info->mtu = mtu;
  }

  return ESP_OK;
}

esp_err_t net_diag_lwip_exec_job(const net_diag_job_req_t *req,
                                 const net_diag_exec_ctx_t *ctx,
                                 spi_netdiag_status_t *out_status) {
  if (req == NULL || ctx == NULL || out_status == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  memset(out_status, 0, sizeof(*out_status));
  out_status->job_id = ctx->job_id;
  out_status->cmd = (uint16_t)req->cmd;

  esp_err_t ret = ESP_ERR_NOT_SUPPORTED;
  switch (req->cmd) {
    case SPI_ID_NETDIAG_PING:
      ret = run_ping(&req->u.ping, ctx, &out_status->result.ping);
      break;
    case SPI_ID_NETDIAG_TRACE_HOPS:
      ret = run_trace_hops(&req->u.trace, ctx, &out_status->result.trace);
      break;
    case SPI_ID_NETDIAG_DNS_QUERY:
      ret = run_dns_query(&req->u.dns, ctx, &out_status->result.dns);
      break;
    case SPI_ID_NETDIAG_PMTU_PROBE:
      ret = run_pmtu_probe(&req->u.pmtu, ctx, &out_status->result.pmtu);
      break;
    default:
      ret = ESP_ERR_NOT_SUPPORTED;
      break;
  }

  if (ret == ESP_OK) {
    out_status->state = SPI_NETDIAG_JOB_DONE;
    out_status->error = ESP_OK;
  } else if (ret == ESP_ERR_INVALID_STATE && is_cancelled(ctx)) {
    out_status->state = SPI_NETDIAG_JOB_CANCELLED;
    out_status->error = ESP_ERR_INVALID_STATE;
  } else {
    out_status->state = SPI_NETDIAG_JOB_ERROR;
    out_status->error = ret;
  }

  return ESP_OK;
}

static const char *if_key_for_id(uint8_t if_id) {
  return (if_id == SPI_NETDIAG_IF_WIFI_STA) ? NET_DIAG_IFKEY_WIFI_STA : NET_DIAG_IFKEY_USB_ETH;
}

static bool is_cancelled(const net_diag_exec_ctx_t *ctx) {
  return ctx != NULL && ctx->is_cancelled != NULL && ctx->is_cancelled(ctx->cancel_ctx);
}

static esp_err_t resolve_active_netif(uint8_t if_id, net_diag_if_handle_t *out_handle) {
  if (if_id >= SPI_NETDIAG_IF_COUNT || out_handle == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memset(out_handle, 0, sizeof(*out_handle));

  if (if_id == SPI_NETDIAG_IF_USB_ETH && !ethernet_router_is_active()) {
    return ESP_ERR_INVALID_STATE;
  }

  esp_netif_t *netif = esp_netif_get_handle_from_ifkey(if_key_for_id(if_id));
  if (netif == NULL || !esp_netif_is_netif_up(netif)) {
    return ESP_ERR_INVALID_STATE;
  }

  esp_netif_ip_info_t ip_info = {0};
  if (esp_netif_get_ip_info(netif, &ip_info) != ESP_OK || ip_info.ip.addr == 0u) {
    return ESP_ERR_INVALID_STATE;
  }

  if (esp_netif_get_netif_impl_name(netif, out_handle->impl_name) != ESP_OK) {
    return ESP_ERR_INVALID_STATE;
  }

  out_handle->local_ip_net = ip_info.ip.addr;
  if (esp_netif_get_mtu(netif, &out_handle->if_mtu) != ESP_OK || out_handle->if_mtu == 0u) {
    out_handle->if_mtu = NET_DIAG_DEFAULT_MTU;
  }

  return ESP_OK;
}

static esp_err_t open_bound_socket(const net_diag_sock_cfg_t *cfg, int *out_fd) {
  if (cfg == NULL || cfg->ifh == NULL || out_fd == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  *out_fd = -1;
  int fd = socket(AF_INET, cfg->type, cfg->protocol);
  if (fd < 0) {
    ESP_LOGE(TAG, "Socket creation failed: errno %d", errno);
    return ESP_FAIL;
  }

  struct ifreq ifr;
  memset(&ifr, 0, sizeof(ifr));
  strncpy(ifr.ifr_name, cfg->ifh->impl_name, sizeof(ifr.ifr_name) - 1u);
  if (setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &ifr, sizeof(ifr)) != 0) {
    ESP_LOGE(TAG, "SO_BINDTODEVICE(%s) failed: errno %d", ifr.ifr_name, errno);
    close(fd);
    return ESP_FAIL;
  }

  struct sockaddr_in local = {
      .sin_family = AF_INET,
      .sin_port = 0u,
  };
  local.sin_addr.s_addr = cfg->ifh->local_ip_net;
  if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0) {
    ESP_LOGE(TAG, "bind() failed on %s: errno %d", ifr.ifr_name, errno);
    close(fd);
    return ESP_FAIL;
  }

  *out_fd = fd;
  return ESP_OK;
}

static esp_err_t wait_rx_slice(const net_diag_wait_cfg_t *cfg) {
  if (cfg == NULL || cfg->fd < 0) {
    return ESP_ERR_INVALID_ARG;
  }

  for (;;) {
    if (is_cancelled(cfg->ctx)) {
      return ESP_ERR_INVALID_STATE;
    }
    if (cfg->if_id == SPI_NETDIAG_IF_USB_ETH && !ethernet_router_is_active()) {
      return ESP_ERR_INVALID_STATE;
    }

    int64_t now_us = esp_timer_get_time();
    if (now_us >= cfg->deadline_us) {
      return ESP_ERR_TIMEOUT;
    }

    int64_t rem_us = cfg->deadline_us - now_us;
    int64_t slice_us = (rem_us < NET_DIAG_POLL_SLICE_US) ? rem_us : NET_DIAG_POLL_SLICE_US;
    if (slice_us < 1) {
      slice_us = 1;
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(cfg->fd, &rfds);
    struct timeval tv = {
        .tv_sec = (time_t)(slice_us / NET_DIAG_US_PER_S),
        .tv_usec = (suseconds_t)(slice_us % NET_DIAG_US_PER_S),
    };

    int ready = select(cfg->fd + 1, &rfds, NULL, NULL, &tv);
    if (ready > 0) {
      return ESP_OK;
    }
    if (ready < 0 && errno != EINTR) {
      ESP_LOGE(TAG, "select() failed: errno %d", errno);
      return ESP_FAIL;
    }
  }
}

static err_t lwip_raw_send_df_cb(struct tcpip_api_call_data *call_data) {
  net_diag_raw_tx_call_t *msg = (net_diag_raw_tx_call_t *)call_data;
  struct netif *netif = netif_find(msg->if_name);
  if (netif == NULL || !netif_is_up(netif)) {
    msg->out_err = ERR_IF;
    return ERR_IF;
  }

  struct raw_pcb *pcb = raw_new_ip_type(IPADDR_TYPE_V4, IP_PROTO_ICMP);
  if (pcb == NULL) {
    msg->out_err = ERR_MEM;
    return ERR_MEM;
  }

  raw_set_flags(pcb, RAW_FLAGS_HDRINCL);
  raw_bind_netif(pcb, netif);

  struct pbuf *p = pbuf_alloc(PBUF_LINK, (u16_t)msg->pkt_len, PBUF_RAM);
  if (p == NULL) {
    raw_remove(pcb);
    msg->out_err = ERR_MEM;
    return ERR_MEM;
  }

  err_t err = pbuf_take(p, msg->pkt, (u16_t)msg->pkt_len);
  if (err == ERR_OK) {
    ip_addr_t dst_addr;
    ip_addr_t src_addr;
    ip_addr_set_ip4_u32(&dst_addr, msg->dst_ip_net);
    ip_addr_set_ip4_u32(&src_addr, msg->src_ip_net);
    err = raw_sendto_if_src(pcb, p, &dst_addr, netif, &src_addr);
  }

  pbuf_free(p);
  raw_remove(pcb);
  msg->out_err = err;
  return err;
}

static esp_err_t send_df_ipv4_icmp(const net_diag_if_handle_t *ifh,
                                   const net_diag_ipv4_cfg_t *cfg,
                                   uint8_t *scratch_tx,
                                   size_t scratch_cap) {
  if (ifh == NULL || ifh->impl_name[0] == '\0' || cfg == NULL || scratch_tx == NULL) {
    return ESP_ERR_INVALID_STATE;
  }

  size_t pkt_len = net_diag_proto_build_ipv4_icmp_echo(cfg, scratch_tx, scratch_cap);
  if (pkt_len == 0u) {
    return ESP_ERR_INVALID_ARG;
  }

  net_diag_raw_tx_call_t msg = {
      .src_ip_net = cfg->src_ip_net,
      .dst_ip_net = cfg->dst_ip_net,
      .pkt = scratch_tx,
      .pkt_len = pkt_len,
      .out_err = ERR_OK,
  };
  memcpy(msg.if_name, ifh->impl_name, sizeof(msg.if_name));
  msg.if_name[sizeof(msg.if_name) - 1u] = '\0';

  err_t call_err = tcpip_api_call(lwip_raw_send_df_cb, &msg.call);
  if (call_err != ERR_OK || msg.out_err != ERR_OK) {
    ESP_LOGW(TAG, "DF raw TX failed: call=%d out=%d", (int)call_err, (int)msg.out_err);
    if (msg.out_err == ERR_MEM || call_err == ERR_MEM) {
      return ESP_ERR_NO_MEM;
    }
    if (msg.out_err == ERR_IF || call_err == ERR_IF) {
      return ESP_ERR_INVALID_STATE;
    }
    return ESP_FAIL;
  }
  return ESP_OK;
}

static esp_err_t wait_icmp_reply(const net_diag_wait_cfg_t *wait_cfg,
                                 const net_diag_icmp_match_t *match,
                                 uint8_t *rx_buf,
                                 net_diag_icmp_reply_t *out_reply) {
  for (;;) {
    esp_err_t wret = wait_rx_slice(wait_cfg);
    if (wret != ESP_OK) {
      return wret;
    }

    struct sockaddr_in src = {0};
    socklen_t src_len = sizeof(src);
    ssize_t n = recvfrom(wait_cfg->fd,
                         rx_buf,
                         NET_DIAG_RX_BUF_BYTES,
                         MSG_DONTWAIT,
                         (struct sockaddr *)&src,
                         &src_len);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        continue;
      }
      ESP_LOGE(TAG, "ICMP recvfrom failed: errno %d", errno);
      return ESP_FAIL;
    }

    if (net_diag_proto_parse_icmp_reply(rx_buf, (size_t)n, match, out_reply)) {
      return ESP_OK;
    }
  }
}

static esp_err_t run_ping(const spi_netdiag_ping_req_t *req,
                          const net_diag_exec_ctx_t *ctx,
                          spi_netdiag_ping_res_t *out_res) {
  esp_err_t ret = ESP_OK;
  int sock_fd = -1;
  uint8_t *tx_buf = NULL;
  uint8_t *rx_buf = NULL;

  net_diag_if_handle_t ifh = {0};
  ret = resolve_active_netif(req->if_id, &ifh);
  if (ret != ESP_OK) {
    goto cleanup;
  }

  net_diag_sock_cfg_t scfg = {.type = SOCK_RAW, .protocol = IPPROTO_ICMP, .ifh = &ifh};
  ret = open_bound_socket(&scfg, &sock_fd);
  if (ret != ESP_OK) {
    goto cleanup;
  }

  if (req->ttl != 0u) {
    int ttl_opt = (int)req->ttl;
    if (setsockopt(sock_fd, IPPROTO_IP, IP_TTL, &ttl_opt, sizeof(ttl_opt)) != 0) {
      ESP_LOGE(TAG, "setsockopt(IP_TTL=%d) failed: errno %d", ttl_opt, errno);
      ret = ESP_FAIL;
      goto cleanup;
    }
  }

  tx_buf = heap_caps_malloc(NET_DIAG_TX_BUF_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (tx_buf == NULL) {
    ESP_LOGE(TAG, "Failed to allocate ping TX buffer");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }
  rx_buf = heap_caps_malloc(NET_DIAG_RX_BUF_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (rx_buf == NULL) {
    ESP_LOGE(TAG, "Failed to allocate ping RX buffer");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }

  uint16_t payload_len =
      (req->size > 0u) ? req->size : (uint16_t)NET_DIAG_PING_DEFAULT_PAYLOAD;
  if (payload_len > NET_DIAG_PING_MAX_PAYLOAD) {
    payload_len = NET_DIAG_PING_MAX_PAYLOAD;
  }

  uint16_t icmp_id = (uint16_t)(esp_random() & NET_DIAG_ICMP_ID_MASK);
  uint64_t rtt_sum_us = 0u;
  struct sockaddr_in dst = {
      .sin_family = AF_INET,
      .sin_port = 0u,
  };
  dst.sin_addr.s_addr = req->target_ip;

  for (uint16_t seq = 1u; seq <= req->count; seq++) {
    if (is_cancelled(ctx) ||
        (req->if_id == SPI_NETDIAG_IF_USB_ETH && !ethernet_router_is_active())) {
      ret = ESP_ERR_INVALID_STATE;
      goto cleanup;
    }

    net_diag_icmp_echo_cfg_t echo_cfg = {
        .id = icmp_id,
        .seq = seq,
        .payload_len = payload_len,
        .fill_seed = (uint8_t)seq,
    };
    size_t tx_len = net_diag_proto_build_icmp_echo(&echo_cfg, tx_buf, NET_DIAG_TX_BUF_BYTES);
    if (tx_len == 0u) {
      ret = ESP_ERR_INVALID_ARG;
      goto cleanup;
    }

    int64_t t0 = esp_timer_get_time();
    if (sendto(sock_fd, tx_buf, tx_len, 0, (struct sockaddr *)&dst, sizeof(dst)) !=
        (ssize_t)tx_len) {
      ESP_LOGE(TAG, "Ping sendto failed: errno %d", errno);
      ret = ESP_FAIL;
      goto cleanup;
    }
    out_res->sent++;

    net_diag_wait_cfg_t wcfg = {
        .fd = sock_fd,
        .if_id = req->if_id,
        .deadline_us = t0 + (int64_t)req->timeout_ms * NET_DIAG_US_PER_MS,
        .ctx = ctx,
    };
    net_diag_icmp_match_t match = {
        .expected_id = icmp_id,
        .expected_seq = seq,
        .expected_dst_ip_net = req->target_ip,
    };
    net_diag_icmp_reply_t reply = {0};
    esp_err_t rret = wait_icmp_reply(&wcfg, &match, rx_buf, &reply);
    if (rret == ESP_ERR_INVALID_STATE || rret == ESP_FAIL) {
      ret = rret;
      goto cleanup;
    }
    if (rret == ESP_OK) {
      int64_t elapsed = esp_timer_get_time() - t0;
      uint32_t rtt_us = (elapsed > 0) ? (uint32_t)elapsed : 0u;
      out_res->last_responder_ip = reply.src_ip_net;
      out_res->icmp_type = reply.icmp_type;
      out_res->icmp_code = reply.icmp_code;
      if (reply.kind == NET_DIAG_ICMP_ECHO_REPLY) {
        out_res->received++;
        rtt_sum_us += rtt_us;
        if (out_res->received == 1u || rtt_us < out_res->rtt_min_us) {
          out_res->rtt_min_us = rtt_us;
        }
        if (rtt_us > out_res->rtt_max_us) {
          out_res->rtt_max_us = rtt_us;
        }
      }
    }
  }

  if (out_res->received > 0u) {
    out_res->rtt_avg_us = (uint32_t)(rtt_sum_us / out_res->received);
    out_res->status = ESP_OK;
  } else {
    out_res->status = ESP_ERR_TIMEOUT;
  }
  ret = ESP_OK;

cleanup:
  if (sock_fd >= 0) {
    close(sock_fd);
  }
  free(rx_buf);
  free(tx_buf);
  return ret;
}

static esp_err_t run_trace_hops(const spi_netdiag_trace_req_t *req,
                                const net_diag_exec_ctx_t *ctx,
                                spi_netdiag_trace_res_t *out_res) {
  esp_err_t ret = ESP_OK;
  int sock_fd = -1;
  uint8_t *tx_buf = NULL;
  uint8_t *rx_buf = NULL;

  net_diag_if_handle_t ifh = {0};
  ret = resolve_active_netif(req->if_id, &ifh);
  if (ret != ESP_OK) {
    goto cleanup;
  }

  net_diag_sock_cfg_t scfg = {.type = SOCK_RAW, .protocol = IPPROTO_ICMP, .ifh = &ifh};
  ret = open_bound_socket(&scfg, &sock_fd);
  if (ret != ESP_OK) {
    goto cleanup;
  }

  tx_buf = heap_caps_malloc(NET_DIAG_ICMP_HDR_LEN + NET_DIAG_TRACE_PAY_BYTES,
                            MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (tx_buf == NULL) {
    ESP_LOGE(TAG, "Failed to allocate trace TX buffer");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }
  rx_buf = heap_caps_malloc(NET_DIAG_RX_BUF_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (rx_buf == NULL) {
    ESP_LOGE(TAG, "Failed to allocate trace RX buffer");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }

  uint16_t icmp_id = (uint16_t)(esp_random() & NET_DIAG_ICMP_ID_MASK);
  struct sockaddr_in dst = {
      .sin_family = AF_INET,
      .sin_port = 0u,
  };
  dst.sin_addr.s_addr = req->target_ip;
  bool any_hop_responded = false;

  for (uint8_t ttl = 1u; ttl <= req->max_hops && ttl <= SPI_NETDIAG_MAX_HOPS; ttl++) {
    if (is_cancelled(ctx) ||
        (req->if_id == SPI_NETDIAG_IF_USB_ETH && !ethernet_router_is_active())) {
      ret = ESP_ERR_INVALID_STATE;
      goto cleanup;
    }

    int ttl_opt = (int)ttl;
    if (setsockopt(sock_fd, IPPROTO_IP, IP_TTL, &ttl_opt, sizeof(ttl_opt)) != 0) {
      ESP_LOGE(TAG, "setsockopt(IP_TTL=%d) failed: errno %d", ttl_opt, errno);
      ret = ESP_FAIL;
      goto cleanup;
    }

    net_diag_icmp_echo_cfg_t echo_cfg = {
        .id = icmp_id,
        .seq = (uint16_t)ttl,
        .payload_len = NET_DIAG_TRACE_PAY_BYTES,
        .fill_seed = ttl,
    };
    size_t tx_len = net_diag_proto_build_icmp_echo(
        &echo_cfg, tx_buf, NET_DIAG_ICMP_HDR_LEN + NET_DIAG_TRACE_PAY_BYTES);
    if (tx_len == 0u) {
      ret = ESP_ERR_INVALID_ARG;
      goto cleanup;
    }

    int64_t t0 = esp_timer_get_time();
    if (sendto(sock_fd, tx_buf, tx_len, 0, (struct sockaddr *)&dst, sizeof(dst)) !=
        (ssize_t)tx_len) {
      ESP_LOGE(TAG, "Trace sendto failed: errno %d", errno);
      ret = ESP_FAIL;
      goto cleanup;
    }

    net_diag_wait_cfg_t wcfg = {
        .fd = sock_fd,
        .if_id = req->if_id,
        .deadline_us = t0 + (int64_t)req->timeout_ms * NET_DIAG_US_PER_MS,
        .ctx = ctx,
    };
    net_diag_icmp_match_t match = {
        .expected_id = icmp_id,
        .expected_seq = (uint16_t)ttl,
        .expected_dst_ip_net = req->target_ip,
    };
    net_diag_icmp_reply_t reply = {0};
    esp_err_t rret = wait_icmp_reply(&wcfg, &match, rx_buf, &reply);
    if (rret == ESP_ERR_INVALID_STATE || rret == ESP_FAIL) {
      ret = rret;
      goto cleanup;
    }

    spi_netdiag_hop_t *hop = &out_res->hops[out_res->hop_count];
    memset(hop, 0, sizeof(*hop));
    hop->hop_ttl = ttl;
    out_res->hop_count++;

    if (rret == ESP_OK) {
      int64_t elapsed = esp_timer_get_time() - t0;
      any_hop_responded = true;
      hop->reached = 1u;
      hop->is_private = net_diag_proto_is_private_ip(reply.src_ip_net) ? 1u : 0u;
      hop->icmp_type = reply.icmp_type;
      hop->responder_ip = reply.src_ip_net;
      hop->rtt_us = (elapsed > 0) ? (uint32_t)elapsed : 0u;

      if (reply.kind == NET_DIAG_ICMP_ECHO_REPLY) {
        out_res->target_reached = 1u;
        break;
      }
      if (reply.kind == NET_DIAG_ICMP_DEST_UNREACH) {
        break;
      }
    }
  }

  out_res->status =
      (out_res->target_reached != 0u || any_hop_responded) ? ESP_OK : ESP_ERR_TIMEOUT;
  ret = ESP_OK;

cleanup:
  if (sock_fd >= 0) {
    close(sock_fd);
  }
  free(rx_buf);
  free(tx_buf);
  return ret;
}

static esp_err_t run_dns_query(const spi_netdiag_dns_req_t *req,
                               const net_diag_exec_ctx_t *ctx,
                               spi_netdiag_dns_res_t *out_res) {
  esp_err_t ret = ESP_OK;
  int sock_fd = -1;
  uint8_t *tx_buf = NULL;
  uint8_t *rx_buf = NULL;

  net_diag_if_handle_t ifh = {0};
  ret = resolve_active_netif(req->if_id, &ifh);
  if (ret != ESP_OK) {
    goto cleanup;
  }

  tx_buf = heap_caps_malloc(NET_DIAG_DNS_PACKET_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (tx_buf == NULL) {
    ESP_LOGE(TAG, "Failed to allocate DNS TX buffer");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }
  rx_buf = heap_caps_malloc(NET_DIAG_DNS_PACKET_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (rx_buf == NULL) {
    ESP_LOGE(TAG, "Failed to allocate DNS RX buffer");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }

  uint16_t tx_id = (uint16_t)(esp_random() & NET_DIAG_ICMP_ID_MASK);
  size_t query_len =
      net_diag_dns_encode_query(tx_id, req->domain, tx_buf, NET_DIAG_DNS_PACKET_MAX);
  if (query_len == 0u) {
    ret = ESP_ERR_INVALID_ARG;
    goto cleanup;
  }

  net_diag_sock_cfg_t scfg = {.type = SOCK_DGRAM, .protocol = IPPROTO_UDP, .ifh = &ifh};
  ret = open_bound_socket(&scfg, &sock_fd);
  if (ret != ESP_OK) {
    goto cleanup;
  }

  struct sockaddr_in server = {
      .sin_family = AF_INET,
      .sin_port = htons(NET_DIAG_DNS_PORT),
  };
  server.sin_addr.s_addr = req->dns_server_ip;

  int64_t t0 = esp_timer_get_time();
  if (sendto(sock_fd, tx_buf, query_len, 0, (struct sockaddr *)&server, sizeof(server)) !=
      (ssize_t)query_len) {
    ESP_LOGE(TAG, "DNS sendto failed: errno %d", errno);
    ret = ESP_FAIL;
    goto cleanup;
  }

  net_diag_wait_cfg_t wcfg = {
      .fd = sock_fd,
      .if_id = req->if_id,
      .deadline_us = t0 + (int64_t)req->timeout_ms * NET_DIAG_US_PER_MS,
      .ctx = ctx,
  };

  for (;;) {
    if (req->if_id == SPI_NETDIAG_IF_USB_ETH && !ethernet_router_is_active()) {
      ret = ESP_ERR_INVALID_STATE;
      goto cleanup;
    }
    esp_err_t wret = wait_rx_slice(&wcfg);
    if (wret == ESP_ERR_INVALID_STATE || wret == ESP_FAIL) {
      ret = wret;
      goto cleanup;
    }
    if (wret == ESP_ERR_TIMEOUT) {
      out_res->status = ESP_ERR_TIMEOUT;
      ret = ESP_OK;
      goto cleanup;
    }

    struct sockaddr_in from = {0};
    socklen_t from_len = sizeof(from);
    ssize_t n = recvfrom(sock_fd,
                         rx_buf,
                         NET_DIAG_DNS_PACKET_MAX,
                         MSG_DONTWAIT,
                         (struct sockaddr *)&from,
                         &from_len);
    if (n < 0) {
      if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        continue;
      }
      ESP_LOGE(TAG, "DNS recvfrom failed: errno %d", errno);
      ret = ESP_FAIL;
      goto cleanup;
    }

    if (from_len < (socklen_t)sizeof(from) ||
        from.sin_family != AF_INET ||
        from.sin_addr.s_addr != req->dns_server_ip ||
        from.sin_port != htons(NET_DIAG_DNS_PORT)) {
      continue;
    }

    net_diag_dns_reply_t reply = {0};
    if (net_diag_dns_decode_response(rx_buf, (size_t)n, tx_id, &reply)) {
      int64_t elapsed = esp_timer_get_time() - t0;
      out_res->rtt_us = (elapsed > 0) ? (uint32_t)elapsed : 0u;
      out_res->rcode = reply.rcode;
      out_res->addr_count = reply.addr_count;
      for (uint8_t i = 0u; i < reply.addr_count; i++) {
        out_res->addrs[i] = reply.addrs_net[i];
      }
      out_res->status = (reply.rcode == NET_DIAG_DNS_RCODE_OK) ? ESP_OK : ESP_FAIL;
      ret = ESP_OK;
      goto cleanup;
    }
  }

cleanup:
  if (sock_fd >= 0) {
    close(sock_fd);
  }
  free(rx_buf);
  free(tx_buf);
  return ret;
}

static esp_err_t run_pmtu_probe(const spi_netdiag_pmtu_req_t *req,
                                const net_diag_exec_ctx_t *ctx,
                                spi_netdiag_pmtu_res_t *out_res) {
  esp_err_t ret = ESP_OK;
  int sock_fd = -1;
  uint8_t *tx_buf = NULL;
  uint8_t *rx_buf = NULL;

  net_diag_if_handle_t ifh = {0};
  ret = resolve_active_netif(req->if_id, &ifh);
  if (ret != ESP_OK) {
    goto cleanup;
  }

  uint16_t capped_if_mtu =
      (ifh.if_mtu > NET_DIAG_PMTU_MAX_SUPPORTED) ? NET_DIAG_PMTU_MAX_SUPPORTED : ifh.if_mtu;
  net_diag_pmtu_cfg_t pmtu_cfg = {
      .min_mtu = req->min_mtu,
      .max_mtu = req->max_mtu,
      .if_mtu = capped_if_mtu,
  };
  net_diag_pmtu_state_t pmtu = {0};
  if (!net_diag_pmtu_init(&pmtu, &pmtu_cfg)) {
    ret = ESP_ERR_INVALID_ARG;
    goto cleanup;
  }

  net_diag_sock_cfg_t scfg = {.type = SOCK_RAW, .protocol = IPPROTO_ICMP, .ifh = &ifh};
  ret = open_bound_socket(&scfg, &sock_fd);
  if (ret != ESP_OK) {
    goto cleanup;
  }

  tx_buf = heap_caps_malloc(NET_DIAG_TX_BUF_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (tx_buf == NULL) {
    ESP_LOGE(TAG, "Failed to allocate PMTU TX buffer");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }
  rx_buf = heap_caps_malloc(NET_DIAG_RX_BUF_BYTES, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (rx_buf == NULL) {
    ESP_LOGE(TAG, "Failed to allocate PMTU RX buffer");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }

  uint16_t icmp_id = (uint16_t)(esp_random() & NET_DIAG_ICMP_ID_MASK);
  uint16_t ip_id_base = (uint16_t)(esp_random() & NET_DIAG_ICMP_ID_MASK);
  uint16_t probe_mtu = net_diag_pmtu_next_size(&pmtu);

  while (probe_mtu != 0u) {
    if (is_cancelled(ctx) ||
        (req->if_id == SPI_NETDIAG_IF_USB_ETH && !ethernet_router_is_active())) {
      ret = ESP_ERR_INVALID_STATE;
      goto cleanup;
    }

    uint16_t seq = (uint16_t)(pmtu.probes_sent + 1u);
    net_diag_ipv4_cfg_t ipv4_cfg = {
        .src_ip_net = ifh.local_ip_net,
        .dst_ip_net = req->target_ip,
        .ip_id = (uint16_t)(ip_id_base + seq),
        .icmp_id = icmp_id,
        .icmp_seq = seq,
        .target_mtu = probe_mtu,
        .ttl = NET_DIAG_IPV4_DEFAULT_TTL,
        .fill_seed = (uint8_t)seq,
    };

    ret = send_df_ipv4_icmp(&ifh, &ipv4_cfg, tx_buf, NET_DIAG_TX_BUF_BYTES);
    if (ret != ESP_OK) {
      goto cleanup;
    }

    net_diag_wait_cfg_t wcfg = {
        .fd = sock_fd,
        .if_id = req->if_id,
        .deadline_us =
            esp_timer_get_time() + (int64_t)req->timeout_ms * NET_DIAG_US_PER_MS,
        .ctx = ctx,
    };
    net_diag_icmp_match_t match = {
        .expected_id = icmp_id,
        .expected_seq = seq,
        .expected_dst_ip_net = req->target_ip,
    };
    net_diag_icmp_reply_t reply = {0};
    esp_err_t rret = wait_icmp_reply(&wcfg, &match, rx_buf, &reply);
    if (rret == ESP_ERR_INVALID_STATE || rret == ESP_FAIL) {
      ret = rret;
      goto cleanup;
    }

    if (rret == ESP_OK && reply.kind == NET_DIAG_ICMP_ECHO_REPLY) {
      (void)net_diag_pmtu_step(&pmtu, NET_DIAG_PMTU_EV_OK, 0u);
    } else if (rret == ESP_OK && reply.kind == NET_DIAG_ICMP_FRAG_NEEDED) {
      (void)net_diag_pmtu_step(&pmtu, NET_DIAG_PMTU_EV_FRAG_NEEDED, reply.next_hop_mtu);
    } else {
      (void)net_diag_pmtu_step(&pmtu, NET_DIAG_PMTU_EV_TIMEOUT, 0u);
    }

    probe_mtu = net_diag_pmtu_next_size(&pmtu);
  }

  out_res->pmtu = pmtu.best_ok;
  out_res->if_mtu = pmtu.if_mtu;
  out_res->frag_needed_mtu = pmtu.frag_needed_mtu;
  out_res->probes_sent = pmtu.probes_sent;
  out_res->status = pmtu.has_ok ? ESP_OK : ESP_ERR_TIMEOUT;
  ret = ESP_OK;

cleanup:
  if (sock_fd >= 0) {
    close(sock_fd);
  }
  free(rx_buf);
  free(tx_buf);
  return ret;
}
