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

#include "tos_api_netdiag.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "ethernet_share.h"
#include "host_link_local_rf.h"
#include "spi_netdiag.h"
#include "spi_timeouts.h"
#include "tos_api.h"
#include "tos_app_ctx.h"

#define NETDIAG_GATE_MS         1000u
#define NETDIAG_IDLE_RECHECK_MS 10u
#define NETDIAG_POLL_MS         50u
#define NETDIAG_PMTU_MAX_STEPS  16u
#define NETDIAG_PING_MAX_SIZE   1472u
#define NETDIAG_US_PER_MS       INT64_C(1000)

static const char *TAG = "TOS_API_NETDIAG";

typedef struct {
  spi_id_t cmd;
  const void *req;
  uint8_t req_len;
  uint32_t max_wait_ms;
} netdiag_job_desc_t;

static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;

static void *s_eth_owner = NULL;
static void *s_eth_starting_owner = NULL;
static uint32_t s_eth_start_seq = 0;
static bool s_eth_start_cancel_req = false;
static uint32_t s_eth_stopping_count = 0;
static void *s_job_owner = NULL;
static uint32_t s_active_job_id = 0;
static bool s_job_cancel_req = false;

static esp_err_t check_access(void);
static esp_err_t acquire_rf_gate(void);
static esp_err_t release_cancelled_eth_start(void *self, uint32_t start_seq);
static void clear_eth_start_slot(void *self, uint32_t start_seq, bool clear_owner);
static esp_err_t run_app_job(const netdiag_job_desc_t *desc, spi_netdiag_status_t *out_status);

static esp_err_t nd_eth_client_start(void);
static esp_err_t nd_eth_client_stop(void);
static esp_err_t nd_get_if_info(tos_netdiag_if_t iface, tos_netdiag_if_info_t *out_info);
static esp_err_t nd_ping(const tos_netdiag_ping_cfg_t *cfg, tos_netdiag_ping_res_t *out_res);
static esp_err_t nd_discover_hops(const tos_netdiag_trace_cfg_t *cfg,
                                  tos_netdiag_trace_res_t *out_res);
static esp_err_t nd_dns_lookup(const tos_netdiag_dns_cfg_t *cfg, tos_netdiag_dns_res_t *out_res);
static esp_err_t nd_probe_pmtu(const tos_netdiag_pmtu_cfg_t *cfg, tos_netdiag_pmtu_res_t *out_res);

void tos_api_netdiag_cancel_owner(void *task) {
  if (task == NULL) {
    return;
  }

  bool should_stop_eth = false;
  uint32_t cancel_job_id = 0;

  portENTER_CRITICAL(&s_lock);
  if (s_eth_owner == task || s_eth_starting_owner == task) {
    if (s_eth_starting_owner == task) {
      s_eth_starting_owner = NULL;
      s_eth_start_cancel_req = true;
    }
    if (s_eth_owner == task) {
      s_eth_owner = NULL;
    }
    s_eth_stopping_count++;
    should_stop_eth = true;
  }
  if (s_job_owner == task) {
    s_job_cancel_req = true;
    cancel_job_id = s_active_job_id;
    s_active_job_id = 0;
    s_job_owner = NULL;
  }
  portEXIT_CRITICAL(&s_lock);

  if (should_stop_eth) {
    ethernet_share_snapshot_t snap = {0};
    ethernet_share_get(&snap);
    if (snap.mode == ETHERNET_SHARE_MODE_CLIENT) {
      ESP_LOGI(TAG, "Stopping owned USB Ethernet client for task %p", task);
      ethernet_share_stop();
    }
    portENTER_CRITICAL(&s_lock);
    if (s_eth_stopping_count > 0) {
      s_eth_stopping_count--;
    }
    portEXIT_CRITICAL(&s_lock);
  }
  if (cancel_job_id != 0) {
    ESP_LOGI(TAG,
             "Cancelling owned netdiag job %lu for task %p",
             (unsigned long)cancel_job_id,
             task);
    (void)spi_netdiag_cancel(cancel_job_id);
  }
}

static esp_err_t check_access(void) {
  if (tos_app_ctx_current() == NULL || !tos_app_cap_check(TOS_CAP_NET_DIAG)) {
    return ESP_ERR_NOT_SUPPORTED;
  }
  if (tos_api_get()->should_stop() != 0) {
    return ESP_ERR_INVALID_STATE;
  }
  return ESP_OK;
}

static esp_err_t acquire_rf_gate(void) {
  if (tos_api_get()->should_stop() != 0) {
    return ESP_ERR_INVALID_STATE;
  }
  if (!host_local_rf_lock(NETDIAG_GATE_MS)) {
    return (tos_api_get()->should_stop() != 0) ? ESP_ERR_INVALID_STATE : ESP_ERR_TIMEOUT;
  }
  if (tos_api_get()->should_stop() != 0) {
    host_local_rf_unlock();
    return ESP_ERR_INVALID_STATE;
  }
  return ESP_OK;
}

static esp_err_t release_cancelled_eth_start(void *self, uint32_t start_seq) {
  bool should_stop_eth = false;

  portENTER_CRITICAL(&s_lock);
  if (s_eth_owner == self) {
    s_eth_owner = NULL;
  }
  if (s_eth_owner == NULL &&
      (s_eth_starting_owner == NULL ||
       (s_eth_starting_owner == self && s_eth_start_seq == start_seq))) {
    s_eth_stopping_count++;
    should_stop_eth = true;
  }
  if (s_eth_starting_owner == self && s_eth_start_seq == start_seq) {
    s_eth_starting_owner = NULL;
    s_eth_start_cancel_req = false;
  }
  portEXIT_CRITICAL(&s_lock);

  if (should_stop_eth) {
    ethernet_share_snapshot_t snap = {0};
    ethernet_share_get(&snap);
    if (snap.mode == ETHERNET_SHARE_MODE_CLIENT && snap.state != ETHERNET_SHARE_ERROR) {
      ethernet_share_stop();
    }
    portENTER_CRITICAL(&s_lock);
    if (s_eth_stopping_count > 0) {
      s_eth_stopping_count--;
    }
    portEXIT_CRITICAL(&s_lock);
  }
  return ESP_ERR_INVALID_STATE;
}

static void clear_eth_start_slot(void *self, uint32_t start_seq, bool clear_owner) {
  portENTER_CRITICAL(&s_lock);
  if (clear_owner && s_eth_owner == self) {
    s_eth_owner = NULL;
  }
  if (s_eth_starting_owner == self && s_eth_start_seq == start_seq) {
    s_eth_starting_owner = NULL;
    s_eth_start_cancel_req = false;
  }
  portEXIT_CRITICAL(&s_lock);
}

static esp_err_t nd_eth_client_start(void) {
  if (tos_app_ctx_current() == NULL || !tos_app_cap_check(TOS_CAP_NET_DIAG)) {
    return ESP_ERR_NOT_SUPPORTED;
  }
  esp_err_t ret = acquire_rf_gate();
  if (ret != ESP_OK) {
    return ret;
  }

  void *self = xTaskGetCurrentTaskHandle();
  bool is_prev_owner = false;
  uint32_t my_start_seq = 0;

  portENTER_CRITICAL(&s_lock);
  if (s_eth_stopping_count > 0 || (s_eth_owner != NULL && s_eth_owner != self) ||
      s_eth_starting_owner != NULL) {
    portEXIT_CRITICAL(&s_lock);
    host_local_rf_unlock();
    return ESP_ERR_INVALID_STATE;
  }
  is_prev_owner = (s_eth_owner == self);
  s_eth_starting_owner = self;
  my_start_seq = ++s_eth_start_seq;
  s_eth_start_cancel_req = false;
  portEXIT_CRITICAL(&s_lock);

  ethernet_share_snapshot_t snap = {0};
  if (is_prev_owner) {
    ethernet_share_get(&snap);
    if (snap.mode == ETHERNET_SHARE_MODE_CLIENT) {
      if (snap.state == ETHERNET_SHARE_STOPPING) {
        portENTER_CRITICAL(&s_lock);
        bool is_cancelled = (s_eth_starting_owner != self || s_eth_start_seq != my_start_seq ||
                             s_eth_start_cancel_req || s_eth_owner != self);
        portEXIT_CRITICAL(&s_lock);
        clear_eth_start_slot(self, my_start_seq, is_cancelled);
        host_local_rf_unlock();
        return ESP_ERR_INVALID_STATE;
      }
      if (snap.state != ETHERNET_SHARE_IDLE && snap.state != ETHERNET_SHARE_ERROR) {
        portENTER_CRITICAL(&s_lock);
        bool is_cancelled = (s_eth_starting_owner != self || s_eth_start_seq != my_start_seq ||
                             s_eth_start_cancel_req || s_eth_owner != self);
        portEXIT_CRITICAL(&s_lock);
        if (is_cancelled) {
          ret = release_cancelled_eth_start(self, my_start_seq);
          host_local_rf_unlock();
          return ret;
        }
        clear_eth_start_slot(self, my_start_seq, false);
        host_local_rf_unlock();
        return ESP_OK;
      }
      if (snap.state == ETHERNET_SHARE_ERROR) {
        portENTER_CRITICAL(&s_lock);
        if (s_eth_owner == self) {
          s_eth_owner = NULL;
        }
        portEXIT_CRITICAL(&s_lock);
        is_prev_owner = false;
      }
    } else {
      portENTER_CRITICAL(&s_lock);
      if (s_eth_owner == self) {
        s_eth_owner = NULL;
      }
      portEXIT_CRITICAL(&s_lock);
      is_prev_owner = false;
    }
  }

  ret = ethernet_share_start_client();
  if (ret == ESP_ERR_INVALID_STATE && is_prev_owner) {
    memset(&snap, 0, sizeof(snap));
    ethernet_share_get(&snap);
    if (snap.mode == ETHERNET_SHARE_MODE_CLIENT && snap.state == ETHERNET_SHARE_IDLE) {
      host_local_rf_unlock();
      vTaskDelay(pdMS_TO_TICKS(NETDIAG_IDLE_RECHECK_MS));
      ret = acquire_rf_gate();
      if (ret != ESP_OK) {
        clear_eth_start_slot(self, my_start_seq, false);
        return ret;
      }
      portENTER_CRITICAL(&s_lock);
      bool is_cancelled = (s_eth_starting_owner != self || s_eth_start_seq != my_start_seq ||
                           s_eth_start_cancel_req || s_eth_owner != self);
      portEXIT_CRITICAL(&s_lock);
      if (is_cancelled) {
        ret = release_cancelled_eth_start(self, my_start_seq);
        host_local_rf_unlock();
        return ret;
      }
      ret = ethernet_share_start_client();
    }
  }

  if (ret == ESP_OK) {
    portENTER_CRITICAL(&s_lock);
    bool is_cancelled = (s_eth_starting_owner != self || s_eth_start_seq != my_start_seq ||
                         s_eth_start_cancel_req);
    if (!is_cancelled) {
      s_eth_owner = self;
      s_eth_starting_owner = NULL;
      s_eth_start_cancel_req = false;
    }
    portEXIT_CRITICAL(&s_lock);
    if (is_cancelled) {
      ret = release_cancelled_eth_start(self, my_start_seq);
    }
    host_local_rf_unlock();
    return ret;
  }

  if (ret == ESP_ERR_INVALID_STATE && is_prev_owner) {
    memset(&snap, 0, sizeof(snap));
    ethernet_share_get(&snap);
    if (snap.mode == ETHERNET_SHARE_MODE_CLIENT && snap.state != ETHERNET_SHARE_STOPPING &&
        snap.state != ETHERNET_SHARE_ERROR) {
      portENTER_CRITICAL(&s_lock);
      bool is_cancelled = (s_eth_starting_owner != self || s_eth_start_seq != my_start_seq ||
                           s_eth_start_cancel_req || s_eth_owner != self);
      if (!is_cancelled) {
        s_eth_owner = self;
        s_eth_starting_owner = NULL;
        s_eth_start_cancel_req = false;
      }
      portEXIT_CRITICAL(&s_lock);
      if (is_cancelled) {
        ret = release_cancelled_eth_start(self, my_start_seq);
        host_local_rf_unlock();
        return ret;
      }
      host_local_rf_unlock();
      return ESP_OK;
    }
  }

  clear_eth_start_slot(self, my_start_seq, true);
  host_local_rf_unlock();
  ESP_LOGW(TAG, "ethernet_share_start_client failed: %s", esp_err_to_name(ret));
  return ret;
}

static esp_err_t nd_eth_client_stop(void) {
  if (tos_app_ctx_current() == NULL || !tos_app_cap_check(TOS_CAP_NET_DIAG)) {
    return ESP_ERR_NOT_SUPPORTED;
  }
  esp_err_t ret = acquire_rf_gate();
  if (ret != ESP_OK) {
    return ret;
  }

  void *self = xTaskGetCurrentTaskHandle();
  portENTER_CRITICAL(&s_lock);
  bool can_stop =
      (s_eth_owner == self && s_eth_stopping_count == 0 && s_eth_starting_owner == NULL);
  if (can_stop) {
    s_eth_stopping_count++;
  }
  portEXIT_CRITICAL(&s_lock);
  if (!can_stop) {
    host_local_rf_unlock();
    return ESP_ERR_INVALID_STATE;
  }

  ethernet_share_snapshot_t snap = {0};
  ethernet_share_get(&snap);
  if (snap.mode == ETHERNET_SHARE_MODE_CLIENT) {
    ethernet_share_stop();
    ret = ESP_OK;
  } else {
    ret = ESP_ERR_INVALID_STATE;
  }

  portENTER_CRITICAL(&s_lock);
  if (s_eth_owner == self) {
    s_eth_owner = NULL;
  }
  if (s_eth_stopping_count > 0) {
    s_eth_stopping_count--;
  }
  portEXIT_CRITICAL(&s_lock);
  host_local_rf_unlock();
  return ret;
}

static esp_err_t nd_get_if_info(tos_netdiag_if_t iface, tos_netdiag_if_info_t *out_info) {
  esp_err_t ret = check_access();
  if (ret != ESP_OK) {
    return ret;
  }
  if ((uint32_t)iface >= (uint32_t)TOS_NETDIAG_IF_COUNT || out_info == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  memset(out_info, 0, sizeof(*out_info));
  spi_netdiag_if_info_t raw = {0};
  ret = spi_netdiag_get_if_info((uint8_t)iface, &raw);
  if (ret != ESP_OK) {
    return ret;
  }

  out_info->if_id = raw.if_id;
  out_info->link_up = (raw.link_up != 0);
  out_info->netif_up = (raw.netif_up != 0);
  out_info->dhcp_state = raw.dhcp_state;
  out_info->has_dns = (raw.has_dns != 0);
  memcpy(out_info->mac, raw.mac, sizeof(out_info->mac));
  out_info->ip = raw.ip;
  out_info->netmask = raw.netmask;
  out_info->gw = raw.gw;
  out_info->dns1 = raw.dns1;
  out_info->dns2 = raw.dns2;
  out_info->mtu = raw.mtu;

  if (iface == TOS_NETDIAG_IF_USB_ETH) {
    ethernet_share_snapshot_t snap = {0};
    ethernet_share_get(&snap);
    out_info->eth_state = (uint8_t)snap.state;
    out_info->eth_error = (int32_t)snap.error;
  }
  return ESP_OK;
}

static esp_err_t nd_ping(const tos_netdiag_ping_cfg_t *cfg, tos_netdiag_ping_res_t *out_res) {
  esp_err_t ret = check_access();
  if (ret != ESP_OK) {
    return ret;
  }
  if (out_res != NULL) {
    memset(out_res, 0, sizeof(*out_res));
  }
  if (cfg == NULL || out_res == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  if (cfg->iface >= TOS_NETDIAG_IF_COUNT || cfg->count == 0 || cfg->target_ip == 0 ||
      cfg->size > NETDIAG_PING_MAX_SIZE || cfg->timeout_ms == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_ping_req_t req = {
      .if_id = cfg->iface,
      .count = cfg->count,
      .ttl = cfg->ttl,
      .reserved = 0,
      .target_ip = cfg->target_ip,
      .size = cfg->size,
      .timeout_ms = cfg->timeout_ms,
  };
  netdiag_job_desc_t desc = {
      .cmd = SPI_ID_NETDIAG_PING,
      .req = &req,
      .req_len = (uint8_t)sizeof(req),
      .max_wait_ms = (uint32_t)cfg->count * (uint32_t)cfg->timeout_ms + SPI_TIMEOUT_NETDIAG_MS,
  };
  spi_netdiag_status_t status = {0};
  ret = run_app_job(&desc, &status);
  if (ret != ESP_OK) {
    return ret;
  }

  out_res->status = status.result.ping.status;
  out_res->sent = status.result.ping.sent;
  out_res->received = status.result.ping.received;
  out_res->rtt_min_us = status.result.ping.rtt_min_us;
  out_res->rtt_avg_us = status.result.ping.rtt_avg_us;
  out_res->rtt_max_us = status.result.ping.rtt_max_us;
  out_res->last_responder_ip = status.result.ping.last_responder_ip;
  out_res->icmp_type = status.result.ping.icmp_type;
  out_res->icmp_code = status.result.ping.icmp_code;
  return ESP_OK;
}

static esp_err_t nd_discover_hops(const tos_netdiag_trace_cfg_t *cfg,
                                  tos_netdiag_trace_res_t *out_res) {
  esp_err_t ret = check_access();
  if (ret != ESP_OK) {
    return ret;
  }
  if (out_res != NULL) {
    memset(out_res, 0, sizeof(*out_res));
  }
  if (cfg == NULL || out_res == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  if (cfg->iface >= TOS_NETDIAG_IF_COUNT || cfg->max_hops == 0 ||
      cfg->max_hops > TOS_NETDIAG_MAX_HOPS || cfg->target_ip == 0 || cfg->timeout_ms == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_trace_req_t req = {
      .if_id = cfg->iface,
      .max_hops = cfg->max_hops,
      .timeout_ms = cfg->timeout_ms,
      .target_ip = cfg->target_ip,
  };
  netdiag_job_desc_t desc = {
      .cmd = SPI_ID_NETDIAG_TRACE_HOPS,
      .req = &req,
      .req_len = (uint8_t)sizeof(req),
      .max_wait_ms = (uint32_t)cfg->max_hops * (uint32_t)cfg->timeout_ms + SPI_TIMEOUT_NETDIAG_MS,
  };
  spi_netdiag_status_t status = {0};
  ret = run_app_job(&desc, &status);
  if (ret != ESP_OK) {
    return ret;
  }

  if (status.result.trace.hop_count > TOS_NETDIAG_MAX_HOPS) {
    return ESP_ERR_INVALID_RESPONSE;
  }

  out_res->status = status.result.trace.status;
  out_res->hop_count = status.result.trace.hop_count;
  out_res->target_reached = (status.result.trace.target_reached != 0);
  for (uint8_t i = 0; i < out_res->hop_count; i++) {
    out_res->hops[i].hop_ttl = status.result.trace.hops[i].hop_ttl;
    out_res->hops[i].reached = (status.result.trace.hops[i].reached != 0);
    out_res->hops[i].is_private = (status.result.trace.hops[i].is_private != 0);
    out_res->hops[i].icmp_type = status.result.trace.hops[i].icmp_type;
    out_res->hops[i].responder_ip = status.result.trace.hops[i].responder_ip;
    out_res->hops[i].rtt_us = status.result.trace.hops[i].rtt_us;
  }
  return ESP_OK;
}

static esp_err_t nd_dns_lookup(const tos_netdiag_dns_cfg_t *cfg, tos_netdiag_dns_res_t *out_res) {
  esp_err_t ret = check_access();
  if (ret != ESP_OK) {
    return ret;
  }
  if (out_res != NULL) {
    memset(out_res, 0, sizeof(*out_res));
  }
  if (cfg == NULL || out_res == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  if (cfg->iface >= TOS_NETDIAG_IF_COUNT || cfg->dns_server_ip == 0 || cfg->timeout_ms == 0 ||
      cfg->domain[0] == '\0' || memchr(cfg->domain, '\0', sizeof(cfg->domain)) == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_dns_req_t req = {
      .if_id = cfg->iface,
      .reserved = 0,
      .timeout_ms = cfg->timeout_ms,
      .dns_server_ip = cfg->dns_server_ip,
  };
  memcpy(req.domain, cfg->domain, sizeof(req.domain));

  netdiag_job_desc_t desc = {
      .cmd = SPI_ID_NETDIAG_DNS_QUERY,
      .req = &req,
      .req_len = (uint8_t)sizeof(req),
      .max_wait_ms = (uint32_t)cfg->timeout_ms + SPI_TIMEOUT_NETDIAG_MS,
  };
  spi_netdiag_status_t status = {0};
  ret = run_app_job(&desc, &status);
  if (ret != ESP_OK) {
    return ret;
  }

  if (status.result.dns.addr_count > TOS_NETDIAG_DNS_ADDRS_MAX) {
    return ESP_ERR_INVALID_RESPONSE;
  }

  out_res->status = status.result.dns.status;
  out_res->rcode = status.result.dns.rcode;
  out_res->addr_count = status.result.dns.addr_count;
  out_res->rtt_us = status.result.dns.rtt_us;
  for (uint8_t i = 0; i < out_res->addr_count; i++) {
    out_res->addrs[i] = status.result.dns.addrs[i];
  }
  return ESP_OK;
}

static esp_err_t nd_probe_pmtu(const tos_netdiag_pmtu_cfg_t *cfg, tos_netdiag_pmtu_res_t *out_res) {
  esp_err_t ret = check_access();
  if (ret != ESP_OK) {
    return ret;
  }
  if (out_res != NULL) {
    memset(out_res, 0, sizeof(*out_res));
  }
  if (cfg == NULL || out_res == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  if (cfg->iface >= TOS_NETDIAG_IF_COUNT || cfg->target_ip == 0 || cfg->timeout_ms == 0 ||
      cfg->min_mtu == 0 || cfg->max_mtu < cfg->min_mtu) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_pmtu_req_t req = {
      .if_id = cfg->iface,
      .reserved = 0,
      .min_mtu = cfg->min_mtu,
      .max_mtu = cfg->max_mtu,
      .timeout_ms = cfg->timeout_ms,
      .target_ip = cfg->target_ip,
  };
  netdiag_job_desc_t desc = {
      .cmd = SPI_ID_NETDIAG_PMTU_PROBE,
      .req = &req,
      .req_len = (uint8_t)sizeof(req),
      .max_wait_ms =
          NETDIAG_PMTU_MAX_STEPS * (uint32_t)cfg->timeout_ms + SPI_TIMEOUT_NETDIAG_MS,
  };
  spi_netdiag_status_t status = {0};
  ret = run_app_job(&desc, &status);
  if (ret != ESP_OK) {
    return ret;
  }

  out_res->status = status.result.pmtu.status;
  out_res->pmtu = status.result.pmtu.pmtu;
  out_res->if_mtu = status.result.pmtu.if_mtu;
  out_res->frag_needed_mtu = status.result.pmtu.frag_needed_mtu;
  out_res->probes_sent = status.result.pmtu.probes_sent;
  return ESP_OK;
}

static esp_err_t run_app_job(const netdiag_job_desc_t *desc, spi_netdiag_status_t *out_status) {
  esp_err_t ret = acquire_rf_gate();
  if (ret != ESP_OK) {
    return ret;
  }

  void *self = xTaskGetCurrentTaskHandle();
  uint32_t job_id = 0;
  bool has_active_job = false;
  bool is_completed = false;
  bool is_job_published = false;
  bool has_rf_lock = true;

  portENTER_CRITICAL(&s_lock);
  if (s_job_owner != NULL) {
    portEXIT_CRITICAL(&s_lock);
    host_local_rf_unlock();
    return ESP_ERR_INVALID_STATE;
  }
  s_job_owner = self;
  s_active_job_id = 0;
  s_job_cancel_req = false;
  portEXIT_CRITICAL(&s_lock);

  ret = spi_netdiag_start_job(desc->cmd, desc->req, desc->req_len, &job_id);
  if (ret != ESP_OK) {
    ESP_LOGW(TAG, "Failed to start netdiag job 0x%04x: %s", desc->cmd, esp_err_to_name(ret));
    goto cleanup;
  }
  has_active_job = true;

  portENTER_CRITICAL(&s_lock);
  if (s_job_cancel_req || s_job_owner != self) {
    portEXIT_CRITICAL(&s_lock);
    ret = ESP_ERR_INVALID_STATE;
    goto cleanup;
  }
  s_active_job_id = job_id;
  is_job_published = true;
  portEXIT_CRITICAL(&s_lock);

  host_local_rf_unlock();
  has_rf_lock = false;

  int64_t deadline_us = esp_timer_get_time() + (int64_t)desc->max_wait_ms * NETDIAG_US_PER_MS;
  for (;;) {
    bool is_cancelled = (tos_api_get()->should_stop() != 0);
    if (!is_cancelled) {
      portENTER_CRITICAL(&s_lock);
      is_cancelled = s_job_cancel_req || (s_job_owner != self);
      portEXIT_CRITICAL(&s_lock);
    }
    if (is_cancelled) {
      ret = ESP_ERR_INVALID_STATE;
      goto cleanup;
    }

    ret = spi_netdiag_poll_job(job_id, out_status);
    if (ret != ESP_OK) {
      goto cleanup;
    }
    if (out_status->cmd != (uint16_t)desc->cmd) {
      ret = ESP_ERR_INVALID_RESPONSE;
      goto cleanup;
    }

    switch (out_status->state) {
      case SPI_NETDIAG_JOB_DONE:
        is_completed = true;
        ret = ESP_OK;
        goto cleanup;
      case SPI_NETDIAG_JOB_CANCELLED:
        is_completed = true;
        ret = ESP_ERR_INVALID_STATE;
        goto cleanup;
      case SPI_NETDIAG_JOB_ERROR:
        is_completed = true;
        ret = (out_status->error != ESP_OK) ? out_status->error : ESP_FAIL;
        goto cleanup;
      case SPI_NETDIAG_JOB_IDLE:
      case SPI_NETDIAG_JOB_RUNNING:
        break;
      default:
        is_completed = true;
        ret = ESP_ERR_INVALID_RESPONSE;
        goto cleanup;
    }

    if (esp_timer_get_time() >= deadline_us) {
      ret = ESP_ERR_TIMEOUT;
      goto cleanup;
    }
    vTaskDelay(pdMS_TO_TICKS(NETDIAG_POLL_MS));
  }

cleanup:
  if (!has_rf_lock) {
    has_rf_lock = host_local_rf_lock(NETDIAG_GATE_MS);
  }
  bool is_slot_owner = false;
  bool should_cancel = false;
  portENTER_CRITICAL(&s_lock);
  is_slot_owner = (s_job_owner == self);
  should_cancel =
      has_active_job && (job_id != 0) && (!is_completed) && (is_slot_owner || !is_job_published);
  if (is_slot_owner && (has_rf_lock || !should_cancel)) {
    s_active_job_id = 0;
    s_job_owner = NULL;
    s_job_cancel_req = false;
  }
  portEXIT_CRITICAL(&s_lock);

  if (should_cancel) {
    (void)spi_netdiag_cancel(job_id);
    if (!has_rf_lock && is_slot_owner) {
      portENTER_CRITICAL(&s_lock);
      if (s_job_owner == self) {
        s_active_job_id = 0;
        s_job_owner = NULL;
        s_job_cancel_req = false;
      }
      portEXIT_CRITICAL(&s_lock);
    }
  }
  if (has_rf_lock) {
    host_local_rf_unlock();
  }
  return ret;
}

const tos_netdiag_api_t tos_netdiag_api_impl = {
    .eth_client_start = nd_eth_client_start,
    .eth_client_stop = nd_eth_client_stop,
    .get_if_info = nd_get_if_info,
    .ping = nd_ping,
    .discover_hops = nd_discover_hops,
    .dns_lookup = nd_dns_lookup,
    .probe_pmtu = nd_probe_pmtu,
};
