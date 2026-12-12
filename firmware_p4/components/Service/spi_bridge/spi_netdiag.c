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

#include "spi_netdiag.h"

#include <stddef.h>
#include <string.h>

#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "spi_bridge.h"
#include "spi_timeouts.h"

#define SPI_NETDIAG_POLL_MS        50u
#define SPI_NETDIAG_PMTU_MAX_STEPS 16u
#define SPI_NETDIAG_PING_MAX_SIZE  1472u
#define SPI_NETDIAG_US_PER_MS      INT64_C(1000)
#define SPI_NETDIAG_BCAST_IP_BE    UINT32_C(0xFFFFFFFF)

static const char *TAG = "SPI_NETDIAG";

typedef struct {
  spi_id_t cmd;
  const void *req;
  uint8_t req_len;
  uint32_t max_wait_ms;
  spi_netdiag_abort_cb_t should_abort;
  void *abort_ctx;
} spi_netdiag_job_desc_t;

static bool is_valid_job_cmd(spi_id_t cmd);
static esp_err_t run_netdiag_job(const spi_netdiag_job_desc_t *desc,
                                 spi_netdiag_status_t *out_status);

esp_err_t spi_netdiag_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info) {
  if (if_id >= SPI_NETDIAG_IF_COUNT || out_info == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_if_req_t req = {.if_id = if_id};
  spi_header_t hdr = {0};
  memset(out_info, 0, sizeof(*out_info));

  esp_err_t ret = spi_bridge_send_command(SPI_ID_NETDIAG_GET_IF_INFO,
                                          (const uint8_t *)&req,
                                          sizeof(req),
                                          &hdr,
                                          (uint8_t *)out_info,
                                          sizeof(*out_info),
                                          spi_bridge_get_timeout(SPI_ID_NETDIAG_GET_IF_INFO));
  if (ret != ESP_OK) {
    return ret;
  }
  if (hdr.length != sizeof(*out_info)) {
    memset(out_info, 0, sizeof(*out_info));
    return ESP_ERR_INVALID_RESPONSE;
  }
  return ESP_OK;
}

esp_err_t spi_netdiag_udp_send(uint8_t if_id,
                               uint32_t dst_ip_be,
                               uint16_t dst_port,
                               const void *data,
                               size_t len,
                               uint32_t flags,
                               spi_netdiag_udp_send_res_t *out_res) {
  if (out_res != NULL) {
    memset(out_res, 0, sizeof(*out_res));
  }
  if (if_id >= SPI_NETDIAG_IF_COUNT || (flags & ~SPI_NETDIAG_UDP_FLAG_BROADCAST) != 0 ||
      dst_port == 0 || dst_ip_be == 0 || data == NULL || len == 0 ||
      len > SPI_NETDIAG_UDP_MAX_PAYLOAD) {
    return ESP_ERR_INVALID_ARG;
  }
  if (dst_ip_be == SPI_NETDIAG_BCAST_IP_BE && (flags & SPI_NETDIAG_UDP_FLAG_BROADCAST) == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_udp_send_req_t req = {
      .if_id = if_id,
      .flags = (uint8_t)flags,
      .dst_port = dst_port,
      .dst_ip = dst_ip_be,
      .payload_len = (uint16_t)len,
  };
  uint8_t frame_buf[sizeof(spi_netdiag_udp_send_req_t) + SPI_NETDIAG_UDP_MAX_PAYLOAD] = {0};
  memcpy(frame_buf, &req, sizeof(req));
  memcpy(frame_buf + sizeof(req), data, len);

  spi_header_t hdr = {0};
  spi_netdiag_udp_send_res_t res = {0};
  esp_err_t ret = spi_bridge_send_command(SPI_ID_NETDIAG_UDP_SEND,
                                          frame_buf,
                                          (uint8_t)(sizeof(req) + len),
                                          &hdr,
                                          (uint8_t *)&res,
                                          sizeof(res),
                                          spi_bridge_get_timeout(SPI_ID_NETDIAG_UDP_SEND));
  if (ret != ESP_OK) {
    if (out_res != NULL && hdr.length == sizeof(res)) {
      *out_res = res;
    }
    return ret;
  }
  if (hdr.length != sizeof(res)) {
    return ESP_ERR_INVALID_RESPONSE;
  }
  if (out_res != NULL) {
    *out_res = res;
  }
  if (res.errno_val != 0 || res.bytes_sent != (uint16_t)len) {
    return ESP_FAIL;
  }
  return ESP_OK;
}

esp_err_t
spi_netdiag_start_job(spi_id_t cmd, const void *req, uint8_t req_len, uint32_t *out_job_id) {
  if (!is_valid_job_cmd(cmd) || req == NULL || req_len == 0 || out_job_id == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  *out_job_id = 0;
  spi_header_t hdr = {0};
  spi_netdiag_job_req_t resp = {0};
  esp_err_t ret = spi_bridge_send_command(cmd,
                                          (const uint8_t *)req,
                                          req_len,
                                          &hdr,
                                          (uint8_t *)&resp,
                                          sizeof(resp),
                                          spi_bridge_get_timeout(cmd));
  if (ret != ESP_OK) {
    return ret;
  }
  if (hdr.length != sizeof(resp) || resp.job_id == 0) {
    return ESP_ERR_INVALID_RESPONSE;
  }
  *out_job_id = resp.job_id;
  return ESP_OK;
}

esp_err_t spi_netdiag_poll_job(uint32_t job_id, spi_netdiag_status_t *out_status) {
  if (job_id == 0 || out_status == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_job_req_t req = {.job_id = job_id};
  spi_header_t hdr = {0};
  memset(out_status, 0, sizeof(*out_status));

  esp_err_t ret = spi_bridge_send_command(SPI_ID_NETDIAG_STATUS,
                                          (const uint8_t *)&req,
                                          sizeof(req),
                                          &hdr,
                                          (uint8_t *)out_status,
                                          sizeof(*out_status),
                                          spi_bridge_get_timeout(SPI_ID_NETDIAG_STATUS));
  if (ret != ESP_OK) {
    return ret;
  }
  if (hdr.length != sizeof(*out_status) || out_status->job_id != job_id) {
    memset(out_status, 0, sizeof(*out_status));
    return ESP_ERR_INVALID_RESPONSE;
  }
  return ESP_OK;
}

esp_err_t spi_netdiag_cancel(uint32_t job_id) {
  if (job_id == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_job_req_t req = {.job_id = job_id};
  return spi_bridge_send_command(SPI_ID_NETDIAG_CANCEL,
                                 (const uint8_t *)&req,
                                 sizeof(req),
                                 NULL,
                                 NULL,
                                 0,
                                 spi_bridge_get_timeout(SPI_ID_NETDIAG_CANCEL));
}

esp_err_t spi_netdiag_ping(const spi_netdiag_ping_req_t *req,
                           spi_netdiag_abort_cb_t should_abort,
                           void *abort_ctx,
                           spi_netdiag_ping_res_t *out_res) {
  if (req == NULL || out_res == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memset(out_res, 0, sizeof(*out_res));
  if (req->if_id >= SPI_NETDIAG_IF_COUNT || req->count == 0 || req->reserved != 0 ||
      req->target_ip == 0 || req->size > SPI_NETDIAG_PING_MAX_SIZE || req->timeout_ms == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_job_desc_t desc = {
      .cmd = SPI_ID_NETDIAG_PING,
      .req = req,
      .req_len = sizeof(*req),
      .max_wait_ms = (uint32_t)req->count * (uint32_t)req->timeout_ms + SPI_TIMEOUT_NETDIAG_MS,
      .should_abort = should_abort,
      .abort_ctx = abort_ctx,
  };
  spi_netdiag_status_t status = {0};
  esp_err_t ret = run_netdiag_job(&desc, &status);
  if (ret == ESP_OK) {
    *out_res = status.result.ping;
  }
  return ret;
}

esp_err_t spi_netdiag_trace_hops(const spi_netdiag_trace_req_t *req,
                                 spi_netdiag_abort_cb_t should_abort,
                                 void *abort_ctx,
                                 spi_netdiag_trace_res_t *out_res) {
  if (req == NULL || out_res == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memset(out_res, 0, sizeof(*out_res));
  if (req->if_id >= SPI_NETDIAG_IF_COUNT || req->max_hops == 0 ||
      req->max_hops > SPI_NETDIAG_MAX_HOPS || req->target_ip == 0 || req->timeout_ms == 0) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_job_desc_t desc = {
      .cmd = SPI_ID_NETDIAG_TRACE_HOPS,
      .req = req,
      .req_len = sizeof(*req),
      .max_wait_ms = (uint32_t)req->max_hops * (uint32_t)req->timeout_ms + SPI_TIMEOUT_NETDIAG_MS,
      .should_abort = should_abort,
      .abort_ctx = abort_ctx,
  };
  spi_netdiag_status_t status = {0};
  esp_err_t ret = run_netdiag_job(&desc, &status);
  if (ret == ESP_OK) {
    *out_res = status.result.trace;
  }
  return ret;
}

esp_err_t spi_netdiag_dns_query(const spi_netdiag_dns_req_t *req,
                                spi_netdiag_abort_cb_t should_abort,
                                void *abort_ctx,
                                spi_netdiag_dns_res_t *out_res) {
  if (req == NULL || out_res == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memset(out_res, 0, sizeof(*out_res));
  if (req->if_id >= SPI_NETDIAG_IF_COUNT || req->reserved != 0 || req->dns_server_ip == 0 ||
      req->timeout_ms == 0 || req->domain[0] == '\0' ||
      memchr(req->domain, '\0', sizeof(req->domain)) == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_job_desc_t desc = {
      .cmd = SPI_ID_NETDIAG_DNS_QUERY,
      .req = req,
      .req_len = sizeof(*req),
      .max_wait_ms = (uint32_t)req->timeout_ms + SPI_TIMEOUT_NETDIAG_MS,
      .should_abort = should_abort,
      .abort_ctx = abort_ctx,
  };
  spi_netdiag_status_t status = {0};
  esp_err_t ret = run_netdiag_job(&desc, &status);
  if (ret == ESP_OK) {
    *out_res = status.result.dns;
  }
  return ret;
}

esp_err_t spi_netdiag_pmtu_probe(const spi_netdiag_pmtu_req_t *req,
                                 spi_netdiag_abort_cb_t should_abort,
                                 void *abort_ctx,
                                 spi_netdiag_pmtu_res_t *out_res) {
  if (req == NULL || out_res == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memset(out_res, 0, sizeof(*out_res));
  if (req->if_id >= SPI_NETDIAG_IF_COUNT || req->reserved != 0 || req->target_ip == 0 ||
      req->timeout_ms == 0 || req->min_mtu == 0 || req->max_mtu < req->min_mtu) {
    return ESP_ERR_INVALID_ARG;
  }

  spi_netdiag_job_desc_t desc = {
      .cmd = SPI_ID_NETDIAG_PMTU_PROBE,
      .req = req,
      .req_len = sizeof(*req),
      .max_wait_ms =
          SPI_NETDIAG_PMTU_MAX_STEPS * (uint32_t)req->timeout_ms + SPI_TIMEOUT_NETDIAG_MS,
      .should_abort = should_abort,
      .abort_ctx = abort_ctx,
  };
  spi_netdiag_status_t status = {0};
  esp_err_t ret = run_netdiag_job(&desc, &status);
  if (ret == ESP_OK) {
    *out_res = status.result.pmtu;
  }
  return ret;
}

static bool is_valid_job_cmd(spi_id_t cmd) {
  switch (cmd) {
    case SPI_ID_NETDIAG_PING:
    case SPI_ID_NETDIAG_TRACE_HOPS:
    case SPI_ID_NETDIAG_DNS_QUERY:
    case SPI_ID_NETDIAG_PMTU_PROBE:
      return true;
    default:
      return false;
  }
}

static esp_err_t run_netdiag_job(const spi_netdiag_job_desc_t *desc,
                                 spi_netdiag_status_t *out_status) {
  uint32_t job_id = 0;
  bool has_active_job = false;
  esp_err_t ret = spi_netdiag_start_job(desc->cmd, desc->req, desc->req_len, &job_id);
  if (ret != ESP_OK) {
    ESP_LOGW(TAG, "Failed to start netdiag job 0x%04x: %s", desc->cmd, esp_err_to_name(ret));
    return ret;
  }
  has_active_job = true;

  int64_t deadline_us = esp_timer_get_time() + (int64_t)desc->max_wait_ms * SPI_NETDIAG_US_PER_MS;
  for (;;) {
    if (desc->should_abort != NULL && desc->should_abort(desc->abort_ctx)) {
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
        has_active_job = false;
        ret = ESP_OK;
        goto cleanup;
      case SPI_NETDIAG_JOB_CANCELLED:
        has_active_job = false;
        ret = ESP_ERR_INVALID_STATE;
        goto cleanup;
      case SPI_NETDIAG_JOB_ERROR:
        has_active_job = false;
        ret = (out_status->error != ESP_OK) ? out_status->error : ESP_FAIL;
        goto cleanup;
      case SPI_NETDIAG_JOB_IDLE:
      case SPI_NETDIAG_JOB_RUNNING:
        break;
      default:
        has_active_job = false;
        ret = ESP_ERR_INVALID_RESPONSE;
        goto cleanup;
    }

    if (esp_timer_get_time() >= deadline_us) {
      ret = ESP_ERR_TIMEOUT;
      goto cleanup;
    }
    vTaskDelay(pdMS_TO_TICKS(SPI_NETDIAG_POLL_MS));
  }

cleanup:
  if (has_active_job && job_id != 0) {
    (void)spi_netdiag_cancel(job_id);
  }
  return ret;
}
