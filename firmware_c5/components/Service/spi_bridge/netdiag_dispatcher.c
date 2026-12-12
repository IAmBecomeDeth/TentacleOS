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

#include "netdiag_dispatcher.h"

#include <stddef.h>
#include <string.h>

#include "esp_err.h"

#include "net_diag.h"
#include "net_diag_job.h"

static spi_status_t map_err_to_spi_status(esp_err_t err);
static spi_status_t handle_get_if_info(uint8_t if_id, uint8_t *out_payload, uint8_t *out_len);
static spi_status_t
handle_start_job(const net_diag_job_req_t *parsed, uint8_t *out_payload, uint8_t *out_len);
static spi_status_t handle_status(uint32_t job_id, uint8_t *out_payload, uint8_t *out_len);

spi_status_t netdiag_dispatcher_execute(const netdiag_dispatcher_req_t *req) {
  if (req == NULL || req->out_len == NULL) {
    return SPI_STATUS_INVALID_ARG;
  }

  *req->out_len = 0u;
  if (req->out_payload == NULL || (req->len > 0u && req->payload == NULL)) {
    return SPI_STATUS_INVALID_ARG;
  }

  if (req->id == SPI_ID_NETDIAG_UDP_SEND) {
    return net_diag_udp_send(req->payload, req->len, req->out_payload, req->out_len);
  }

  net_diag_job_req_t parsed = {0};
  spi_status_t vstatus = net_diag_job_validate_req(req->id, req->payload, req->len, &parsed);
  if (vstatus != SPI_STATUS_OK) {
    return vstatus;
  }

  switch (req->id) {
    case SPI_ID_NETDIAG_GET_IF_INFO:
      return handle_get_if_info(parsed.u.if_req.if_id, req->out_payload, req->out_len);

    case SPI_ID_NETDIAG_PING:
    case SPI_ID_NETDIAG_TRACE_HOPS:
    case SPI_ID_NETDIAG_DNS_QUERY:
    case SPI_ID_NETDIAG_PMTU_PROBE:
      return handle_start_job(&parsed, req->out_payload, req->out_len);

    case SPI_ID_NETDIAG_STATUS:
      return handle_status(parsed.u.job.job_id, req->out_payload, req->out_len);

    case SPI_ID_NETDIAG_CANCEL:
      return map_err_to_spi_status(net_diag_cancel(parsed.u.job.job_id));

    default:
      return SPI_STATUS_UNSUPPORTED;
  }
}

static spi_status_t map_err_to_spi_status(esp_err_t err) {
  switch (err) {
    case ESP_OK:
      return SPI_STATUS_OK;
    case ESP_ERR_INVALID_ARG:
      return SPI_STATUS_INVALID_ARG;
    case ESP_ERR_INVALID_STATE:
      return SPI_STATUS_BUSY;
    case ESP_ERR_NOT_FOUND:
      return SPI_STATUS_NOT_FOUND;
    case ESP_ERR_NOT_SUPPORTED:
      return SPI_STATUS_UNSUPPORTED;
    default:
      return SPI_STATUS_ERROR;
  }
}

static spi_status_t handle_get_if_info(uint8_t if_id, uint8_t *out_payload, uint8_t *out_len) {
  spi_netdiag_if_info_t info = {0};
  esp_err_t err = net_diag_get_if_info(if_id, &info);
  if (err != ESP_OK) {
    return map_err_to_spi_status(err);
  }
  memcpy(out_payload, &info, sizeof(info));
  *out_len = (uint8_t)sizeof(info);
  return SPI_STATUS_OK;
}

static spi_status_t
handle_start_job(const net_diag_job_req_t *parsed, uint8_t *out_payload, uint8_t *out_len) {
  uint32_t job_id = 0u;
  esp_err_t err = net_diag_start_job(parsed, &job_id);
  if (err != ESP_OK) {
    return map_err_to_spi_status(err);
  }
  if (job_id == 0u) {
    return SPI_STATUS_ERROR;
  }

  spi_netdiag_job_req_t resp = {.job_id = job_id};
  memcpy(out_payload, &resp, sizeof(resp));
  *out_len = (uint8_t)sizeof(resp);
  return SPI_STATUS_OK;
}

static spi_status_t handle_status(uint32_t job_id, uint8_t *out_payload, uint8_t *out_len) {
  spi_netdiag_status_t st = {0};
  esp_err_t err = net_diag_get_status(job_id, &st);
  if (err != ESP_OK) {
    return map_err_to_spi_status(err);
  }
  memcpy(out_payload, &st, sizeof(st));
  *out_len = (uint8_t)sizeof(st);
  return SPI_STATUS_OK;
}
