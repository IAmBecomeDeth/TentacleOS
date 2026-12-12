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

#ifndef SPI_NETDIAG_H
#define SPI_NETDIAG_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"

#include "spi_protocol.h"

typedef bool (*spi_netdiag_abort_cb_t)(void *ctx);

esp_err_t spi_netdiag_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info);

esp_err_t spi_netdiag_udp_send(uint8_t if_id,
                               uint32_t dst_ip_be,
                               uint16_t dst_port,
                               const void *data,
                               size_t len,
                               uint32_t flags,
                               spi_netdiag_udp_send_res_t *out_res);

esp_err_t
spi_netdiag_start_job(spi_id_t cmd, const void *req, uint8_t req_len, uint32_t *out_job_id);

esp_err_t spi_netdiag_poll_job(uint32_t job_id, spi_netdiag_status_t *out_status);

esp_err_t spi_netdiag_cancel(uint32_t job_id);

esp_err_t spi_netdiag_ping(const spi_netdiag_ping_req_t *req,
                           spi_netdiag_abort_cb_t should_abort,
                           void *abort_ctx,
                           spi_netdiag_ping_res_t *out_res);

esp_err_t spi_netdiag_trace_hops(const spi_netdiag_trace_req_t *req,
                                 spi_netdiag_abort_cb_t should_abort,
                                 void *abort_ctx,
                                 spi_netdiag_trace_res_t *out_res);

esp_err_t spi_netdiag_dns_query(const spi_netdiag_dns_req_t *req,
                                spi_netdiag_abort_cb_t should_abort,
                                void *abort_ctx,
                                spi_netdiag_dns_res_t *out_res);

esp_err_t spi_netdiag_pmtu_probe(const spi_netdiag_pmtu_req_t *req,
                                 spi_netdiag_abort_cb_t should_abort,
                                 void *abort_ctx,
                                 spi_netdiag_pmtu_res_t *out_res);

#ifdef __cplusplus
}
#endif

#endif // SPI_NETDIAG_H
