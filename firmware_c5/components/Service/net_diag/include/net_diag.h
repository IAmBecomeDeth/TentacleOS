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

#ifndef NET_DIAG_H
#define NET_DIAG_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#include "net_diag_job.h"
#include "spi_protocol.h"

/**
 * @brief Initialize the C5 network diagnostics service and worker task.
 *
 * Idempotent and safe to call before wifi_service_init() or USB_ETHERNET start.
 *
 * @return
 *   - ESP_OK on success
 *   - ESP_ERR_NO_MEM if PSRAM stack or internal TCB allocation fails
 */
esp_err_t net_diag_init(void);

/**
 * @brief Inspect live link, IPv4, DHCP, DNS, and MTU state for an interface.
 *
 * Resolves WIFI_STA_DEF (0) or USB_ETHERNET (1) dynamically without caching.
 * When the interface is absent or unconfigured, returns ESP_OK with zeroed
 * fields and SPI_NETDIAG_DHCP_STOPPED.
 *
 * @param if_id     Interface ID (SPI_NETDIAG_IF_WIFI_STA or SPI_NETDIAG_IF_USB_ETH).
 * @param out_info  Output interface snapshot.
 * @return
 *   - ESP_OK on success
 *   - ESP_ERR_INVALID_ARG if if_id is invalid or out_info is NULL
 */
esp_err_t net_diag_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info);

/**
 * @brief Admit and schedule an async diagnostic job on the worker task.
 *
 * @param req         Validated job request.
 * @param out_job_id  Assigned non-zero job identifier.
 * @return
 *   - ESP_OK on admission
 *   - ESP_ERR_INVALID_ARG if req/out_job_id is invalid
 *   - ESP_ERR_INVALID_STATE if a job is already running (busy)
 *   - ESP_ERR_NO_MEM if service initialization failed
 */
esp_err_t net_diag_start_job(const net_diag_job_req_t *req, uint32_t *out_job_id);

/**
 * @brief Snapshot current or most recently completed diagnostic job status.
 *
 * @param job_id      Job identifier.
 * @param out_status  Status output struct.
 * @return
 *   - ESP_OK on match
 *   - ESP_ERR_INVALID_ARG if job_id == 0 or out_status is NULL
 *   - ESP_ERR_NOT_FOUND if job_id is unknown
 */
esp_err_t net_diag_get_status(uint32_t job_id, spi_netdiag_status_t *out_status);

/**
 * @brief Request cancellation of an active diagnostic job (idempotent on last job).
 *
 * @param job_id  Job identifier.
 * @return
 *   - ESP_OK if active or most recent job matched
 *   - ESP_ERR_INVALID_ARG if job_id == 0
 *   - ESP_ERR_NOT_FOUND if job_id is unknown
 */
esp_err_t net_diag_cancel(uint32_t job_id);

/**
 * @brief Check whether a diagnostic job is currently executing.
 *
 * @return true if a job is running, false otherwise.
 */
bool net_diag_is_busy(void);

/**
 * @brief Send one bounded IPv4 UDP datagram bound to the selected interface.
 *
 * Synchronous; validates request framing, enforces explicit broadcast flag for
 * 255.255.255.255, and binds egress to the selected netif + local IP.
 *
 * @param payload           SPI_ID_NETDIAG_UDP_SEND request header + datagram payload.
 * @param len               Total request length in bytes.
 * @param out_resp_payload  Output buffer for spi_netdiag_udp_send_res_t.
 * @param out_resp_len      Output response byte count.
 * @return SPI status code indicating dispatch outcome.
 */
spi_status_t net_diag_udp_send(const uint8_t *payload,
                               uint8_t len,
                               uint8_t *out_resp_payload,
                               uint8_t *out_resp_len);

#ifdef __cplusplus
}
#endif

#endif // NET_DIAG_H
