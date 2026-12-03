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

#ifndef NET_DIAG_LWIP_H
#define NET_DIAG_LWIP_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"

#include "net_diag_job.h"
#include "spi_protocol.h"

/**
 * @brief Cancellation polling callback invoked by transport loops.
 *
 * @param ctx  Caller-supplied context.
 * @return true if cancellation was requested, false otherwise.
 */
typedef bool (*net_diag_cancel_cb_t)(void *ctx);

/**
 * @brief Execution context passed into transport diagnostic jobs.
 */
typedef struct {
  uint32_t job_id;
  net_diag_cancel_cb_t is_cancelled;
  void *cancel_ctx;
} net_diag_exec_ctx_t;

/**
 * @brief Read interface status from esp_netif without caching handles.
 *
 * @param if_id     Interface ID.
 * @param out_info  Output interface info.
 * @return ESP_OK or ESP_ERR_INVALID_ARG.
 */
esp_err_t net_diag_lwip_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info);

/**
 * @brief Execute a diagnostic job synchronously on the worker task using lwIP/BSD sockets.
 *
 * @param req         Validated job request.
 * @param ctx         Cancellation context.
 * @param out_status  Populated final status (DONE, CANCELLED, or ERROR).
 * @return ESP_OK on completion/handled outcome, or error code.
 */
esp_err_t net_diag_lwip_exec_job(const net_diag_job_req_t *req,
                                 const net_diag_exec_ctx_t *ctx,
                                 spi_netdiag_status_t *out_status);

#ifdef __cplusplus
}
#endif

#endif // NET_DIAG_LWIP_H
