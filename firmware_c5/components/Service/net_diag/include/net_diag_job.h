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

#ifndef NET_DIAG_JOB_H
#define NET_DIAG_JOB_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "spi_protocol.h"

#define NET_DIAG_JOB_PING_MAX_SIZE 1472u

/**
 * @brief Validated and aligned SPI netdiag request union.
 */
typedef struct {
  spi_id_t cmd;
  union {
    spi_netdiag_if_req_t if_req;
    spi_netdiag_ping_req_t ping;
    spi_netdiag_trace_req_t trace;
    spi_netdiag_dns_req_t dns;
    spi_netdiag_pmtu_req_t pmtu;
    spi_netdiag_job_req_t job;
  } u;
} net_diag_job_req_t;

/**
 * @brief Lock callback signature for thread-safe job state access.
 *
 * @param ctx  Caller-supplied mutex/lock context.
 */
typedef void (*net_diag_job_lock_fn_t)(void *ctx);

/**
 * @brief Injected lock/unlock primitives for host and FreeRTOS targets.
 */
typedef struct {
  net_diag_job_lock_fn_t lock;
  net_diag_job_lock_fn_t unlock;
  void *lock_ctx;
} net_diag_job_locks_t;

/**
 * @brief Single-slot async job manager state.
 */
typedef struct {
  net_diag_job_locks_t locks;
  uint32_t next_job_id;
  spi_netdiag_status_t current;
  net_diag_job_req_t active_req;
  bool is_cancel_requested;
  bool has_job;
} net_diag_job_mgr_t;

/**
 * @brief Validate a raw SPI_CAT_NETDIAG request payload and decode into aligned struct.
 *
 * @param cmd      SPI command identifier.
 * @param payload  Raw request bytes (may be NULL only when len == 0).
 * @param len      Request payload byte length.
 * @param out_req  Decoded aligned request output.
 * @return SPI_STATUS_OK, SPI_STATUS_INVALID_ARG, or SPI_STATUS_UNSUPPORTED.
 */
spi_status_t net_diag_job_validate_req(spi_id_t cmd,
                                       const uint8_t *payload,
                                       uint8_t len,
                                       net_diag_job_req_t *out_req);

/**
 * @brief Initialize a job manager instance with optional lock callbacks.
 *
 * @param mgr    Job manager to initialize.
 * @param locks  Lock callbacks (may be NULL for single-threaded use).
 */
void net_diag_job_mgr_init(net_diag_job_mgr_t *mgr, const net_diag_job_locks_t *locks);

/**
 * @brief Admit a new async diagnostic job if none is currently running.
 *
 * @param mgr         Job manager.
 * @param req         Validated async job request (PING/TRACE_HOPS/DNS_QUERY/PMTU_PROBE).
 * @param out_job_id  Assigned non-zero monotonic job ID.
 * @return SPI_STATUS_OK, SPI_STATUS_BUSY, or SPI_STATUS_INVALID_ARG.
 */
spi_status_t net_diag_job_mgr_begin(net_diag_job_mgr_t *mgr,
                                    const net_diag_job_req_t *req,
                                    uint32_t *out_job_id);

/**
 * @brief Transition a newly started job to ERROR if worker dispatch failed.
 *
 * @param mgr     Job manager.
 * @param job_id  Job ID returned by net_diag_job_mgr_begin().
 * @param err     Non-zero error code.
 */
void net_diag_job_mgr_abort_start(net_diag_job_mgr_t *mgr, uint32_t job_id, int32_t err);

/**
 * @brief Snapshot the status of the active or most recently completed job.
 *
 * @param mgr         Job manager.
 * @param job_id      Job ID to query.
 * @param out_status  Status snapshot output.
 * @return SPI_STATUS_OK, SPI_STATUS_INVALID_ARG, or SPI_STATUS_NOT_FOUND.
 */
spi_status_t net_diag_job_mgr_get_status(net_diag_job_mgr_t *mgr,
                                         uint32_t job_id,
                                         spi_netdiag_status_t *out_status);

/**
 * @brief Request cancellation of the active job (idempotent on most recent completed job).
 *
 * @param mgr     Job manager.
 * @param job_id  Job ID to cancel.
 * @return SPI_STATUS_OK, SPI_STATUS_INVALID_ARG, or SPI_STATUS_NOT_FOUND.
 */
spi_status_t net_diag_job_mgr_cancel(net_diag_job_mgr_t *mgr, uint32_t job_id);

/**
 * @brief Check whether cancellation has been requested for the specified job.
 *
 * @param mgr     Job manager.
 * @param job_id  Job ID being executed.
 * @return true if cancel was requested for job_id, false otherwise.
 */
bool net_diag_job_mgr_is_cancelled(net_diag_job_mgr_t *mgr, uint32_t job_id);

/**
 * @brief Check whether a job is currently in SPI_NETDIAG_JOB_RUNNING state.
 *
 * @param mgr  Job manager.
 * @return true if running, false otherwise.
 */
bool net_diag_job_mgr_is_busy(net_diag_job_mgr_t *mgr);

/**
 * @brief Record the final worker outcome for job_id.
 *
 * @param mgr      Job manager.
 * @param job_id   Job ID that finished.
 * @param outcome  Final status/result populated by worker.
 */
void net_diag_job_mgr_finish(net_diag_job_mgr_t *mgr,
                             uint32_t job_id,
                             const spi_netdiag_status_t *outcome);

#ifdef __cplusplus
}
#endif

#endif // NET_DIAG_JOB_H
