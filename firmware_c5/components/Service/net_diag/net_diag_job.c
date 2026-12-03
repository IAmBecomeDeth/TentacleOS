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

#include "net_diag_job.h"

#include <string.h>

#include "net_diag_pmtu.h"

static void lock_mgr(net_diag_job_mgr_t *mgr);
static void unlock_mgr(net_diag_job_mgr_t *mgr);
static bool is_async_job_cmd(spi_id_t cmd);

spi_status_t net_diag_job_validate_req(spi_id_t cmd,
                                       const uint8_t *payload,
                                       uint8_t len,
                                       net_diag_job_req_t *out_req) {
  if (out_req == NULL || (len > 0u && payload == NULL)) {
    return SPI_STATUS_INVALID_ARG;
  }

  memset(out_req, 0, sizeof(*out_req));
  out_req->cmd = cmd;

  switch (cmd) {
    case SPI_ID_NETDIAG_GET_IF_INFO:
      if (len != sizeof(spi_netdiag_if_req_t)) {
        return SPI_STATUS_INVALID_ARG;
      }
      memcpy(&out_req->u.if_req, payload, sizeof(out_req->u.if_req));
      if (out_req->u.if_req.if_id >= SPI_NETDIAG_IF_COUNT) {
        return SPI_STATUS_INVALID_ARG;
      }
      return SPI_STATUS_OK;

    case SPI_ID_NETDIAG_PING:
      if (len != sizeof(spi_netdiag_ping_req_t)) {
        return SPI_STATUS_INVALID_ARG;
      }
      memcpy(&out_req->u.ping, payload, sizeof(out_req->u.ping));
      if (out_req->u.ping.if_id >= SPI_NETDIAG_IF_COUNT ||
          out_req->u.ping.count == 0u ||
          out_req->u.ping.reserved != 0u ||
          out_req->u.ping.target_ip == 0u ||
          out_req->u.ping.size > NET_DIAG_JOB_PING_MAX_SIZE ||
          out_req->u.ping.timeout_ms == 0u) {
        return SPI_STATUS_INVALID_ARG;
      }
      return SPI_STATUS_OK;

    case SPI_ID_NETDIAG_TRACE_HOPS:
      if (len != sizeof(spi_netdiag_trace_req_t)) {
        return SPI_STATUS_INVALID_ARG;
      }
      memcpy(&out_req->u.trace, payload, sizeof(out_req->u.trace));
      if (out_req->u.trace.if_id >= SPI_NETDIAG_IF_COUNT ||
          out_req->u.trace.max_hops == 0u ||
          out_req->u.trace.max_hops > SPI_NETDIAG_MAX_HOPS ||
          out_req->u.trace.target_ip == 0u ||
          out_req->u.trace.timeout_ms == 0u) {
        return SPI_STATUS_INVALID_ARG;
      }
      return SPI_STATUS_OK;

    case SPI_ID_NETDIAG_DNS_QUERY:
      if (len != sizeof(spi_netdiag_dns_req_t)) {
        return SPI_STATUS_INVALID_ARG;
      }
      memcpy(&out_req->u.dns, payload, sizeof(out_req->u.dns));
      if (out_req->u.dns.if_id >= SPI_NETDIAG_IF_COUNT ||
          out_req->u.dns.reserved != 0u ||
          out_req->u.dns.dns_server_ip == 0u ||
          out_req->u.dns.timeout_ms == 0u ||
          out_req->u.dns.domain[0] == '\0' ||
          memchr(out_req->u.dns.domain, '\0', sizeof(out_req->u.dns.domain)) == NULL) {
        return SPI_STATUS_INVALID_ARG;
      }
      return SPI_STATUS_OK;

    case SPI_ID_NETDIAG_PMTU_PROBE:
      if (len != sizeof(spi_netdiag_pmtu_req_t)) {
        return SPI_STATUS_INVALID_ARG;
      }
      memcpy(&out_req->u.pmtu, payload, sizeof(out_req->u.pmtu));
      if (out_req->u.pmtu.if_id >= SPI_NETDIAG_IF_COUNT ||
          out_req->u.pmtu.reserved != 0u ||
          out_req->u.pmtu.target_ip == 0u ||
          out_req->u.pmtu.timeout_ms == 0u ||
          out_req->u.pmtu.min_mtu == 0u ||
          out_req->u.pmtu.max_mtu < NET_DIAG_PMTU_HEADER_FLOOR ||
          out_req->u.pmtu.max_mtu < out_req->u.pmtu.min_mtu) {
        return SPI_STATUS_INVALID_ARG;
      }
      return SPI_STATUS_OK;

    case SPI_ID_NETDIAG_STATUS:
    case SPI_ID_NETDIAG_CANCEL:
      if (len != sizeof(spi_netdiag_job_req_t)) {
        return SPI_STATUS_INVALID_ARG;
      }
      memcpy(&out_req->u.job, payload, sizeof(out_req->u.job));
      if (out_req->u.job.job_id == 0u) {
        return SPI_STATUS_INVALID_ARG;
      }
      return SPI_STATUS_OK;

    default:
      return SPI_STATUS_UNSUPPORTED;
  }
}

void net_diag_job_mgr_init(net_diag_job_mgr_t *mgr, const net_diag_job_locks_t *locks) {
  if (mgr == NULL) {
    return;
  }
  memset(mgr, 0, sizeof(*mgr));
  if (locks != NULL) {
    mgr->locks = *locks;
  }
}

spi_status_t net_diag_job_mgr_begin(net_diag_job_mgr_t *mgr,
                                    const net_diag_job_req_t *req,
                                    uint32_t *out_job_id) {
  if (mgr == NULL || req == NULL || out_job_id == NULL || !is_async_job_cmd(req->cmd)) {
    return SPI_STATUS_INVALID_ARG;
  }

  *out_job_id = 0u;
  lock_mgr(mgr);
  if (mgr->has_job && mgr->current.state == SPI_NETDIAG_JOB_RUNNING) {
    unlock_mgr(mgr);
    return SPI_STATUS_BUSY;
  }

  mgr->next_job_id++;
  if (mgr->next_job_id == 0u) {
    mgr->next_job_id = 1u;
  }

  memset(&mgr->current, 0, sizeof(mgr->current));
  mgr->current.job_id = mgr->next_job_id;
  mgr->current.cmd = (uint16_t)req->cmd;
  mgr->current.state = SPI_NETDIAG_JOB_RUNNING;
  mgr->current.error = 0;
  mgr->active_req = *req;
  mgr->is_cancel_requested = false;
  mgr->has_job = true;
  *out_job_id = mgr->current.job_id;
  unlock_mgr(mgr);

  return SPI_STATUS_OK;
}

void net_diag_job_mgr_abort_start(net_diag_job_mgr_t *mgr, uint32_t job_id, int32_t err) {
  if (mgr == NULL || job_id == 0u) {
    return;
  }

  lock_mgr(mgr);
  if (mgr->has_job &&
      mgr->current.job_id == job_id &&
      mgr->current.state == SPI_NETDIAG_JOB_RUNNING) {
    mgr->current.state = SPI_NETDIAG_JOB_ERROR;
    mgr->current.error = (err != 0) ? err : -1;
  }
  unlock_mgr(mgr);
}

spi_status_t net_diag_job_mgr_get_status(net_diag_job_mgr_t *mgr,
                                         uint32_t job_id,
                                         spi_netdiag_status_t *out_status) {
  if (mgr == NULL || out_status == NULL || job_id == 0u) {
    return SPI_STATUS_INVALID_ARG;
  }

  memset(out_status, 0, sizeof(*out_status));
  lock_mgr(mgr);
  if (!mgr->has_job || mgr->current.job_id != job_id) {
    unlock_mgr(mgr);
    return SPI_STATUS_NOT_FOUND;
  }
  *out_status = mgr->current;
  unlock_mgr(mgr);

  return SPI_STATUS_OK;
}

spi_status_t net_diag_job_mgr_cancel(net_diag_job_mgr_t *mgr, uint32_t job_id) {
  if (mgr == NULL || job_id == 0u) {
    return SPI_STATUS_INVALID_ARG;
  }

  lock_mgr(mgr);
  if (!mgr->has_job || mgr->current.job_id != job_id) {
    unlock_mgr(mgr);
    return SPI_STATUS_NOT_FOUND;
  }
  if (mgr->current.state == SPI_NETDIAG_JOB_RUNNING) {
    mgr->is_cancel_requested = true;
  }
  unlock_mgr(mgr);

  return SPI_STATUS_OK;
}

bool net_diag_job_mgr_is_cancelled(net_diag_job_mgr_t *mgr, uint32_t job_id) {
  if (mgr == NULL || job_id == 0u) {
    return false;
  }

  lock_mgr(mgr);
  bool cancelled = mgr->has_job && mgr->current.job_id == job_id && mgr->is_cancel_requested;
  unlock_mgr(mgr);
  return cancelled;
}

bool net_diag_job_mgr_is_busy(net_diag_job_mgr_t *mgr) {
  if (mgr == NULL) {
    return false;
  }

  lock_mgr(mgr);
  bool busy = mgr->has_job && mgr->current.state == SPI_NETDIAG_JOB_RUNNING;
  unlock_mgr(mgr);
  return busy;
}

void net_diag_job_mgr_finish(net_diag_job_mgr_t *mgr,
                             uint32_t job_id,
                             const spi_netdiag_status_t *outcome) {
  if (mgr == NULL || outcome == NULL || job_id == 0u) {
    return;
  }

  lock_mgr(mgr);
  if (mgr->has_job &&
      mgr->current.job_id == job_id &&
      mgr->current.state == SPI_NETDIAG_JOB_RUNNING) {
    uint16_t cmd = mgr->current.cmd;
    bool cancelled = mgr->is_cancel_requested;

    memset(&mgr->current, 0, sizeof(mgr->current));
    mgr->current.job_id = job_id;
    mgr->current.cmd = cmd;

    if (outcome->state == SPI_NETDIAG_JOB_DONE) {
      mgr->current.state = SPI_NETDIAG_JOB_DONE;
      mgr->current.error = 0;
      mgr->current.result = outcome->result;
    } else if (outcome->state == SPI_NETDIAG_JOB_CANCELLED || cancelled) {
      mgr->current.state = SPI_NETDIAG_JOB_CANCELLED;
      mgr->current.error = outcome->error;
    } else {
      mgr->current.state = SPI_NETDIAG_JOB_ERROR;
      mgr->current.error = (outcome->error != 0) ? outcome->error : -1;
    }
  }
  unlock_mgr(mgr);
}

static void lock_mgr(net_diag_job_mgr_t *mgr) {
  if (mgr->locks.lock != NULL) {
    mgr->locks.lock(mgr->locks.lock_ctx);
  }
}

static void unlock_mgr(net_diag_job_mgr_t *mgr) {
  if (mgr->locks.unlock != NULL) {
    mgr->locks.unlock(mgr->locks.lock_ctx);
  }
}

static bool is_async_job_cmd(spi_id_t cmd) {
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
