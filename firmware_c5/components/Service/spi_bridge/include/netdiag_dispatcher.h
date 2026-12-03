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

#ifndef NETDIAG_DISPATCHER_H
#define NETDIAG_DISPATCHER_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdint.h>

#include "spi_protocol.h"

/**
 * @brief Request envelope for executing a SPI_CAT_NETDIAG command.
 */
typedef struct {
  spi_id_t id;
  const uint8_t *payload;
  uint8_t len;
  uint8_t *out_payload;
  uint8_t *out_len;
} netdiag_dispatcher_req_t;

/**
 * @brief Execute a SPI_CAT_NETDIAG command received via the SPI bridge.
 *
 * Synchronous for GET_IF_INFO, STATUS, and CANCEL; non-blocking job admission
 * for PING, TRACE_HOPS, DNS_QUERY, and PMTU_PROBE.
 *
 * @param req  Command request and output buffers.
 * @return SPI status code indicating dispatch outcome.
 */
spi_status_t netdiag_dispatcher_execute(const netdiag_dispatcher_req_t *req);

#ifdef __cplusplus
}
#endif

#endif // NETDIAG_DISPATCHER_H
