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

#ifndef NET_DIAG_PMTU_H
#define NET_DIAG_PMTU_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stdint.h>

#include "net_diag_proto.h"

#define NET_DIAG_PMTU_MAX_PROBES   16u
#define NET_DIAG_PMTU_HEADER_FLOOR 28u

/**
 * @brief Probe outcome event fed into the PMTU binary search state machine.
 */
typedef enum {
  NET_DIAG_PMTU_EV_OK = 0,
  NET_DIAG_PMTU_EV_TIMEOUT,
  NET_DIAG_PMTU_EV_FRAG_NEEDED,
  NET_DIAG_PMTU_EV_COUNT
} net_diag_pmtu_event_t;

/**
 * @brief Bounds configuration for PMTU discovery.
 */
typedef struct {
  uint16_t min_mtu;
  uint16_t max_mtu;
  uint16_t if_mtu;
} net_diag_pmtu_cfg_t;

/**
 * @brief PMTU binary search state.
 */
typedef struct {
  uint16_t low;
  uint16_t high;
  uint16_t current_probe;
  uint16_t best_ok;
  uint16_t if_mtu;
  uint16_t frag_needed_mtu;
  uint16_t probes_sent;
  bool is_done;
  bool has_ok;
} net_diag_pmtu_state_t;

/**
 * @brief Initialize PMTU binary search state, clamping [min_mtu, min(max_mtu, if_mtu, 1500)].
 *
 * @param out_state  State struct to initialize.
 * @param cfg        Bounds configuration.
 * @return true on valid bounds, false if min_mtu == 0, min_mtu > max_mtu, max_mtu < 28,
 *         or if_mtu < 28.
 */
bool net_diag_pmtu_init(net_diag_pmtu_state_t *out_state, const net_diag_pmtu_cfg_t *cfg);

/**
 * @brief Get the next packet MTU size to probe, or 0 if search is complete.
 *
 * @param state  PMTU state.
 * @return Probe MTU size in bytes, or 0 when done.
 */
uint16_t net_diag_pmtu_next_size(const net_diag_pmtu_state_t *state);

/**
 * @brief Advance PMTU binary search based on probe outcome.
 *
 * @param state         PMTU state.
 * @param event         Probe outcome (OK, TIMEOUT, or FRAG_NEEDED).
 * @param next_hop_mtu  Next-hop MTU from ICMP Type 3 Code 4 (0 if unknown/unused).
 * @return true if state transitioned cleanly, false on invalid arguments/state.
 */
bool net_diag_pmtu_step(net_diag_pmtu_state_t *state,
                        net_diag_pmtu_event_t event,
                        uint16_t next_hop_mtu);

#ifdef __cplusplus
}
#endif

#endif // NET_DIAG_PMTU_H
