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

#include "net_diag_pmtu.h"

#include <string.h>

#define BINARY_DIVISOR 2u

bool net_diag_pmtu_init(net_diag_pmtu_state_t *out_state, const net_diag_pmtu_cfg_t *cfg) {
  if (out_state == NULL || cfg == NULL) {
    return false;
  }
  if (cfg->min_mtu == 0u ||
      cfg->max_mtu < NET_DIAG_PMTU_HEADER_FLOOR ||
      cfg->min_mtu > cfg->max_mtu ||
      cfg->if_mtu < NET_DIAG_PMTU_HEADER_FLOOR) {
    return false;
  }

  uint16_t if_cap =
      (cfg->if_mtu < NET_DIAG_PMTU_MAX_SUPPORTED) ? cfg->if_mtu : NET_DIAG_PMTU_MAX_SUPPORTED;
  uint16_t high = (cfg->max_mtu < if_cap) ? cfg->max_mtu : if_cap;
  uint16_t low =
      (cfg->min_mtu < NET_DIAG_PMTU_HEADER_FLOOR) ? NET_DIAG_PMTU_HEADER_FLOOR : cfg->min_mtu;
  if (low > high) {
    low = high;
  }

  memset(out_state, 0, sizeof(*out_state));
  out_state->low = low;
  out_state->high = high;
  out_state->current_probe = high;
  out_state->if_mtu = cfg->if_mtu;
  return true;
}

uint16_t net_diag_pmtu_next_size(const net_diag_pmtu_state_t *state) {
  if (state == NULL || state->is_done || state->probes_sent >= NET_DIAG_PMTU_MAX_PROBES) {
    return 0u;
  }
  return state->current_probe;
}

bool net_diag_pmtu_step(net_diag_pmtu_state_t *state,
                        net_diag_pmtu_event_t event,
                        uint16_t next_hop_mtu) {
  if (state == NULL || state->is_done || event >= NET_DIAG_PMTU_EV_COUNT) {
    return false;
  }

  uint16_t mid = state->current_probe;
  bool jump_to_next_hop = false;
  state->probes_sent++;

  if (event == NET_DIAG_PMTU_EV_OK) {
    state->has_ok = true;
    if (mid > state->best_ok) {
      state->best_ok = mid;
    }
    if (mid >= state->high) {
      state->is_done = true;
      return true;
    }
    state->low = (uint16_t)(mid + 1u);
  } else if (event == NET_DIAG_PMTU_EV_TIMEOUT) {
    if (mid <= state->low) {
      state->is_done = true;
      return true;
    }
    state->high = (uint16_t)(mid - 1u);
  } else {
    if (next_hop_mtu != 0u &&
        (state->frag_needed_mtu == 0u || next_hop_mtu < state->frag_needed_mtu)) {
      state->frag_needed_mtu = next_hop_mtu;
    }
    if (mid <= state->low) {
      state->is_done = true;
      return true;
    }
    if (next_hop_mtu >= state->low && next_hop_mtu < mid) {
      state->high = next_hop_mtu;
      jump_to_next_hop = true;
    } else {
      state->high = (uint16_t)(mid - 1u);
    }
  }

  if (state->low > state->high || state->probes_sent >= NET_DIAG_PMTU_MAX_PROBES) {
    state->is_done = true;
    return true;
  }

  if (jump_to_next_hop) {
    state->current_probe = state->high;
  } else {
    state->current_probe =
        (uint16_t)(state->low + (uint16_t)((state->high - state->low) / BINARY_DIVISOR));
  }
  return true;
}
