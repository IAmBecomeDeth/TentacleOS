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

#include <assert.h>
#include <stdint.h>
#include <stdio.h>

static void run_blackhole_sim(uint16_t min_mtu,
                              uint16_t max_mtu,
                              uint16_t if_mtu,
                              uint16_t path_mtu) {
  net_diag_pmtu_cfg_t cfg = {.min_mtu = min_mtu, .max_mtu = max_mtu, .if_mtu = if_mtu};
  net_diag_pmtu_state_t st = {0};
  assert(net_diag_pmtu_init(&st, &cfg));

  uint16_t probe = net_diag_pmtu_next_size(&st);
  while (probe != 0u) {
    net_diag_pmtu_event_t ev =
        (probe <= path_mtu) ? NET_DIAG_PMTU_EV_OK : NET_DIAG_PMTU_EV_TIMEOUT;
    assert(net_diag_pmtu_step(&st, ev, 0u));
    probe = net_diag_pmtu_next_size(&st);
  }

  assert(st.probes_sent <= NET_DIAG_PMTU_MAX_PROBES);
  uint16_t expected_max = (max_mtu < if_mtu) ? max_mtu : if_mtu;
  uint16_t expected_pmtu = (path_mtu < expected_max) ? path_mtu : expected_max;
  if (path_mtu < min_mtu) {
    assert(!st.has_ok && st.best_ok == 0u);
  } else {
    assert(st.has_ok && st.best_ok == expected_pmtu);
  }
}

static void test_convergence_cases(void) {
  uint16_t targets[] = {576u, 577u, 1000u, 1280u, 1400u, 1492u, 1500u};
  for (size_t i = 0u; i < sizeof(targets) / sizeof(targets[0]); i++) {
    run_blackhole_sim(576u, 1500u, 1500u, targets[i]);
  }

  // Fast-path: max_mtu passes on probe 1
  net_diag_pmtu_cfg_t cfg = {.min_mtu = 576u, .max_mtu = 1500u, .if_mtu = 1500u};
  net_diag_pmtu_state_t st = {0};
  assert(net_diag_pmtu_init(&st, &cfg));
  assert(net_diag_pmtu_next_size(&st) == 1500u);
  assert(net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_OK, 0u));
  assert(net_diag_pmtu_next_size(&st) == 0u);
  assert(st.probes_sent == 1u && st.best_ok == 1500u && st.has_ok);

  // ICMP Type 3 Code 4 next_hop_mtu=1420 fast jump
  assert(net_diag_pmtu_init(&st, &cfg));
  assert(net_diag_pmtu_next_size(&st) == 1500u);
  assert(net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_FRAG_NEEDED, 1420u));
  assert(st.frag_needed_mtu == 1420u);
  assert(net_diag_pmtu_next_size(&st) == 1420u);
  assert(net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_OK, 0u));
  assert(net_diag_pmtu_next_size(&st) == 0u);
  assert(st.probes_sent == 2u && st.best_ok == 1420u);

  // RFC 1191 next_hop_mtu == 0 fallback (must not clamp high to 0!)
  assert(net_diag_pmtu_init(&st, &cfg));
  assert(net_diag_pmtu_next_size(&st) == 1500u);
  assert(net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_FRAG_NEEDED, 0u));
  assert(st.frag_needed_mtu == 0u);
  uint16_t next = net_diag_pmtu_next_size(&st);
  assert(next >= 576u && next < 1500u);
  while (next != 0u) {
    assert(net_diag_pmtu_step(
        &st, (next <= 1280u) ? NET_DIAG_PMTU_EV_OK : NET_DIAG_PMTU_EV_TIMEOUT, 0u));
    next = net_diag_pmtu_next_size(&st);
  }
  assert(st.has_ok && st.best_ok == 1280u && st.probes_sent <= NET_DIAG_PMTU_MAX_PROBES);

  // if_mtu clamping
  run_blackhole_sim(576u, 1500u, 1280u, 1500u);

  // min_mtu == max_mtu
  run_blackhole_sim(1280u, 1280u, 1500u, 1280u);
  run_blackhole_sim(1280u, 1280u, 1500u, 1200u);

  // All-timeout path
  run_blackhole_sim(576u, 1500u, 1500u, 400u);
}

static void test_invalid_args(void) {
  net_diag_pmtu_state_t st = {0};
  net_diag_pmtu_cfg_t bad_zero = {.min_mtu = 0u, .max_mtu = 1500u, .if_mtu = 1500u};
  net_diag_pmtu_cfg_t bad_order = {.min_mtu = 1500u, .max_mtu = 1400u, .if_mtu = 1500u};
  net_diag_pmtu_cfg_t bad_if = {.min_mtu = 576u, .max_mtu = 1500u, .if_mtu = 27u};

  assert(!net_diag_pmtu_init(NULL, &bad_zero));
  assert(!net_diag_pmtu_init(&st, NULL));
  assert(!net_diag_pmtu_init(&st, &bad_zero));
  assert(!net_diag_pmtu_init(&st, &bad_order));
  assert(!net_diag_pmtu_init(&st, &bad_if));
  assert(net_diag_pmtu_next_size(NULL) == 0u);
  assert(!net_diag_pmtu_step(NULL, NET_DIAG_PMTU_EV_OK, 0u));

  // Floor clamping for tiny min_mtu (1..27 -> 28) when max_mtu >= 28
  net_diag_pmtu_cfg_t tiny = {.min_mtu = 10u, .max_mtu = 68u, .if_mtu = 1500u};
  assert(net_diag_pmtu_init(&st, &tiny));
  assert(st.low == NET_DIAG_PMTU_HEADER_FLOOR && st.high == 68u);

  // Reject max_mtu < 28 (must not clamp low down below 28)
  net_diag_pmtu_cfg_t below_floor = {.min_mtu = 10u, .max_mtu = 20u, .if_mtu = 1500u};
  assert(!net_diag_pmtu_init(&st, &below_floor));
  net_diag_pmtu_cfg_t below_floor_27 = {.min_mtu = 1u, .max_mtu = 27u, .if_mtu = 1500u};
  assert(!net_diag_pmtu_init(&st, &below_floor_27));

  // Clamp high/low above NET_DIAG_PMTU_MAX_SUPPORTED (1500)
  net_diag_pmtu_cfg_t over_max = {.min_mtu = 1501u, .max_mtu = 1600u, .if_mtu = 1600u};
  assert(net_diag_pmtu_init(&st, &over_max));
  assert(st.low == NET_DIAG_PMTU_MAX_SUPPORTED);
  assert(st.high == NET_DIAG_PMTU_MAX_SUPPORTED);
  assert(net_diag_pmtu_next_size(&st) == NET_DIAG_PMTU_MAX_SUPPORTED);

  // Clamp [28..65535] with jumbo if_mtu to [28..1500] and converge on 1401
  net_diag_pmtu_cfg_t jumbo = {.min_mtu = 28u, .max_mtu = 65535u, .if_mtu = 65535u};
  assert(net_diag_pmtu_init(&st, &jumbo));
  assert(st.low == 28u && st.high == NET_DIAG_PMTU_MAX_SUPPORTED);
  uint16_t probe = net_diag_pmtu_next_size(&st);
  while (probe != 0u) {
    assert(probe >= NET_DIAG_PMTU_HEADER_FLOOR && probe <= NET_DIAG_PMTU_MAX_SUPPORTED);
    net_diag_pmtu_event_t ev =
        (probe <= 1401u) ? NET_DIAG_PMTU_EV_OK : NET_DIAG_PMTU_EV_TIMEOUT;
    assert(net_diag_pmtu_step(&st, ev, 0u));
    probe = net_diag_pmtu_next_size(&st);
  }
  assert(st.has_ok && st.best_ok == 1401u && st.probes_sent <= NET_DIAG_PMTU_MAX_PROBES);
  assert(!net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_OK, 0u));

  // Misbehaving router FRAG_NEEDED with next_hop_mtu >= mid (2000 and == mid) & < min_mtu (28)
  net_diag_pmtu_cfg_t mis = {.min_mtu = 576u, .max_mtu = 1500u, .if_mtu = 1500u};
  assert(net_diag_pmtu_init(&st, &mis));
  assert(net_diag_pmtu_next_size(&st) == 1500u);
  assert(net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_FRAG_NEEDED, 2000u));
  uint16_t next1 = net_diag_pmtu_next_size(&st);
  assert(next1 < 1500u && next1 >= 576u);
  assert(net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_FRAG_NEEDED, next1));
  uint16_t next2 = net_diag_pmtu_next_size(&st);
  assert(next2 < next1 && next2 >= 576u);
  assert(net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_FRAG_NEEDED, 28u));
  assert(st.frag_needed_mtu == 28u);
  uint16_t next3 = net_diag_pmtu_next_size(&st);
  assert(next3 < next2 && next3 >= 576u);

  // if_mtu == 28 boundary
  net_diag_pmtu_cfg_t floor_if = {.min_mtu = 28u, .max_mtu = 1500u, .if_mtu = 28u};
  assert(net_diag_pmtu_init(&st, &floor_if));
  assert(st.low == 28u && st.high == 28u && net_diag_pmtu_next_size(&st) == 28u);
  assert(net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_OK, 0u));
  assert(net_diag_pmtu_next_size(&st) == 0u && st.best_ok == 28u);
  assert(!net_diag_pmtu_step(&st, NET_DIAG_PMTU_EV_TIMEOUT, 0u));
}

int main(void) {
  test_convergence_cases();
  test_invalid_args();
  puts(
      "PASS: net_diag_pmtu binary search, FRAG_NEEDED jump/0-fallback, clamping, "
      "and bounds verified");
  return 0;
}
