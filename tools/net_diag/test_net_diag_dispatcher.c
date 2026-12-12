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

#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "esp_err.h"
#include "net_diag.h"
#include "net_diag_job.h"
#include "netdiag_dispatcher.h"

#define STRESS_ITERS 64u

static pthread_mutex_t s_job_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t s_work_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_work_cv = PTHREAD_COND_INITIALIZER;
static pthread_cond_t s_done_cv = PTHREAD_COND_INITIALIZER;

static net_diag_job_mgr_t s_mgr;
static bool s_worker_stop = false;
static bool s_work_pending = false;
static bool s_hold_job = false;
static bool s_fail_job = false;
static pthread_t s_worker_thread;

static void pt_lock(void *ctx) {
  (void)ctx;
  assert(pthread_mutex_lock(&s_job_mu) == 0);
}

static void pt_unlock(void *ctx) {
  (void)ctx;
  assert(pthread_mutex_unlock(&s_job_mu) == 0);
}

static void sleep_ms_c11(uint32_t ms) {
  struct timespec ts = {0};
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  ts.tv_sec += (time_t)(ms / 1000u);
  ts.tv_nsec += (long)((ms % 1000u) * 1000000L);
  if (ts.tv_nsec >= 1000000000L) {
    ts.tv_sec += 1;
    ts.tv_nsec -= 1000000000L;
  }
  pthread_mutex_t tmp_mu = PTHREAD_MUTEX_INITIALIZER;
  pthread_cond_t tmp_cv = PTHREAD_COND_INITIALIZER;
  pthread_mutex_lock(&tmp_mu);
  (void)pthread_cond_timedwait(&tmp_cv, &tmp_mu, &ts);
  pthread_mutex_unlock(&tmp_mu);
  pthread_cond_destroy(&tmp_cv);
  pthread_mutex_destroy(&tmp_mu);
}

static void *worker_fn(void *arg) {
  (void)arg;
  for (;;) {
    pthread_mutex_lock(&s_work_mu);
    while (!s_work_pending && !s_worker_stop) {
      pthread_cond_wait(&s_work_cv, &s_work_mu);
    }
    if (s_worker_stop && !s_work_pending) {
      pthread_mutex_unlock(&s_work_mu);
      break;
    }
    s_work_pending = false;
    bool hold = s_hold_job;
    bool fail = s_fail_job;
    pthread_mutex_unlock(&s_work_mu);

    uint32_t job_id = 0u;
    net_diag_job_req_t req = {0};
    pt_lock(NULL);
    if (s_mgr.has_job && s_mgr.current.state == SPI_NETDIAG_JOB_RUNNING) {
      job_id = s_mgr.current.job_id;
      req = s_mgr.active_req;
    }
    pt_unlock(NULL);

    if (job_id == 0u) {
      continue;
    }

    if (hold) {
      for (int i = 0; i < 100; i++) {
        if (net_diag_job_mgr_is_cancelled(&s_mgr, job_id)) {
          break;
        }
        sleep_ms_c11(5u);
      }
    }

    spi_netdiag_status_t outcome = {0};
    outcome.job_id = job_id;
    outcome.cmd = (uint16_t)req.cmd;

    if (net_diag_job_mgr_is_cancelled(&s_mgr, job_id)) {
      outcome.state = SPI_NETDIAG_JOB_CANCELLED;
      outcome.error = ESP_ERR_INVALID_STATE;
    } else if (fail) {
      outcome.state = SPI_NETDIAG_JOB_ERROR;
      outcome.error = ESP_ERR_TIMEOUT;
    } else {
      outcome.state = SPI_NETDIAG_JOB_DONE;
      outcome.error = ESP_OK;
      if (req.cmd == SPI_ID_NETDIAG_PING) {
        outcome.result.ping.sent = req.u.ping.count;
        outcome.result.ping.received = req.u.ping.count;
        outcome.result.ping.rtt_avg_us = 900u;
      } else if (req.cmd == SPI_ID_NETDIAG_TRACE_HOPS) {
        outcome.result.trace.hop_count = 2u;
        outcome.result.trace.target_reached = 1u;
      } else if (req.cmd == SPI_ID_NETDIAG_DNS_QUERY) {
        outcome.result.dns.addr_count = 1u;
        outcome.result.dns.addrs[0] = 0x01010101u;
      } else if (req.cmd == SPI_ID_NETDIAG_PMTU_PROBE) {
        outcome.result.pmtu.pmtu = 1480u;
        outcome.result.pmtu.if_mtu = 1500u;
      }
    }

    net_diag_job_mgr_finish(&s_mgr, job_id, &outcome);

    pthread_mutex_lock(&s_work_mu);
    pthread_cond_broadcast(&s_done_cv);
    pthread_mutex_unlock(&s_work_mu);
  }
  return NULL;
}

esp_err_t net_diag_init(void) {
  net_diag_job_locks_t locks = {.lock = pt_lock, .unlock = pt_unlock, .lock_ctx = NULL};
  net_diag_job_mgr_init(&s_mgr, &locks);
  return ESP_OK;
}

esp_err_t net_diag_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info) {
  if (if_id >= SPI_NETDIAG_IF_COUNT || out_info == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memset(out_info, 0, sizeof(*out_info));
  out_info->if_id = if_id;
  if (if_id == SPI_NETDIAG_IF_WIFI_STA) {
    out_info->link_up = 1u;
    out_info->netif_up = 1u;
    out_info->dhcp_state = SPI_NETDIAG_DHCP_BOUND;
    out_info->has_dns = 1u;
    out_info->ip = 0x0A000005u;
    out_info->dns1 = 0x01010101u;
    out_info->mtu = 1500u;
  } else {
    // USB Ethernet client mode with missing DHCP DNS (has_dns == 0)
    out_info->link_up = 1u;
    out_info->netif_up = 1u;
    out_info->dhcp_state = SPI_NETDIAG_DHCP_BOUND;
    out_info->has_dns = 0u;
    out_info->ip = 0x3704A8C0u;
    out_info->mtu = 1500u;
  }
  return ESP_OK;
}

esp_err_t net_diag_start_job(const net_diag_job_req_t *req, uint32_t *out_job_id) {
  spi_status_t st = net_diag_job_mgr_begin(&s_mgr, req, out_job_id);
  if (st == SPI_STATUS_BUSY) {
    return ESP_ERR_INVALID_STATE;
  }
  if (st != SPI_STATUS_OK) {
    return ESP_ERR_INVALID_ARG;
  }
  pthread_mutex_lock(&s_work_mu);
  s_work_pending = true;
  pthread_cond_signal(&s_work_cv);
  pthread_mutex_unlock(&s_work_mu);
  return ESP_OK;
}

esp_err_t net_diag_get_status(uint32_t job_id, spi_netdiag_status_t *out_status) {
  spi_status_t st = net_diag_job_mgr_get_status(&s_mgr, job_id, out_status);
  if (st == SPI_STATUS_NOT_FOUND) {
    return ESP_ERR_NOT_FOUND;
  }
  return (st == SPI_STATUS_OK) ? ESP_OK : ESP_ERR_INVALID_ARG;
}

esp_err_t net_diag_cancel(uint32_t job_id) {
  spi_status_t st = net_diag_job_mgr_cancel(&s_mgr, job_id);
  if (st == SPI_STATUS_NOT_FOUND) {
    return ESP_ERR_NOT_FOUND;
  }
  return (st == SPI_STATUS_OK) ? ESP_OK : ESP_ERR_INVALID_ARG;
}

bool net_diag_is_busy(void) {
  return net_diag_job_mgr_is_busy(&s_mgr);
}

spi_status_t net_diag_udp_send(const uint8_t *payload,
                               uint8_t len,
                               uint8_t *out_resp_payload,
                               uint8_t *out_resp_len) {
  (void)payload;
  (void)len;
  if (out_resp_payload == NULL || out_resp_len == NULL) {
    return SPI_STATUS_INVALID_ARG;
  }
  spi_netdiag_udp_send_res_t res = {.errno_val = 0, .bytes_sent = 4u, .reserved = 0u};
  memcpy(out_resp_payload, &res, sizeof(res));
  *out_resp_len = (uint8_t)sizeof(res);
  return SPI_STATUS_OK;
}

static spi_status_t dispatch(spi_id_t id,
                             const void *payload,
                             uint8_t len,
                             void *out_buf) {
  uint8_t out_len = 0xFFu;
  uint8_t scratch[SPI_MAX_PAYLOAD] = {0};
  netdiag_dispatcher_req_t req = {
      .id = id,
      .payload = (const uint8_t *)payload,
      .len = len,
      .out_payload = scratch,
      .out_len = &out_len,
  };
  spi_status_t st = netdiag_dispatcher_execute(&req);
  if (out_buf != NULL && out_len > 0u) {
    memcpy(out_buf, scratch, out_len);
  }
  return st;
}

static spi_netdiag_status_t poll_until_done(uint32_t job_id) {
  spi_netdiag_job_req_t jreq = {.job_id = job_id};
  spi_netdiag_status_t st = {0};
  for (int i = 0; i < 200; i++) {
    assert(dispatch(SPI_ID_NETDIAG_STATUS, &jreq, sizeof(jreq), &st) == SPI_STATUS_OK);
    if (st.state != SPI_NETDIAG_JOB_RUNNING && st.state != SPI_NETDIAG_JOB_IDLE) {
      return st;
    }
    sleep_ms_c11(5u);
  }
  assert(false && "job timed out");
  return st;
}

static void test_if_info_and_validation(void) {
  uint8_t out_len = 0u;
  uint8_t buf[SPI_MAX_PAYLOAD];
  assert(netdiag_dispatcher_execute(NULL) == SPI_STATUS_INVALID_ARG);
  netdiag_dispatcher_req_t bad_req = {
      .id = SPI_ID_NETDIAG_GET_IF_INFO,
      .payload = NULL,
      .len = 1u,
      .out_payload = buf,
      .out_len = &out_len,
  };
  assert(netdiag_dispatcher_execute(&bad_req) == SPI_STATUS_INVALID_ARG);

  spi_netdiag_if_req_t ireq = {.if_id = SPI_NETDIAG_IF_USB_ETH};
  spi_netdiag_if_info_t info = {0};
  assert(dispatch(SPI_ID_NETDIAG_GET_IF_INFO, &ireq, sizeof(ireq), &info) == SPI_STATUS_OK);
  assert(info.if_id == SPI_NETDIAG_IF_USB_ETH && info.has_dns == 0u && info.mtu == 1500u);

  ireq.if_id = SPI_NETDIAG_IF_COUNT;
  assert(dispatch(SPI_ID_NETDIAG_GET_IF_INFO, &ireq, sizeof(ireq), &info) ==
         SPI_STATUS_INVALID_ARG);

  // Validation checks for PING, TRACE_HOPS, DNS_QUERY, PMTU_PROBE, STATUS, CANCEL
  spi_netdiag_ping_req_t preq = {
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .count = 2u,
      .target_ip = 0x01010101u,
      .size = 1472u,
      .timeout_ms = 200u,
  };
  preq.size = 1473u;
  assert(dispatch(SPI_ID_NETDIAG_PING, &preq, sizeof(preq), NULL) == SPI_STATUS_INVALID_ARG);
  preq.size = 64u;
  preq.reserved = 1u;
  assert(dispatch(SPI_ID_NETDIAG_PING, &preq, sizeof(preq), NULL) == SPI_STATUS_INVALID_ARG);

  spi_netdiag_trace_req_t treq = {
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .max_hops = 9u,
      .timeout_ms = 200u,
      .target_ip = 0x01010101u,
  };
  assert(dispatch(SPI_ID_NETDIAG_TRACE_HOPS, &treq, sizeof(treq), NULL) == SPI_STATUS_INVALID_ARG);

  spi_netdiag_dns_req_t dreq = {
      .if_id = SPI_NETDIAG_IF_WIFI_STA, .timeout_ms = 200u, .dns_server_ip = 0x01010101u};
  memset(dreq.domain, 'a', sizeof(dreq.domain)); // Missing NUL terminator
  assert(dispatch(SPI_ID_NETDIAG_DNS_QUERY, &dreq, sizeof(dreq), NULL) == SPI_STATUS_INVALID_ARG);

  spi_netdiag_pmtu_req_t mreq = {
      .if_id = SPI_NETDIAG_IF_USB_ETH,
      .min_mtu = 1400u,
      .max_mtu = 1200u,
      .timeout_ms = 200u,
      .target_ip = 0x01010101u,
  };
  assert(dispatch(SPI_ID_NETDIAG_PMTU_PROBE, &mreq, sizeof(mreq), NULL) == SPI_STATUS_INVALID_ARG);

  // Reject PMTU request with max_mtu < 28
  spi_netdiag_pmtu_req_t mreq_floor = {
      .if_id = SPI_NETDIAG_IF_USB_ETH,
      .min_mtu = 10u,
      .max_mtu = 20u,
      .timeout_ms = 200u,
      .target_ip = 0x01010101u,
  };
  assert(dispatch(SPI_ID_NETDIAG_PMTU_PROBE, &mreq_floor, sizeof(mreq_floor), NULL) ==
         SPI_STATUS_INVALID_ARG);

  spi_netdiag_job_req_t jzero = {.job_id = 0u};
  assert(dispatch(SPI_ID_NETDIAG_STATUS, &jzero, sizeof(jzero), NULL) == SPI_STATUS_INVALID_ARG);
  assert(dispatch(SPI_ID_NETDIAG_CANCEL, &jzero, sizeof(jzero), NULL) == SPI_STATUS_INVALID_ARG);
  spi_netdiag_job_req_t junknown = {.job_id = 99999u};
  assert(dispatch(SPI_ID_NETDIAG_STATUS, &junknown, sizeof(junknown), NULL) ==
         SPI_STATUS_NOT_FOUND);
  assert(dispatch(SPI_ID_NETDIAG_CANCEL, &junknown, sizeof(junknown), NULL) ==
         SPI_STATUS_NOT_FOUND);
  assert(dispatch(SPI_ID_SYSTEM_PING, &junknown, sizeof(junknown), NULL) == SPI_STATUS_UNSUPPORTED);
}

static void test_lifecycle_busy_and_cancel(void) {
  // 1. All 4 async job types complete and retain idempotent CANCEL
  spi_netdiag_ping_req_t preq = {
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .count = 3u,
      .target_ip = 0x01010101u,
      .size = 32u,
      .timeout_ms = 200u,
  };
  spi_netdiag_job_req_t jresp = {0};
  assert(dispatch(SPI_ID_NETDIAG_PING, &preq, sizeof(preq), &jresp) == SPI_STATUS_OK);
  assert(jresp.job_id != 0u);
  spi_netdiag_status_t st = poll_until_done(jresp.job_id);
  assert(st.state == SPI_NETDIAG_JOB_DONE && st.result.ping.sent == 3u);
  // Idempotent cancel after completion
  assert(dispatch(SPI_ID_NETDIAG_CANCEL, &jresp, sizeof(jresp), NULL) == SPI_STATUS_OK);

  // 2. BUSY rejection & mid-job CANCEL
  pthread_mutex_lock(&s_work_mu);
  s_hold_job = true;
  pthread_mutex_unlock(&s_work_mu);

  spi_netdiag_trace_req_t treq = {
      .if_id = SPI_NETDIAG_IF_USB_ETH,
      .max_hops = 4u,
      .timeout_ms = 200u,
      .target_ip = 0x08080808u,
  };
  assert(dispatch(SPI_ID_NETDIAG_TRACE_HOPS, &treq, sizeof(treq), &jresp) == SPI_STATUS_OK);
  uint32_t held_id = jresp.job_id;
  assert(dispatch(SPI_ID_NETDIAG_PING, &preq, sizeof(preq), &jresp) == SPI_STATUS_BUSY);

  spi_netdiag_job_req_t creq = {.job_id = held_id};
  assert(dispatch(SPI_ID_NETDIAG_CANCEL, &creq, sizeof(creq), NULL) == SPI_STATUS_OK);
  st = poll_until_done(held_id);
  assert(st.state == SPI_NETDIAG_JOB_CANCELLED);

  pthread_mutex_lock(&s_work_mu);
  s_hold_job = false;
  pthread_mutex_unlock(&s_work_mu);

  // 3. DNS + PMTU + ERROR outcome
  spi_netdiag_dns_req_t dreq = {
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .timeout_ms = 200u,
      .dns_server_ip = 0x01010101u,
      .domain = "example.com",
  };
  assert(dispatch(SPI_ID_NETDIAG_DNS_QUERY, &dreq, sizeof(dreq), &jresp) == SPI_STATUS_OK);
  st = poll_until_done(jresp.job_id);
  assert(st.state == SPI_NETDIAG_JOB_DONE && st.result.dns.addrs[0] == 0x01010101u);

  spi_netdiag_pmtu_req_t mreq = {
      .if_id = SPI_NETDIAG_IF_USB_ETH,
      .min_mtu = 576u,
      .max_mtu = 1500u,
      .timeout_ms = 200u,
      .target_ip = 0x01010101u,
  };
  assert(dispatch(SPI_ID_NETDIAG_PMTU_PROBE, &mreq, sizeof(mreq), &jresp) == SPI_STATUS_OK);
  st = poll_until_done(jresp.job_id);
  assert(st.state == SPI_NETDIAG_JOB_DONE && st.result.pmtu.pmtu == 1480u);

  // 4. Job ID wrap skips 0
  pt_lock(NULL);
  s_mgr.next_job_id = UINT32_MAX;
  pt_unlock(NULL);
  assert(dispatch(SPI_ID_NETDIAG_PING, &preq, sizeof(preq), &jresp) == SPI_STATUS_OK);
  assert(jresp.job_id == 1u);
  st = poll_until_done(jresp.job_id);
  assert(st.state == SPI_NETDIAG_JOB_DONE);

  // 5. Concurrent pthread stress: STATUS + CANCEL racing worker completion
  for (uint32_t i = 0u; i < STRESS_ITERS; i++) {
    assert(dispatch(SPI_ID_NETDIAG_PING, &preq, sizeof(preq), &jresp) == SPI_STATUS_OK);
    spi_netdiag_job_req_t req_id = {.job_id = jresp.job_id};
    (void)dispatch(SPI_ID_NETDIAG_STATUS, &req_id, sizeof(req_id), &st);
    if ((i & 1u) != 0u) {
      assert(dispatch(SPI_ID_NETDIAG_CANCEL, &req_id, sizeof(req_id), NULL) == SPI_STATUS_OK);
    }
    st = poll_until_done(jresp.job_id);
    assert(st.state == SPI_NETDIAG_JOB_DONE || st.state == SPI_NETDIAG_JOB_CANCELLED);
  }
}

int main(void) {
  assert(net_diag_init() == ESP_OK);
  assert(pthread_create(&s_worker_thread, NULL, worker_fn, NULL) == 0);

  test_if_info_and_validation();
  test_lifecycle_busy_and_cancel();

  pthread_mutex_lock(&s_work_mu);
  s_worker_stop = true;
  pthread_cond_signal(&s_work_cv);
  pthread_mutex_unlock(&s_work_mu);
  pthread_join(s_worker_thread, NULL);

  puts(
      "PASS: netdiag_dispatcher + net_diag_job 7 opcodes, BUSY, STATUS, CANCEL, "
      "and pthread stress verified");
  return 0;
}
