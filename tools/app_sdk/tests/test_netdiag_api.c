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
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef TEST_NETDIAG_API

#include "ethernet_share.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "host_link_local_rf.h"
#include "spi_netdiag.h"
#include "tos_api.h"
#include "tos_api_netdiag.h"
#include "tos_app_ctx.h"

extern const tos_netdiag_api_t tos_netdiag_api_impl;

/* Stubs for sibling cancel_owner hooks called by tos_app_ctx.c */
void tos_api_subghz_cancel_owner(void *task) {
  (void)task;
}
void tos_api_nfc_session_cancel_owner(void *task) {
  (void)task;
}
void tos_api_lora_cancel_owner(void *task) {
  (void)task;
}
void tos_api_header_cancel_owner(void *task) {
  (void)task;
}
void sdr_spectrum_cancel_owner(void *task) {
  (void)task;
}
void usb_app_session_cancel_owner(void *task) {
  (void)task;
}
esp_err_t esp_console_cmd_deregister(const char *cmd) {
  (void)cmd;
  return ESP_OK;
}
esp_err_t host_link_unregister(uint8_t cat, uint8_t op) {
  (void)cat;
  (void)op;
  return ESP_OK;
}

/* Thread-safe critical section & task-handle tracking */
static _Thread_local void *t_thread_task = NULL;
static _Thread_local int t_crit_depth = 0;

void test_port_enter_critical(portMUX_TYPE *lock) {
  assert(t_crit_depth == 0);
  assert(pthread_mutex_lock(lock) == 0);
  ++t_crit_depth;
}

void test_port_exit_critical(portMUX_TYPE *lock) {
  assert(t_crit_depth == 1);
  --t_crit_depth;
  assert(pthread_mutex_unlock(lock) == 0);
}

/* Current task / stop state */
static void *s_current_task = NULL;
static int s_stop_flag = 0;

void *xTaskGetCurrentTaskHandle(void) {
  return t_thread_task != NULL ? t_thread_task : s_current_task;
}

static pthread_mutex_t s_mock_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_mock_cond = PTHREAD_COND_INITIALIZER;

static int64_t s_now_us = 0;
int64_t esp_timer_get_time(void) {
  pthread_mutex_lock(&s_mock_mu);
  int64_t now = s_now_us;
  pthread_mutex_unlock(&s_mock_mu);
  return now;
}

static int api_should_stop(void) {
  assert(t_crit_depth == 0);
  tos_app_ctx_t *ctx = tos_app_ctx_current();
  if (ctx != NULL && ctx->poll_stop != NULL) {
    return ctx->poll_stop(ctx->user);
  }
  if (ctx != NULL && ctx->stop != NULL && *ctx->stop) {
    return 1;
  }
  pthread_mutex_lock(&s_mock_mu);
  int flag = s_stop_flag;
  pthread_mutex_unlock(&s_mock_mu);
  return flag;
}

static const tos_api_t s_test_api = {
    .abi_major = TOS_ABI_VERSION_MAJOR,
    .abi_minor = TOS_ABI_VERSION_MINOR,
    .should_stop = api_should_stop,
};

const tos_api_t *tos_api_get(void) {
  return &s_test_api;
}

static pthread_mutex_t s_rf_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_rf_cond = PTHREAD_COND_INITIALIZER;
static bool s_rf_locked = false;
static _Thread_local int t_rf_lock_depth = 0;

bool host_local_rf_lock(uint32_t timeout_ms) {
  assert(t_crit_depth == 0);
  assert(t_rf_lock_depth == 0);
  struct timespec ts;
  clock_gettime(CLOCK_REALTIME, &ts);
  ts.tv_sec += (time_t)(timeout_ms / 1000u);
  ts.tv_nsec += (long)(timeout_ms % 1000u) * 1000000L;
  if (ts.tv_nsec >= 1000000000L) {
    ts.tv_sec += 1;
    ts.tv_nsec -= 1000000000L;
  }
  pthread_mutex_lock(&s_rf_mu);
  while (s_rf_locked) {
    if (pthread_cond_timedwait(&s_rf_cond, &s_rf_mu, &ts) == ETIMEDOUT) {
      if (s_rf_locked) {
        pthread_mutex_unlock(&s_rf_mu);
        return false;
      }
      break;
    }
  }
  s_rf_locked = true;
  ++t_rf_lock_depth;
  pthread_mutex_unlock(&s_rf_mu);
  return true;
}

void host_local_rf_unlock(void) {
  assert(t_crit_depth == 0);
  assert(t_rf_lock_depth == 1);
  pthread_mutex_lock(&s_rf_mu);
  assert(s_rf_locked);
  --t_rf_lock_depth;
  s_rf_locked = false;
  pthread_cond_broadcast(&s_rf_cond);
  pthread_mutex_unlock(&s_rf_mu);
}

static bool s_stop_on_delay = false;
static void *s_unbind_on_delay_task = NULL;
static bool s_eth_pause_in_delay = false;
static bool s_eth_in_delay = false;
static bool s_eth_release_delay = false;
static bool s_eth_switch_hotspot_on_delay = false;

void vTaskDelay(TickType_t ticks) {
  assert(t_crit_depth == 0);
  assert(t_rf_lock_depth == 0);
  pthread_mutex_lock(&s_mock_mu);
  s_now_us += (int64_t)ticks * 1000LL;
  if (s_stop_on_delay) {
    s_stop_flag = 1;
  }
  if (s_eth_pause_in_delay) {
    s_eth_pause_in_delay = false;
    s_eth_in_delay = true;
    pthread_cond_broadcast(&s_mock_cond);
    while (!s_eth_release_delay) {
      pthread_cond_wait(&s_mock_cond, &s_mock_mu);
    }
    s_eth_in_delay = false;
  }
  void *t = s_unbind_on_delay_task;
  s_unbind_on_delay_task = NULL;
  pthread_mutex_unlock(&s_mock_mu);
  if (t != NULL) {
    tos_app_ctx_unbind(t);
  }
}

/* Mock ethernet_share backend */
static int s_eth_start_calls = 0;
static int s_eth_stop_calls = 0;
static esp_err_t s_eth_start_ret = ESP_OK;
static bool s_eth_running = false;
static ethernet_share_state_t s_eth_start_state = ETHERNET_SHARE_ONLINE;
static ethernet_share_snapshot_t s_eth_snap = {0};

static bool s_eth_pause_in_start = false;
static bool s_eth_in_start = false;
static bool s_eth_release_start = false;
static bool s_eth_flip_idle_exit = false;
static bool s_eth_hotspot_after_start = false;
static bool s_eth_pause_in_stop = false;
static bool s_eth_in_stop = false;
static bool s_eth_release_stop = false;
static bool s_eth_pause_in_get = false;
static bool s_eth_in_get = false;
static bool s_eth_release_get = false;

esp_err_t ethernet_share_start_client(void) {
  assert(t_crit_depth == 0);
  pthread_mutex_lock(&s_mock_mu);
  ++s_eth_start_calls;
  if (s_eth_pause_in_start) {
    s_eth_pause_in_start = false;
    s_eth_in_start = true;
    pthread_cond_broadcast(&s_mock_cond);
    while (!s_eth_release_start) {
      pthread_cond_wait(&s_mock_cond, &s_mock_mu);
    }
    s_eth_in_start = false;
  }

  esp_err_t ret = s_eth_start_ret;
  if (ret == ESP_OK) {
    if (s_eth_running) {
      ret = ESP_ERR_INVALID_STATE;
      if (s_eth_flip_idle_exit) {
        s_eth_flip_idle_exit = false;
        s_eth_running = false;
        if (s_eth_switch_hotspot_on_delay) {
          s_eth_switch_hotspot_on_delay = false;
          s_eth_running = true;
          s_eth_snap.mode = ETHERNET_SHARE_MODE_HOTSPOT;
          s_eth_snap.state = ETHERNET_SHARE_ONLINE;
        }
      }
    } else {
      s_eth_running = true;
      s_eth_snap.mode = ETHERNET_SHARE_MODE_CLIENT;
      s_eth_snap.state = s_eth_start_state;
      if (s_eth_hotspot_after_start) {
        s_eth_hotspot_after_start = false;
        s_eth_snap.mode = ETHERNET_SHARE_MODE_HOTSPOT;
        s_eth_snap.state = ETHERNET_SHARE_ONLINE;
      }
    }
  }
  pthread_mutex_unlock(&s_mock_mu);
  return ret;
}

void ethernet_share_stop(void) {
  assert(t_crit_depth == 0);
  pthread_mutex_lock(&s_mock_mu);
  ++s_eth_stop_calls;
  if (s_eth_pause_in_stop) {
    s_eth_pause_in_stop = false;
    s_eth_in_stop = true;
    pthread_cond_broadcast(&s_mock_cond);
    while (!s_eth_release_stop) {
      pthread_cond_wait(&s_mock_cond, &s_mock_mu);
    }
    s_eth_in_stop = false;
  }
  s_eth_running = false;
  s_eth_snap.state = ETHERNET_SHARE_IDLE;
  pthread_mutex_unlock(&s_mock_mu);
}

void ethernet_share_get(ethernet_share_snapshot_t *out) {
  assert(t_crit_depth == 0);
  if (out != NULL) {
    pthread_mutex_lock(&s_mock_mu);
    *out = s_eth_snap;
    if (s_eth_pause_in_get) {
      s_eth_pause_in_get = false;
      s_eth_in_get = true;
      pthread_cond_broadcast(&s_mock_cond);
      while (!s_eth_release_get) {
        pthread_cond_wait(&s_mock_cond, &s_mock_mu);
      }
      s_eth_in_get = false;
    }
    pthread_mutex_unlock(&s_mock_mu);
  }
}

/* Mock spi_netdiag backend */
static int s_spi_get_if_calls = 0;
static int s_spi_start_calls = 0;
static int s_spi_poll_calls = 0;
static int s_spi_cancel_calls = 0;
static int g_active_c5_jobs = 0;
static uint32_t s_last_cancelled_job_id = 0;

static esp_err_t s_spi_get_if_ret = ESP_OK;
static spi_netdiag_if_info_t s_spi_if_info = {0};
static esp_err_t s_spi_start_ret = ESP_OK;
static uint32_t s_next_job_id = 40;
static uint16_t s_active_cmd = 0;
static int s_polls_before_done = 1;
static spi_netdiag_status_t s_mock_status = {0};
static void *s_unbind_on_spi_start_task = NULL;
static bool s_spi_pause_on_first_start = false;
static bool s_spi_in_start = false;
static bool s_spi_release_start = false;
static bool s_spi_pause_in_cancel = false;
static bool s_spi_in_cancel = false;
static bool s_spi_release_cancel = false;

esp_err_t spi_netdiag_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info) {
  assert(t_crit_depth == 0);
  pthread_mutex_lock(&s_mock_mu);
  ++s_spi_get_if_calls;
  esp_err_t ret = s_spi_get_if_ret;
  if (ret == ESP_OK) {
    *out_info = s_spi_if_info;
    out_info->if_id = if_id;
  }
  pthread_mutex_unlock(&s_mock_mu);
  return ret;
}

esp_err_t spi_netdiag_start_job(spi_id_t cmd,
                                const void *req,
                                uint8_t req_len,
                                uint32_t *out_job_id) {
  assert(t_crit_depth == 0);
  assert(req != NULL && req_len > 0);
  pthread_mutex_lock(&s_mock_mu);
  ++s_spi_start_calls;
  if (s_spi_start_ret != ESP_OK) {
    esp_err_t ret = s_spi_start_ret;
    pthread_mutex_unlock(&s_mock_mu);
    return ret;
  }
  s_active_cmd = (uint16_t)cmd;
  uint32_t id = ++s_next_job_id;
  *out_job_id = id;
  ++g_active_c5_jobs;

  void *unbind_task = s_unbind_on_spi_start_task;
  s_unbind_on_spi_start_task = NULL;

  bool should_pause = s_spi_pause_on_first_start;
  s_spi_pause_on_first_start = false;
  if (should_pause) {
    s_spi_in_start = true;
    pthread_cond_broadcast(&s_mock_cond);
    while (!s_spi_release_start) {
      pthread_cond_wait(&s_mock_cond, &s_mock_mu);
    }
    s_spi_in_start = false;
  }
  pthread_mutex_unlock(&s_mock_mu);

  if (unbind_task != NULL) {
    tos_app_ctx_unbind(unbind_task);
  }
  return ESP_OK;
}

esp_err_t spi_netdiag_poll_job(uint32_t job_id, spi_netdiag_status_t *out_status) {
  assert(t_crit_depth == 0);
  pthread_mutex_lock(&s_mock_mu);
  ++s_spi_poll_calls;
  *out_status = s_mock_status;
  out_status->job_id = job_id;
  out_status->cmd = s_active_cmd;
  if (s_spi_poll_calls < s_polls_before_done) {
    out_status->state = SPI_NETDIAG_JOB_RUNNING;
  } else if (out_status->state == SPI_NETDIAG_JOB_DONE ||
             out_status->state == SPI_NETDIAG_JOB_CANCELLED ||
             out_status->state == SPI_NETDIAG_JOB_ERROR) {
    if (g_active_c5_jobs > 0) {
      --g_active_c5_jobs;
    }
  }
  pthread_mutex_unlock(&s_mock_mu);
  return ESP_OK;
}

esp_err_t spi_netdiag_cancel(uint32_t job_id) {
  assert(t_crit_depth == 0);
  pthread_mutex_lock(&s_mock_mu);
  ++s_spi_cancel_calls;
  if (s_spi_pause_in_cancel) {
    s_spi_pause_in_cancel = false;
    s_spi_in_cancel = true;
    pthread_cond_broadcast(&s_mock_cond);
    while (!s_spi_release_cancel) {
      pthread_cond_wait(&s_mock_cond, &s_mock_mu);
    }
    s_spi_in_cancel = false;
  }
  s_last_cancelled_job_id = job_id;
  if (g_active_c5_jobs > 0) {
    --g_active_c5_jobs;
  }
  pthread_mutex_unlock(&s_mock_mu);
  return ESP_OK;
}

static void reset_mocks(void) {
  pthread_mutex_lock(&s_mock_mu);
  s_stop_flag = 0;
  s_now_us = 0;
  s_stop_on_delay = false;
  s_unbind_on_delay_task = NULL;
  s_eth_pause_in_delay = false;
  s_eth_in_delay = false;
  s_eth_release_delay = false;
  s_eth_switch_hotspot_on_delay = false;
  s_eth_start_calls = 0;
  s_eth_stop_calls = 0;
  s_eth_start_ret = ESP_OK;
  s_eth_running = false;
  s_eth_start_state = ETHERNET_SHARE_ONLINE;
  memset(&s_eth_snap, 0, sizeof(s_eth_snap));
  s_eth_pause_in_start = false;
  s_eth_in_start = false;
  s_eth_release_start = false;
  s_eth_flip_idle_exit = false;
  s_eth_hotspot_after_start = false;
  s_eth_pause_in_stop = false;
  s_eth_in_stop = false;
  s_eth_release_stop = false;
  s_eth_pause_in_get = false;
  s_eth_in_get = false;
  s_eth_release_get = false;
  s_spi_get_if_calls = 0;
  s_spi_start_calls = 0;
  s_spi_poll_calls = 0;
  s_spi_cancel_calls = 0;
  g_active_c5_jobs = 0;
  s_last_cancelled_job_id = 0;
  s_spi_get_if_ret = ESP_OK;
  memset(&s_spi_if_info, 0, sizeof(s_spi_if_info));
  s_spi_start_ret = ESP_OK;
  s_polls_before_done = 1;
  memset(&s_mock_status, 0, sizeof(s_mock_status));
  s_unbind_on_spi_start_task = NULL;
  s_spi_pause_on_first_start = false;
  s_spi_in_start = false;
  s_spi_release_start = false;
  s_spi_pause_in_cancel = false;
  s_spi_in_cancel = false;
  s_spi_release_cancel = false;
  pthread_mutex_unlock(&s_mock_mu);
}

static void assert_all_denied(const tos_netdiag_api_t *nd, esp_err_t expected_err) {
  tos_netdiag_if_info_t info = {0};
  tos_netdiag_ping_cfg_t ping_cfg = {
      .iface = TOS_NETDIAG_IF_WIFI_STA,
      .count = 1,
      .target_ip = 0x01010101u,
      .timeout_ms = 500,
  };
  tos_netdiag_ping_res_t ping_res = {0};
  tos_netdiag_trace_cfg_t trace_cfg = {
      .iface = TOS_NETDIAG_IF_WIFI_STA,
      .max_hops = 3,
      .timeout_ms = 500,
      .target_ip = 0x01010101u,
  };
  tos_netdiag_trace_res_t trace_res = {0};
  tos_netdiag_dns_cfg_t dns_cfg = {
      .iface = TOS_NETDIAG_IF_WIFI_STA,
      .timeout_ms = 500,
      .dns_server_ip = 0x01010101u,
      .domain = "example.com",
  };
  tos_netdiag_dns_res_t dns_res = {0};
  tos_netdiag_pmtu_cfg_t pmtu_cfg = {
      .iface = TOS_NETDIAG_IF_WIFI_STA,
      .min_mtu = 576,
      .max_mtu = 1500,
      .timeout_ms = 500,
      .target_ip = 0x01010101u,
  };
  tos_netdiag_pmtu_res_t pmtu_res = {0};

  int prev_calls = s_eth_start_calls + s_eth_stop_calls + s_spi_get_if_calls + s_spi_start_calls;
  assert(nd->eth_client_start() == expected_err);
  assert(nd->eth_client_stop() == expected_err);
  assert(nd->get_if_info(TOS_NETDIAG_IF_WIFI_STA, &info) == expected_err);
  assert(nd->ping(&ping_cfg, &ping_res) == expected_err);
  assert(nd->discover_hops(&trace_cfg, &trace_res) == expected_err);
  assert(nd->dns_lookup(&dns_cfg, &dns_res) == expected_err);
  assert(nd->probe_pmtu(&pmtu_cfg, &pmtu_res) == expected_err);
  int after_calls = s_eth_start_calls + s_eth_stop_calls + s_spi_get_if_calls + s_spi_start_calls;
  assert(after_calls == prev_calls);
}

typedef struct {
  const tos_netdiag_api_t *nd;
  void *task;
  esp_err_t rc;
} eth_thread_arg_t;

static void *eth_start_worker(void *raw) {
  eth_thread_arg_t *arg = raw;
  t_thread_task = arg->task;
  arg->rc = arg->nd->eth_client_start();
  t_thread_task = NULL;
  return NULL;
}

typedef struct {
  const tos_netdiag_api_t *nd;
  void *task;
  tos_netdiag_ping_cfg_t cfg;
  tos_netdiag_ping_res_t res;
  esp_err_t rc;
} ping_thread_arg_t;

static void *ping_worker(void *raw) {
  ping_thread_arg_t *arg = raw;
  t_thread_task = arg->task;
  arg->rc = arg->nd->ping(&arg->cfg, &arg->res);
  t_thread_task = NULL;
  return NULL;
}

typedef struct {
  void *task;
  bool set_stop;
  bool entered;
  bool done;
} force_kill_arg_t;

static void simulate_force_kill_stop(void *task, bool set_stop) {
  if (set_stop) {
    pthread_mutex_lock(&s_mock_mu);
    s_stop_flag = 1;
    pthread_mutex_unlock(&s_mock_mu);
  }
  assert(host_local_rf_lock(3000));
  host_local_rf_unlock();
  tos_app_ctx_unbind(task);
}

static void *force_kill_worker(void *raw) {
  force_kill_arg_t *arg = raw;
  pthread_mutex_lock(&s_mock_mu);
  if (arg->set_stop) {
    s_stop_flag = 1;
  }
  arg->entered = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(host_local_rf_lock(3000));
  host_local_rf_unlock();
  tos_app_ctx_unbind(arg->task);

  pthread_mutex_lock(&s_mock_mu);
  arg->done = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);
  return NULL;
}

static void *cancel_owner_worker(void *raw) {
  tos_api_netdiag_cancel_owner(raw);
  return NULL;
}

int main(void) {
  const tos_netdiag_api_t *nd = &tos_netdiag_api_impl;
  int dummy_task_a = 1;
  int dummy_task_b = 2;
  void *task_a = &dummy_task_a;
  void *task_b = &dummy_task_b;
  bool stop_a = false;
  bool stop_b = false;

  tos_app_ctx_t ctx_no_cap = {.granted_caps = TOS_CAP_UI, .stop = &stop_a};
  tos_app_ctx_t ctx_a = {.granted_caps = TOS_CAP_NET_DIAG, .stop = &stop_a};
  tos_app_ctx_t ctx_b = {.granted_caps = TOS_CAP_NET_DIAG, .stop = &stop_b};

  /* 1. Unbound task denied */
  reset_mocks();
  s_current_task = task_a;
  assert_all_denied(nd, ESP_ERR_NOT_SUPPORTED);

  /* 2. Bound task without TOS_CAP_NET_DIAG denied */
  assert(tos_app_ctx_bind(task_a, &ctx_no_cap) == ESP_OK);
  assert_all_denied(nd, ESP_ERR_NOT_SUPPORTED);

  /* 3. should_stop() enforced across all 7 calls */
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  stop_a = true;
  assert_all_denied(nd, ESP_ERR_INVALID_STATE);
  stop_a = false;

  /* 4. Argument validation (ESP_ERR_INVALID_ARG) */
  tos_netdiag_if_info_t info = {0};
  assert(nd->get_if_info((tos_netdiag_if_t)TOS_NETDIAG_IF_COUNT, &info) == ESP_ERR_INVALID_ARG);
  assert(nd->get_if_info(TOS_NETDIAG_IF_WIFI_STA, NULL) == ESP_ERR_INVALID_ARG);

  tos_netdiag_ping_res_t ping_res = {.sent = 99};
  tos_netdiag_ping_cfg_t ping_cfg = {
      .iface = TOS_NETDIAG_IF_WIFI_STA,
      .count = 2,
      .target_ip = 0x08080808u,
      .timeout_ms = 200,
  };
  assert(nd->ping(NULL, &ping_res) == ESP_ERR_INVALID_ARG && ping_res.sent == 0);
  assert(nd->ping(&ping_cfg, NULL) == ESP_ERR_INVALID_ARG);
  ping_cfg.count = 0;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_ERR_INVALID_ARG);
  ping_cfg.count = 2;
  ping_cfg.target_ip = 0;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_ERR_INVALID_ARG);
  ping_cfg.target_ip = 0x08080808u;
  ping_cfg.timeout_ms = 0;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_ERR_INVALID_ARG);
  ping_cfg.timeout_ms = 200;
  ping_cfg.size = 1473;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_ERR_INVALID_ARG);
  ping_cfg.size = 0;
  ping_cfg.iface = TOS_NETDIAG_IF_COUNT;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_ERR_INVALID_ARG);

  tos_netdiag_trace_res_t trace_res = {.hop_count = 9};
  tos_netdiag_trace_cfg_t trace_cfg = {
      .iface = TOS_NETDIAG_IF_WIFI_STA,
      .max_hops = 3,
      .timeout_ms = 200,
      .target_ip = 0x01010101u,
  };
  assert(nd->discover_hops(NULL, &trace_res) == ESP_ERR_INVALID_ARG && trace_res.hop_count == 0);
  trace_cfg.max_hops = 0;
  assert(nd->discover_hops(&trace_cfg, &trace_res) == ESP_ERR_INVALID_ARG);
  trace_cfg.max_hops = TOS_NETDIAG_MAX_HOPS + 1;
  assert(nd->discover_hops(&trace_cfg, &trace_res) == ESP_ERR_INVALID_ARG);

  tos_netdiag_dns_res_t dns_res = {.addr_count = 2};
  tos_netdiag_dns_cfg_t dns_cfg = {
      .iface = TOS_NETDIAG_IF_WIFI_STA,
      .timeout_ms = 200,
      .dns_server_ip = 0x01010101u,
      .domain = "example.com",
  };
  assert(nd->dns_lookup(NULL, &dns_res) == ESP_ERR_INVALID_ARG && dns_res.addr_count == 0);
  dns_cfg.domain[0] = '\0';
  assert(nd->dns_lookup(&dns_cfg, &dns_res) == ESP_ERR_INVALID_ARG);
  memset(dns_cfg.domain, 'a', sizeof(dns_cfg.domain));
  assert(nd->dns_lookup(&dns_cfg, &dns_res) == ESP_ERR_INVALID_ARG);
  snprintf(dns_cfg.domain, sizeof(dns_cfg.domain), "example.com");
  dns_cfg.dns_server_ip = 0;
  assert(nd->dns_lookup(&dns_cfg, &dns_res) == ESP_ERR_INVALID_ARG);

  tos_netdiag_pmtu_res_t pmtu_res = {.pmtu = 1234};
  tos_netdiag_pmtu_cfg_t pmtu_cfg = {
      .iface = TOS_NETDIAG_IF_WIFI_STA,
      .min_mtu = 1400,
      .max_mtu = 1200,
      .timeout_ms = 200,
      .target_ip = 0x01010101u,
  };
  assert(nd->probe_pmtu(NULL, &pmtu_res) == ESP_ERR_INVALID_ARG && pmtu_res.pmtu == 0);
  assert(nd->probe_pmtu(&pmtu_cfg, &pmtu_res) == ESP_ERR_INVALID_ARG);
  pmtu_cfg.min_mtu = 0;
  pmtu_cfg.max_mtu = 1500;
  assert(nd->probe_pmtu(&pmtu_cfg, &pmtu_res) == ESP_ERR_INVALID_ARG);
  assert(s_spi_start_calls == 0);

  /* 5. Happy paths + field translation */
  reset_mocks();
  s_spi_if_info.link_up = 1;
  s_spi_if_info.netif_up = 1;
  s_spi_if_info.dhcp_state = SPI_NETDIAG_DHCP_BOUND;
  s_spi_if_info.has_dns = 1;
  s_spi_if_info.ip = 0x0a000002u;
  s_spi_if_info.gw = 0x0a000001u;
  s_spi_if_info.dns1 = 0x01010101u;
  s_spi_if_info.mtu = 1500;
  s_eth_snap.state = ETHERNET_SHARE_DHCP;
  s_eth_snap.error = ESP_ERR_TIMEOUT;

  assert(nd->get_if_info(TOS_NETDIAG_IF_WIFI_STA, &info) == ESP_OK);
  assert(info.if_id == TOS_NETDIAG_IF_WIFI_STA && info.link_up && info.netif_up && info.has_dns);
  assert(info.ip == 0x0a000002u && info.gw == 0x0a000001u && info.mtu == 1500);
  assert(info.eth_state == 0 && info.eth_error == 0);

  assert(nd->get_if_info(TOS_NETDIAG_IF_USB_ETH, &info) == ESP_OK);
  assert(info.if_id == TOS_NETDIAG_IF_USB_ETH);
  assert(info.eth_state == TOS_NETDIAG_ETH_DHCP && info.eth_error == ESP_ERR_TIMEOUT);

  s_mock_status.state = SPI_NETDIAG_JOB_DONE;
  s_mock_status.result.ping.sent = 3;
  s_mock_status.result.ping.received = 3;
  s_mock_status.result.ping.rtt_avg_us = 4200;
  s_mock_status.result.ping.last_responder_ip = 0x08080808u;
  ping_cfg.iface = TOS_NETDIAG_IF_WIFI_STA;
  ping_cfg.count = 3;
  ping_cfg.target_ip = 0x08080808u;
  ping_cfg.timeout_ms = 200;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_OK);
  assert(ping_res.sent == 3 && ping_res.received == 3 && ping_res.rtt_avg_us == 4200);
  assert(g_active_c5_jobs == 0);

  s_spi_poll_calls = 0;
  memset(&s_mock_status, 0, sizeof(s_mock_status));
  s_mock_status.state = SPI_NETDIAG_JOB_DONE;
  s_mock_status.result.trace.hop_count = 2;
  s_mock_status.result.trace.target_reached = 1;
  s_mock_status.result.trace.hops[0].hop_ttl = 1;
  s_mock_status.result.trace.hops[0].reached = 1;
  s_mock_status.result.trace.hops[0].is_private = 1;
  s_mock_status.result.trace.hops[0].responder_ip = 0x0100a8c0u;
  s_mock_status.result.trace.hops[1].hop_ttl = 2;
  s_mock_status.result.trace.hops[1].reached = 1;
  s_mock_status.result.trace.hops[1].responder_ip = 0x01010101u;
  trace_cfg.max_hops = 4;
  assert(nd->discover_hops(&trace_cfg, &trace_res) == ESP_OK);
  assert(trace_res.hop_count == 2 && trace_res.target_reached);
  assert(trace_res.hops[0].is_private && !trace_res.hops[1].is_private);

  s_spi_poll_calls = 0;
  memset(&s_mock_status, 0, sizeof(s_mock_status));
  s_mock_status.state = SPI_NETDIAG_JOB_DONE;
  s_mock_status.result.dns.rcode = 0;
  s_mock_status.result.dns.addr_count = 1;
  s_mock_status.result.dns.addrs[0] = 0x5db8d822u;
  dns_cfg.dns_server_ip = 0x01010101u;
  snprintf(dns_cfg.domain, sizeof(dns_cfg.domain), "example.com");
  assert(nd->dns_lookup(&dns_cfg, &dns_res) == ESP_OK);
  assert(dns_res.addr_count == 1 && dns_res.addrs[0] == 0x5db8d822u);

  s_spi_poll_calls = 0;
  memset(&s_mock_status, 0, sizeof(s_mock_status));
  s_mock_status.state = SPI_NETDIAG_JOB_DONE;
  s_mock_status.result.pmtu.pmtu = 1492;
  s_mock_status.result.pmtu.if_mtu = 1500;
  s_mock_status.result.pmtu.frag_needed_mtu = 1492;
  s_mock_status.result.pmtu.probes_sent = 6;
  pmtu_cfg.min_mtu = 576;
  pmtu_cfg.max_mtu = 1500;
  assert(nd->probe_pmtu(&pmtu_cfg, &pmtu_res) == ESP_OK);
  assert(pmtu_res.pmtu == 1492 && pmtu_res.probes_sent == 6);

  /* Error propagation clears output */
  s_spi_poll_calls = 0;
  memset(&s_mock_status, 0, sizeof(s_mock_status));
  s_mock_status.state = SPI_NETDIAG_JOB_ERROR;
  s_mock_status.error = ESP_ERR_TIMEOUT;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_ERR_TIMEOUT && ping_res.sent == 0);
  assert(g_active_c5_jobs == 0);

  /* Corrupt C5 hop_count / addr_count bounds rejected with ESP_ERR_INVALID_RESPONSE */
  memset(&s_mock_status, 0, sizeof(s_mock_status));
  s_mock_status.state = SPI_NETDIAG_JOB_DONE;
  s_mock_status.result.trace.hop_count = TOS_NETDIAG_MAX_HOPS + 1u;
  assert(nd->discover_hops(&trace_cfg, &trace_res) == ESP_ERR_INVALID_RESPONSE);
  assert(trace_res.hop_count == 0);

  memset(&s_mock_status, 0, sizeof(s_mock_status));
  s_mock_status.state = SPI_NETDIAG_JOB_DONE;
  s_mock_status.result.dns.addr_count = TOS_NETDIAG_DNS_ADDRS_MAX + 1u;
  assert(nd->dns_lookup(&dns_cfg, &dns_res) == ESP_ERR_INVALID_RESPONSE);
  assert(dns_res.addr_count == 0);

  /* 6. Mid-poll should_stop() aborts & cancels active C5 job */
  reset_mocks();
  s_polls_before_done = 5;
  s_stop_on_delay = true;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_ERR_INVALID_STATE);
  assert(s_spi_cancel_calls == 1 && s_last_cancelled_job_id == s_next_job_id);
  assert(g_active_c5_jobs == 0);
  s_stop_flag = 0;

  /* 7. Force-kill / unbind mid-job calls tos_api_netdiag_cancel_owner & cancels C5 job */
  reset_mocks();
  s_polls_before_done = 5;
  s_unbind_on_delay_task = task_a;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_ERR_INVALID_STATE);
  assert(s_spi_cancel_calls == 1 && s_last_cancelled_job_id == s_next_job_id);
  assert(g_active_c5_jobs == 0);

  /* Re-bind task_a and verify job slot is clean */
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  reset_mocks();
  s_mock_status.state = SPI_NETDIAG_JOB_DONE;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_OK);

  /* 8. Ethernet client ownership, hotspot collision, stale recovery, bind/unbind cleanup */
  reset_mocks();
  s_eth_start_ret = ESP_ERR_INVALID_STATE; /* hotspot running */
  assert(nd->eth_client_start() == ESP_ERR_INVALID_STATE);
  assert(s_eth_start_calls == 1);
  /* Unbind after failed start must NOT call ethernet_share_stop() */
  tos_app_ctx_unbind(task_a);
  assert(s_eth_stop_calls == 0);

  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  assert(tos_app_ctx_bind(task_b, &ctx_b) == ESP_OK);

  reset_mocks();
  assert(nd->eth_client_start() == ESP_OK);
  assert(s_eth_start_calls == 1);

  /* Cross-owner task_b cannot start or stop task_a's Ethernet client */
  s_current_task = task_b;
  assert(nd->eth_client_start() == ESP_ERR_INVALID_STATE);
  assert(nd->eth_client_stop() == ESP_ERR_INVALID_STATE);
  assert(s_eth_stop_calls == 0);

  /* Owner task_a stops cleanly, allowing task_b to start */
  s_current_task = task_a;
  assert(nd->eth_client_stop() == ESP_OK);
  assert(s_eth_stop_calls == 1);

  s_current_task = task_b;
  assert(nd->eth_client_start() == ESP_OK);
  assert(s_eth_start_calls == 2);

  /* Stale owner recovery after internal error */
  s_eth_snap.state = ETHERNET_SHARE_ERROR;
  s_eth_running = false;
  assert(nd->eth_client_start() == ESP_OK);
  assert(s_eth_start_calls == 3);

  /* Unbind task_b cancels Ethernet client automatically */
  tos_app_ctx_unbind(task_b);
  assert(s_eth_stop_calls == 2);

  /* Bind (rebind) on task_a cancels stale ownership automatically */
  s_current_task = task_a;
  assert(nd->eth_client_start() == ESP_OK);
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  assert(s_eth_stop_calls == 3);

  tos_app_ctx_unbind(task_a);

  /* 9. Regression (Bug D): Concurrent cancel_owner() during ethernet_share_start_client() */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_eth_pause_in_start = true;
  eth_thread_arg_t eth_arg = {.nd = nd, .task = task_a, .rc = ESP_FAIL};
  pthread_t th_eth;
  assert(pthread_create(&th_eth, NULL, eth_start_worker, &eth_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_eth_in_start) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  pthread_mutex_unlock(&s_mock_mu);

  /* Must NOT deadlock while task_a is paused inside ethernet_share_start_client() */
  tos_api_netdiag_cancel_owner(task_a);

  pthread_mutex_lock(&s_mock_mu);
  s_eth_release_start = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_eth, NULL) == 0);
  assert(eth_arg.rc == ESP_ERR_INVALID_STATE);
  assert(s_eth_start_calls == 1);
  assert(s_eth_stop_calls == 1);
  assert(!s_eth_running && s_eth_snap.state == ETHERNET_SHARE_IDLE);
  s_current_task = task_a;
  assert(nd->eth_client_stop() == ESP_ERR_INVALID_STATE);
  tos_app_ctx_unbind(task_a);

  /* 10. Regression (Bug C): Concurrent unbind / cancel_owner during spi_netdiag_start_job() */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_current_task = task_a;
  s_unbind_on_spi_start_task = task_a;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_ERR_INVALID_STATE);
  assert(s_spi_start_calls == 1);
  assert(s_spi_cancel_calls == 1);
  assert(s_last_cancelled_job_id == s_next_job_id);
  assert(g_active_c5_jobs == 0);

  /* Also verify multi-thread Bug C where task_b takes slot before task_a hits cleanup */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_spi_pause_on_first_start = true;
  ping_thread_arg_t ping_arg = {
      .nd = nd,
      .task = task_a,
      .cfg = ping_cfg,
      .rc = ESP_FAIL,
  };
  pthread_t th_ping;
  assert(pthread_create(&th_ping, NULL, ping_worker, &ping_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_spi_in_start) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  uint32_t job_a = s_next_job_id;
  pthread_mutex_unlock(&s_mock_mu);

  /* Unbind task_a while job_a is not yet published; task_b serializes on host_local_rf_lock */
  tos_app_ctx_unbind(task_a);
  assert(tos_app_ctx_bind(task_b, &ctx_b) == ESP_OK);
  ping_thread_arg_t ping_b_arg = {
      .nd = nd,
      .task = task_b,
      .cfg = ping_cfg,
      .rc = ESP_FAIL,
  };
  pthread_t th_ping_b;
  pthread_mutex_lock(&s_mock_mu);
  s_mock_status.state = SPI_NETDIAG_JOB_DONE;
  pthread_mutex_unlock(&s_mock_mu);
  assert(pthread_create(&th_ping_b, NULL, ping_worker, &ping_b_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  s_spi_release_start = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_ping, NULL) == 0);
  assert(pthread_join(th_ping_b, NULL) == 0);
  assert(ping_arg.rc == ESP_ERR_INVALID_STATE);
  assert(ping_b_arg.rc == ESP_OK);
  assert(s_spi_cancel_calls == 1);
  assert(s_last_cancelled_job_id == job_a);
  assert(g_active_c5_jobs == 0);
  tos_app_ctx_unbind(task_b);

  /* 11. Regression (Bug B): Stale s_eth_owner must never hijack or kill UI Hotspot */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_current_task = task_a;
  assert(nd->eth_client_start() == ESP_OK);

  /* Client errors and UI starts Hotspot */
  s_eth_snap.mode = ETHERNET_SHARE_MODE_HOTSPOT;
  s_eth_snap.state = ETHERNET_SHARE_ONLINE;
  s_eth_running = true;
  assert(nd->eth_client_start() == ESP_ERR_INVALID_STATE);
  assert(s_eth_stop_calls == 0 && s_eth_running);
  assert(s_eth_snap.mode == ETHERNET_SHARE_MODE_HOTSPOT);

  /* Re-establish stale owner -> eth_client_stop() must NOT stop UI Hotspot */
  reset_mocks();
  assert(nd->eth_client_start() == ESP_OK);
  s_eth_snap.mode = ETHERNET_SHARE_MODE_HOTSPOT;
  s_eth_snap.state = ETHERNET_SHARE_ONLINE;
  s_eth_running = true;
  assert(nd->eth_client_stop() == ESP_ERR_INVALID_STATE);
  assert(s_eth_stop_calls == 0 && s_eth_running);
  assert(s_eth_snap.mode == ETHERNET_SHARE_MODE_HOTSPOT);

  /* Re-establish stale owner -> tos_app_ctx_unbind() must NOT stop UI Hotspot */
  reset_mocks();
  assert(nd->eth_client_start() == ESP_OK);
  s_eth_snap.mode = ETHERNET_SHARE_MODE_HOTSPOT;
  s_eth_snap.state = ETHERNET_SHARE_ONLINE;
  s_eth_running = true;
  tos_app_ctx_unbind(task_a);
  assert(s_eth_stop_calls == 0 && s_eth_running);
  assert(s_eth_snap.mode == ETHERNET_SHARE_MODE_HOTSPOT);

  /* 12. Regression (Bug A): Double eth_client_start() in IDLE startup preserves ownership */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_current_task = task_a;
  s_eth_start_state = ETHERNET_SHARE_IDLE;
  assert(nd->eth_client_start() == ESP_OK);
  assert(s_eth_running && s_eth_snap.mode == ETHERNET_SHARE_MODE_CLIENT);
  assert(s_eth_snap.state == ETHERNET_SHARE_IDLE);

  /* Second start while still in IDLE startup must return ESP_OK & retain s_eth_owner */
  assert(nd->eth_client_start() == ESP_OK);
  assert(s_eth_running);
  assert(nd->eth_client_stop() == ESP_OK);
  assert(s_eth_stop_calls == 1 && !s_eth_running);

  /* Repeat double start in IDLE and verify unbind stops client cleanly */
  assert(nd->eth_client_start() == ESP_OK);
  assert(nd->eth_client_start() == ESP_OK);
  tos_app_ctx_unbind(task_a);
  assert(s_eth_stop_calls == 2 && !s_eth_running);

  /* 13a. Force-kill quiesce (tos_app_mgr_stop) during nd_eth_client_start() */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_eth_pause_in_start = true;
  eth_arg = (eth_thread_arg_t){.nd = nd, .task = task_a, .rc = ESP_FAIL};
  assert(pthread_create(&th_eth, NULL, eth_start_worker, &eth_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_eth_in_start) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  pthread_mutex_unlock(&s_mock_mu);

  force_kill_arg_t kill_arg = {.task = task_a, .set_stop = false, .entered = false, .done = false};
  pthread_t th_kill;
  assert(pthread_create(&th_kill, NULL, force_kill_worker, &kill_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!kill_arg.entered) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  assert(!kill_arg.done); /* Must quiesce on host_local_rf_lock until task_a finishes start */
  s_eth_release_start = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_eth, NULL) == 0);
  assert(pthread_join(th_kill, NULL) == 0);
  assert(eth_arg.rc == ESP_OK);
  assert(s_eth_stop_calls == 1 && !s_eth_running);

  /* 13b. Non-resuming force-kill simulation during vTaskDelay yield + task_b immediate start */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  assert(tos_app_ctx_bind(task_b, &ctx_b) == ESP_OK);
  s_current_task = task_a;
  s_eth_start_state = ETHERNET_SHARE_IDLE;
  assert(nd->eth_client_start() == ESP_OK);

  s_eth_pause_in_delay = true;
  eth_arg = (eth_thread_arg_t){.nd = nd, .task = task_a, .rc = ESP_FAIL};
  assert(pthread_create(&th_eth, NULL, eth_start_worker, &eth_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_eth_in_delay) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  pthread_mutex_unlock(&s_mock_mu);

  /* Simulate tos_app_mgr_stop() while task_a is suspended in vTaskDelay (without resuming it) */
  simulate_force_kill_stop(task_a, false);
  assert(s_eth_stop_calls == 1 && !s_eth_running);

  /* task_b starts immediately BEFORE task_a ever resumes */
  s_current_task = task_b;
  s_eth_start_state = ETHERNET_SHARE_ONLINE;
  assert(nd->eth_client_start() == ESP_OK);
  assert(s_eth_running && s_eth_snap.mode == ETHERNET_SHARE_MODE_CLIENT);

  /* Late resume of task_a cannot clobber task_b */
  pthread_mutex_lock(&s_mock_mu);
  s_eth_release_delay = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_eth, NULL) == 0);
  assert(eth_arg.rc == ESP_ERR_INVALID_STATE);
  assert(s_eth_running && s_eth_stop_calls == 1);
  assert(nd->eth_client_stop() == ESP_OK);
  assert(s_eth_stop_calls == 2 && !s_eth_running);
  tos_app_ctx_unbind(task_b);

  /* 13c. Force-kill quiesce during run_app_job() start window */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_spi_pause_on_first_start = true;
  s_polls_before_done = 5;
  ping_arg = (ping_thread_arg_t){
      .nd = nd,
      .task = task_a,
      .cfg = ping_cfg,
      .rc = ESP_FAIL,
  };
  assert(pthread_create(&th_ping, NULL, ping_worker, &ping_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_spi_in_start) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  pthread_mutex_unlock(&s_mock_mu);

  kill_arg = (force_kill_arg_t){.task = task_a, .set_stop = true, .entered = false, .done = false};
  assert(pthread_create(&th_kill, NULL, force_kill_worker, &kill_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!kill_arg.entered) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  assert(!kill_arg.done);
  s_spi_release_start = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_ping, NULL) == 0);
  assert(pthread_join(th_kill, NULL) == 0);
  assert(ping_arg.rc == ESP_ERR_INVALID_STATE);
  assert(s_spi_cancel_calls == 1 && g_active_c5_jobs == 0);

  /* 14a. Edge 1b-client: delayed stop in nd_eth_client_start() cannot kill task_b */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  assert(tos_app_ctx_bind(task_b, &ctx_b) == ESP_OK);
  s_eth_pause_in_start = true;
  eth_arg = (eth_thread_arg_t){.nd = nd, .task = task_a, .rc = ESP_FAIL};
  assert(pthread_create(&th_eth, NULL, eth_start_worker, &eth_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_eth_in_start) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  pthread_mutex_unlock(&s_mock_mu);

  tos_api_netdiag_cancel_owner(task_a);

  pthread_mutex_lock(&s_mock_mu);
  s_eth_pause_in_stop = true;
  s_eth_release_start = true;
  pthread_cond_broadcast(&s_mock_cond);
  while (!s_eth_in_stop) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  pthread_mutex_unlock(&s_mock_mu);

  /* task_b attempts start while task_a is paused inside ethernet_share_stop() */
  eth_thread_arg_t eth_b_arg = {.nd = nd, .task = task_b, .rc = ESP_FAIL};
  pthread_t th_eth_b;
  assert(pthread_create(&th_eth_b, NULL, eth_start_worker, &eth_b_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  s_eth_release_stop = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_eth, NULL) == 0);
  assert(pthread_join(th_eth_b, NULL) == 0);
  assert(eth_arg.rc == ESP_ERR_INVALID_STATE);
  assert(eth_b_arg.rc == ESP_OK);
  assert(s_eth_running && s_eth_snap.mode == ETHERNET_SHARE_MODE_CLIENT);
  tos_app_ctx_unbind(task_b);
  tos_app_ctx_unbind(task_a);

  /* 14b. Edge 1b-hotspot: cancelled nd_eth_client_start() must not kill UI Hotspot */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_eth_pause_in_start = true;
  eth_arg = (eth_thread_arg_t){.nd = nd, .task = task_a, .rc = ESP_FAIL};
  assert(pthread_create(&th_eth, NULL, eth_start_worker, &eth_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_eth_in_start) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  pthread_mutex_unlock(&s_mock_mu);

  tos_api_netdiag_cancel_owner(task_a);

  pthread_mutex_lock(&s_mock_mu);
  s_eth_hotspot_after_start = true;
  s_eth_release_start = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_eth, NULL) == 0);
  assert(eth_arg.rc == ESP_ERR_INVALID_STATE);
  assert(s_eth_stop_calls == 0 && s_eth_running);
  assert(s_eth_snap.mode == ETHERNET_SHARE_MODE_HOTSPOT);
  tos_app_ctx_unbind(task_a);

  /* 14c. Edge 4-stop-hotspot: nd_eth_client_stop() must not kill UI Hotspot */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_current_task = task_a;
  assert(nd->eth_client_start() == ESP_OK);
  s_eth_snap.mode = ETHERNET_SHARE_MODE_HOTSPOT;
  s_eth_snap.state = ETHERNET_SHARE_ONLINE;
  s_eth_running = true;
  assert(nd->eth_client_stop() == ESP_ERR_INVALID_STATE);
  assert(s_eth_stop_calls == 0 && s_eth_running);
  assert(s_eth_snap.mode == ETHERNET_SHARE_MODE_HOTSPOT);

  /* Verify s_eth_owner & s_eth_stopping cleared cleanly for subsequent start */
  s_eth_running = false;
  s_eth_snap.mode = ETHERNET_SHARE_MODE_CLIENT;
  s_eth_snap.state = ETHERNET_SHARE_IDLE;
  assert(nd->eth_client_start() == ESP_OK);
  assert(nd->eth_client_stop() == ESP_OK);
  tos_app_ctx_unbind(task_a);

  /* 15. Edge 2-IDLE-race: exiting worker through IDLE must restart, not return false OK */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  s_current_task = task_a;
  s_eth_start_state = ETHERNET_SHARE_IDLE;
  assert(nd->eth_client_start() == ESP_OK);
  assert(s_eth_start_calls == 1 && s_eth_running);

  s_eth_flip_idle_exit = true;
  assert(nd->eth_client_start() == ESP_OK);
  assert(s_eth_start_calls == 3 && s_eth_running);
  assert(nd->eth_client_stop() == ESP_OK);
  assert(s_eth_stop_calls == 1 && !s_eth_running);

  /* Edge 2-IDLE-race variant where UI takes over as Hotspot before retry */
  assert(nd->eth_client_start() == ESP_OK);
  s_eth_flip_idle_exit = true;
  s_eth_switch_hotspot_on_delay = true;
  assert(nd->eth_client_start() == ESP_ERR_INVALID_STATE);
  assert(s_eth_running && s_eth_snap.mode == ETHERNET_SHARE_MODE_HOTSPOT);
  assert(s_eth_stop_calls == 1);
  tos_app_ctx_unbind(task_a);

  /* 16. Probe 3B: run_app_job() cleanup host_local_rf_lock timeout must not leak C5 job */
  reset_mocks();
  tos_app_ctx_t ctx_a_global_stop = {.granted_caps = TOS_CAP_NET_DIAG};
  assert(tos_app_ctx_bind(task_a, &ctx_a_global_stop) == ESP_OK);
  s_polls_before_done = 5;
  s_eth_pause_in_delay = true;
  s_spi_pause_in_cancel = true;
  ping_arg = (ping_thread_arg_t){
      .nd = nd,
      .task = task_a,
      .cfg = ping_cfg,
      .rc = ESP_FAIL,
  };
  assert(pthread_create(&th_ping, NULL, ping_worker, &ping_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_eth_in_delay) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  /* Hold host_local_rf_lock > NETDIAG_GATE_MS (simulating tos_app_mgr_stop waiting on bridge) */
  pthread_mutex_unlock(&s_mock_mu);
  assert(host_local_rf_lock(3000));

  pthread_mutex_lock(&s_mock_mu);
  s_stop_flag = 1;
  s_eth_release_delay = true;
  pthread_cond_broadcast(&s_mock_cond);
  while (!s_spi_in_cancel) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  assert(g_active_c5_jobs == 1);
  pthread_mutex_unlock(&s_mock_mu);

  /* tos_app_mgr_stop() releases host_local_rf_lock and unbinds task_a -> must cancel C5 job */
  host_local_rf_unlock();
  tos_app_ctx_unbind(task_a);
  assert(g_active_c5_jobs == 0);

  pthread_mutex_lock(&s_mock_mu);
  s_spi_release_cancel = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_ping, NULL) == 0);
  assert(ping_arg.rc == ESP_ERR_INVALID_STATE);
  assert(g_active_c5_jobs == 0);
  assert(s_spi_cancel_calls == 2);

  /* Slot is clean for task_b */
  pthread_mutex_lock(&s_mock_mu);
  s_stop_flag = 0;
  s_polls_before_done = 1;
  s_mock_status.state = SPI_NETDIAG_JOB_DONE;
  pthread_mutex_unlock(&s_mock_mu);
  assert(tos_app_ctx_bind(task_b, &ctx_b) == ESP_OK);
  s_current_task = task_b;
  assert(nd->ping(&ping_cfg, &ping_res) == ESP_OK);
  assert(g_active_c5_jobs == 0);
  tos_app_ctx_unbind(task_b);

  /* 17. Probe 3A: s_eth_stopping + HOTSPOT TOCTOU must not orphan running client */
  reset_mocks();
  assert(tos_app_ctx_bind(task_a, &ctx_a) == ESP_OK);
  assert(tos_app_ctx_bind(task_b, &ctx_b) == ESP_OK);
  s_eth_pause_in_start = true;
  eth_arg = (eth_thread_arg_t){.nd = nd, .task = task_a, .rc = ESP_FAIL};
  assert(pthread_create(&th_eth, NULL, eth_start_worker, &eth_arg) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_eth_in_start) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  s_eth_pause_in_get = true;
  pthread_mutex_unlock(&s_mock_mu);

  pthread_t th_cancel;
  assert(pthread_create(&th_cancel, NULL, cancel_owner_worker, task_a) == 0);

  pthread_mutex_lock(&s_mock_mu);
  while (!s_eth_in_get) {
    pthread_cond_wait(&s_mock_cond, &s_mock_mu);
  }
  /* Release task_a while cancel_owner() saw HOTSPOT and is paused before clearing stopping */
  s_eth_release_start = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_eth, NULL) == 0);
  assert(eth_arg.rc == ESP_ERR_INVALID_STATE);
  assert(!s_eth_running && s_eth_stop_calls == 1 && s_eth_snap.state == ETHERNET_SHARE_IDLE);

  pthread_mutex_lock(&s_mock_mu);
  s_eth_release_get = true;
  pthread_cond_broadcast(&s_mock_cond);
  pthread_mutex_unlock(&s_mock_mu);

  assert(pthread_join(th_cancel, NULL) == 0);
  assert(!s_eth_running);

  s_current_task = task_b;
  assert(nd->eth_client_start() == ESP_OK);
  assert(s_eth_running && s_eth_snap.mode == ETHERNET_SHARE_MODE_CLIENT);
  assert(nd->eth_client_stop() == ESP_OK);
  assert(!s_eth_running && s_eth_stop_calls == 2);
  tos_app_ctx_unbind(task_b);
  tos_app_ctx_unbind(task_a);

  assert(t_crit_depth == 0);
  assert(t_rf_lock_depth == 0);
  puts("PASS: netdiag ABI permission gating, job cancellation, and ownership lifecycle");
  return 0;
}

#endif /* TEST_NETDIAG_API */

#ifdef TEST_NETDIAG_FS

#include <sys/stat.h>
#include <unistd.h>

#include "tos_api.h"
#include "tos_app_ctx.h"

extern const tos_fs_api_t tos_fs_api_impl;

static tos_app_ctx_t *s_fs_ctx = NULL;
static int s_fs_stop = 0;

tos_app_ctx_t *tos_app_ctx_current(void) {
  return s_fs_ctx;
}

bool tos_app_cap_check(uint32_t cap) {
  if (s_fs_ctx == NULL) {
    return true;
  }
  return (s_fs_ctx->granted_caps & cap) == cap;
}

static int fs_should_stop(void) {
  return s_fs_stop;
}

static const tos_api_t s_fs_api = {
    .abi_major = TOS_ABI_VERSION_MAJOR,
    .abi_minor = TOS_ABI_VERSION_MINOR,
    .should_stop = fs_should_stop,
};

const tos_api_t *tos_api_get(void) {
  return &s_fs_api;
}

int main(void) {
  const tos_fs_api_t *fs = &tos_fs_api_impl;
  const char *sd_root = TOS_FS_SD_ROOT;

  char apps_data_dir[256];
  char target_path[256];
  char nested_path[256];
  char outside_file[256];
  char outside_dir[256];
  char link_file[256];
  char link_dir[256];
  char link_dir_target[256];
  char tmp_link[256];
  char sub_dir[256];
  char bad_path[300];

  snprintf(apps_data_dir, sizeof(apps_data_dir), "%s/apps_data", sd_root);
  snprintf(target_path, sizeof(target_path), "%s/apps_data/targets.cfg", sd_root);
  snprintf(nested_path, sizeof(nested_path), "%s/apps_data/netdiag/targets.cfg", sd_root);
  snprintf(outside_file, sizeof(outside_file), "%s/../outside.txt", sd_root);
  snprintf(outside_dir, sizeof(outside_dir), "%s/../outside_dir", sd_root);
  snprintf(link_file, sizeof(link_file), "%s/apps_data/escape", sd_root);
  snprintf(link_dir, sizeof(link_dir), "%s/apps_data/dir_link", sd_root);
  snprintf(link_dir_target, sizeof(link_dir_target), "%s/apps_data/dir_link/pwn.txt", sd_root);
  snprintf(tmp_link, sizeof(tmp_link), "%s/apps_data/tmp_victim.cfg.tmp", sd_root);
  snprintf(sub_dir, sizeof(sub_dir), "%s/apps_data/netdiag", sd_root);

  /* Seed outside file and dir for symlink escape tests */
  FILE *of = fopen(outside_file, "wb");
  assert(of != NULL);
  assert(fwrite("SECRET", 1, 6, of) == 6);
  fclose(of);
  assert(mkdir(outside_dir, 0755) == 0);

  /* 1. Unbound task denied */
  s_fs_ctx = NULL;
  assert(fs->write_file(target_path, "abc", 3) == ESP_ERR_NOT_SUPPORTED);
  assert(fs->remove_file(target_path) == ESP_ERR_NOT_SUPPORTED);

  /* 2. Missing TOS_CAP_FS_WRITE denied */
  tos_app_ctx_t ctx_ro = {.granted_caps = TOS_CAP_FS_READ};
  s_fs_ctx = &ctx_ro;
  assert(fs->write_file(target_path, "abc", 3) == ESP_ERR_NOT_SUPPORTED);
  assert(fs->remove_file(target_path) == ESP_ERR_NOT_SUPPORTED);

  /* 3. should_stop() enforced */
  tos_app_ctx_t ctx_rw = {.granted_caps = TOS_CAP_FS_READ | TOS_CAP_FS_WRITE};
  s_fs_ctx = &ctx_rw;
  s_fs_stop = 1;
  assert(fs->write_file(target_path, "abc", 3) == ESP_ERR_INVALID_STATE);
  assert(fs->remove_file(target_path) == ESP_ERR_INVALID_STATE);
  s_fs_stop = 0;

  /* 4. NULL & oversize validation */
  assert(fs->write_file(NULL, "a", 1) == ESP_ERR_INVALID_ARG);
  assert(fs->write_file(target_path, NULL, 10) == ESP_ERR_INVALID_ARG);
  assert(fs->remove_file(NULL) == ESP_ERR_INVALID_ARG);

  size_t over_len = (64U * 1024U) + 1U;
  uint8_t *big = malloc(over_len);
  assert(big != NULL);
  memset(big, 'Z', over_len);
  assert(fs->write_file(target_path, big, over_len) == ESP_ERR_INVALID_SIZE);

  /* 5. Path sandbox & traversal rejection */
  assert(fs->write_file("/etc/passwd", "x", 1) == ESP_ERR_INVALID_ARG);
  assert(fs->write_file("/sdcard/apps/evil.hb", "x", 1) == ESP_ERR_INVALID_ARG);
  assert(fs->write_file("/sdcard/config/wifi.conf", "x", 1) == ESP_ERR_INVALID_ARG);
  snprintf(bad_path, sizeof(bad_path), "%s/apps/evil.hb", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  snprintf(bad_path, sizeof(bad_path), "%s/apps_data", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  snprintf(bad_path, sizeof(bad_path), "%s/apps_data/", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  snprintf(bad_path, sizeof(bad_path), "%s/apps_data_evil/x", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  snprintf(bad_path, sizeof(bad_path), "%s/apps_data/../apps/evil.hb", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  snprintf(bad_path, sizeof(bad_path), "%s/apps_data/./x", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  snprintf(bad_path, sizeof(bad_path), "%s/apps_data//x", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  snprintf(bad_path, sizeof(bad_path), "%s/apps_data/a/", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  snprintf(bad_path, sizeof(bad_path), "%s/apps_data\\x", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  assert(fs->write_file("relative/x", "x", 1) == ESP_ERR_INVALID_ARG);
  assert(fs->remove_file("/sdcard/apps/evil.hb") == ESP_ERR_INVALID_ARG);

  /* 6. Auto-create apps_data + subdirs, write, read back, overwrite, exact 64 KiB, remove */
  struct stat st;
  assert(stat(apps_data_dir, &st) != 0);

  const char payload1[] = "1.1.1.1\n8.8.8.8\n";
  assert(fs->write_file(nested_path, payload1, sizeof(payload1) - 1) == ESP_OK);
  assert(fs->size(nested_path) == (long)(sizeof(payload1) - 1));

  void *fh = fs->open(nested_path);
  assert(fh != NULL);
  char rd_buf[64] = {0};
  int rd_len = fs->read(fh, rd_buf, sizeof(rd_buf));
  fs->close(fh);
  assert(rd_len == (int)(sizeof(payload1) - 1));
  assert(memcmp(rd_buf, payload1, sizeof(payload1) - 1) == 0);

  /* Zero-byte write allowed */
  assert(fs->write_file(target_path, NULL, 0) == ESP_OK);
  assert(fs->size(target_path) == 0);
  assert(fs->remove_file(target_path) == ESP_OK);
  assert(fs->remove_file(target_path) == ESP_ERR_NOT_FOUND);

  /* Exact 64 KiB write */
  size_t max_len = 64U * 1024U;
  assert(fs->write_file(nested_path, big, max_len) == ESP_OK);
  assert(fs->size(nested_path) == (long)max_len);
  free(big);

  /* Directory overwrite/remove rejected */
  assert(fs->write_file(sub_dir, "x", 1) == ESP_ERR_INVALID_ARG);
  assert(fs->remove_file(sub_dir) == ESP_ERR_INVALID_ARG);

  /* Remove nested file */
  assert(fs->remove_file(nested_path) == ESP_OK);
  assert(fs->size(nested_path) == -1);
  assert(fs->remove_file(nested_path) == ESP_ERR_NOT_FOUND);

  /* 7. Symlink escape rejection */
  assert(symlink(outside_file, link_file) == 0);
  assert(symlink(outside_dir, link_dir) == 0);
  assert(symlink(outside_file, tmp_link) == 0);

  assert(fs->write_file(link_file, "HACK", 4) == ESP_ERR_INVALID_ARG);
  assert(fs->remove_file(link_file) == ESP_ERR_INVALID_ARG);
  assert(fs->write_file(link_dir_target, "HACK", 4) == ESP_ERR_INVALID_ARG);
  assert(fs->remove_file(link_dir_target) == ESP_ERR_INVALID_ARG);

  snprintf(bad_path, sizeof(bad_path), "%s/apps_data/tmp_victim.cfg", sd_root);
  assert(fs->write_file(bad_path, "HACK", 4) == ESP_ERR_INVALID_ARG);

  /* Verify outside.txt was completely untouched */
  char verify_outside[16] = {0};
  of = fopen(outside_file, "rb");
  assert(of != NULL);
  size_t vlen = fread(verify_outside, 1, sizeof(verify_outside), of);
  fclose(of);
  assert(vlen == 6 && memcmp(verify_outside, "SECRET", 6) == 0);

  /* 8. Regular-file intermediate parent dir rejected */
  assert(fs->write_file(target_path, "REG", 3) == ESP_OK);
  snprintf(bad_path, sizeof(bad_path), "%s/apps_data/targets.cfg/child.txt", sd_root);
  assert(fs->write_file(bad_path, "x", 1) == ESP_ERR_INVALID_ARG);
  assert(fs->remove_file(target_path) == ESP_OK);

  /* 9. Exact path length boundary (250 accepted, 251 rejected) */
  char exact_250[260];
  char over_251[260];
  int plen = snprintf(exact_250, sizeof(exact_250), "%s/apps_data/", sd_root);
  assert(plen > 0 && plen < 230);
  size_t fill_250 = 250u - (size_t)plen;
  memset(exact_250 + plen, 'a', fill_250);
  exact_250[250] = '\0';
  assert(strlen(exact_250) == 250u);
  assert(fs->write_file(exact_250, "ok", 2) == ESP_OK);
  assert(fs->remove_file(exact_250) == ESP_OK);

  memcpy(over_251, exact_250, 250u);
  over_251[250] = 'b';
  over_251[251] = '\0';
  assert(strlen(over_251) == 251u);
  assert(fs->write_file(over_251, "no", 2) == ESP_ERR_INVALID_ARG);
  assert(fs->remove_file(over_251) == ESP_ERR_INVALID_ARG);

  /* 10. TOS_CAP_FS_WRITE without TOS_CAP_FS_READ isolation */
  tos_app_ctx_t ctx_wo = {.granted_caps = TOS_CAP_FS_WRITE};
  s_fs_ctx = &ctx_wo;
  assert(fs->write_file(target_path, "wo", 2) == ESP_OK);
  assert(fs->open(target_path) == NULL);
  tos_fs_dirent_t ents[4];
  assert(fs->list(apps_data_dir, ents, 4) == -1);
  assert(fs->remove_file(target_path) == ESP_OK);

  puts("PASS: bounded /sdcard/apps_data/ write_file and remove_file sandbox");
  return 0;
}

#endif /* TEST_NETDIAG_FS */
