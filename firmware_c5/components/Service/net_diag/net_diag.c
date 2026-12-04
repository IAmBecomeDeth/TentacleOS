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

#include "net_diag.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/portmacro.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "net_diag_lwip.h"
#include "sys_prio.h"

static const char *TAG = "NET_DIAG";

#define NET_DIAG_WORKER_STACK_SIZE 6144u
#define NET_DIAG_TASK_NAME         "net_diag"

static portMUX_TYPE s_init_mux = portMUX_INITIALIZER_UNLOCKED;
static StaticSemaphore_t s_job_mutex_buf;
static SemaphoreHandle_t s_job_mutex = NULL;
static StaticSemaphore_t s_init_mutex_buf;
static SemaphoreHandle_t s_init_mutex = NULL;
static StackType_t *s_worker_stack = NULL;
static StaticTask_t *s_worker_tcb = NULL;
static TaskHandle_t s_worker_handle = NULL;
static atomic_bool s_is_initialized = false;
static net_diag_job_mgr_t s_job_mgr;

static void job_lock(void *ctx);
static void job_unlock(void *ctx);
static bool check_job_cancelled(void *ctx);
static void worker_task(void *pvParameters);

esp_err_t net_diag_init(void) {
  portENTER_CRITICAL(&s_init_mux);
  if (s_init_mutex == NULL) {
    s_init_mutex = xSemaphoreCreateMutexStatic(&s_init_mutex_buf);
  }
  portEXIT_CRITICAL(&s_init_mux);

  if (s_init_mutex == NULL) {
    ESP_LOGE(TAG, "Failed to create init mutex");
    return ESP_ERR_NO_MEM;
  }

  xSemaphoreTake(s_init_mutex, portMAX_DELAY);
  if (atomic_load(&s_is_initialized)) {
    xSemaphoreGive(s_init_mutex);
    return ESP_OK;
  }

  esp_err_t ret = ESP_OK;
  if (s_job_mutex == NULL) {
    s_job_mutex = xSemaphoreCreateMutexStatic(&s_job_mutex_buf);
    if (s_job_mutex == NULL) {
      ESP_LOGE(TAG, "Failed to create job mutex");
      ret = ESP_ERR_NO_MEM;
      goto cleanup;
    }
  }

  net_diag_job_locks_t locks = {
      .lock = job_lock,
      .unlock = job_unlock,
      .lock_ctx = NULL,
  };
  net_diag_job_mgr_init(&s_job_mgr, &locks);

  s_worker_stack = (StackType_t *)heap_caps_malloc(NET_DIAG_WORKER_STACK_SIZE * sizeof(StackType_t),
                                                   MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (s_worker_stack == NULL) {
    ESP_LOGE(TAG, "Failed to allocate worker stack in PSRAM");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }

  s_worker_tcb =
      (StaticTask_t *)heap_caps_malloc(sizeof(StaticTask_t), MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if (s_worker_tcb == NULL) {
    ESP_LOGE(TAG, "Failed to allocate worker TCB in internal RAM");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }

  s_worker_handle = xTaskCreateStaticPinnedToCore(worker_task,
                                                  NET_DIAG_TASK_NAME,
                                                  NET_DIAG_WORKER_STACK_SIZE,
                                                  NULL,
                                                  SYS_PRIO_SERVICE_HI,
                                                  s_worker_stack,
                                                  s_worker_tcb,
                                                  SYS_CORE_MAIN);
  if (s_worker_handle == NULL) {
    ESP_LOGE(TAG, "Failed to create net_diag worker task");
    ret = ESP_ERR_NO_MEM;
    goto cleanup;
  }

  atomic_store(&s_is_initialized, true);
  ESP_LOGI(TAG, "Network diagnostics service initialized");

cleanup:
  if (ret != ESP_OK) {
    free(s_worker_tcb);
    s_worker_tcb = NULL;
    free(s_worker_stack);
    s_worker_stack = NULL;
  }
  xSemaphoreGive(s_init_mutex);
  return ret;
}

esp_err_t net_diag_get_if_info(uint8_t if_id, spi_netdiag_if_info_t *out_info) {
  return net_diag_lwip_get_if_info(if_id, out_info);
}

esp_err_t net_diag_start_job(const net_diag_job_req_t *req, uint32_t *out_job_id) {
  if (req == NULL || out_job_id == NULL) {
    return ESP_ERR_INVALID_ARG;
  }

  esp_err_t init_ret = net_diag_init();
  if (init_ret != ESP_OK) {
    return init_ret;
  }

  spi_status_t st = net_diag_job_mgr_begin(&s_job_mgr, req, out_job_id);
  if (st == SPI_STATUS_BUSY) {
    return ESP_ERR_INVALID_STATE;
  }
  if (st != SPI_STATUS_OK || *out_job_id == 0u) {
    return ESP_ERR_INVALID_ARG;
  }

  xTaskNotifyGive(s_worker_handle);
  return ESP_OK;
}

esp_err_t net_diag_get_status(uint32_t job_id, spi_netdiag_status_t *out_status) {
  if (job_id == 0u || out_status == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  if (!atomic_load(&s_is_initialized)) {
    memset(out_status, 0, sizeof(*out_status));
    return ESP_ERR_NOT_FOUND;
  }

  spi_status_t st = net_diag_job_mgr_get_status(&s_job_mgr, job_id, out_status);
  if (st == SPI_STATUS_NOT_FOUND) {
    return ESP_ERR_NOT_FOUND;
  }
  if (st != SPI_STATUS_OK) {
    return ESP_ERR_INVALID_ARG;
  }
  return ESP_OK;
}

esp_err_t net_diag_cancel(uint32_t job_id) {
  if (job_id == 0u) {
    return ESP_ERR_INVALID_ARG;
  }
  if (!atomic_load(&s_is_initialized)) {
    return ESP_ERR_NOT_FOUND;
  }

  spi_status_t st = net_diag_job_mgr_cancel(&s_job_mgr, job_id);
  if (st == SPI_STATUS_NOT_FOUND) {
    return ESP_ERR_NOT_FOUND;
  }
  if (st != SPI_STATUS_OK) {
    return ESP_ERR_INVALID_ARG;
  }
  return ESP_OK;
}

bool net_diag_is_busy(void) {
  if (!atomic_load(&s_is_initialized)) {
    return false;
  }
  return net_diag_job_mgr_is_busy(&s_job_mgr);
}

static void job_lock(void *ctx) {
  (void)ctx;
  xSemaphoreTake(s_job_mutex, portMAX_DELAY);
}

static void job_unlock(void *ctx) {
  (void)ctx;
  xSemaphoreGive(s_job_mutex);
}

static bool check_job_cancelled(void *ctx) {
  uint32_t *job_id = (uint32_t *)ctx;
  if (job_id == NULL) {
    return false;
  }
  return net_diag_job_mgr_is_cancelled(&s_job_mgr, *job_id);
}

static void worker_task(void *pvParameters) {
  (void)pvParameters;

  for (;;) {
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);

    net_diag_job_req_t req = {0};
    uint32_t job_id = 0u;

    job_lock(NULL);
    if (s_job_mgr.has_job && s_job_mgr.current.state == SPI_NETDIAG_JOB_RUNNING) {
      job_id = s_job_mgr.current.job_id;
      req = s_job_mgr.active_req;
    }
    job_unlock(NULL);

    if (job_id == 0u) {
      continue;
    }

    net_diag_exec_ctx_t exec_ctx = {
        .job_id = job_id,
        .is_cancelled = check_job_cancelled,
        .cancel_ctx = &job_id,
    };
    spi_netdiag_status_t outcome = {0};
    esp_err_t exec_ret = net_diag_lwip_exec_job(&req, &exec_ctx, &outcome);
    if (exec_ret != ESP_OK) {
      memset(&outcome, 0, sizeof(outcome));
      outcome.job_id = job_id;
      outcome.cmd = (uint16_t)req.cmd;
      outcome.state = SPI_NETDIAG_JOB_ERROR;
      outcome.error = exec_ret;
    }

    net_diag_job_mgr_finish(&s_job_mgr, job_id, &outcome);
  }
}
