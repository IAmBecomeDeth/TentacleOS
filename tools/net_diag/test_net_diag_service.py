#!/usr/bin/env python3
# Copyright (c) 2025 HIGH CODE LLC
#
# TentacleOS is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# TentacleOS is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with TentacleOS. If not, see <https://www.gnu.org/licenses/>.

"""Compile and run real net_diag.c + net_diag_lwip.c service lifecycle & race tests under ASan/UBSan."""
import os
import shlex
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NETDIAG_DIR = ROOT / "firmware_c5/components/Service/net_diag"
BRIDGE_DIR = ROOT / "firmware_c5/components/Service/spi_bridge"
SYS_PRIO_INC = ROOT / "firmware_c5/components/Drivers/sys_prio/include"

SHIMS = {
    "esp_err.h": r"""
#pragma once
#include <stdint.h>
typedef int32_t esp_err_t;
#define ESP_OK                   0
#define ESP_FAIL                 -1
#define ESP_ERR_NO_MEM           0x101
#define ESP_ERR_INVALID_ARG      0x102
#define ESP_ERR_INVALID_STATE    0x103
#define ESP_ERR_INVALID_SIZE     0x104
#define ESP_ERR_NOT_FOUND        0x105
#define ESP_ERR_NOT_SUPPORTED    0x106
#define ESP_ERR_TIMEOUT          0x107
#define ESP_ERR_INVALID_RESPONSE 0x108
""",
    "esp_log.h": r"""
#pragma once
#define ESP_LOGE(tag, fmt, ...) ((void)(tag))
#define ESP_LOGW(tag, fmt, ...) ((void)(tag))
#define ESP_LOGI(tag, fmt, ...) ((void)(tag))
#define ESP_LOGD(tag, fmt, ...) ((void)(tag))
""",
    "esp_heap_caps.h": r"""
#pragma once
#include <stddef.h>
#define MALLOC_CAP_SPIRAM   (1 << 0)
#define MALLOC_CAP_INTERNAL (1 << 1)
#define MALLOC_CAP_8BIT     (1 << 2)
void *svc_heap_caps_malloc(size_t size, int caps);
#define heap_caps_malloc svc_heap_caps_malloc
""",
    "esp_random.h": r"""
#pragma once
#include <stdint.h>
uint32_t svc_esp_random(void);
#define esp_random svc_esp_random
""",
    "esp_timer.h": r"""
#pragma once
#include <stdint.h>
int64_t svc_esp_timer_get_time(void);
#define esp_timer_get_time svc_esp_timer_get_time
""",
    "esp_rom_crc.h": r"""
#pragma once
#include <stdint.h>
static inline uint16_t esp_rom_crc16_le(uint16_t crc, const uint8_t *buf, uint32_t len) {
  (void)buf;
  (void)len;
  return crc;
}
""",
    "esp_netif.h": r"""
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#define ESP_IPADDR_TYPE_V4 0u
#define ESP_IPADDR_TYPE_V6 1u
typedef struct svc_esp_netif_obj esp_netif_t;
typedef struct {
  struct { uint32_t addr; } ip;
  struct { uint32_t addr; } netmask;
  struct { uint32_t addr; } gw;
} esp_netif_ip_info_t;
typedef struct {
  struct {
    struct {
      struct { uint32_t addr; } ip4;
    } u_addr;
    uint8_t type;
  } ip;
} esp_netif_dns_info_t;
typedef enum { ESP_NETIF_DNS_MAIN = 0, ESP_NETIF_DNS_BACKUP = 1 } esp_netif_dns_type_t;
typedef enum {
  ESP_NETIF_DHCP_STOPPED = 0,
  ESP_NETIF_DHCP_STARTED = 1,
  ESP_NETIF_DHCP_BOUND = 2,
  ESP_NETIF_DHCP_INIT = 3
} esp_netif_dhcp_status_t;
esp_netif_t *esp_netif_get_handle_from_ifkey(const char *if_key);
bool esp_netif_is_netif_up(esp_netif_t *netif);
esp_err_t esp_netif_get_ip_info(esp_netif_t *netif, esp_netif_ip_info_t *ip_info);
esp_err_t esp_netif_get_dns_info(esp_netif_t *netif, esp_netif_dns_type_t type, esp_netif_dns_info_t *dns);
esp_err_t esp_netif_get_mac(esp_netif_t *netif, uint8_t mac[6]);
esp_err_t esp_netif_dhcpc_get_status(esp_netif_t *netif, esp_netif_dhcp_status_t *status);
esp_err_t esp_netif_get_mtu(esp_netif_t *netif, uint16_t *mtu);
esp_err_t esp_netif_get_netif_impl_name(esp_netif_t *netif, char *name);
""",
    "ethernet_router.h": r"""
#pragma once
#include <stdbool.h>
bool ethernet_router_is_active(void);
""",
    "wifi_service.h": r"""
#pragma once
#include <stdbool.h>
bool wifi_service_is_connected(void);
""",
    "freertos/FreeRTOS.h": r"""
#pragma once
#include <pthread.h>
#include <stdint.h>
typedef int BaseType_t;
typedef unsigned int UBaseType_t;
typedef uint32_t TickType_t;
typedef uint8_t StackType_t;
typedef struct {
  pthread_t thread;
  pthread_mutex_t mu;
  pthread_cond_t cv;
  uint32_t notify_val;
  int started;
} StaticTask_t;
typedef struct {
  pthread_mutex_t mu;
  int inited;
} StaticSemaphore_t;
typedef pthread_mutex_t portMUX_TYPE;
#define portMUX_INITIALIZER_UNLOCKED PTHREAD_MUTEX_INITIALIZER
#define portENTER_CRITICAL(lock)     pthread_mutex_lock(lock)
#define portEXIT_CRITICAL(lock)      pthread_mutex_unlock(lock)
#define pdPASS                       1
#define pdTRUE                       1
#define pdFALSE                      0
#define portMAX_DELAY                UINT32_MAX
#define pdMS_TO_TICKS(ms)            (ms)
#define configMAX_PRIORITIES         25
""",
    "freertos/portmacro.h": r"""
#pragma once
#include "freertos/FreeRTOS.h"
""",
    "freertos/semphr.h": r"""
#pragma once
#include "freertos/FreeRTOS.h"
typedef void *SemaphoreHandle_t;
SemaphoreHandle_t xSemaphoreCreateMutexStatic(StaticSemaphore_t *buf);
BaseType_t xSemaphoreTake(SemaphoreHandle_t sem, TickType_t ticks);
BaseType_t xSemaphoreGive(SemaphoreHandle_t sem);
""",
    "freertos/task.h": r"""
#pragma once
#include "freertos/FreeRTOS.h"
typedef void *TaskHandle_t;
typedef void (*TaskFunction_t)(void *);
TaskHandle_t xTaskCreateStaticPinnedToCore(TaskFunction_t fn,
                                           const char *name,
                                           uint32_t stack_depth,
                                           void *arg,
                                           UBaseType_t prio,
                                           StackType_t *stack_buf,
                                           StaticTask_t *tcb_buf,
                                           int core_id);
BaseType_t xTaskNotifyGive(TaskHandle_t task);
uint32_t ulTaskNotifyTake(BaseType_t clear_on_exit, TickType_t ticks);
""",
    "net/if.h": r"""
#pragma once
#define IFNAMSIZ 16
struct ifreq {
  char ifr_name[IFNAMSIZ];
  int ifr_mtu;
};
""",
    "lwip/ip_addr.h": r"""
#pragma once
#include <stdint.h>
typedef uint8_t u8_t;
typedef uint16_t u16_t;
typedef uint32_t u32_t;
typedef int8_t s8_t;
typedef int err_t;
#define ERR_OK   0
#define ERR_MEM  (-1)
#define ERR_VAL  (-6)
#define ERR_IF   (-12)
#define ERR_ARG  (-16)
#define IPADDR_TYPE_V4 0u
typedef struct { uint32_t addr; } ip4_addr_t;
typedef struct {
  union { ip4_addr_t ip4; } u_addr;
  uint8_t type;
} ip_addr_t;
static inline void ip_addr_set_ip4_u32(ip_addr_t *dst, uint32_t val) {
  if (dst) {
    dst->type = IPADDR_TYPE_V4;
    dst->u_addr.ip4.addr = val;
  }
}
#define ip_addr_set_ip4_u32_val(dst, val) ip_addr_set_ip4_u32(&(dst), (val))
""",
    "lwip/ip.h": r"""
#pragma once
#include "lwip/ip_addr.h"
#define IP_PROTO_ICMP 1
""",
    "lwip/netif.h": r"""
#pragma once
#include <stdbool.h>
#include "lwip/ip_addr.h"
struct netif {
  int id;
  bool up;
};
struct netif *netif_find(const char *name);
bool netif_is_up(const struct netif *netif);
""",
    "lwip/pbuf.h": r"""
#pragma once
#include <stddef.h>
#include "lwip/ip_addr.h"
typedef enum { PBUF_TRANSPORT = 0, PBUF_IP, PBUF_LINK, PBUF_RAW } pbuf_layer;
typedef enum { PBUF_RAM = 0, PBUF_ROM, PBUF_REF, PBUF_POOL } pbuf_type;
struct pbuf {
  struct pbuf *next;
  void *payload;
  u16_t tot_len;
  u16_t len;
};
struct pbuf *pbuf_alloc(pbuf_layer layer, u16_t length, pbuf_type type);
err_t pbuf_take(struct pbuf *buf, const void *dataptr, u16_t len);
u8_t pbuf_free(struct pbuf *p);
""",
    "lwip/priv/tcpip_priv.h": r"""
#pragma once
#include "lwip/ip_addr.h"
struct tcpip_api_call_data { err_t err; };
typedef err_t (*tcpip_api_call_fn)(struct tcpip_api_call_data *call);
err_t tcpip_api_call(tcpip_api_call_fn fn, struct tcpip_api_call_data *call);
""",
    "lwip/raw.h": r"""
#pragma once
#include "lwip/ip.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#define RAW_FLAGS_HDRINCL 0x02u
struct raw_pcb {
  uint8_t proto;
  uint8_t flags;
  struct netif *netif;
};
struct raw_pcb *raw_new_ip_type(u8_t type, u8_t proto);
static inline void raw_set_flags(struct raw_pcb *pcb, u8_t flags) {
  if (pcb) pcb->flags |= flags;
}
void raw_bind_netif(struct raw_pcb *pcb, const struct netif *netif);
err_t raw_sendto_if_src(struct raw_pcb *pcb, struct pbuf *p, const ip_addr_t *dst, struct netif *netif, const ip_addr_t *src);
void raw_remove(struct raw_pcb *pcb);
""",
    "lwip/sockets.h": r"""
#pragma once
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "net/if.h"
#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif
#ifndef IP_TTL
#define IP_TTL 2
#endif
#ifndef MSG_DONTWAIT
#define MSG_DONTWAIT 0x40
#endif
int svc_socket(int domain, int type, int proto);
int svc_close(int fd);
int svc_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen);
int svc_bind(int fd, const struct sockaddr *addr, socklen_t addrlen);
ssize_t svc_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *dest, socklen_t addrlen);
ssize_t svc_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *src, socklen_t *addrlen);
int svc_select(int nfds, fd_set *rfds, fd_set *wfds, fd_set *efds, struct timeval *tv);
#define socket(d, t, p)                 svc_socket(d, t, p)
#define close(fd)                       svc_close(fd)
#define setsockopt(fd, l, o, v, len)    svc_setsockopt(fd, l, o, v, len)
#define bind(fd, a, l)                  svc_bind(fd, a, l)
#define sendto(fd, b, l, f, d, al)      svc_sendto(fd, b, l, f, d, al)
#define recvfrom(fd, b, l, f, s, al)    svc_recvfrom(fd, b, l, f, s, al)
#define select(n, r, w, e, tv)          svc_select(n, r, w, e, tv)
""",
}

with tempfile.TemporaryDirectory(prefix="net-diag-svc-") as tmp:
  p = Path(tmp)
  for name, content in SHIMS.items():
    hdr = p / name
    hdr.parent.mkdir(parents=True, exist_ok=True)
    hdr.write_text(content)

  out_bin = p / "test_net_diag_service"
  cc = shlex.split(os.environ.get("CC", "cc"))
  subprocess.run(
      [
          *cc,
          "-std=c11",
          "-D_DEFAULT_SOURCE",
          "-Wall",
          "-Wextra",
          "-Werror",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all",
          "-pthread",
          "-I",
          str(p),
          "-I",
          str(SYS_PRIO_INC),
          "-I",
          str(BRIDGE_DIR / "include"),
          "-I",
          str(NETDIAG_DIR / "include"),
          "-I",
          str(NETDIAG_DIR),
          str(NETDIAG_DIR / "net_diag.c"),
          str(NETDIAG_DIR / "net_diag_lwip.c"),
          str(NETDIAG_DIR / "net_diag_job.c"),
          str(NETDIAG_DIR / "net_diag_proto.c"),
          str(NETDIAG_DIR / "net_diag_dns.c"),
          str(NETDIAG_DIR / "net_diag_pmtu.c"),
          str(BRIDGE_DIR / "netdiag_dispatcher.c"),
          str(Path(__file__).with_name("test_net_diag_service.c")),
          "-o",
          str(out_bin),
      ],
      check=True,
      timeout=60,
  )
  subprocess.run([str(out_bin)], check=True, timeout=30)
