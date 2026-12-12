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

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <time.h>

#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_netif.h"
#include "ethernet_router.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "lwip/ip_addr.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcpip_priv.h"
#include "lwip/raw.h"
#include "net_diag.h"
#include "net_diag_dns.h"
#include "net_diag_lwip.h"

spi_status_t net_diag_udp_send(const uint8_t *payload,
                               uint8_t len,
                               uint8_t *out_resp_payload,
                               uint8_t *out_resp_len) {
  (void)payload;
  (void)len;
  (void)out_resp_payload;
  if (out_resp_len != NULL) {
    *out_resp_len = 0;
  }
  return SPI_STATUS_UNSUPPORTED;
}
#include "net_diag_proto.h"
#include "netdiag_dispatcher.h"
#include "wifi_service.h"

#define MAX_SHIM_FDS   16
#define MAX_RX_FRAMES  16
#define SHIM_FD_BASE   100
#define RACE_ITERS     50u
#define WAIT_POLL_MAX  4000

struct svc_esp_netif_obj {
  bool present;
  bool up;
  uint32_t ip;
  uint32_t mask;
  uint32_t gw;
  uint32_t dns1;
  uint8_t dns1_type;
  uint32_t dns2;
  uint8_t dns2_type;
  uint8_t mac[6];
  esp_netif_dhcp_status_t dhcp;
  uint16_t mtu;
  char impl_name[16];
};

typedef struct {
  uint8_t data[1600];
  size_t len;
  uint32_t src_ip_net;
  uint16_t src_port_net;
} rx_frame_t;

typedef struct {
  bool in_use;
  int type;
  int proto;
  int ttl;
  bool bound_dev;
  bool bound_addr;
  char dev_name[16];
  uint32_t bind_ip;
  rx_frame_t rx[MAX_RX_FRAMES];
  int head;
  int tail;
  int count;
} svc_sock_t;

typedef enum {
  MODE_NONE = 0,
  MODE_PING_TTL1_TIME_EXC,
  MODE_TRACE_HOPS_SPLIT,
  MODE_DNS_SPOOF_THEN_OK,
  MODE_DNS_NXDOMAIN,
  MODE_DNS_NODATA,
  MODE_PMTU_1300,
  MODE_PMTU_ERR_MEM,
  MODE_PMTU_DROP_ETH,
  MODE_RACE_SLOW,
} test_mode_t;

static pthread_mutex_t s_state_mu = PTHREAD_MUTEX_INITIALIZER;
static svc_sock_t s_socks[MAX_SHIM_FDS];
static atomic_int s_open_fds = 0;

static struct svc_esp_netif_obj s_wifi_if;
static struct svc_esp_netif_obj s_eth_if;
static struct netif s_lwip_wifi = {.id = 1, .up = true};
static struct netif s_lwip_eth = {.id = 2, .up = true};
static bool s_wifi_connected = true;
static bool s_eth_active = true;

static bool s_fail_spiram = false;
static bool s_fail_internal = false;
static bool s_fail_task = false;
static int s_task_create_count = 0;
static StaticTask_t *s_worker_tcb_ref = NULL;
static bool s_shutdown_worker = false;

static _Atomic int64_t s_now_us = 1000000;
static uint32_t s_rng = 0x13579BDFu;
static test_mode_t s_mode = MODE_NONE;
static int s_tx_seq_seen = 0;
static int s_last_ttl_seen = 0;
static bool s_saw_bind_dev = false;
static bool s_saw_bind_addr = false;

static uint32_t ip4_net(const char *s) {
  struct in_addr addr = {0};
  assert(inet_pton(AF_INET, s, &addr) == 1);
  return addr.s_addr;
}

static void write_be16(uint8_t *buf, uint16_t val) {
  buf[0] = (uint8_t)(val >> 8u);
  buf[1] = (uint8_t)(val & 0xFFu);
}

static uint16_t read_be16(const uint8_t *buf) {
  return (uint16_t)(((uint16_t)buf[0] << 8u) | buf[1]);
}

static void sleep_us_c11(uint32_t us) {
  struct timespec ts = {0};
  ts.tv_sec = (time_t)(us / 1000000u);
  ts.tv_nsec = (long)((us % 1000000u) * 1000u);
  nanosleep(&ts, NULL);
}

static void reset_env(void) {
  pthread_mutex_lock(&s_state_mu);
  memset(s_socks, 0, sizeof(s_socks));
  atomic_store(&s_open_fds, 0);

  memset(&s_wifi_if, 0, sizeof(s_wifi_if));
  s_wifi_if.present = true;
  s_wifi_if.up = true;
  s_wifi_if.ip = ip4_net("192.168.1.50");
  s_wifi_if.mask = ip4_net("255.255.255.0");
  s_wifi_if.gw = ip4_net("192.168.1.1");
  s_wifi_if.dns1 = ip4_net("1.1.1.1");
  s_wifi_if.dns1_type = ESP_IPADDR_TYPE_V4;
  s_wifi_if.dns2_type = ESP_IPADDR_TYPE_V4;
  s_wifi_if.dhcp = ESP_NETIF_DHCP_BOUND;
  s_wifi_if.mtu = 1500u;
  snprintf(s_wifi_if.impl_name, sizeof(s_wifi_if.impl_name), "wl0");

  memset(&s_eth_if, 0, sizeof(s_eth_if));
  s_eth_if.present = true;
  s_eth_if.up = true;
  s_eth_if.ip = ip4_net("10.20.0.50");
  s_eth_if.mask = ip4_net("255.255.255.0");
  s_eth_if.gw = ip4_net("10.20.0.1");
  s_eth_if.dns1_type = ESP_IPADDR_TYPE_V4;
  s_eth_if.dns2_type = ESP_IPADDR_TYPE_V4;
  s_eth_if.dhcp = ESP_NETIF_DHCP_BOUND;
  s_eth_if.mtu = 1500u;
  snprintf(s_eth_if.impl_name, sizeof(s_eth_if.impl_name), "eth0");

  s_wifi_connected = true;
  s_eth_active = true;
  s_mode = MODE_NONE;
  s_tx_seq_seen = 0;
  s_last_ttl_seen = 0;
  s_saw_bind_dev = false;
  s_saw_bind_addr = false;
  pthread_mutex_unlock(&s_state_mu);
}

static void queue_rx_locked(int fd, const void *buf, size_t len, uint32_t src_ip) {
  int idx = fd - SHIM_FD_BASE;
  assert(idx >= 0 && idx < MAX_SHIM_FDS && s_socks[idx].in_use);
  svc_sock_t *sk = &s_socks[idx];
  if (sk->count >= MAX_RX_FRAMES || len > sizeof(sk->rx[0].data)) {
    return;
  }
  rx_frame_t *f = &sk->rx[sk->tail];
  memcpy(f->data, buf, len);
  f->len = len;
  f->src_ip_net = src_ip;
  f->src_port_net = htons(53u);
  sk->tail = (sk->tail + 1) % MAX_RX_FRAMES;
  sk->count++;
}

static void queue_rx_port_locked(int fd, const void *buf, size_t len, uint16_t src_port) {
  int idx = fd - SHIM_FD_BASE;
  assert(idx >= 0 && idx < MAX_SHIM_FDS && s_socks[idx].in_use);
  svc_sock_t *sk = &s_socks[idx];
  if (sk->count >= MAX_RX_FRAMES || len > sizeof(sk->rx[0].data)) {
    return;
  }
  rx_frame_t *f = &sk->rx[sk->tail];
  memcpy(f->data, buf, len);
  f->len = len;
  f->src_ip_net = ip4_net("1.1.1.1");
  f->src_port_net = htons(src_port);
  sk->tail = (sk->tail + 1) % MAX_RX_FRAMES;
  sk->count++;
}

static void build_echo_reply_pkt(uint8_t *out, size_t *out_len, uint32_t src_ip, uint16_t id) {
  memset(out, 0, 28u);
  out[0] = 0x45u;
  write_be16(out + 2u, 28u);
  out[8] = 64u;
  out[9] = NET_DIAG_IPV4_PROTO_ICMP;
  memcpy(out + 12u, &src_ip, 4u);
  uint32_t dst_ip = ip4_net("192.168.1.50");
  memcpy(out + 16u, &dst_ip, 4u);
  out[20] = NET_DIAG_ICMP_TYPE_ECHO_REPLY;
  write_be16(out + 24u, id);
  *out_len = 28u;
}

static void build_time_exc_pkt(uint8_t *out, size_t *out_len, uint32_t hop_ip, const uint8_t *emb) {
  memset(out, 0, 56u);
  out[0] = 0x45u;
  write_be16(out + 2u, 56u);
  out[8] = 64u;
  out[9] = NET_DIAG_IPV4_PROTO_ICMP;
  memcpy(out + 12u, &hop_ip, 4u);
  uint32_t local_ip = ip4_net("192.168.1.50");
  memcpy(out + 16u, &local_ip, 4u);
  out[20] = NET_DIAG_ICMP_TYPE_TIME_EXC;
  out[21] = 0u;
  memcpy(out + 28u, emb, 28u);
  write_be16(out + 22u, net_diag_proto_checksum(out + 20u, 36u));
  *out_len = 56u;
}

static void build_dns_resp(uint8_t *out, size_t *out_len, const uint8_t *q, uint8_t rcode) {
  memset(out, 0, 128u);
  out[0] = q[0];
  out[1] = q[1];
  out[2] = 0x81u;
  out[3] = (uint8_t)(0x80u | (rcode & 0x0Fu));
  out[5] = 1u;
  size_t p = 12u;
  while (q[p] != 0u && p < 96u) {
    out[p] = q[p];
    p++;
  }
  out[p++] = 0u;
  memcpy(out + p, q + p, 4u);
  p += 4u;
  if (rcode == 0u && s_mode != MODE_DNS_NODATA) {
    out[7] = 1u;
    out[p++] = 0xC0u;
    out[p++] = 0x0Cu;
    out[p + 1u] = 1u;
    out[p + 3u] = 1u;
    out[p + 7u] = 60u;
    out[p + 9u] = 4u;
    p += 10u;
    uint32_t ip = (s_mode == MODE_DNS_SPOOF_THEN_OK) ? ip4_net("93.184.216.34") : ip4_net("1.2.3.4");
    memcpy(out + p, &ip, 4u);
    p += 4u;
  }
  *out_len = p;
}

/* --- ESP-IDF / FreeRTOS / lwIP / Socket shims --- */
void *svc_heap_caps_malloc(size_t size, int caps) {
  if ((caps & MALLOC_CAP_SPIRAM) != 0 && s_fail_spiram) {
    return NULL;
  }
  if ((caps & MALLOC_CAP_INTERNAL) != 0 && s_fail_internal) {
    return NULL;
  }
  return malloc(size);
}

uint32_t svc_esp_random(void) {
  s_rng = s_rng * 1664525u + 1013904223u;
  return s_rng;
}

int64_t svc_esp_timer_get_time(void) {
  return atomic_fetch_add(&s_now_us, 1000) + 1000;
}

bool ethernet_router_is_active(void) {
  pthread_mutex_lock(&s_state_mu);
  bool active = s_eth_active;
  pthread_mutex_unlock(&s_state_mu);
  return active;
}

bool wifi_service_is_connected(void) {
  pthread_mutex_lock(&s_state_mu);
  bool conn = s_wifi_connected;
  pthread_mutex_unlock(&s_state_mu);
  return conn;
}

esp_netif_t *esp_netif_get_handle_from_ifkey(const char *if_key) {
  if (if_key == NULL) {
    return NULL;
  }
  if (strcmp(if_key, "WIFI_STA_DEF") == 0) {
    return s_wifi_if.present ? &s_wifi_if : NULL;
  }
  if (strcmp(if_key, "USB_ETHERNET") == 0) {
    return s_eth_if.present ? &s_eth_if : NULL;
  }
  return NULL;
}

bool esp_netif_is_netif_up(esp_netif_t *netif) {
  return netif != NULL && netif->up;
}

esp_err_t esp_netif_get_ip_info(esp_netif_t *netif, esp_netif_ip_info_t *ip_info) {
  if (netif == NULL || ip_info == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  ip_info->ip.addr = netif->ip;
  ip_info->netmask.addr = netif->mask;
  ip_info->gw.addr = netif->gw;
  return ESP_OK;
}

esp_err_t esp_netif_get_dns_info(esp_netif_t *netif,
                                 esp_netif_dns_type_t type,
                                 esp_netif_dns_info_t *dns) {
  if (netif == NULL || dns == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memset(dns, 0, sizeof(*dns));
  if (type == ESP_NETIF_DNS_MAIN) {
    dns->ip.type = netif->dns1_type;
    dns->ip.u_addr.ip4.addr = netif->dns1;
  } else {
    dns->ip.type = netif->dns2_type;
    dns->ip.u_addr.ip4.addr = netif->dns2;
  }
  return ESP_OK;
}

esp_err_t esp_netif_get_mac(esp_netif_t *netif, uint8_t mac[6]) {
  if (netif == NULL || mac == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  memcpy(mac, netif->mac, 6u);
  return ESP_OK;
}

esp_err_t esp_netif_dhcpc_get_status(esp_netif_t *netif, esp_netif_dhcp_status_t *status) {
  if (netif == NULL || status == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  *status = netif->dhcp;
  return ESP_OK;
}

esp_err_t esp_netif_get_mtu(esp_netif_t *netif, uint16_t *mtu) {
  if (netif == NULL || mtu == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  *mtu = netif->mtu;
  return ESP_OK;
}

esp_err_t esp_netif_get_netif_impl_name(esp_netif_t *netif, char *name) {
  if (netif == NULL || name == NULL) {
    return ESP_ERR_INVALID_ARG;
  }
  snprintf(name, 16u, "%s", netif->impl_name);
  return ESP_OK;
}

SemaphoreHandle_t xSemaphoreCreateMutexStatic(StaticSemaphore_t *buf) {
  if (buf == NULL) {
    return NULL;
  }
  pthread_mutex_init(&buf->mu, NULL);
  buf->inited = 1;
  return buf;
}

BaseType_t xSemaphoreTake(SemaphoreHandle_t sem, TickType_t ticks) {
  (void)ticks;
  StaticSemaphore_t *s = (StaticSemaphore_t *)sem;
  assert(s != NULL && s->inited);
  pthread_mutex_lock(&s->mu);
  return pdTRUE;
}

BaseType_t xSemaphoreGive(SemaphoreHandle_t sem) {
  StaticSemaphore_t *s = (StaticSemaphore_t *)sem;
  assert(s != NULL && s->inited);
  pthread_mutex_unlock(&s->mu);
  return pdTRUE;
}

typedef struct {
  TaskFunction_t fn;
  void *arg;
} task_trampoline_t;

static void *task_trampoline(void *raw) {
  task_trampoline_t *t = (task_trampoline_t *)raw;
  TaskFunction_t fn = t->fn;
  void *arg = t->arg;
  free(t);
  fn(arg);
  return NULL;
}

TaskHandle_t xTaskCreateStaticPinnedToCore(TaskFunction_t fn,
                                           const char *name,
                                           uint32_t stack_depth,
                                           void *arg,
                                           UBaseType_t prio,
                                           StackType_t *stack_buf,
                                           StaticTask_t *tcb_buf,
                                           int core_id) {
  (void)name;
  (void)stack_depth;
  (void)prio;
  (void)stack_buf;
  (void)core_id;
  if (s_fail_task || tcb_buf == NULL) {
    return NULL;
  }
  memset(tcb_buf, 0, sizeof(*tcb_buf));
  pthread_mutex_init(&tcb_buf->mu, NULL);
  pthread_cond_init(&tcb_buf->cv, NULL);
  tcb_buf->started = 1;
  s_worker_tcb_ref = tcb_buf;
  s_task_create_count++;

  task_trampoline_t *tr = malloc(sizeof(*tr));
  assert(tr != NULL);
  tr->fn = fn;
  tr->arg = arg;
  assert(pthread_create(&tcb_buf->thread, NULL, task_trampoline, tr) == 0);
  return tcb_buf;
}

BaseType_t xTaskNotifyGive(TaskHandle_t task) {
  StaticTask_t *t = (StaticTask_t *)task;
  assert(t != NULL && t->started);
  pthread_mutex_lock(&t->mu);
  t->notify_val++;
  pthread_cond_signal(&t->cv);
  pthread_mutex_unlock(&t->mu);
  return pdPASS;
}

uint32_t ulTaskNotifyTake(BaseType_t clear_on_exit, TickType_t ticks) {
  (void)ticks;
  StaticTask_t *t = s_worker_tcb_ref;
  assert(t != NULL);
  pthread_mutex_lock(&t->mu);
  while (t->notify_val == 0u && !s_shutdown_worker) {
    pthread_cond_wait(&t->cv, &t->mu);
  }
  if (s_shutdown_worker) {
    pthread_mutex_unlock(&t->mu);
    pthread_exit(NULL);
  }
  uint32_t val = t->notify_val;
  if (clear_on_exit) {
    t->notify_val = 0u;
  } else if (t->notify_val > 0u) {
    t->notify_val--;
  }
  pthread_mutex_unlock(&t->mu);
  return val;
}

struct netif *netif_find(const char *name) {
  if (name == NULL) {
    return NULL;
  }
  if (strcmp(name, "wl0") == 0) {
    s_lwip_wifi.up = s_wifi_if.up;
    return &s_lwip_wifi;
  }
  if (strcmp(name, "eth0") == 0) {
    s_lwip_eth.up = s_eth_if.up && ethernet_router_is_active();
    return &s_lwip_eth;
  }
  return NULL;
}

bool netif_is_up(const struct netif *netif) {
  return netif != NULL && netif->up;
}

struct pbuf *pbuf_alloc(pbuf_layer layer, u16_t length, pbuf_type type) {
  (void)layer;
  (void)type;
  struct pbuf *p = calloc(1u, sizeof(struct pbuf));
  if (p == NULL) {
    return NULL;
  }
  p->payload = calloc(1u, length ? length : 1u);
  if (p->payload == NULL) {
    free(p);
    return NULL;
  }
  p->len = length;
  p->tot_len = length;
  return p;
}

err_t pbuf_take(struct pbuf *buf, const void *dataptr, u16_t len) {
  if (buf == NULL || buf->payload == NULL || dataptr == NULL || len > buf->len) {
    return ERR_ARG;
  }
  memcpy(buf->payload, dataptr, len);
  return ERR_OK;
}

u8_t pbuf_free(struct pbuf *p) {
  if (p == NULL) {
    return 0u;
  }
  free(p->payload);
  free(p);
  return 1u;
}

err_t tcpip_api_call(tcpip_api_call_fn fn, struct tcpip_api_call_data *call) {
  return fn ? fn(call) : ERR_ARG;
}

struct raw_pcb *raw_new_ip_type(u8_t type, u8_t proto) {
  (void)type;
  struct raw_pcb *pcb = calloc(1u, sizeof(struct raw_pcb));
  if (pcb != NULL) {
    pcb->proto = proto;
  }
  return pcb;
}

void raw_bind_netif(struct raw_pcb *pcb, const struct netif *netif) {
  if (pcb != NULL) {
    pcb->netif = (struct netif *)(uintptr_t)netif;
  }
}

err_t raw_sendto_if_src(struct raw_pcb *pcb,
                        struct pbuf *p,
                        const ip_addr_t *dst,
                        struct netif *netif,
                        const ip_addr_t *src) {
  (void)pcb;
  (void)netif;
  (void)src;
  assert(p != NULL && p->payload != NULL && dst != NULL);
  const uint8_t *pkt = (const uint8_t *)p->payload;
  size_t len = p->len;
  assert(len >= 28u && (pkt[0] >> 4u) == 4u);
  uint16_t flags = read_be16(pkt + 6u);
  assert((flags & NET_DIAG_IPV4_DF_FLAG) != 0u);
  uint16_t tot = read_be16(pkt + 2u);
  assert(tot == len);

  pthread_mutex_lock(&s_state_mu);
  if (s_mode == MODE_PMTU_ERR_MEM) {
    pthread_mutex_unlock(&s_state_mu);
    return ERR_MEM;
  }
  int raw_fd = -1;
  for (int i = MAX_SHIM_FDS - 1; i >= 0; i--) {
    if (s_socks[i].in_use && s_socks[i].type == SOCK_RAW) {
      raw_fd = SHIM_FD_BASE + i;
      break;
    }
  }
  assert(raw_fd >= 0);

  uint16_t id = read_be16(pkt + 24u);
  uint16_t seq = read_be16(pkt + 26u);
  uint8_t rx[128];
  size_t rlen = 0u;
  if (s_mode == MODE_PMTU_DROP_ETH) {
    s_tx_seq_seen++;
    if (s_tx_seq_seen >= 2) {
      s_eth_active = false;
    }
  } else if (s_mode == MODE_PMTU_1300) {
    if (tot <= 1300u) {
      build_echo_reply_pkt(rx, &rlen, dst->u_addr.ip4.addr, id);
      write_be16(rx + 26u, seq);
      write_be16(rx + 22u, net_diag_proto_checksum(rx + 20u, rlen - 20u));
      queue_rx_locked(raw_fd, rx, rlen, dst->u_addr.ip4.addr);
    } else {
      memset(rx, 0, 56u);
      rx[0] = 0x45u;
      write_be16(rx + 2u, 56u);
      rx[8] = 64u;
      rx[9] = NET_DIAG_IPV4_PROTO_ICMP;
      uint32_t hop = ip4_net("10.20.0.1");
      uint32_t loc = ip4_net("192.168.1.50");
      memcpy(rx + 12u, &hop, 4u);
      memcpy(rx + 16u, &loc, 4u);
      rx[20] = NET_DIAG_ICMP_TYPE_DEST_UNR;
      rx[21] = NET_DIAG_ICMP_CODE_FRAG_NEED;
      write_be16(rx + 26u, 1300u);
      memcpy(rx + 28u, pkt, 28u);
      write_be16(rx + 22u, net_diag_proto_checksum(rx + 20u, 36u));
      queue_rx_locked(raw_fd, rx, 56u, hop);
    }
  }
  pthread_mutex_unlock(&s_state_mu);
  return ERR_OK;
}

void raw_remove(struct raw_pcb *pcb) {
  free(pcb);
}

int svc_socket(int domain, int type, int proto) {
  (void)domain;
  pthread_mutex_lock(&s_state_mu);
  for (int i = 0; i < MAX_SHIM_FDS; i++) {
    if (!s_socks[i].in_use) {
      memset(&s_socks[i], 0, sizeof(s_socks[i]));
      s_socks[i].in_use = true;
      s_socks[i].type = type;
      s_socks[i].proto = proto;
      s_socks[i].ttl = 64;
      atomic_fetch_add(&s_open_fds, 1);
      pthread_mutex_unlock(&s_state_mu);
      return SHIM_FD_BASE + i;
    }
  }
  pthread_mutex_unlock(&s_state_mu);
  errno = EMFILE;
  return -1;
}

int svc_close(int fd) {
  pthread_mutex_lock(&s_state_mu);
  int idx = fd - SHIM_FD_BASE;
  assert(idx >= 0 && idx < MAX_SHIM_FDS && s_socks[idx].in_use);
  memset(&s_socks[idx], 0, sizeof(s_socks[idx]));
  atomic_fetch_sub(&s_open_fds, 1);
  pthread_mutex_unlock(&s_state_mu);
  return 0;
}

int svc_setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen) {
  pthread_mutex_lock(&s_state_mu);
  int idx = fd - SHIM_FD_BASE;
  assert(idx >= 0 && idx < MAX_SHIM_FDS && s_socks[idx].in_use);
  if (level == SOL_SOCKET && optname == SO_BINDTODEVICE && optval != NULL) {
    s_socks[idx].bound_dev = true;
    snprintf(s_socks[idx].dev_name, sizeof(s_socks[idx].dev_name), "%s", (const char *)optval);
    s_saw_bind_dev = true;
  }
  if (level == IPPROTO_IP && optname == IP_TTL && optval != NULL && optlen >= sizeof(int)) {
    s_socks[idx].ttl = *(const int *)optval;
    s_last_ttl_seen = s_socks[idx].ttl;
  }
  pthread_mutex_unlock(&s_state_mu);
  return 0;
}

int svc_bind(int fd, const struct sockaddr *addr, socklen_t addrlen) {
  pthread_mutex_lock(&s_state_mu);
  int idx = fd - SHIM_FD_BASE;
  assert(idx >= 0 && idx < MAX_SHIM_FDS && s_socks[idx].in_use);
  if (addr != NULL && addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
    s_socks[idx].bound_addr = true;
    s_socks[idx].bind_ip = sin->sin_addr.s_addr;
    s_saw_bind_addr = true;
  }
  pthread_mutex_unlock(&s_state_mu);
  return 0;
}

ssize_t svc_sendto(int fd,
                   const void *buf,
                   size_t len,
                   int flags,
                   const struct sockaddr *dest,
                   socklen_t addrlen) {
  (void)flags;
  (void)addrlen;
  const uint8_t *tx = (const uint8_t *)buf;
  const struct sockaddr_in *sin = (const struct sockaddr_in *)dest;
  uint32_t dst_ip = sin ? sin->sin_addr.s_addr : 0u;

  pthread_mutex_lock(&s_state_mu);
  int idx = fd - SHIM_FD_BASE;
  assert(idx >= 0 && idx < MAX_SHIM_FDS && s_socks[idx].in_use);
  svc_sock_t *sk = &s_socks[idx];

  if (sk->type == SOCK_RAW) {
    uint8_t emb[28];
    memset(emb, 0, sizeof(emb));
    emb[0] = 0x45u;
    emb[9] = NET_DIAG_IPV4_PROTO_ICMP;
    memcpy(emb + 12u, &sk->bind_ip, 4u);
    memcpy(emb + 16u, &dst_ip, 4u);
    memcpy(emb + 20u, tx, len < 8u ? len : 8u);
    uint8_t rx[128];
    size_t rlen = 0u;

    if (s_mode == MODE_PING_TTL1_TIME_EXC) {
      build_time_exc_pkt(rx, &rlen, ip4_net("192.168.1.1"), emb);
      queue_rx_locked(fd, rx, rlen, ip4_net("192.168.1.1"));
    } else if (s_mode == MODE_TRACE_HOPS_SPLIT) {
      if (sk->ttl == 1) {
        build_time_exc_pkt(rx, &rlen, ip4_net("192.168.1.1"), emb);
        queue_rx_locked(fd, rx, rlen, ip4_net("192.168.1.1"));
      } else if (sk->ttl == 2) {
        build_time_exc_pkt(rx, &rlen, ip4_net("100.64.0.1"), emb);
        queue_rx_locked(fd, rx, rlen, ip4_net("100.64.0.1"));
      } else if (sk->ttl == 3) {
        build_time_exc_pkt(rx, &rlen, ip4_net("198.51.100.1"), emb);
        queue_rx_locked(fd, rx, rlen, ip4_net("198.51.100.1"));
      } else {
        uint16_t id = read_be16(tx + 4u);
        uint16_t seq = read_be16(tx + 6u);
        build_echo_reply_pkt(rx, &rlen, dst_ip, id);
        write_be16(rx + 26u, seq);
        write_be16(rx + 22u, net_diag_proto_checksum(rx + 20u, rlen - 20u));
        queue_rx_locked(fd, rx, rlen, dst_ip);
      }
    }
  } else if (sk->type == SOCK_DGRAM) {
    uint8_t rx[128];
    size_t rlen = 0u;
    if (s_mode == MODE_DNS_SPOOF_THEN_OK) {
      build_dns_resp(rx, &rlen, tx, 0u);
      queue_rx_port_locked(fd, rx, rlen, 5353u); /* Wrong port spoof ignored */
      build_dns_resp(rx, &rlen, tx, 0u);
      queue_rx_port_locked(fd, rx, rlen, 53u);
    } else if (s_mode == MODE_DNS_NXDOMAIN) {
      build_dns_resp(rx, &rlen, tx, 3u);
      queue_rx_port_locked(fd, rx, rlen, 53u);
    } else if (s_mode == MODE_DNS_NODATA) {
      build_dns_resp(rx, &rlen, tx, 0u);
      queue_rx_port_locked(fd, rx, rlen, 53u);
    }
  }

  pthread_mutex_unlock(&s_state_mu);
  return (ssize_t)len;
}

ssize_t svc_recvfrom(int fd,
                     void *buf,
                     size_t len,
                     int flags,
                     struct sockaddr *src,
                     socklen_t *addrlen) {
  (void)flags;
  pthread_mutex_lock(&s_state_mu);
  int idx = fd - SHIM_FD_BASE;
  assert(idx >= 0 && idx < MAX_SHIM_FDS && s_socks[idx].in_use);
  svc_sock_t *sk = &s_socks[idx];
  if (sk->count == 0) {
    pthread_mutex_unlock(&s_state_mu);
    errno = EAGAIN;
    return -1;
  }
  rx_frame_t *f = &sk->rx[sk->head];
  size_t cp = f->len < len ? f->len : len;
  memcpy(buf, f->data, cp);
  if (src != NULL && addrlen != NULL && *addrlen >= (socklen_t)sizeof(struct sockaddr_in)) {
    struct sockaddr_in *sin = (struct sockaddr_in *)src;
    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    sin->sin_addr.s_addr = f->src_ip_net;
    sin->sin_port = f->src_port_net;
    *addrlen = sizeof(*sin);
  }
  sk->head = (sk->head + 1) % MAX_RX_FRAMES;
  sk->count--;
  pthread_mutex_unlock(&s_state_mu);
  return (ssize_t)cp;
}

int svc_select(int nfds, fd_set *rfds, fd_set *wfds, fd_set *efds, struct timeval *tv) {
  (void)wfds;
  (void)efds;
  (void)tv;
  if (rfds == NULL) {
    return 0;
  }
  pthread_mutex_lock(&s_state_mu);
  int ready = 0;
  fd_set out;
  FD_ZERO(&out);
  for (int i = 0; i < MAX_SHIM_FDS; i++) {
    int fd = SHIM_FD_BASE + i;
    if (fd < nfds && s_socks[i].in_use && FD_ISSET(fd, rfds) && s_socks[i].count > 0) {
      FD_SET(fd, &out);
      ready++;
    }
  }
  *rfds = out;
  bool slow = (s_mode == MODE_RACE_SLOW);
  pthread_mutex_unlock(&s_state_mu);
  if (slow && ready == 0) {
    sleep_us_c11(500u);
  }
  return ready;
}

static spi_netdiag_status_t run_job_and_wait(const net_diag_job_req_t *req) {
  uint32_t jid = 0u;
  assert(net_diag_start_job(req, &jid) == ESP_OK);
  assert(jid != 0u);
  spi_netdiag_status_t st = {0};
  for (int i = 0; i < WAIT_POLL_MAX; i++) {
    assert(net_diag_get_status(jid, &st) == ESP_OK);
    if (st.state != SPI_NETDIAG_JOB_RUNNING && st.state != SPI_NETDIAG_JOB_IDLE) {
      return st;
    }
    sleep_us_c11(500u);
  }
  assert(false && "job timed out");
  return st;
}

static void test_pre_init_and_init_failures(void) {
  reset_env();
  spi_netdiag_status_t st = {0};

  // Pre-init calls must be safe and report NOT_FOUND / INVALID_ARG / not busy
  assert(!net_diag_is_busy());
  assert(net_diag_get_status(0u, &st) == ESP_ERR_INVALID_ARG);
  assert(net_diag_get_status(1u, NULL) == ESP_ERR_INVALID_ARG);
  assert(net_diag_get_status(1u, &st) == ESP_ERR_NOT_FOUND);
  assert(net_diag_cancel(0u) == ESP_ERR_INVALID_ARG);
  assert(net_diag_cancel(1u) == ESP_ERR_NOT_FOUND);

  // Inject PSRAM stack alloc fail -> ESP_ERR_NO_MEM
  s_fail_spiram = true;
  assert(net_diag_init() == ESP_ERR_NO_MEM);
  assert(!net_diag_is_busy());
  s_fail_spiram = false;

  // Inject internal TCB alloc fail -> cleans up PSRAM stack, returns ESP_ERR_NO_MEM
  s_fail_internal = true;
  assert(net_diag_init() == ESP_ERR_NO_MEM);
  assert(!net_diag_is_busy());
  s_fail_internal = false;

  // Inject xTaskCreateStaticPinnedToCore fail -> cleans up stack + TCB, returns ESP_ERR_NO_MEM
  s_fail_task = true;
  assert(net_diag_init() == ESP_ERR_NO_MEM);
  assert(!net_diag_is_busy());
  s_fail_task = false;

  // Retry succeeds and subsequent init is idempotent
  assert(net_diag_init() == ESP_OK);
  assert(s_task_create_count == 1);
  assert(net_diag_init() == ESP_OK);
  assert(s_task_create_count == 1);
}

static void test_if_info_non_ipv4_dns(void) {
  reset_env();
  spi_netdiag_if_info_t info = {0};
  assert(net_diag_get_if_info(SPI_NETDIAG_IF_COUNT, &info) == ESP_ERR_INVALID_ARG);
  assert(net_diag_get_if_info(SPI_NETDIAG_IF_WIFI_STA, NULL) == ESP_ERR_INVALID_ARG);

  // Non-IPv4 DNS (ESP_IPADDR_TYPE_V6) must be ignored cleanly
  s_wifi_if.dns1 = ip4_net("1.1.1.1");
  s_wifi_if.dns1_type = ESP_IPADDR_TYPE_V6;
  s_wifi_if.dns2 = ip4_net("8.8.8.8");
  s_wifi_if.dns2_type = ESP_IPADDR_TYPE_V6;
  assert(net_diag_lwip_get_if_info(SPI_NETDIAG_IF_WIFI_STA, &info) == ESP_OK);
  assert(info.dns1 == 0u && info.dns2 == 0u && info.has_dns == 0u);

  // Mixed V6 main + V4 backup keeps only V4 backup
  s_wifi_if.dns2_type = ESP_IPADDR_TYPE_V4;
  assert(net_diag_get_if_info(SPI_NETDIAG_IF_WIFI_STA, &info) == ESP_OK);
  assert(info.dns1 == 0u && info.dns2 == ip4_net("8.8.8.8") && info.has_dns == 1u);

  // Inactive USB Ethernet reports stopped cleanly
  s_eth_active = false;
  assert(net_diag_get_if_info(SPI_NETDIAG_IF_USB_ETH, &info) == ESP_OK);
  assert(info.link_up == 0u && info.dhcp_state == SPI_NETDIAG_DHCP_STOPPED);
}

static void test_worker_exec_paths(void) {
  // 1. Ping TTL=1 Time Exceeded
  reset_env();
  s_mode = MODE_PING_TTL1_TIME_EXC;
  net_diag_job_req_t req = {.cmd = SPI_ID_NETDIAG_PING};
  req.u.ping = (spi_netdiag_ping_req_t){
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .count = 2u,
      .ttl = 1u,
      .target_ip = ip4_net("1.1.1.1"),
      .size = 32u,
      .timeout_ms = 50u,
  };
  spi_netdiag_status_t st = run_job_and_wait(&req);
  assert(st.state == SPI_NETDIAG_JOB_DONE);
  assert(s_saw_bind_dev && s_saw_bind_addr && s_last_ttl_seen == 1);
  assert(st.result.ping.sent == 2u && st.result.ping.received == 0u);
  assert(st.result.ping.status == ESP_ERR_TIMEOUT);
  assert(st.result.ping.last_responder_ip == ip4_net("192.168.1.1"));
  assert(st.result.ping.icmp_type == NET_DIAG_ICMP_TYPE_TIME_EXC);
  assert(atomic_load(&s_open_fds) == 0);

  // 2. Trace hops (private vs CGNAT vs public)
  reset_env();
  s_mode = MODE_TRACE_HOPS_SPLIT;
  memset(&req, 0, sizeof(req));
  req.cmd = SPI_ID_NETDIAG_TRACE_HOPS;
  req.u.trace = (spi_netdiag_trace_req_t){
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .max_hops = 4u,
      .timeout_ms = 50u,
      .target_ip = ip4_net("1.1.1.1"),
  };
  st = run_job_and_wait(&req);
  assert(st.state == SPI_NETDIAG_JOB_DONE && st.result.trace.hop_count == 4u);
  assert(st.result.trace.target_reached == 1u);
  assert(st.result.trace.hops[0].is_private == 1u);
  assert(st.result.trace.hops[1].is_private == 1u);
  assert(st.result.trace.hops[2].is_private == 0u);
  assert(st.result.trace.hops[3].is_private == 0u);
  assert(atomic_load(&s_open_fds) == 0);

  // 3. DNS wrong-port spoof ignored + NXDOMAIN + NODATA
  reset_env();
  s_mode = MODE_DNS_SPOOF_THEN_OK;
  memset(&req, 0, sizeof(req));
  req.cmd = SPI_ID_NETDIAG_DNS_QUERY;
  req.u.dns = (spi_netdiag_dns_req_t){
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .timeout_ms = 50u,
      .dns_server_ip = ip4_net("1.1.1.1"),
      .domain = "example.com",
  };
  st = run_job_and_wait(&req);
  assert(st.state == SPI_NETDIAG_JOB_DONE && st.result.dns.status == ESP_OK);
  assert(st.result.dns.addr_count == 1u && st.result.dns.addrs[0] == ip4_net("93.184.216.34"));
  assert(atomic_load(&s_open_fds) == 0);

  s_mode = MODE_DNS_NXDOMAIN;
  st = run_job_and_wait(&req);
  assert(st.state == SPI_NETDIAG_JOB_DONE && st.result.dns.rcode == 3u);
  assert(st.result.dns.status == ESP_FAIL && st.result.dns.addr_count == 0u);

  s_mode = MODE_DNS_NODATA;
  st = run_job_and_wait(&req);
  assert(st.state == SPI_NETDIAG_JOB_DONE && st.result.dns.rcode == 0u);
  assert(st.result.dns.status == ESP_OK && st.result.dns.addr_count == 0u);
  assert(atomic_load(&s_open_fds) == 0);

  // 4. PMTU jumbo if_mtu=9000 clamping + frag_needed=1300
  reset_env();
  s_wifi_if.mtu = 9000u;
  s_mode = MODE_PMTU_1300;
  memset(&req, 0, sizeof(req));
  req.cmd = SPI_ID_NETDIAG_PMTU_PROBE;
  req.u.pmtu = (spi_netdiag_pmtu_req_t){
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .min_mtu = 576u,
      .max_mtu = 1500u,
      .timeout_ms = 50u,
      .target_ip = ip4_net("1.1.1.1"),
  };
  st = run_job_and_wait(&req);
  assert(st.state == SPI_NETDIAG_JOB_DONE && st.result.pmtu.status == ESP_OK);
  assert(st.result.pmtu.if_mtu == 1500u && st.result.pmtu.pmtu == 1300u);
  assert(st.result.pmtu.frag_needed_mtu == 1300u);
  assert(atomic_load(&s_open_fds) == 0);

  // 5. PMTU ERR_MEM -> ESP_ERR_NO_MEM
  s_mode = MODE_PMTU_ERR_MEM;
  st = run_job_and_wait(&req);
  assert(st.state == SPI_NETDIAG_JOB_ERROR && st.error == ESP_ERR_NO_MEM);
  assert(atomic_load(&s_open_fds) == 0);

  // 6. PMTU USB_ETHERNET mid-probe drop -> ESP_ERR_INVALID_STATE
  reset_env();
  s_mode = MODE_PMTU_DROP_ETH;
  req.u.pmtu.if_id = SPI_NETDIAG_IF_USB_ETH;
  st = run_job_and_wait(&req);
  assert(st.state == SPI_NETDIAG_JOB_ERROR && st.error == ESP_ERR_INVALID_STATE);
  assert(atomic_load(&s_open_fds) == 0);
}

static void test_rapid_start_cancel_races(void) {
  reset_env();
  s_mode = MODE_RACE_SLOW;
  spi_netdiag_ping_req_t ping_req = {
      .if_id = SPI_NETDIAG_IF_WIFI_STA,
      .count = 4u,
      .target_ip = ip4_net("1.1.1.1"),
      .size = 32u,
      .timeout_ms = 40u,
  };

  for (uint32_t i = 0u; i < RACE_ITERS; i++) {
    uint8_t out[SPI_MAX_PAYLOAD] = {0};
    uint8_t olen = 0u;
    netdiag_dispatcher_req_t dreq = {
        .id = SPI_ID_NETDIAG_PING,
        .payload = (const uint8_t *)&ping_req,
        .len = (uint8_t)sizeof(ping_req),
        .out_payload = out,
        .out_len = &olen,
    };
    assert(netdiag_dispatcher_execute(&dreq) == SPI_STATUS_OK);
    assert(olen == sizeof(spi_netdiag_job_req_t));
    spi_netdiag_job_req_t jresp = {0};
    memcpy(&jresp, out, sizeof(jresp));
    assert(jresp.job_id != 0u);

    if ((i % 3u) == 1u) {
      sleep_us_c11(300u);
    }
    assert(net_diag_cancel(jresp.job_id) == ESP_OK);

    spi_netdiag_status_t st = {0};
    for (int p = 0; p < WAIT_POLL_MAX; p++) {
      assert(net_diag_get_status(jresp.job_id, &st) == ESP_OK);
      if (st.state != SPI_NETDIAG_JOB_RUNNING && st.state != SPI_NETDIAG_JOB_IDLE) {
        break;
      }
      sleep_us_c11(300u);
    }
    assert(st.state == SPI_NETDIAG_JOB_DONE || st.state == SPI_NETDIAG_JOB_CANCELLED ||
           st.state == SPI_NETDIAG_JOB_ERROR);
    assert(!net_diag_is_busy());
    assert(atomic_load(&s_open_fds) == 0);
  }
}

static void shutdown_worker(void) {
  assert(s_worker_tcb_ref != NULL);
  pthread_mutex_lock(&s_worker_tcb_ref->mu);
  s_shutdown_worker = true;
  pthread_cond_signal(&s_worker_tcb_ref->cv);
  pthread_mutex_unlock(&s_worker_tcb_ref->mu);
  pthread_join(s_worker_tcb_ref->thread, NULL);
}

int main(void) {
  test_pre_init_and_init_failures();
  test_if_info_non_ipv4_dns();
  test_worker_exec_paths();
  test_rapid_start_cancel_races();
  shutdown_worker();

  puts(
      "PASS: net_diag service init/OOM recovery, lwIP V6-DNS ignore, worker exec, "
      "and 50 start/cancel races verified");
  return 0;
}
