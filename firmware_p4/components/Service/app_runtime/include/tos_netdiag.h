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

#ifndef TOS_NETDIAG_H
#define TOS_NETDIAG_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef ESP_PLATFORM
#include "esp_err.h"
#else
#ifndef TOS_ESP_ERR_TYPES_DEFINED
#define TOS_ESP_ERR_TYPES_DEFINED
typedef int esp_err_t;
#define ESP_OK                  0
#define ESP_FAIL                -1
#define ESP_ERR_NO_MEM          0x101
#define ESP_ERR_INVALID_ARG     0x102
#define ESP_ERR_INVALID_STATE   0x103
#define ESP_ERR_INVALID_SIZE    0x104
#define ESP_ERR_NOT_FOUND       0x105
#define ESP_ERR_NOT_SUPPORTED   0x106
#define ESP_ERR_TIMEOUT         0x107
#define ESP_ERR_INVALID_VERSION 0x10A
#endif
#endif

#define TOS_NETDIAG_MAX_HOPS      8u
#define TOS_NETDIAG_DOMAIN_MAX    64u
#define TOS_NETDIAG_DNS_ADDRS_MAX 4u

/** Network interface selector for diagnostics. */
typedef enum {
  TOS_NETDIAG_IF_WIFI_STA = 0,
  TOS_NETDIAG_IF_USB_ETH = 1,
  TOS_NETDIAG_IF_COUNT
} tos_netdiag_if_t;

/** DHCP client state reported on an interface. */
typedef enum {
  TOS_NETDIAG_DHCP_STOPPED = 0,
  TOS_NETDIAG_DHCP_DISCOVERING = 1,
  TOS_NETDIAG_DHCP_BOUND = 2,
  TOS_NETDIAG_DHCP_STATE_COUNT
} tos_netdiag_dhcp_state_t;

/** P4 USB Ethernet client share state (mirrors ethernet_share_state_t). */
typedef enum {
  TOS_NETDIAG_ETH_IDLE = 0,
  TOS_NETDIAG_ETH_UNPLUG = 1,
  TOS_NETDIAG_ETH_WAIT_ADAPTER = 2,
  TOS_NETDIAG_ETH_WAIT_LINK = 3,
  TOS_NETDIAG_ETH_DHCP = 4,
  TOS_NETDIAG_ETH_ONLINE = 5,
  TOS_NETDIAG_ETH_STOPPING = 6,
  TOS_NETDIAG_ETH_ERROR = 7,
  TOS_NETDIAG_ETH_STATE_COUNT
} tos_netdiag_eth_state_t;

/**
 * Interface link, addressing, DHCP, and DNS snapshot.
 * All uint32_t IPv4 fields are in network byte order.
 */
typedef struct {
  uint8_t if_id;      ///< tos_netdiag_if_t
  bool link_up;       ///< physical link active
  bool netif_up;      ///< IP netif up
  uint8_t dhcp_state; ///< tos_netdiag_dhcp_state_t
  bool has_dns;       ///< true when at least one DNS server is configured
  uint8_t mac[6];
  uint32_t ip;       ///< IPv4 address in network byte order
  uint32_t netmask;  ///< IPv4 netmask in network byte order
  uint32_t gw;       ///< IPv4 gateway in network byte order
  uint32_t dns1;     ///< Primary DNS IPv4 in network byte order
  uint32_t dns2;     ///< Secondary DNS IPv4 in network byte order
  uint16_t mtu;      ///< Interface MTU in bytes
  uint8_t eth_state; ///< tos_netdiag_eth_state_t (USB Ethernet only)
  int32_t eth_error; ///< P4 USB Ethernet error code (USB Ethernet only)
} tos_netdiag_if_info_t;

/** Ping probe configuration. target_ip is IPv4 in network byte order. */
typedef struct {
  uint8_t iface;       ///< tos_netdiag_if_t
  uint8_t count;       ///< Echo requests to send (> 0)
  uint8_t ttl;         ///< IP TTL (0 = stack default)
  uint32_t target_ip;  ///< Target IPv4 in network byte order (non-zero)
  uint16_t size;       ///< ICMP payload size in bytes (0 = default)
  uint16_t timeout_ms; ///< Per-probe timeout in ms (> 0)
} tos_netdiag_ping_cfg_t;

/** Ping probe summary. last_responder_ip is IPv4 in network byte order. */
typedef struct {
  int32_t status;
  uint16_t sent;
  uint16_t received;
  uint32_t rtt_min_us;
  uint32_t rtt_avg_us;
  uint32_t rtt_max_us;
  uint32_t last_responder_ip; ///< Last responder IPv4 in network byte order
  uint8_t icmp_type;
  uint8_t icmp_code;
} tos_netdiag_ping_res_t;

/** Single hop observation from discover_hops(). */
typedef struct {
  uint8_t hop_ttl;
  bool reached;
  bool is_private;
  uint8_t icmp_type;
  uint32_t responder_ip; ///< Hop responder IPv4 in network byte order
  uint32_t rtt_us;
} tos_netdiag_hop_t;

/** TTL-limited hop discovery configuration. target_ip is IPv4 in network byte order. */
typedef struct {
  uint8_t iface;       ///< tos_netdiag_if_t
  uint8_t max_hops;    ///< 1..TOS_NETDIAG_MAX_HOPS
  uint16_t timeout_ms; ///< Per-hop timeout in ms (> 0)
  uint32_t target_ip;  ///< Target IPv4 in network byte order (non-zero)
} tos_netdiag_trace_cfg_t;

/** TTL-limited hop discovery results. */
typedef struct {
  int32_t status;
  uint8_t hop_count;
  bool target_reached;
  tos_netdiag_hop_t hops[TOS_NETDIAG_MAX_HOPS];
} tos_netdiag_trace_res_t;

/** UDP-53 DNS lookup configuration. dns_server_ip is IPv4 in network byte order. */
typedef struct {
  uint8_t iface;          ///< tos_netdiag_if_t
  uint16_t timeout_ms;    ///< Query timeout in ms (> 0)
  uint32_t dns_server_ip; ///< DNS server IPv4 in network byte order (non-zero)
  char domain[TOS_NETDIAG_DOMAIN_MAX];
} tos_netdiag_dns_cfg_t;

/** UDP-53 DNS lookup results. addrs[] are IPv4 addresses in network byte order. */
typedef struct {
  int32_t status;
  uint8_t rcode;
  uint8_t addr_count;
  uint32_t rtt_us;
  uint32_t addrs[TOS_NETDIAG_DNS_ADDRS_MAX]; ///< Resolved IPv4s in network byte order
} tos_netdiag_dns_res_t;

/** Path MTU binary-search configuration. target_ip is IPv4 in network byte order. */
typedef struct {
  uint8_t iface;       ///< tos_netdiag_if_t
  uint16_t min_mtu;    ///< Minimum probe MTU (> 0)
  uint16_t max_mtu;    ///< Maximum probe MTU (>= min_mtu)
  uint16_t timeout_ms; ///< Per-probe timeout in ms (> 0)
  uint32_t target_ip;  ///< Target IPv4 in network byte order (non-zero)
} tos_netdiag_pmtu_cfg_t;

/** Path MTU discovery results. */
typedef struct {
  int32_t status;
  uint16_t pmtu;
  uint16_t if_mtu;
  uint16_t frag_needed_mtu;
  uint16_t probes_sent;
} tos_netdiag_pmtu_res_t;

/**
 * Network diagnostics subsystem (ABI 1.29+; requires TOS_CAP_NET_DIAG).
 * All calls return ESP_ERR_NOT_SUPPORTED if ungranted and ESP_ERR_INVALID_STATE
 * once should_stop() is non-zero.
 */
typedef struct tos_netdiag_api {
  esp_err_t (*eth_client_start)(void);
  esp_err_t (*eth_client_stop)(void);
  esp_err_t (*get_if_info)(tos_netdiag_if_t iface, tos_netdiag_if_info_t *out_info);
  esp_err_t (*ping)(const tos_netdiag_ping_cfg_t *cfg, tos_netdiag_ping_res_t *out_res);
  esp_err_t (*discover_hops)(const tos_netdiag_trace_cfg_t *cfg,
                             tos_netdiag_trace_res_t *out_res);
  esp_err_t (*dns_lookup)(const tos_netdiag_dns_cfg_t *cfg, tos_netdiag_dns_res_t *out_res);
  esp_err_t (*probe_pmtu)(const tos_netdiag_pmtu_cfg_t *cfg, tos_netdiag_pmtu_res_t *out_res);
} tos_netdiag_api_t;

#ifdef __cplusplus
}
#endif

#endif // TOS_NETDIAG_H
