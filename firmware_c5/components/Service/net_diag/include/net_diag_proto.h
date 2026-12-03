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

#ifndef NET_DIAG_PROTO_H
#define NET_DIAG_PROTO_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NET_DIAG_IPV4_HDR_LEN         20u
#define NET_DIAG_ICMP_HDR_LEN         8u
#define NET_DIAG_IPV4_ICMP_MIN_LEN    (NET_DIAG_IPV4_HDR_LEN + NET_DIAG_ICMP_HDR_LEN)
#define NET_DIAG_IPV4_DF_FLAG         0x4000u
#define NET_DIAG_IPV4_PROTO_ICMP      1u
#define NET_DIAG_IPV4_DEFAULT_TTL     64u
#define NET_DIAG_ICMP_TYPE_ECHO_REPLY 0u
#define NET_DIAG_ICMP_TYPE_DEST_UNR   3u
#define NET_DIAG_ICMP_CODE_FRAG_NEED  4u
#define NET_DIAG_ICMP_TYPE_ECHO_REQ   8u
#define NET_DIAG_ICMP_TYPE_TIME_EXC   11u
#define NET_DIAG_PING_MAX_PAYLOAD     1472u
#define NET_DIAG_PING_DEFAULT_PAYLOAD 32u
#define NET_DIAG_PMTU_MAX_SUPPORTED   (NET_DIAG_IPV4_ICMP_MIN_LEN + NET_DIAG_PING_MAX_PAYLOAD)

/**
 * @brief Decoded ICMP reply classification.
 */
typedef enum {
  NET_DIAG_ICMP_NONE = 0,
  NET_DIAG_ICMP_ECHO_REPLY,
  NET_DIAG_ICMP_TIME_EXCEEDED,
  NET_DIAG_ICMP_FRAG_NEEDED,
  NET_DIAG_ICMP_DEST_UNREACH,
  NET_DIAG_ICMP_COUNT
} net_diag_icmp_kind_t;

/**
 * @brief Configuration for building an ICMP Echo Request packet.
 */
typedef struct {
  uint16_t id;
  uint16_t seq;
  uint16_t payload_len;
  uint8_t fill_seed;
} net_diag_icmp_echo_cfg_t;

/**
 * @brief Configuration for building an IPv4 (DF=1) + ICMP Echo Request packet.
 */
typedef struct {
  uint32_t src_ip_net;
  uint32_t dst_ip_net;
  uint16_t ip_id;
  uint16_t icmp_id;
  uint16_t icmp_seq;
  uint16_t target_mtu;
  uint8_t ttl;
  uint8_t fill_seed;
} net_diag_ipv4_cfg_t;

/**
 * @brief Expected identifiers for matching an incoming ICMP reply.
 */
typedef struct {
  uint16_t expected_id;
  uint16_t expected_seq;
  uint32_t expected_dst_ip_net;
} net_diag_icmp_match_t;

/**
 * @brief Parsed ICMP reply fields.
 */
typedef struct {
  net_diag_icmp_kind_t kind;
  uint32_t src_ip_net;
  uint8_t icmp_type;
  uint8_t icmp_code;
  uint16_t next_hop_mtu;
} net_diag_icmp_reply_t;

/**
 * @brief Compute RFC 1071 16-bit one's-complement checksum (unaligned-safe).
 *
 * Returns the checksum in host representation of the big-endian wire 16-bit
 * word (high byte at offset 0, low byte at offset 1). Computing over an intact
 * packet including its checksum bytes returns 0.
 *
 * @param data  Pointer to byte buffer.
 * @param len   Byte length.
 * @return 16-bit big-endian checksum scalar.
 */
uint16_t net_diag_proto_checksum(const void *data, size_t len);

/**
 * @brief Build an ICMP Echo Request packet (Type 8, Code 0) with checksum.
 *
 * @param cfg      Echo request parameters.
 * @param out_buf  Destination buffer.
 * @param out_cap  Destination buffer capacity in bytes.
 * @return Total ICMP bytes written, or 0 on invalid arguments/capacity.
 */
size_t net_diag_proto_build_icmp_echo(const net_diag_icmp_echo_cfg_t *cfg,
                                      uint8_t *out_buf,
                                      size_t out_cap);

/**
 * @brief Build an IPv4 (DF=0x4000) + ICMP Echo Request packet padded to target_mtu.
 *
 * @param cfg      IPv4 and ICMP parameters.
 * @param out_buf  Destination buffer.
 * @param out_cap  Destination buffer capacity in bytes.
 * @return Total IPv4 packet bytes written (== cfg->target_mtu), or 0 on failure.
 */
size_t net_diag_proto_build_ipv4_icmp_echo(const net_diag_ipv4_cfg_t *cfg,
                                           uint8_t *out_buf,
                                           size_t out_cap);

/**
 * @brief Validate and classify a raw IPv4 + ICMP reply packet.
 *
 * @param rx_buf     Received packet starting at IPv4 header.
 * @param rx_len     Received byte length.
 * @param match      Expected ICMP identifier/sequence/destination match criteria.
 * @param out_reply  Parsed reply output.
 * @return true if valid and matched, false otherwise.
 */
bool net_diag_proto_parse_icmp_reply(const uint8_t *rx_buf,
                                     size_t rx_len,
                                     const net_diag_icmp_match_t *match,
                                     net_diag_icmp_reply_t *out_reply);

/**
 * @brief Classify whether an IPv4 address (network byte order) is private/non-routable.
 *
 * Covers RFC 1918 (10/8, 172.16/12, 192.168/16), RFC 6598 CGNAT (100.64/10),
 * loopback (127/8), and link-local (169.254/16).
 *
 * @param ip_net_order  IPv4 address in network byte order.
 * @return true if private/CGNAT/loopback/link-local, false otherwise.
 */
bool net_diag_proto_is_private_ip(uint32_t ip_net_order);

#ifdef __cplusplus
}
#endif

#endif // NET_DIAG_PROTO_H
