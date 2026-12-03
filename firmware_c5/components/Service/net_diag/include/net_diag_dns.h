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

#ifndef NET_DIAG_DNS_H
#define NET_DIAG_DNS_H

#ifdef __cplusplus
extern "C" {
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NET_DIAG_DNS_PORT         53u
#define NET_DIAG_DNS_HDR_LEN      12u
#define NET_DIAG_DNS_DOMAIN_MAX   64u
#define NET_DIAG_DNS_ADDRS_MAX    4u
#define NET_DIAG_DNS_LABEL_MAX    63u
#define NET_DIAG_DNS_PTR_MAX_HOPS 16u
#define NET_DIAG_DNS_TYPE_A       1u
#define NET_DIAG_DNS_CLASS_IN     1u
#define NET_DIAG_DNS_PACKET_MAX   512u
#define NET_DIAG_DNS_RCODE_OK     0u

/**
 * @brief Decoded RFC 1035 DNS response (A records).
 */
typedef struct {
  uint8_t rcode;
  uint8_t addr_count;
  uint32_t addrs_net[NET_DIAG_DNS_ADDRS_MAX];
} net_diag_dns_reply_t;

/**
 * @brief Validate a domain string for RFC 1035 DNS encoding.
 *
 * Rejects NULL, empty strings, leading/trailing/double dots, labels > 63 chars,
 * total length >= NET_DIAG_DNS_DOMAIN_MAX, and invalid label characters.
 *
 * @param domain  NUL-terminated domain string.
 * @return true if valid, false otherwise.
 */
bool net_diag_dns_is_valid_domain(const char *domain);

/**
 * @brief Encode a standard recursive A/IN DNS query packet (RFC 1035).
 *
 * @param tx_id    Transaction identifier.
 * @param domain   Domain name to query.
 * @param out_buf  Destination buffer.
 * @param out_cap  Destination buffer capacity in bytes.
 * @return Encoded query length in bytes, or 0 on invalid domain/capacity.
 */
size_t net_diag_dns_encode_query(uint16_t tx_id,
                                 const char *domain,
                                 uint8_t *out_buf,
                                 size_t out_cap);

/**
 * @brief Decode an RFC 1035 DNS response and extract IPv4 A records.
 *
 * Validates tx_id, QR=1, bounds, and compression pointers (hop limit <= 16,
 * rejects loops, forward pointers, OOB offsets, and reserved 0x40/0x80 tags).
 *
 * @param rx_buf          Received DNS packet bytes.
 * @param rx_len          Received byte length.
 * @param expected_tx_id  Expected transaction ID.
 * @param out_reply       Decoded reply output.
 * @return true if packet is structurally valid and matches expected_tx_id.
 */
bool net_diag_dns_decode_response(const uint8_t *rx_buf,
                                  size_t rx_len,
                                  uint16_t expected_tx_id,
                                  net_diag_dns_reply_t *out_reply);

#ifdef __cplusplus
}
#endif

#endif // NET_DIAG_DNS_H
