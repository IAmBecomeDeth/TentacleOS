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

#include "net_diag_dns.h"

#include <string.h>

#define DNS_FLAGS_RD        0x0100u
#define DNS_FLAGS_QR_MASK   0x8000u
#define DNS_RCODE_MASK      0x000Fu
#define DNS_TAG_MASK        0xC0u
#define DNS_TAG_PTR         0xC0u
#define DNS_PTR_OFF_HI_MASK 0x3Fu
#define DNS_QUESTION_TAIL   4u
#define DNS_RR_FIXED_LEN    10u
#define DNS_RR_TYPE_OFF     0u
#define DNS_RR_CLASS_OFF    2u
#define DNS_RR_RDLEN_OFF    8u
#define DNS_IPV4_LEN        4u
#define DNS_QNAME_OVERHEAD  2u
#define DNS_HDR_ID_OFF      0u
#define DNS_HDR_FLAGS_OFF   2u
#define DNS_HDR_QD_OFF      4u
#define DNS_HDR_AN_OFF      6u
#define BYTE_BITS           8u
#define BYTE_MASK           0xFFu

static uint16_t read_be16(const uint8_t *buf);
static void write_be16(uint8_t *buf, uint16_t val);
static bool is_label_char(char ch);
static size_t bounded_strlen(const char *str, size_t max_len);
static bool skip_dns_name(const uint8_t *buf, size_t len, size_t offset, size_t *out_next);

bool net_diag_dns_is_valid_domain(const char *domain) {
  if (domain == NULL) {
    return false;
  }

  size_t dom_len = bounded_strlen(domain, NET_DIAG_DNS_DOMAIN_MAX);
  if (dom_len == 0u || dom_len >= NET_DIAG_DNS_DOMAIN_MAX) {
    return false;
  }
  if (domain[0] == '.' || domain[dom_len - 1u] == '.') {
    return false;
  }

  size_t label_len = 0u;
  for (size_t i = 0u; i < dom_len; i++) {
    char ch = domain[i];
    if (ch == '.') {
      if (label_len == 0u || label_len > NET_DIAG_DNS_LABEL_MAX) {
        return false;
      }
      label_len = 0u;
    } else {
      if (!is_label_char(ch)) {
        return false;
      }
      label_len++;
      if (label_len > NET_DIAG_DNS_LABEL_MAX) {
        return false;
      }
    }
  }

  return label_len > 0u && label_len <= NET_DIAG_DNS_LABEL_MAX;
}

size_t net_diag_dns_encode_query(uint16_t tx_id,
                                 const char *domain,
                                 uint8_t *out_buf,
                                 size_t out_cap) {
  if (out_buf == NULL || !net_diag_dns_is_valid_domain(domain)) {
    return 0;
  }

  size_t dom_len = bounded_strlen(domain, NET_DIAG_DNS_DOMAIN_MAX);
  size_t needed =
      NET_DIAG_DNS_HDR_LEN + dom_len + DNS_QNAME_OVERHEAD + DNS_QUESTION_TAIL;
  if (out_cap < needed) {
    return 0;
  }

  memset(out_buf, 0, NET_DIAG_DNS_HDR_LEN);
  write_be16(out_buf + DNS_HDR_ID_OFF, tx_id);
  write_be16(out_buf + DNS_HDR_FLAGS_OFF, DNS_FLAGS_RD);
  write_be16(out_buf + DNS_HDR_QD_OFF, 1u);

  size_t pos = NET_DIAG_DNS_HDR_LEN;
  size_t start = 0u;
  while (start < dom_len) {
    size_t end = start;
    while (end < dom_len && domain[end] != '.') {
      end++;
    }
    size_t label_len = end - start;
    out_buf[pos++] = (uint8_t)label_len;
    memcpy(out_buf + pos, domain + start, label_len);
    pos += label_len;
    start = (end < dom_len) ? (end + 1u) : dom_len;
  }
  out_buf[pos++] = 0u;

  write_be16(out_buf + pos, NET_DIAG_DNS_TYPE_A);
  pos += sizeof(uint16_t);
  write_be16(out_buf + pos, NET_DIAG_DNS_CLASS_IN);
  pos += sizeof(uint16_t);

  return pos;
}

bool net_diag_dns_decode_response(const uint8_t *rx_buf,
                                  size_t rx_len,
                                  uint16_t expected_tx_id,
                                  net_diag_dns_reply_t *out_reply) {
  if (rx_buf == NULL || out_reply == NULL || rx_len < NET_DIAG_DNS_HDR_LEN) {
    return false;
  }
  memset(out_reply, 0, sizeof(*out_reply));

  if (read_be16(rx_buf + DNS_HDR_ID_OFF) != expected_tx_id) {
    return false;
  }

  uint16_t flags = read_be16(rx_buf + DNS_HDR_FLAGS_OFF);
  if ((flags & DNS_FLAGS_QR_MASK) == 0u) {
    return false;
  }
  out_reply->rcode = (uint8_t)(flags & DNS_RCODE_MASK);

  uint16_t qdcount = read_be16(rx_buf + DNS_HDR_QD_OFF);
  uint16_t ancount = read_be16(rx_buf + DNS_HDR_AN_OFF);
  size_t offset = NET_DIAG_DNS_HDR_LEN;

  for (uint16_t i = 0u; i < qdcount; i++) {
    if (!skip_dns_name(rx_buf, rx_len, offset, &offset)) {
      return false;
    }
    if (offset + DNS_QUESTION_TAIL > rx_len) {
      return false;
    }
    offset += DNS_QUESTION_TAIL;
  }

  for (uint16_t i = 0u; i < ancount; i++) {
    if (!skip_dns_name(rx_buf, rx_len, offset, &offset)) {
      return false;
    }
    if (offset + DNS_RR_FIXED_LEN > rx_len) {
      return false;
    }
    uint16_t rr_type = read_be16(rx_buf + offset + DNS_RR_TYPE_OFF);
    uint16_t rr_class = read_be16(rx_buf + offset + DNS_RR_CLASS_OFF);
    uint16_t rdlen = read_be16(rx_buf + offset + DNS_RR_RDLEN_OFF);
    offset += DNS_RR_FIXED_LEN;
    if (rdlen > rx_len - offset) {
      return false;
    }
    if (rr_type == NET_DIAG_DNS_TYPE_A &&
        rr_class == NET_DIAG_DNS_CLASS_IN &&
        rdlen == DNS_IPV4_LEN &&
        out_reply->addr_count < NET_DIAG_DNS_ADDRS_MAX) {
      memcpy(&out_reply->addrs_net[out_reply->addr_count], rx_buf + offset, DNS_IPV4_LEN);
      out_reply->addr_count++;
    }
    offset += rdlen;
  }

  return true;
}

static uint16_t read_be16(const uint8_t *buf) {
  return (uint16_t)(((uint16_t)buf[0] << BYTE_BITS) | buf[1]);
}

static void write_be16(uint8_t *buf, uint16_t val) {
  buf[0] = (uint8_t)(val >> BYTE_BITS);
  buf[1] = (uint8_t)(val & BYTE_MASK);
}

static bool is_label_char(char ch) {
  bool is_alpha = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z');
  bool is_digit = (ch >= '0' && ch <= '9');
  return is_alpha || is_digit || ch == '-' || ch == '_';
}

static size_t bounded_strlen(const char *str, size_t max_len) {
  size_t len = 0u;
  while (len < max_len && str[len] != '\0') {
    len++;
  }
  return len;
}

static bool skip_dns_name(const uint8_t *buf, size_t len, size_t offset, size_t *out_next) {
  size_t pos = offset;
  size_t end_pos = offset;
  size_t hops = 0u;
  bool has_jumped = false;

  for (;;) {
    if (pos >= len) {
      return false;
    }
    uint8_t tag = buf[pos];
    if (tag == 0u) {
      if (!has_jumped) {
        end_pos = pos + 1u;
      }
      *out_next = end_pos;
      return true;
    }
    if ((tag & DNS_TAG_MASK) == DNS_TAG_PTR) {
      if (pos + 1u >= len) {
        return false;
      }
      uint16_t target =
          (uint16_t)(((uint16_t)(tag & DNS_PTR_OFF_HI_MASK) << BYTE_BITS) | buf[pos + 1u]);
      if (target < NET_DIAG_DNS_HDR_LEN || target >= pos || (size_t)target >= len) {
        return false;
      }
      hops++;
      if (hops > NET_DIAG_DNS_PTR_MAX_HOPS) {
        return false;
      }
      if (!has_jumped) {
        end_pos = pos + 2u;
        has_jumped = true;
      }
      pos = (size_t)target;
      continue;
    }
    if ((tag & DNS_TAG_MASK) != 0u) {
      return false;
    }
    size_t label_len = (size_t)tag;
    if (label_len >= len - pos) {
      return false;
    }
    pos += 1u + label_len;
  }
}
