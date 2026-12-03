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

#include "net_diag_proto.h"

#include <string.h>

#define IPV4_VERSION           4u
#define IPV4_VERSION_SHIFT     4u
#define IPV4_IHL_MASK          0x0Fu
#define IPV4_WORD_BYTES        4u
#define IPV4_VER_IHL_20        0x45u
#define IPV4_TOTAL_LEN_OFF     2u
#define IPV4_ID_OFF            4u
#define IPV4_FLAGS_FRAG_OFF    6u
#define IPV4_FRAG_ACTIVE_MASK  0x3FFFu
#define IPV4_TTL_OFF           8u
#define IPV4_PROTO_OFF         9u
#define IPV4_CSUM_OFF          10u
#define IPV4_SRC_OFF           12u
#define IPV4_DST_OFF           16u
#define IPV4_ADDR_BYTES        4u
#define ICMP_TYPE_OFF          0u
#define ICMP_CODE_OFF          1u
#define ICMP_CSUM_OFF          2u
#define ICMP_ID_OFF            4u
#define ICMP_SEQ_OFF           6u
#define ICMP_MTU_OFF           6u
#define ICMP_PAYLOAD_SEED_BASE 0x41u
#define ICMP_PAYLOAD_MOD       26u
#define BYTE_BITS              8u
#define BYTE_MASK              0xFFu
#define WORD16_SHIFT           16u
#define WORD16_MASK            0xFFFFu
#define CHECKSUM_STEP_BYTES    2u
#define IPV4_SHIFT_B0          24u
#define IPV4_SHIFT_B1          16u
#define IPV4_SHIFT_B2          8u
#define RFC1918_10_MASK        0xFF000000u
#define RFC1918_10_NET         0x0A000000u
#define RFC1918_172_MASK       0xFFF00000u
#define RFC1918_172_NET        0xAC100000u
#define RFC1918_192_MASK       0xFFFF0000u
#define RFC1918_192_NET        0xC0A80000u
#define RFC6598_CGNAT_MASK     0xFFC00000u
#define RFC6598_CGNAT_NET      0x64400000u
#define IPV4_LOOPBACK_MASK     0xFF000000u
#define IPV4_LOOPBACK_NET      0x7F000000u
#define IPV4_LINKLOCAL_MASK    0xFFFF0000u
#define IPV4_LINKLOCAL_NET     0xA9FE0000u
#define TIME_EXC_TTL_TRANSIT   0u
#define TIME_EXC_FRAG_REASSM   1u

static uint16_t read_be16(const uint8_t *buf);
static void write_be16(uint8_t *buf, uint16_t val);
static bool parse_embedded_icmp(const uint8_t *icmp,
                                size_t icmp_len,
                                const net_diag_icmp_match_t *match,
                                net_diag_icmp_reply_t *out_reply);

uint16_t net_diag_proto_checksum(const void *data, size_t len) {
  if (data == NULL) {
    return 0;
  }
  const uint8_t *bytes = (const uint8_t *)data;
  uint32_t sum = 0;
  size_t i = 0;

  while (i + 1u < len) {
    uint16_t word = (uint16_t)(((uint16_t)bytes[i] << BYTE_BITS) | bytes[i + 1u]);
    sum += word;
    i += CHECKSUM_STEP_BYTES;
  }
  if (i < len) {
    sum += (uint32_t)((uint16_t)bytes[i] << BYTE_BITS);
  }
  while ((sum >> WORD16_SHIFT) != 0u) {
    sum = (sum & WORD16_MASK) + (sum >> WORD16_SHIFT);
  }
  return (uint16_t)(~sum & WORD16_MASK);
}

size_t net_diag_proto_build_icmp_echo(const net_diag_icmp_echo_cfg_t *cfg,
                                      uint8_t *out_buf,
                                      size_t out_cap) {
  if (cfg == NULL || out_buf == NULL || cfg->payload_len > NET_DIAG_PING_MAX_PAYLOAD) {
    return 0;
  }

  size_t total_len = NET_DIAG_ICMP_HDR_LEN + (size_t)cfg->payload_len;
  if (out_cap < total_len) {
    return 0;
  }

  out_buf[ICMP_TYPE_OFF] = NET_DIAG_ICMP_TYPE_ECHO_REQ;
  out_buf[ICMP_CODE_OFF] = 0u;
  out_buf[ICMP_CSUM_OFF] = 0u;
  out_buf[ICMP_CSUM_OFF + 1u] = 0u;
  write_be16(out_buf + ICMP_ID_OFF, cfg->id);
  write_be16(out_buf + ICMP_SEQ_OFF, cfg->seq);

  for (size_t i = 0; i < (size_t)cfg->payload_len; i++) {
    out_buf[NET_DIAG_ICMP_HDR_LEN + i] =
        (uint8_t)(ICMP_PAYLOAD_SEED_BASE + ((i + cfg->fill_seed) % ICMP_PAYLOAD_MOD));
  }

  uint16_t csum = net_diag_proto_checksum(out_buf, total_len);
  write_be16(out_buf + ICMP_CSUM_OFF, csum);
  return total_len;
}

size_t net_diag_proto_build_ipv4_icmp_echo(const net_diag_ipv4_cfg_t *cfg,
                                           uint8_t *out_buf,
                                           size_t out_cap) {
  if (cfg == NULL || out_buf == NULL) {
    return 0;
  }
  if (cfg->target_mtu < NET_DIAG_IPV4_ICMP_MIN_LEN || out_cap < (size_t)cfg->target_mtu) {
    return 0;
  }

  uint16_t payload_len = (uint16_t)(cfg->target_mtu - NET_DIAG_IPV4_ICMP_MIN_LEN);
  if (payload_len > NET_DIAG_PING_MAX_PAYLOAD) {
    return 0;
  }

  memset(out_buf, 0, NET_DIAG_IPV4_HDR_LEN);
  out_buf[0] = IPV4_VER_IHL_20;
  out_buf[1] = 0u;
  write_be16(out_buf + IPV4_TOTAL_LEN_OFF, cfg->target_mtu);
  write_be16(out_buf + IPV4_ID_OFF, cfg->ip_id);
  write_be16(out_buf + IPV4_FLAGS_FRAG_OFF, NET_DIAG_IPV4_DF_FLAG);
  out_buf[IPV4_TTL_OFF] = (cfg->ttl != 0u) ? cfg->ttl : NET_DIAG_IPV4_DEFAULT_TTL;
  out_buf[IPV4_PROTO_OFF] = NET_DIAG_IPV4_PROTO_ICMP;
  memcpy(out_buf + IPV4_SRC_OFF, &cfg->src_ip_net, IPV4_ADDR_BYTES);
  memcpy(out_buf + IPV4_DST_OFF, &cfg->dst_ip_net, IPV4_ADDR_BYTES);

  uint16_t ip_csum = net_diag_proto_checksum(out_buf, NET_DIAG_IPV4_HDR_LEN);
  write_be16(out_buf + IPV4_CSUM_OFF, ip_csum);

  net_diag_icmp_echo_cfg_t echo_cfg = {
      .id = cfg->icmp_id,
      .seq = cfg->icmp_seq,
      .payload_len = payload_len,
      .fill_seed = cfg->fill_seed,
  };
  size_t icmp_len = net_diag_proto_build_icmp_echo(
      &echo_cfg, out_buf + NET_DIAG_IPV4_HDR_LEN, out_cap - NET_DIAG_IPV4_HDR_LEN);
  if (icmp_len == 0u) {
    return 0;
  }

  return NET_DIAG_IPV4_HDR_LEN + icmp_len;
}

bool net_diag_proto_parse_icmp_reply(const uint8_t *rx_buf,
                                     size_t rx_len,
                                     const net_diag_icmp_match_t *match,
                                     net_diag_icmp_reply_t *out_reply) {
  if (rx_buf == NULL || match == NULL || out_reply == NULL) {
    return false;
  }
  memset(out_reply, 0, sizeof(*out_reply));

  if (rx_len < NET_DIAG_IPV4_ICMP_MIN_LEN) {
    return false;
  }
  if ((uint8_t)(rx_buf[0] >> IPV4_VERSION_SHIFT) != IPV4_VERSION) {
    return false;
  }

  size_t ihl = (size_t)(rx_buf[0] & IPV4_IHL_MASK) * IPV4_WORD_BYTES;
  if (ihl < NET_DIAG_IPV4_HDR_LEN || ihl + NET_DIAG_ICMP_HDR_LEN > rx_len) {
    return false;
  }

  uint16_t total_len = read_be16(rx_buf + IPV4_TOTAL_LEN_OFF);
  if (total_len < ihl + NET_DIAG_ICMP_HDR_LEN || (size_t)total_len > rx_len) {
    return false;
  }

  uint16_t flags_frag = read_be16(rx_buf + IPV4_FLAGS_FRAG_OFF);
  if ((flags_frag & IPV4_FRAG_ACTIVE_MASK) != 0u) {
    return false;
  }
  if (rx_buf[IPV4_PROTO_OFF] != NET_DIAG_IPV4_PROTO_ICMP) {
    return false;
  }

  const uint8_t *icmp = rx_buf + ihl;
  size_t icmp_len = (size_t)total_len - ihl;
  if (net_diag_proto_checksum(icmp, icmp_len) != 0u) {
    return false;
  }

  uint32_t outer_src = 0;
  memcpy(&outer_src, rx_buf + IPV4_SRC_OFF, IPV4_ADDR_BYTES);

  uint8_t type = icmp[ICMP_TYPE_OFF];
  uint8_t code = icmp[ICMP_CODE_OFF];

  if (type == NET_DIAG_ICMP_TYPE_ECHO_REPLY) {
    if (code != 0u) {
      return false;
    }
    if (match->expected_dst_ip_net != 0u && outer_src != match->expected_dst_ip_net) {
      return false;
    }
    if (read_be16(icmp + ICMP_ID_OFF) != match->expected_id ||
        read_be16(icmp + ICMP_SEQ_OFF) != match->expected_seq) {
      return false;
    }
    out_reply->kind = NET_DIAG_ICMP_ECHO_REPLY;
    out_reply->src_ip_net = outer_src;
    out_reply->icmp_type = type;
    out_reply->icmp_code = code;
    out_reply->next_hop_mtu = 0u;
    return true;
  }

  if (type == NET_DIAG_ICMP_TYPE_TIME_EXC || type == NET_DIAG_ICMP_TYPE_DEST_UNR) {
    if (type == NET_DIAG_ICMP_TYPE_TIME_EXC &&
        code != TIME_EXC_TTL_TRANSIT &&
        code != TIME_EXC_FRAG_REASSM) {
      return false;
    }
    out_reply->src_ip_net = outer_src;
    return parse_embedded_icmp(icmp, icmp_len, match, out_reply);
  }

  return false;
}

bool net_diag_proto_is_private_ip(uint32_t ip_net_order) {
  uint8_t b[IPV4_ADDR_BYTES] = {0};
  memcpy(b, &ip_net_order, sizeof(b));
  uint32_t host = ((uint32_t)b[0] << IPV4_SHIFT_B0) |
                  ((uint32_t)b[1] << IPV4_SHIFT_B1) |
                  ((uint32_t)b[2] << IPV4_SHIFT_B2) |
                  (uint32_t)b[3];

  if ((host & RFC1918_10_MASK) == RFC1918_10_NET) {
    return true; // 10.0.0.0/8 (RFC 1918)
  }
  if ((host & RFC1918_172_MASK) == RFC1918_172_NET) {
    return true; // 172.16.0.0/12 (RFC 1918)
  }
  if ((host & RFC1918_192_MASK) == RFC1918_192_NET) {
    return true; // 192.168.0.0/16 (RFC 1918)
  }
  if ((host & RFC6598_CGNAT_MASK) == RFC6598_CGNAT_NET) {
    return true; // 100.64.0.0/10 (RFC 6598 CGNAT)
  }
  if ((host & IPV4_LOOPBACK_MASK) == IPV4_LOOPBACK_NET) {
    return true; // 127.0.0.0/8 (loopback)
  }
  if ((host & IPV4_LINKLOCAL_MASK) == IPV4_LINKLOCAL_NET) {
    return true; // 169.254.0.0/16 (link-local)
  }
  return false;
}

static uint16_t read_be16(const uint8_t *buf) {
  return (uint16_t)(((uint16_t)buf[0] << BYTE_BITS) | buf[1]);
}

static void write_be16(uint8_t *buf, uint16_t val) {
  buf[0] = (uint8_t)(val >> BYTE_BITS);
  buf[1] = (uint8_t)(val & BYTE_MASK);
}

static bool parse_embedded_icmp(const uint8_t *icmp,
                                size_t icmp_len,
                                const net_diag_icmp_match_t *match,
                                net_diag_icmp_reply_t *out_reply) {
  if (icmp_len < NET_DIAG_ICMP_HDR_LEN + NET_DIAG_IPV4_ICMP_MIN_LEN) {
    return false;
  }

  const uint8_t *emb = icmp + NET_DIAG_ICMP_HDR_LEN;
  size_t emb_len = icmp_len - NET_DIAG_ICMP_HDR_LEN;
  if ((uint8_t)(emb[0] >> IPV4_VERSION_SHIFT) != IPV4_VERSION) {
    return false;
  }

  size_t emb_ihl = (size_t)(emb[0] & IPV4_IHL_MASK) * IPV4_WORD_BYTES;
  if (emb_ihl < NET_DIAG_IPV4_HDR_LEN || emb_ihl + NET_DIAG_ICMP_HDR_LEN > emb_len) {
    return false;
  }
  if (emb[IPV4_PROTO_OFF] != NET_DIAG_IPV4_PROTO_ICMP) {
    return false;
  }
  if (match->expected_dst_ip_net != 0u &&
      memcmp(emb + IPV4_DST_OFF, &match->expected_dst_ip_net, IPV4_ADDR_BYTES) != 0) {
    return false;
  }

  const uint8_t *emb_icmp = emb + emb_ihl;
  if (emb_icmp[ICMP_TYPE_OFF] != NET_DIAG_ICMP_TYPE_ECHO_REQ || emb_icmp[ICMP_CODE_OFF] != 0u) {
    return false;
  }
  if (read_be16(emb_icmp + ICMP_ID_OFF) != match->expected_id ||
      read_be16(emb_icmp + ICMP_SEQ_OFF) != match->expected_seq) {
    return false;
  }

  uint8_t type = icmp[ICMP_TYPE_OFF];
  uint8_t code = icmp[ICMP_CODE_OFF];
  out_reply->icmp_type = type;
  out_reply->icmp_code = code;

  if (type == NET_DIAG_ICMP_TYPE_TIME_EXC) {
    out_reply->kind = NET_DIAG_ICMP_TIME_EXCEEDED;
    out_reply->next_hop_mtu = 0u;
  } else if (code == NET_DIAG_ICMP_CODE_FRAG_NEED) {
    out_reply->kind = NET_DIAG_ICMP_FRAG_NEEDED;
    out_reply->next_hop_mtu = read_be16(icmp + ICMP_MTU_OFF);
  } else {
    out_reply->kind = NET_DIAG_ICMP_DEST_UNREACH;
    out_reply->next_hop_mtu = 0u;
  }

  return true;
}
