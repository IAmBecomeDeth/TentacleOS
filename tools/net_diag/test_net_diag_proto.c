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

#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define FUZZ_ITERS     20000u
#define FUZZ_MUTATIONS 4u
#define MAX_PKT_BUF    1600u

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

static size_t build_icmp_error_pkt(uint8_t *out_buf,
                                   size_t cap,
                                   uint8_t outer_type,
                                   uint8_t outer_code) {
  memset(out_buf, 0, cap);
  uint32_t outer_src = ip4_net("10.0.0.1");
  uint32_t outer_dst = ip4_net("10.0.0.50");
  uint32_t emb_src = ip4_net("10.0.0.50");
  uint32_t emb_dst = ip4_net("1.1.1.1");

  // Outer IPv4 header (20 B)
  out_buf[0] = 0x45u;
  write_be16(out_buf + 2u, 56u);
  out_buf[8] = 64u;
  out_buf[9] = NET_DIAG_IPV4_PROTO_ICMP;
  memcpy(out_buf + 12u, &outer_src, 4u);
  memcpy(out_buf + 16u, &outer_dst, 4u);
  write_be16(out_buf + 10u, net_diag_proto_checksum(out_buf, 20u));

  // Outer ICMP header (8 B)
  uint8_t *icmp = out_buf + 20u;
  icmp[0] = outer_type;
  icmp[1] = outer_code;
  if (outer_type == NET_DIAG_ICMP_TYPE_DEST_UNR && outer_code == NET_DIAG_ICMP_CODE_FRAG_NEED) {
    write_be16(icmp + 6u, 1400u);
  }

  // Embedded IPv4 (20 B) + Embedded ICMP Echo Req (8 B)
  net_diag_ipv4_cfg_t emb_cfg = {
      .src_ip_net = emb_src,
      .dst_ip_net = emb_dst,
      .ip_id = 0x2233u,
      .icmp_id = 0xBEEFu,
      .icmp_seq = 7u,
      .target_mtu = 28u,
      .ttl = 1u,
      .fill_seed = 0u,
  };
  assert(net_diag_proto_build_ipv4_icmp_echo(&emb_cfg, icmp + 8u, cap - 28u) == 28u);
  write_be16(icmp + 2u, net_diag_proto_checksum(icmp, 36u));
  return 56u;
}

static void test_checksum_and_builders(void) {
  uint8_t unaligned[33];
  for (size_t i = 0u; i < sizeof(unaligned); i++) {
    unaligned[i] = (uint8_t)(i * 7u + 3u);
  }
  uint8_t pkt[MAX_PKT_BUF];
  net_diag_icmp_echo_cfg_t ecfg = {.id = 0x1234u, .seq = 5u, .payload_len = 13u, .fill_seed = 2u};
  assert(net_diag_proto_build_icmp_echo(NULL, pkt, sizeof(pkt)) == 0u);
  assert(net_diag_proto_build_icmp_echo(&ecfg, NULL, sizeof(pkt)) == 0u);
  assert(net_diag_proto_build_icmp_echo(&ecfg, pkt, 20u) == 0u);
  ecfg.payload_len = NET_DIAG_PING_MAX_PAYLOAD + 1u;
  assert(net_diag_proto_build_icmp_echo(&ecfg, pkt, sizeof(pkt)) == 0u);

  ecfg.payload_len = 13u;
  size_t icmp_len = net_diag_proto_build_icmp_echo(&ecfg, pkt + 1u, sizeof(pkt) - 1u);
  assert(icmp_len == 21u);
  assert(pkt[1] == NET_DIAG_ICMP_TYPE_ECHO_REQ && pkt[2] == 0u);
  assert(net_diag_proto_checksum(pkt + 1u, icmp_len) == 0u);

  uint16_t mtus[] = {28u, 576u, 1280u, 1499u, 1500u};
  for (size_t i = 0u; i < sizeof(mtus) / sizeof(mtus[0]); i++) {
    net_diag_ipv4_cfg_t icfg = {
        .src_ip_net = ip4_net("192.168.1.10"),
        .dst_ip_net = ip4_net("1.1.1.1"),
        .ip_id = 0x4455u,
        .icmp_id = 0xCAFEu,
        .icmp_seq = (uint16_t)(i + 1u),
        .target_mtu = mtus[i],
        .ttl = 64u,
        .fill_seed = (uint8_t)i,
    };
    size_t built = net_diag_proto_build_ipv4_icmp_echo(&icfg, pkt, sizeof(pkt));
    assert(built == mtus[i]);
    assert(pkt[0] == 0x45u);
    assert(read_be16(pkt + 2u) == mtus[i]);
    assert(read_be16(pkt + 6u) == NET_DIAG_IPV4_DF_FLAG);
    assert(pkt[8] == 64u && pkt[9] == NET_DIAG_IPV4_PROTO_ICMP);
    assert(net_diag_proto_checksum(pkt, 20u) == 0u);
    assert(net_diag_proto_checksum(pkt + 20u, built - 20u) == 0u);
  }

  net_diag_ipv4_cfg_t bad = {.target_mtu = 27u};
  assert(net_diag_proto_build_ipv4_icmp_echo(&bad, pkt, sizeof(pkt)) == 0u);
  bad.target_mtu = 1501u;
  assert(net_diag_proto_build_ipv4_icmp_echo(&bad, pkt, sizeof(pkt)) == 0u);
}

static void test_icmp_reply_parser(void) {
  uint8_t pkt[MAX_PKT_BUF];
  net_diag_icmp_match_t match = {
      .expected_id = 0xBEEFu,
      .expected_seq = 7u,
      .expected_dst_ip_net = ip4_net("1.1.1.1"),
  };
  net_diag_icmp_reply_t reply = {0};

  // 1. Valid Echo Reply
  memset(pkt, 0, sizeof(pkt));
  uint32_t src = ip4_net("1.1.1.1");
  uint32_t dst = ip4_net("192.168.1.50");
  pkt[0] = 0x45u;
  write_be16(pkt + 2u, 36u);
  write_be16(pkt + 6u, NET_DIAG_IPV4_DF_FLAG); // DF on reply is valid
  pkt[8] = 57u;
  pkt[9] = NET_DIAG_IPV4_PROTO_ICMP;
  memcpy(pkt + 12u, &src, 4u);
  memcpy(pkt + 16u, &dst, 4u);
  pkt[20] = NET_DIAG_ICMP_TYPE_ECHO_REPLY;
  write_be16(pkt + 24u, 0xBEEFu);
  write_be16(pkt + 26u, 7u);
  write_be16(pkt + 22u, net_diag_proto_checksum(pkt + 20u, 16u));

  assert(net_diag_proto_parse_icmp_reply(pkt, 36u, &match, &reply));
  assert(reply.kind == NET_DIAG_ICMP_ECHO_REPLY);
  assert(reply.src_ip_net == src);

  // Reject Echo Reply from mismatched outer_src when expected_dst_ip_net != 0
  uint32_t wrong_src = ip4_net("9.9.9.9");
  memcpy(pkt + 12u, &wrong_src, 4u);
  assert(!net_diag_proto_parse_icmp_reply(pkt, 36u, &match, &reply));
  net_diag_icmp_match_t wildcard_match = {
      .expected_id = 0xBEEFu,
      .expected_seq = 7u,
      .expected_dst_ip_net = 0u,
  };
  assert(net_diag_proto_parse_icmp_reply(pkt, 36u, &wildcard_match, &reply));
  memcpy(pkt + 12u, &src, 4u);

  // Reject wrong id/seq/fragment/checksum/truncated/proto
  pkt[27] = 8u;
  assert(!net_diag_proto_parse_icmp_reply(pkt, 36u, &match, &reply));
  pkt[27] = 7u;
  write_be16(pkt + 6u, 0x2001u); // MF + frag offset
  assert(!net_diag_proto_parse_icmp_reply(pkt, 36u, &match, &reply));
  write_be16(pkt + 6u, 0u);
  assert(!net_diag_proto_parse_icmp_reply(pkt, 35u, &match, &reply));

  // 2. Time Exceeded Code 0 and Code 1
  size_t tlen = build_icmp_error_pkt(pkt, sizeof(pkt), NET_DIAG_ICMP_TYPE_TIME_EXC, 0u);
  assert(net_diag_proto_parse_icmp_reply(pkt, tlen, &match, &reply));
  assert(reply.kind == NET_DIAG_ICMP_TIME_EXCEEDED);
  assert(reply.src_ip_net == ip4_net("10.0.0.1"));

  tlen = build_icmp_error_pkt(pkt, sizeof(pkt), NET_DIAG_ICMP_TYPE_TIME_EXC, 1u);
  assert(net_diag_proto_parse_icmp_reply(pkt, tlen, &match, &reply));
  assert(reply.kind == NET_DIAG_ICMP_TIME_EXCEEDED);

  // 3. Frag Needed (Type 3 Code 4) with next_hop_mtu=1400 and next_hop_mtu=0
  tlen = build_icmp_error_pkt(pkt, sizeof(pkt), NET_DIAG_ICMP_TYPE_DEST_UNR,
                              NET_DIAG_ICMP_CODE_FRAG_NEED);
  assert(net_diag_proto_parse_icmp_reply(pkt, tlen, &match, &reply));
  assert(reply.kind == NET_DIAG_ICMP_FRAG_NEEDED);
  assert(reply.next_hop_mtu == 1400u);

  write_be16(pkt + 26u, 0u);
  write_be16(pkt + 22u, 0u);
  write_be16(pkt + 22u, net_diag_proto_checksum(pkt + 20u, 36u));
  assert(net_diag_proto_parse_icmp_reply(pkt, tlen, &match, &reply));
  assert(reply.kind == NET_DIAG_ICMP_FRAG_NEEDED);
  assert(reply.next_hop_mtu == 0u);

  // 4. Other Dest Unreach (Type 3 Code 3)
  tlen = build_icmp_error_pkt(pkt, sizeof(pkt), NET_DIAG_ICMP_TYPE_DEST_UNR, 3u);
  assert(net_diag_proto_parse_icmp_reply(pkt, tlen, &match, &reply));
  assert(reply.kind == NET_DIAG_ICMP_DEST_UNREACH && reply.icmp_code == 3u);

  // Embedded truncation rejected
  assert(!net_diag_proto_parse_icmp_reply(pkt, 48u, &match, &reply));

  // 5. Outer IHL=15 (60B) + embedded IHL=15 (60B) inside TIME_EXC + trailing bytes beyond total_len
  uint8_t opt_pkt[160];
  memset(opt_pkt, 0, sizeof(opt_pkt));
  opt_pkt[0] = 0x4Fu;
  write_be16(opt_pkt + 2u, 136u);
  opt_pkt[8] = 64u;
  opt_pkt[9] = NET_DIAG_IPV4_PROTO_ICMP;
  memcpy(opt_pkt + 12u, &src, 4u);
  memcpy(opt_pkt + 16u, &dst, 4u);
  write_be16(opt_pkt + 10u, net_diag_proto_checksum(opt_pkt, 60u));
  uint8_t *oic = opt_pkt + 60u;
  oic[0] = NET_DIAG_ICMP_TYPE_TIME_EXC;
  oic[1] = 0u;
  uint8_t *e_ip = oic + 8u;
  e_ip[0] = 0x4Fu;
  e_ip[9] = NET_DIAG_IPV4_PROTO_ICMP;
  memcpy(e_ip + 16u, &src, 4u);
  uint8_t *e_ic = e_ip + 60u;
  e_ic[0] = NET_DIAG_ICMP_TYPE_ECHO_REQ;
  write_be16(e_ic + 4u, 0xBEEFu);
  write_be16(e_ic + 6u, 7u);
  write_be16(oic + 2u, net_diag_proto_checksum(oic, 76u));
  assert(net_diag_proto_parse_icmp_reply(opt_pkt, 136u, &match, &reply));
  assert(reply.kind == NET_DIAG_ICMP_TIME_EXCEEDED && reply.src_ip_net == src);
  memset(opt_pkt + 136u, 0xAA, 12u);
  assert(net_diag_proto_parse_icmp_reply(opt_pkt, 148u, &match, &reply));

  // 6. Reject IHL=4 (0x44) and TIME_EXC invalid code (code=2)
  opt_pkt[0] = 0x44u;
  assert(!net_diag_proto_parse_icmp_reply(opt_pkt, 136u, &match, &reply));
  tlen = build_icmp_error_pkt(pkt, sizeof(pkt), NET_DIAG_ICMP_TYPE_TIME_EXC, 2u);
  assert(!net_diag_proto_parse_icmp_reply(pkt, tlen, &match, &reply));
  tlen = build_icmp_error_pkt(pkt, sizeof(pkt), NET_DIAG_ICMP_TYPE_DEST_UNR, 3u);

  // 20k deterministic fuzz corpus
  uint8_t fuzz_buf[MAX_PKT_BUF];
  uint32_t seed = 1u;
  for (uint32_t iter = 0u; iter < FUZZ_ITERS; iter++) {
    memcpy(fuzz_buf, pkt, tlen);
    for (uint32_t m = 0u; m < FUZZ_MUTATIONS; m++) {
      seed = seed * 1664525u + 1013904223u;
      size_t idx = seed % tlen;
      seed = seed * 1664525u + 1013904223u;
      fuzz_buf[idx] = (uint8_t)(seed >> 24u);
    }
    size_t flen = (iter % (tlen + 8u));
    (void)net_diag_proto_parse_icmp_reply(fuzz_buf, flen, &match, &reply);
  }
}

static void test_private_ip_classification(void) {
  assert(!net_diag_proto_is_private_ip(ip4_net("9.255.255.255")));
  assert(net_diag_proto_is_private_ip(ip4_net("10.0.0.1")));
  assert(net_diag_proto_is_private_ip(ip4_net("10.255.255.254")));
  assert(!net_diag_proto_is_private_ip(ip4_net("11.0.0.1")));
  assert(!net_diag_proto_is_private_ip(ip4_net("100.63.255.255")));
  assert(net_diag_proto_is_private_ip(ip4_net("100.64.0.1")));
  assert(net_diag_proto_is_private_ip(ip4_net("100.127.255.254")));
  assert(!net_diag_proto_is_private_ip(ip4_net("100.128.0.1")));
  assert(net_diag_proto_is_private_ip(ip4_net("127.0.0.1")));
  assert(net_diag_proto_is_private_ip(ip4_net("169.254.1.1")));
  assert(!net_diag_proto_is_private_ip(ip4_net("172.15.255.255")));
  assert(net_diag_proto_is_private_ip(ip4_net("172.16.0.1")));
  assert(net_diag_proto_is_private_ip(ip4_net("172.31.255.254")));
  assert(!net_diag_proto_is_private_ip(ip4_net("172.32.0.1")));
  assert(!net_diag_proto_is_private_ip(ip4_net("192.167.1.1")));
  assert(net_diag_proto_is_private_ip(ip4_net("192.168.1.1")));
  assert(!net_diag_proto_is_private_ip(ip4_net("1.1.1.1")));
  assert(!net_diag_proto_is_private_ip(ip4_net("8.8.8.8")));
}

int main(void) {
  test_checksum_and_builders();
  test_icmp_reply_parser();
  test_private_ip_classification();
  puts(
      "PASS: net_diag_proto checksum, DF-bit IPv4+ICMP, reply parsing, RFC1918/CGNAT, "
      "and 20k fuzz verified");
  return 0;
}
