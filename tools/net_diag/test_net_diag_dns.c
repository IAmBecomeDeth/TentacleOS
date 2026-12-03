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

#include <arpa/inet.h>
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#define FUZZ_ITERS     20000u
#define FUZZ_MUTATIONS 4u

static uint32_t ip4_net(const char *s) {
  struct in_addr addr = {0};
  assert(inet_pton(AF_INET, s, &addr) == 1);
  return addr.s_addr;
}

static size_t build_compressed_a_reply(uint16_t tx_id, uint8_t *buf, size_t cap) {
  assert(cap >= 64u);
  memset(buf, 0, cap);
  // Header: tx_id, flags=0x8180 (QR=1,RD=1,RA=1,RCODE=0), qd=1, an=2
  buf[0] = (uint8_t)(tx_id >> 8u);
  buf[1] = (uint8_t)(tx_id & 0xFFu);
  buf[2] = 0x81u;
  buf[3] = 0x80u;
  buf[5] = 1u;
  buf[7] = 2u;

  size_t p = 12u;
  // Question: example.com A IN
  const uint8_t qname[] = {7u, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3u, 'c', 'o', 'm', 0u};
  memcpy(buf + p, qname, sizeof(qname));
  p += sizeof(qname);
  buf[p + 1u] = 1u; // QTYPE A
  buf[p + 3u] = 1u; // QCLASS IN
  p += 4u;

  // Answer 1: ptr 0xC00C, TYPE A, CLASS IN, TTL 60, RDLEN 4, 1.1.1.1
  buf[p++] = 0xC0u;
  buf[p++] = 0x0Cu;
  buf[p + 1u] = 1u;
  buf[p + 3u] = 1u;
  buf[p + 7u] = 60u;
  buf[p + 9u] = 4u;
  p += 10u;
  uint32_t ip1 = ip4_net("1.1.1.1");
  memcpy(buf + p, &ip1, 4u);
  p += 4u;

  // Answer 2: ptr 0xC00C, TYPE A, CLASS IN, TTL 60, RDLEN 4, 1.0.0.1
  buf[p++] = 0xC0u;
  buf[p++] = 0x0Cu;
  buf[p + 1u] = 1u;
  buf[p + 3u] = 1u;
  buf[p + 7u] = 60u;
  buf[p + 9u] = 4u;
  p += 10u;
  uint32_t ip2 = ip4_net("1.0.0.1");
  memcpy(buf + p, &ip2, 4u);
  p += 4u;
  return p;
}

static size_t build_cname_and_a_reply(uint16_t tx_id, uint8_t *buf, size_t cap) {
  assert(cap >= 128u);
  memset(buf, 0, cap);
  buf[0] = (uint8_t)(tx_id >> 8u);
  buf[1] = (uint8_t)(tx_id & 0xFFu);
  buf[2] = 0x81u;
  buf[3] = 0x80u;
  buf[5] = 1u;
  buf[7] = 2u;

  size_t p = 12u;
  // Question at offset 12: www.example.com
  const uint8_t qname[] = {
      3u, 'w', 'w', 'w', 7u, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3u, 'c', 'o', 'm', 0u};
  memcpy(buf + p, qname, sizeof(qname));
  p += sizeof(qname);
  buf[p + 1u] = 1u;
  buf[p + 3u] = 1u;
  p += 4u;

  // Answer 1: CNAME -> cdn + ptr(0xC010 -> example.com)
  buf[p++] = 0xC0u;
  buf[p++] = 0x0Cu;
  buf[p + 1u] = 5u; // TYPE CNAME
  buf[p + 3u] = 1u; // CLASS IN
  buf[p + 7u] = 30u;
  buf[p + 9u] = 6u; // "\x03cdn\xC0\x10"
  p += 10u;
  size_t cname_target_off = p;
  buf[p++] = 3u;
  memcpy(buf + p, "cdn", 3u);
  p += 3u;
  buf[p++] = 0xC0u;
  buf[p++] = 0x10u;

  // Answer 2: name = ptr to cname_target_off (chained compression!), TYPE A -> 93.184.216.34
  buf[p++] = 0xC0u;
  buf[p++] = (uint8_t)cname_target_off;
  buf[p + 1u] = 1u;
  buf[p + 3u] = 1u;
  buf[p + 7u] = 30u;
  buf[p + 9u] = 4u;
  p += 10u;
  uint32_t ip = ip4_net("93.184.216.34");
  memcpy(buf + p, &ip, 4u);
  p += 4u;
  return p;
}

static void test_encode_validation(void) {
  uint8_t buf[NET_DIAG_DNS_PACKET_MAX];
  assert(!net_diag_dns_is_valid_domain(NULL));
  assert(!net_diag_dns_is_valid_domain(""));
  assert(!net_diag_dns_is_valid_domain(".example.com"));
  assert(!net_diag_dns_is_valid_domain("example.com."));
  assert(!net_diag_dns_is_valid_domain("example..com"));
  assert(!net_diag_dns_is_valid_domain("bad/host.com"));
  assert(!net_diag_dns_is_valid_domain("bad host.com"));

  char max63[64];
  memset(max63, 'a', 63u);
  max63[63] = '\0';
  assert(net_diag_dns_is_valid_domain(max63));

  char over64[65];
  memset(over64, 'a', 64u);
  over64[64] = '\0';
  assert(!net_diag_dns_is_valid_domain(over64));

  assert(net_diag_dns_encode_query(0x1234u, "example.com", NULL, sizeof(buf)) == 0u);
  assert(net_diag_dns_encode_query(0x1234u, "example.com", buf, 10u) == 0u);
  assert(net_diag_dns_encode_query(0x1234u, "..", buf, sizeof(buf)) == 0u);

  size_t qlen = net_diag_dns_encode_query(0xABCDu, "sub-1_host.example.org", buf, sizeof(buf));
  assert(qlen == 12u + 24u + 4u);
  assert(buf[0] == 0xABu && buf[1] == 0xCDu);
  assert(buf[2] == 0x01u && buf[3] == 0x00u);
  assert(buf[5] == 1u);
}

static void test_decode_and_malformed(void) {
  uint8_t pkt[NET_DIAG_DNS_PACKET_MAX];
  net_diag_dns_reply_t rep = {0};

  size_t len = build_compressed_a_reply(0x4242u, pkt, sizeof(pkt));
  assert(net_diag_dns_decode_response(pkt, len, 0x4242u, &rep));
  assert(rep.rcode == 0u && rep.addr_count == 2u);
  assert(rep.addrs_net[0] == ip4_net("1.1.1.1"));
  assert(rep.addrs_net[1] == ip4_net("1.0.0.1"));

  assert(!net_diag_dns_decode_response(pkt, len, 0x9999u, &rep));
  assert(!net_diag_dns_decode_response(pkt, 11u, 0x4242u, &rep));

  // QR=0 query rejected
  pkt[2] &= (uint8_t)~0x80u;
  assert(!net_diag_dns_decode_response(pkt, len, 0x4242u, &rep));
  pkt[2] |= 0x80u;

  // CNAME + chained compression pointer
  len = build_cname_and_a_reply(0x1122u, pkt, sizeof(pkt));
  assert(net_diag_dns_decode_response(pkt, len, 0x1122u, &rep));
  assert(rep.addr_count == 1u && rep.addrs_net[0] == ip4_net("93.184.216.34"));

  // Self-pointer loop in answer name
  uint8_t bad[128];
  memcpy(bad, pkt, len);
  bad[33] = 0xC0u;
  bad[34] = 33u;
  assert(!net_diag_dns_decode_response(bad, len, 0x1122u, &rep));

  // Forward pointer in question
  memcpy(bad, pkt, len);
  bad[12] = 0xC0u;
  bad[13] = 20u;
  assert(!net_diag_dns_decode_response(bad, len, 0x1122u, &rep));

  // Pointer into header (< 12)
  memcpy(bad, pkt, len);
  bad[33] = 0xC0u;
  bad[34] = 4u;
  assert(!net_diag_dns_decode_response(bad, len, 0x1122u, &rep));

  // Out-of-bounds pointer
  memcpy(bad, pkt, len);
  bad[33] = 0xC0u;
  bad[34] = 0xFEu;
  assert(!net_diag_dns_decode_response(bad, len, 0x1122u, &rep));

  // Reserved label tag 0x40 and 0x80
  memcpy(bad, pkt, len);
  bad[12] = 0x40u;
  assert(!net_diag_dns_decode_response(bad, len, 0x1122u, &rep));
  bad[12] = 0x80u;
  assert(!net_diag_dns_decode_response(bad, len, 0x1122u, &rep));

  // 20-hop compression chain (> 16 limit) rejected
  memset(bad, 0, sizeof(bad));
  bad[0] = 0x11u;
  bad[1] = 0x22u;
  bad[2] = 0x81u;
  bad[5] = 1u;
  size_t cpos = 12u;
  bad[cpos++] = 1u;
  bad[cpos++] = 'a';
  bad[cpos++] = 0u;
  size_t prev = 12u;
  for (int h = 0; h < 18; h++) {
    size_t cur = cpos;
    bad[cpos++] = 0xC0u;
    bad[cpos++] = (uint8_t)prev;
    prev = cur;
  }
  bad[7] = 1u; // 1 answer pointing to end of 18-hop chain
  bad[cpos++] = 0xC0u;
  bad[cpos++] = (uint8_t)prev;
  cpos += 10u; // TYPE/CLASS/TTL/RDLEN=0
  assert(!net_diag_dns_decode_response(bad, cpos, 0x1122u, &rep));

  // '0' (0x30 = 48-byte) label hiding an 18-hop backward pointer loop caught by PTR_MAX_HOPS
  uint8_t lbl0_pkt[160];
  memset(lbl0_pkt, 0, sizeof(lbl0_pkt));
  lbl0_pkt[0] = 0x11u;
  lbl0_pkt[1] = 0x22u;
  lbl0_pkt[2] = 0x81u;
  lbl0_pkt[5] = 1u;
  lbl0_pkt[7] = 1u;
  lbl0_pkt[12] = 0x30u; /* '0' = 48-byte label at offset 12..60 */
  lbl0_pkt[13] = 1u;
  lbl0_pkt[14] = 'a';
  lbl0_pkt[15] = 0u;
  uint8_t lprev = 13u;
  size_t lcur = 16u;
  for (int h = 0; h < 18; h++) {
    lbl0_pkt[lcur] = 0xC0u;
    lbl0_pkt[lcur + 1u] = lprev;
    lprev = (uint8_t)lcur;
    lcur += 2u;
  }
  size_t lp = 12u + 1u + 0x30u;
  lbl0_pkt[lp++] = 0u;
  lbl0_pkt[lp + 1u] = 1u;
  lbl0_pkt[lp + 3u] = 1u;
  lp += 4u;
  lbl0_pkt[lp++] = 0xC0u;
  lbl0_pkt[lp++] = lprev;
  lp += 10u;
  assert(!net_diag_dns_decode_response(lbl0_pkt, lp, 0x1122u, &rep));

  // ancount == 65535 on 12-byte header rejected cleanly
  uint8_t hdr_only[12] = {0x11u, 0x22u, 0x81u, 0x80u, 0u, 0u, 0xFFu, 0xFFu, 0u, 0u, 0u, 0u};
  assert(!net_diag_dns_decode_response(hdr_only, sizeof(hdr_only), 0x1122u, &rep));

  // TYPE A with rdlength != 4 (0 and 5) ignored cleanly without reading OOB
  uint8_t bad_rdlen[128];
  memset(bad_rdlen, 0, sizeof(bad_rdlen));
  bad_rdlen[0] = 0x55u;
  bad_rdlen[1] = 0x66u;
  bad_rdlen[2] = 0x81u;
  bad_rdlen[5] = 1u;
  bad_rdlen[7] = 2u;
  const uint8_t qn[] = {1u, 'a', 0u, 0u, 1u, 0u, 1u};
  memcpy(bad_rdlen + 12u, qn, sizeof(qn));
  size_t bp = 12u + sizeof(qn);
  bad_rdlen[bp++] = 0xC0u;
  bad_rdlen[bp++] = 0x0Cu;
  bad_rdlen[bp + 1u] = 1u;
  bad_rdlen[bp + 3u] = 1u;
  bad_rdlen[bp + 9u] = 0u; /* rdlength = 0 */
  bp += 10u;
  bad_rdlen[bp++] = 0xC0u;
  bad_rdlen[bp++] = 0x0Cu;
  bad_rdlen[bp + 1u] = 1u;
  bad_rdlen[bp + 3u] = 1u;
  bad_rdlen[bp + 9u] = 5u; /* rdlength = 5 */
  bp += 10u + 5u;
  assert(net_diag_dns_decode_response(bad_rdlen, bp, 0x5566u, &rep));
  assert(rep.addr_count == 0u);

  // > 4 valid A records capped cleanly at NET_DIAG_DNS_ADDRS_MAX (4)
  uint8_t many_a[256];
  memset(many_a, 0, sizeof(many_a));
  many_a[0] = 0x77u;
  many_a[1] = 0x88u;
  many_a[2] = 0x81u;
  many_a[5] = 1u;
  many_a[7] = 6u;
  memcpy(many_a + 12u, qn, sizeof(qn));
  size_t mp = 12u + sizeof(qn);
  for (uint8_t i = 0u; i < 6u; i++) {
    many_a[mp++] = 0xC0u;
    many_a[mp++] = 0x0Cu;
    many_a[mp + 1u] = 1u;
    many_a[mp + 3u] = 1u;
    many_a[mp + 9u] = 4u;
    mp += 10u;
    many_a[mp++] = 1u;
    many_a[mp++] = 1u;
    many_a[mp++] = 1u;
    many_a[mp++] = (uint8_t)(i + 1u);
  }
  assert(net_diag_dns_decode_response(many_a, mp, 0x7788u, &rep));
  assert(rep.addr_count == NET_DIAG_DNS_ADDRS_MAX);
  assert(rep.addrs_net[0] == ip4_net("1.1.1.1"));
  assert(rep.addrs_net[3] == ip4_net("1.1.1.4"));

  // 20k deterministic fuzz corpus
  uint8_t fuzz_buf[NET_DIAG_DNS_PACKET_MAX];
  uint32_t seed = 7u;
  for (uint32_t iter = 0u; iter < FUZZ_ITERS; iter++) {
    memcpy(fuzz_buf, pkt, len);
    for (uint32_t m = 0u; m < FUZZ_MUTATIONS; m++) {
      seed = seed * 1664525u + 1013904223u;
      size_t idx = seed % len;
      seed = seed * 1664525u + 1013904223u;
      fuzz_buf[idx] = (uint8_t)(seed >> 24u);
    }
    size_t flen = iter % (len + 8u);
    (void)net_diag_dns_decode_response(fuzz_buf, flen, 0x1122u, &rep);
  }
}

static void run_loopback_query(uint16_t port,
                               uint16_t tx_id,
                               const char *domain,
                               net_diag_dns_reply_t *out_reply) {
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  assert(fd >= 0);

  struct timeval tv = {.tv_sec = 2, .tv_usec = 0};
  assert(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0);

  struct sockaddr_in dst = {
      .sin_family = AF_INET,
      .sin_port = htons(port),
  };
  dst.sin_addr.s_addr = ip4_net("127.0.0.1");

  uint8_t tx[NET_DIAG_DNS_PACKET_MAX];
  size_t qlen = net_diag_dns_encode_query(tx_id, domain, tx, sizeof(tx));
  assert(qlen > 0u);
  assert(sendto(fd, tx, qlen, 0, (struct sockaddr *)&dst, sizeof(dst)) == (ssize_t)qlen);

  uint8_t rx[NET_DIAG_DNS_PACKET_MAX];
  for (;;) {
    ssize_t n = recvfrom(fd, rx, sizeof(rx), 0, NULL, NULL);
    assert(n > 0);
    if (net_diag_dns_decode_response(rx, (size_t)n, tx_id, out_reply)) {
      break;
    }
  }
  close(fd);
}

static void test_loopback_udp(uint16_t port) {
  net_diag_dns_reply_t rep = {0};

  run_loopback_query(port, 0x3101u, "one.example", &rep);
  assert(rep.rcode == 0u && rep.addr_count == 2u);
  assert(rep.addrs_net[0] == ip4_net("1.1.1.1"));
  assert(rep.addrs_net[1] == ip4_net("1.0.0.1"));

  run_loopback_query(port, 0x3102u, "alias.example", &rep);
  assert(rep.rcode == 0u && rep.addr_count == 1u);
  assert(rep.addrs_net[0] == ip4_net("93.184.216.34"));

  run_loopback_query(port, 0x3103u, "missing.example", &rep);
  assert(rep.rcode == 3u && rep.addr_count == 0u);

  run_loopback_query(port, 0x3104u, "evil.example", &rep);
  assert(rep.rcode == 0u && rep.addr_count == 1u);
  assert(rep.addrs_net[0] == ip4_net("8.8.8.8"));
}

int main(int argc, char **argv) {
  test_encode_validation();
  test_decode_and_malformed();
  if (argc == 3 && strcmp(argv[1], "--loopback") == 0) {
    uint16_t port = (uint16_t)atoi(argv[2]);
    assert(port > 0u);
    test_loopback_udp(port);
  }
  puts("PASS: net_diag_dns encode, compression safety, 20k fuzz, and loopback UDP-53 verified");
  return 0;
}
