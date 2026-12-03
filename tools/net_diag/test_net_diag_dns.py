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

"""Compile and run net_diag_dns C11 ASan/UBSan tests + real loopback UDP-53 responder."""
import os
import shlex
import socket
import struct
import subprocess
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
NETDIAG_DIR = ROOT / "firmware_c5/components/Service/net_diag"


def decode_qname(pkt: bytes, offset: int):
  labels = []
  pos = offset
  while pos < len(pkt):
    n = pkt[pos]
    pos += 1
    if n == 0:
      return ".".join(labels), pos
    labels.append(pkt[pos : pos + n].decode("ascii"))
    pos += n
  raise ValueError("unterminated qname")


def build_dns_a_rr(name_ptr: int, ip_str: str) -> bytes:
  return struct.pack(">HHHIH", name_ptr, 1, 1, 60, 4) + socket.inet_aton(ip_str)


def dns_server_loop(sock: socket.socket, stop_ev: threading.Event):
  while not stop_ev.is_set():
    try:
      data, addr = sock.recvfrom(512)
    except TimeoutError:
      continue
    except OSError:
      break
    tx_id = struct.unpack(">H", data[:2])[0]
    qname, qend = decode_qname(data, 12)
    question = data[12 : qend + 4]
    if qname == "one.example":
      hdr = struct.pack(">HHHHHH", tx_id, 0x8180, 1, 2, 0, 0)
      resp = hdr + question + build_dns_a_rr(0xC00C, "1.1.1.1") + build_dns_a_rr(0xC00C, "1.0.0.1")
      sock.sendto(resp, addr)
    elif qname == "alias.example":
      hdr = struct.pack(">HHHHHH", tx_id, 0x8180, 1, 2, 0, 0)
      cname_rdata = b"\x03cdn\xc0\x0c"
      cname_rr = struct.pack(">HHHIH", 0xC00C, 5, 1, 30, len(cname_rdata)) + cname_rdata
      cname_target_off = 12 + len(question) + 12
      a_rr = build_dns_a_rr(0xC000 | cname_target_off, "93.184.216.34")
      sock.sendto(hdr + question + cname_rr + a_rr, addr)
    elif qname == "missing.example":
      hdr = struct.pack(">HHHHHH", tx_id, 0x8183, 1, 0, 0, 0)
      sock.sendto(hdr + question, addr)
    elif qname == "evil.example":
      # First send a packet with compression loop (must be ignored), then valid reply.
      bad_hdr = struct.pack(">HHHHHH", tx_id, 0x8180, 1, 1, 0, 0)
      bad_rr = (
          struct.pack(">HHHIH", 0xC000 | (12 + len(question)), 1, 1, 60, 4)
          + b"\x00\x00\x00\x00"
      )
      sock.sendto(bad_hdr + question + bad_rr, addr)
      good_hdr = struct.pack(">HHHHHH", tx_id, 0x8180, 1, 1, 0, 0)
      sock.sendto(good_hdr + question + build_dns_a_rr(0xC00C, "8.8.8.8"), addr)


with tempfile.TemporaryDirectory(prefix="net-diag-dns-") as tmp:
  out_bin = Path(tmp) / "test_dns"
  cc = shlex.split(os.environ.get("CC", "cc"))
  subprocess.run(
      [
          *cc,
          "-std=c11",
          "-Wall",
          "-Wextra",
          "-Werror",
          "-fsanitize=address,undefined",
          "-fno-sanitize-recover=all",
          "-I",
          str(NETDIAG_DIR / "include"),
          str(NETDIAG_DIR / "net_diag_dns.c"),
          str(Path(__file__).with_name("test_net_diag_dns.c")),
          "-o",
          str(out_bin),
      ],
      check=True,
  )

  srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  srv.bind(("127.0.0.1", 0))
  srv.settimeout(0.05)
  port = srv.getsockname()[1]
  stop_ev = threading.Event()
  thread = threading.Thread(target=dns_server_loop, args=(srv, stop_ev), daemon=True)
  thread.start()
  try:
    subprocess.run([str(out_bin), "--loopback", str(port)], check=True, timeout=15)
  finally:
    stop_ev.set()
    thread.join(timeout=2)
    srv.close()
