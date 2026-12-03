<!--
Copyright (c) 2025 HIGH CODE LLC

TentacleOS is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

TentacleOS is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with TentacleOS. If not, see <https://www.gnu.org/licenses/>.
-->

# Network diagnostics service (C5)

`Service/net_diag` executes real client-side IPv4 network diagnostics on the ESP32-C5 over
either `WIFI_STA_DEF` (`0`) or `USB_ETHERNET` (`1`) and exposes them to the ESP32-P4 over the
SPI bridge (`SPI_CAT_NETDIAG = 0x16`).

## Architecture

The service splits pure-C protocol logic from ESP-IDF/lwIP transport so the exact packet
builders, parsers, PMTU binary search, and job state machine compile unmodified under both
ESP-IDF v6.1 and host C11 ASan/UBSan tests:

- `firmware_c5/components/Service/net_diag/net_diag_proto.c` — RFC 1071 unaligned-safe
  checksum, ICMP Echo builder, IPv4 (`DF=0x4000`) + ICMP Echo builder, ICMP Type 0 / Type 11 /
  Type 3 Code 4 / Type 3 reply parser (with `expected_dst_ip_net` filtering), and RFC 1918 /
  RFC 6598 CGNAT / loopback / link-local IPv4 classification.
- `firmware_c5/components/Service/net_diag/net_diag_dns.c` — strict RFC 1035 domain
  validation, A/IN query encoder, and compression-pointer-safe response decoder (16-hop limit,
  cycle/forward/OOB rejection, `0x40`/`0x80` label tag rejection).
- `firmware_c5/components/Service/net_diag/net_diag_pmtu.c` — bounded binary search state
  machine (`<= 16` probes, `[28..1500]` bounds, `max_mtu < 28` rejection, `if_mtu` / `1500`
  clamping, fast-path `max_mtu` first, RFC 1191 `next_hop_mtu` jump and `0` fallback).
- `firmware_c5/components/Service/net_diag/net_diag_job.c` — wire payload validation,
  monotonic non-zero `job_id` admission (`SPI_STATUS_BUSY` while `RUNNING`), status snapshot,
  and idempotent cancellation.
- `firmware_c5/components/Service/net_diag/net_diag_lwip.c` — interface inspection
  (`esp_netif` IPv4 DNS check), `SO_BINDTODEVICE` + `bind()` socket routing, `<= 50 ms`
  `select()` cancellation slicing, and `tcpip_thread` `netif_find()` + `raw_pcb` DF-bit TX.
- `firmware_c5/components/Service/net_diag/net_diag.c` — FreeRTOS static PSRAM-stack worker
  task (`SYS_CORE_MAIN`, `SYS_PRIO_SERVICE_HI`, internal `StaticTask_t` TCB, `atomic_bool` init).
- `firmware_c5/components/Service/spi_bridge/netdiag_dispatcher.c` — SPI command dispatcher
  wired into `spi_bridge.c` (`SPI_CAT_NETDIAG`).

## SPI protocol table (`SPI_CAT_NETDIAG = 0x16`)

All `uint32_t` IPv4 fields (`ip`, `netmask`, `gw`, `dns1`, `dns2`, `target_ip`,
`dns_server_ip`, `last_responder_ip`, `responder_ip`, `addrs[]`) carry network-byte-order
addresses; counts, MTUs, timeouts, RTTs, `status`/`error`, `cmd`, and `job_id` are
little-endian host integers.

| Command | Name | Request (B) | Response (B) | Mode |
|---|---|---|---|---|
| `0x1601` | `SPI_ID_NETDIAG_GET_IF_INFO` | `if_req` (1) | `if_info` (33) | Sync |
| `0x1602` | `SPI_ID_NETDIAG_PING` | `ping_req` (12) | `job_req` (4) | Async |
| `0x1603` | `SPI_ID_NETDIAG_TRACE_HOPS` | `trace_req` (8) | `job_req` (4) | Async |
| `0x1604` | `SPI_ID_NETDIAG_DNS_QUERY` | `dns_req` (72) | `job_req` (4) | Async |
| `0x1605` | `SPI_ID_NETDIAG_PMTU_PROBE` | `pmtu_req` (12) | `job_req` (4) | Async |
| `0x1606` | `SPI_ID_NETDIAG_STATUS` | `job_req` (4) | `status` (116) | Sync |
| `0x1607` | `SPI_ID_NETDIAG_CANCEL` | `job_req` (4) | Empty (`0`) | Sync |

All request/response structs are defined in `spi_protocol.h` (`spi_netdiag_*_t`).

## Interface inspection & scoped socket routing

- `net_diag_get_if_info()` resolves `"WIFI_STA_DEF"` or `"USB_ETHERNET"` dynamically via
  `esp_netif_get_handle_from_ifkey()` without caching handles across operations.
- Before inspecting `"USB_ETHERNET"` (and on every probe loop iteration),
  `ethernet_router_is_active()` is checked so teardown aborts promptly.
- Missing DNS (`dns1 == 0 && dns2 == 0`) sets `has_dns = 0` and returns `ESP_OK` without
  aborting; IPv4 DNS extraction verifies `ip.type == ESP_IPADDR_TYPE_V4`.
- Every diagnostic socket resolves the active `esp_netif_t`, verifies `esp_netif_is_netif_up()`
  and non-zero IPv4 address (returning `ESP_ERR_INVALID_STATE` otherwise), retrieves the lwIP
  interface name via `esp_netif_get_netif_impl_name()`, binds via
  `setsockopt(SOL_SOCKET, SO_BINDTODEVICE, ...)`, and calls `bind()` to the local IPv4 address.

## Real DF-bit (`0x4000`) Path MTU probing

ESP-IDF's lwIP BSD socket layer does not implement `setsockopt(IPPROTO_IP, IP_HDRINCL)`
(`ENOPROTOOPT`). To transmit genuine unfragmented IPv4 packets with the DF bit (`0x4000`) set:

1. `net_diag_proto_build_ipv4_icmp_echo()` builds the 20-byte IPv4 header (`0x45`,
   `flags_frag = 0x4000`, IPv4 checksum) and ICMP Echo Request padded to `target_mtu`.
2. `send_df_ipv4_icmp()` passes the interface name (`if_name`) via `tcpip_api_call()` onto
   lwIP's `tcpip_thread`, resolves `netif_find(if_name)` and verifies `netif_is_up(netif)`
   before allocating a transient `raw_pcb` (`RAW_FLAGS_HDRINCL`), binds via `raw_bind_netif()`,
   transmits via `raw_sendto_if_src()`, frees the `PBUF_LINK` `pbuf`, and removes the PCB.
3. Replies (ICMP Type 0 Echo Reply and Type 3 Code 4 Fragmentation Needed) are received on an
   interface-bound `SOCK_RAW` (`IPPROTO_ICMP`) socket using `<= 50 ms` `select()` slices and
   fed into `net_diag_pmtu_step()`.

## Worker task, memory & cancellation

- `net_diag_init()` is idempotent and safe to call from `spi_bridge_slave_init_mode()` before
  `wifi_service_init()` or `USB_ETHERNET` startup.
- The worker task is pinned to `SYS_CORE_MAIN` (`0`) at `SYS_PRIO_SERVICE_HI` (`5`) using
  `xTaskCreateStaticPinnedToCore` with a 6144-byte PSRAM stack
  (`MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT`) and internal-RAM `StaticTask_t` TCB
  (`MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT`).
- All socket TX/RX scratch buffers are allocated in PSRAM
  (`MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT`) and released via `goto cleanup` + `free()`.
- `SPI_ID_NETDIAG_CANCEL` sets the cancellation flag for the running `job_id` (or returns
  `SPI_STATUS_OK` idempotently if `job_id` matches the most recently completed job); socket wait
  loops poll cancellation at least every 50 ms.

## Host verification & hardware-pending matrix

- **Verified on host (`tools/net_diag/`, C11 ASan/UBSan)**:
  - `tools/net_diag/test_net_diag_proto.py` — RFC 1071 checksums, IPv4 DF (`0x4000`) + ICMP
    build, Type 0 (with `expected_dst_ip_net`) / Type 11 / Type 3 Code 4 (`next_hop_mtu == 0`
    and non-zero) parsing, RFC 1918 / CGNAT / public IPv4 boundaries, 20k-iter fuzz corpus.
  - `tools/net_diag/test_net_diag_dns.py` — query encoding/domain validation, compression
    pointer decoding (multi-A, CNAME+A, loops, forward pointers, OOB, `0x40`/`0x80` tags, >16
    hops), 20k-iter fuzz corpus, and live loopback `127.0.0.1` UDP-53 queries over `SOCK_DGRAM`.
  - `tools/net_diag/test_net_diag_pmtu.py` — binary search convergence (`576`, `1280`, `1400`,
    `1492`, `1500`), fast-path 1-probe pass, Type 3 Code 4 `next_hop_mtu` jump and `0` fallback,
    `[28..1500]` clamping, `max_mtu < 28` rejection, invalid args.
  - `tools/net_diag/test_net_diag_dispatcher.py` — `netdiag_dispatcher.c` + `net_diag_job.c`
    compiled against `spi_protocol.h` under ASan/UBSan + `-pthread`, testing all 7 opcodes,
    `max_mtu < 28` rejection, `BUSY`, `STATUS`, mid-job & post-completion `CANCEL`, and stress.
- **Pending ESP-IDF v6.1 / hardware validation**:
  - `firmware_c5` ESP-IDF v6.1 build (`idf.py -DIDF_TARGET=esp32c5 build`) for `lwip/raw.h`,
    `lwip/priv/tcpip_priv.h`, and `SO_BINDTODEVICE`.
  - Live Wi-Fi STA and USB Ethernet ICMP Echo, TTL hop discovery, UDP-53 DNS, and DF-bit Path
    MTU on physical Highboy hardware.
