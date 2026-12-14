# Module map

## Capabilities

Distribution `tigr-dns` exposes `import dns`.

| Capability | Public API | Verified targets |
| --- | --- | --- |
| Message codec (A AAAA CNAME NS PTR MX TXT SRV SOA OPT, compression, EDNS0) | `dns.message`: `pack_message`, `parse_message`, `Message`, `Record` | windows-x64, linux-x64 |
| Names and IP text | `dns._name`, `dns._ip`, re-exported by `dns` | windows-x64, linux-x64 |
| resolv.conf, hosts, search list | `dns.config` | windows-x64, linux-x64 |
| Stub resolver state machine and cache | `dns.resolver`, `dns.cache`, `dns.stream`, `dns.order` | windows-x64, linux-x64 |
| System configuration | `dns.windows.system`, `dns.linux.system` | windows-x64 (native), linux-x64 |
| UDP/TCP driver | `dns.net_adapter` | windows-x64, linux-x64 (native) |

## Source ownership

`dns/` library, licenses, this map and user documentation (`dns/docs/`); `tests/` suites, golden data and generators (`tests/golden/`), benchmark (`tests/benchmarks/`).

## Dependencies

- `tigr-net` (v0.1.1): `dns/net_adapter.tg` imports `tigr_net` (sockets, clock). No other file imports it.