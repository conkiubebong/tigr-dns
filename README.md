# tigr-dns

DNS for Tigr: a sans-IO message codec, a stub resolver state machine (retries, TCP fallback,
CNAME chasing, TTL cache, search list), resolv.conf and hosts parsing, system configuration
readers for Windows and Linux, and thin UDP/TCP adapters over `tigr-net`.

## Install

```sh
daomai install tigr-dns
```

Import name `dns`. Direct dependency: `tigr-net` (only `dns.net_adapter` imports it).

```python
from dns import new_query, pack_message, parse_message, a_record, record_text

q = new_query(0x1234, "example.com", 1, 1, True, 1232)   # id, name, type, class, RD, EDNS size
packed = pack_message(q)                                  # Packed(error, data); data is list[int]
msg = parse_message(packed.data)                          # ParseResult(error, message)
print(msg.error == "", msg.message.questions[0].name)     # True example.com.
print(record_text(a_record("x.", 5, "1.2.3.4")))          # x.<TAB>5<TAB>IN<TAB>A<TAB>1.2.3.4
```

## Layers

| Module | What |
| --- | --- |
| `dns.message` | `Message`, `Question`, `Record`, `Edns`; `pack_message`, `pack_truncated`, `parse_message`, record constructors (A, AAAA, CNAME, NS, PTR, MX, TXT, SRV, SOA), OPT/EDNS0 |
| `dns._name`, `dns._ip` | names (escapes, compression, loop-proof decoding), IPv4/IPv6 text (RFC 5952), reverse names (RFC 1035, 3596) |
| `dns.config` | `parse_resolv_conf`, `parse_hosts`, `name_list` (ndots and search), `is_domain_name` |
| `dns.resolver` | `Resolver`, `lookup`, `lookup_host`, `lookup_addr`, `next_action`, `on_datagram`, `on_stream_message`, `on_timeout`, `on_io_error` |
| `dns.cache` | TTL cache with negative caching (RFC 2308) |
| `dns.stream` | `tcp_frame`, `StreamReader` (RFC 7766 framing) |
| `dns.order` | `srv_name`, `srv_order` (RFC 2782), `mx_order` |
| `dns.linux.system`, `dns.windows.system` | `system_resolver(seed)` from the running system |
| `dns.net_adapter` | blocking `resolve_host`, `resolve_type`, `resolve_addr`, `run_lookup` over UDP/TCP |

Record data is decoded into fields of `Record` (`address`, `target`, `rname`, `numbers`,
`strings`, `rdata`; the table is in `dns/message.tg`). Names are text with RFC 4343 escapes,
absolute with a trailing dot; compared ASCII case-insensitively. Bytes are `list[int]`.

## The driver loop (sans-IO)

```python
r = Resolver(parse_resolv_conf(text, hostname), parse_hosts(hosts_text), seed)
lk = lookup_host(r, "example.com", now_ms)
while not lk.done:
    act = next_action(r, lk, now_ms)       # ACT_SEND: act.server, act.tcp, act.data, act.deadline_ms
    ...send, wait for a reply or the deadline...
    on_datagram(r, lk, reply, source, now_ms)   # or on_stream_message / on_timeout / on_io_error
print(lk.result.addresses)
```

`dns.net_adapter.resolve_host(r, name)` does exactly this with sockets. Native builds only.
Under Linux choose the tigr-net system layer as its README explains (`tigr_net_sys.tg` next to the program).

## Design

* **Sans-IO core.** The codec and the resolver never touch a socket or a clock; `now_ms` is a
  parameter. The same state machine is driven by the test replayer, by the blocking adapter,
  or by an event loop (one `Lookup` per query in flight). This is the hickory `proto`/Go
  `dnsmessage` split, and the shape of `rustls`/`h2`.
* **Decisions are the Go resolver's** (`net/dnsclient_unix.go`): candidate names from ndots and
  the search list, `attempts` rounds over all servers, UDP then TCP on TC, NXDOMAIN/NODATA end a
  name, SERVFAIL/REFUSED/lame referral/timeouts try the next server, forged or unrelated packets
  are ignored until the deadline, EDNS0 1232 sent by default. Verified against Go (below).
* **Better than Go where Go trusts the server:** only the CNAME chain that starts at the
  question is accepted (an unrelated A record in a reply is dropped); a chain the server left
  incomplete is followed with a new query (depth limit 8, loop detection); the reply source is
  checked; replies are cached by TTL (positive, negative from SOA, clamped, bounded size).
  Go also sorts addresses by RFC 6724; that depends on the host's routes, so addresses are
  returned in answer order (A before AAAA).
* **Strict decoding like hickory.** Counts that cannot fit the bytes, forward or looping
  compression pointers (a pointer must point strictly backwards; at most 127 are followed),
  names over 255 bytes, rdata that does not match its length, misplaced or duplicate OPT are
  errors. Go is more lenient (it accepts truncated messages); hickory rejects zero-length
  unknown-type data, which RFC 3597 allows and we accept.
* **Compression.** Encoding matches Go byte for byte (exact-case suffix match, no pointers in
  SRV or unknown rdata but their names stay valid pointer targets).
* **No tuples, no exceptions in the core**: results are small classes with an `error` text, so
  the whole library builds on the Linux back end.
* Not done: DNSSEC validation, DoT/DoH, mDNS, 0x20 case randomization, concurrent A+AAAA inside
  one `Lookup` (A then AAAA, like Go's `single-request`; start two lookups to overlap them).
  Unpredictable ids need real entropy: pass a good `seed` or call `reseed`.

## Tests

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_tests.ps1 -Daomai <path to daomai.exe>
```

Runs six pure suites with `daomai run` (add `-Native` for native builds) and the adapter test
(builds a loopback DNS server and client natively, installs `tigr-net` into a temp folder,
talks only to 127.0.0.1). Results on this release (Windows x64, `daomai` 0.2.4):

| Suite | Checks |
| --- | --- |
| `test_ip` | 570 (564 addresses judged identically by Go `net/netip` and Rust `std::net`) |
| `test_names_config` | 95 |
| `test_codec_golden` | 1423: 20 messages from Go miekg/dns, byte-exact encode (compressed and not), decode of the same messages re-encoded by Rust hickory-proto, 35 hand-made malformed packets, 1200 mutated packets |
| `test_resolver` | 2088 |
| `test_go_replay` | 193 over 47 lookups: the real Go resolver against a miekg server in 11 scenarios; same queries in the same order, byte-identical query packets, same results and error kinds |
| `test_capture_replay` | 577: 57 exchanges captured from a Go (miekg) and a Rust (hickory) server, each replayed through the resolver |
| `test_net_adapter` | 15 (UDP, TCP fallback, timeout, CNAME follow-up) |

Linux x64 (WSL Debian, `--target linux-x64`): the six pure suites and the adapter test pass.
Not tested: macOS, Android, ARM.

How the golden data was made (all local, nothing leaves the machine; sources in `tests/golden/`):

* `go/main.go` (miekg/dns v1.1.74): corpus messages, malformed table and mutants, IP verdicts.
* `rust/` (hickory-proto 0.26.4): decodes the same bytes, re-encodes them, gives its own verdicts.
* `scenarios/` + `run_scenarios.sh`: the Go standard-library resolver as the client against a
  miekg server, inside `unshare -Urmn` (private user, mount and network namespaces) with
  resolv.conf and hosts bind-mounted; also `capture` for the Go and Rust servers on loopback.
* `rust_server/`: a hickory-proto UDP/TCP server for the same zone.

**Online test** (`tests/online_test.tg`, never part of the normal run): `online.exe --online`
asks 1.1.1.1 and 8.8.8.8 over UDP and TCP for example.com and iana.org and one nonexistent name.
The resolvers see this machine's IP address as in any lookup; nothing else is sent and the
system configuration is not read. Last run: 20 of 20 passed.

## Performance

`tests/bench.tg`, native build, Windows x64, 20 realistic responses (545 KB per 200 rounds):
decode 8.2 to 8.5 MB/s (about 61 000 messages/s), encode 5.9 to 7.1 MB/s.

## Platform notes

* `dns.windows.system` (native only): DNS servers and DNS suffix from `GetNetworkParams`, search
  list from the registry, hosts from `%SystemRoot%`. Go does not read these on Windows, so there
  is no Go behavior to match; `localhost` and `*.localhost` resolve to loopback without a query.
* `dns.linux.system`: `/etc/resolv.conf`, `/etc/hosts`, host name, and the `hosts:` order of
  `/etc/nsswitch.conf`. Works under `daomai run` too.
* A native Linux program has an empty `sys.argv`; the tests fall back to the working directory.

## Origin

Behavior and golden vectors from miekg/dns v1.1.74 (BSD-3-Clause, https://github.com/miekg/dns),
hickory-proto 0.26.4 (MIT OR Apache-2.0, https://github.com/hickory-dns/hickory-dns) and the Go
standard library `net` resolver (BSD-3-Clause). No upstream source is copied; the code is written in
Tigr from RFC 1035, 3596, 6891, 2782, 2181, 2308, 3597, 7766 and 6761. The upstream license
texts are in `LICENSE-UPSTREAM`; keep it in every release.