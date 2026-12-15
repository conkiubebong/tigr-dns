# Tests and benchmark

Run from the repository root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\run_tests.ps1 -Daomai <path to daomai.exe>
```

It runs six pure suites with `daomai run` (add `-Native` for native builds) and the adapter test,
which builds a loopback DNS server and client against the `tigr_net` checkout beside this repository (or `-NetPath`) and
talks only to `127.0.0.1`.

| Suite | Checks |
| --- | --- |
| `test_ip` | 570 (564 addresses judged identically by Go `net/netip` and Rust `std::net`) |
| `test_names_config` | 95 |
| `test_codec_golden` | 1423: 20 messages from Go miekg/dns, byte-exact encoding (compressed and not), decoding of the same messages re-encoded by Rust hickory-proto, 35 hand-made malformed packets, 1200 mutated packets |
| `test_resolver` | 2088 |
| `test_go_replay` | 193 over 47 lookups: the Go resolver against a miekg server in 11 scenarios; same queries in the same order, byte-identical query packets, same results and error kinds |
| `test_capture_replay` | 577: 57 exchanges captured from a Go (miekg) and a Rust (hickory) server, replayed through the resolver |
| `test_net_adapter` | 15 (UDP, TCP fallback, timeout, CNAME follow-up) |

## Golden data

Sources are in `tests/golden/`; everything runs locally.

- `go/main.go` (miekg/dns v1.1.74): corpus messages, malformed table, mutants, IP verdicts.
- `rust/` (hickory-proto 0.26.4): decodes the same bytes, re-encodes them, gives its own verdicts.
- `scenarios/` with `run_scenarios.sh`: the Go standard library resolver against a miekg server
  inside `unshare -Urmn` with `resolv.conf` and hosts bind-mounted; also captures from the Go and
  Rust servers on loopback.
- `rust_server/`: a hickory-proto UDP/TCP server for the same zone.

## Online test

`tests/online_test.tg` is not part of the normal run. Built natively and started with `--online`, it
asks 1.1.1.1 and 8.8.8.8 over UDP and TCP for `example.com`, `iana.org` and one name that does not
exist. The resolvers see the machine's IP address, as in any lookup; the system configuration is not
read.

## Benchmark

```powershell
daomai build --path . --path tests tests\benchmarks\bench.tg -o bench.exe
.\bench.exe
```

Measured for v0.1.0 (Windows x64, native build, `daomai` 0.2.4) on 20 realistic responses, 545 KB
per 200 rounds: decode 8.2 to 8.5 MB/s (about 61 000 messages/s), encode 5.9 to 7.1 MB/s.
