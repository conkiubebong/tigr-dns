# Architecture

```mermaid
flowchart TD
    app[Your program] --> adapter[net_adapter]
    adapter --> net[tigr_net]
    adapter --> resolver
    app --> system[windows.system / linux.system]
    system --> config
    system --> resolver
    resolver --> config
    resolver --> cache
    resolver --> message
    message --> names[_name, _ip]
```

- **No I/O in the core.** The codec and the resolver never touch a socket or a clock; `now_ms` is a
  parameter. The test replayer, the blocking adapter or an event loop can drive the same state
  machine, one `Lookup` per query in flight. This is the split of hickory `proto` and Go
  `dnsmessage`.
- **Resolver decisions are Go's**; see [Resolver](../resolver.md#behavior). Beyond Go: only the
  CNAME chain from the question is accepted, incomplete chains are followed (with loop detection),
  and replies are cached by TTL.
- **Decoding is strict, like hickory.** Go is more lenient (it accepts truncated messages). hickory
  rejects zero-length data of an unknown type, which RFC 3597 allows and this module accepts.
- **Compression** matches Go byte for byte: exact-case suffix match, no pointers inside SRV or
  unknown rdata, though names there stay valid pointer targets.

## Origin

Behavior and golden vectors come from miekg/dns v1.1.74 (BSD-3-Clause,
<https://github.com/miekg/dns>), hickory-proto 0.26.4 (MIT OR Apache-2.0,
<https://github.com/hickory-dns/hickory-dns>) and the Go standard library `net` resolver
(BSD-3-Clause). No upstream source is copied; the code is written in Tigr from RFC 1035, 3596,
6891, 2782, 2181, 2308, 3597, 7766 and 6761. The upstream licence texts are in
[LICENSE-UPSTREAM](../../LICENSE-UPSTREAM); keep it in every release.
