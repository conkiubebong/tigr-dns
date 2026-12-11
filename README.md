# tigr-dns

DNS for Tigr: sans-IO message codec, stub resolver state machine, hosts and resolv.conf, system config.

## Install

```sh
daomai install tigr-dns
```

## Import

```python
import dns
```

## Origin

Behavior and golden vectors from miekg/dns v1.1.74 (BSD-3-Clause, https://github.com/miekg/dns), hickory-proto 0.26.4 (MIT OR Apache-2.0, https://github.com/hickory-dns/hickory-dns) and the Go standard library net resolver (BSD-3-Clause). No upstream source is copied; the code is written in Tigr from RFC 1035, 3596, 6891, 2782, 1123 and 2181.

The upstream license text is in `LICENSE-UPSTREAM`. Keep it and its copyright notice in every release.
