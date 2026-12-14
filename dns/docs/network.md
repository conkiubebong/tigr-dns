# Network lookups

`dns.net_adapter` drives the [resolver](resolver.md) with `tigr-net` sockets. Calls block until the
lookup finishes. It calls the operating system through FFI, so build the program natively.

| Function | Looks up |
| --- | --- |
| `resolve_host(r, name)` | addresses: IP literal, hosts file, `localhost`, cache, then A and AAAA queries |
| `resolve_type(r, name, qtype)` | records of one type (search list and cache; no hosts file) |
| `resolve_addr(r, ip_text)` | names of an address: hosts file, then a PTR query |
| `run_lookup(r, lk)` | drives a `Lookup` you started yourself |

All return a [`LookupResult`](resolver.md#results).

## Windows

This program sends real queries to the DNS servers configured on the machine.

```tigr
import tigr_net
from dns.windows.system import system_resolver
from dns.net_adapter import resolve_host

def main() -> None:
    r = system_resolver(tigr_net.now_ms())     # the argument seeds the query ids
    result = resolve_host(r, "example.com")
    if result.status == 0:
        print(result.addresses)
    else:
        print(result.error)

main()
```

```sh
daomai build lookup.tg -o lookup.exe
```

## Linux

Two changes:

1. Import `system_resolver` from `dns.linux.system`.
2. Select the Linux system layer of `tigr-net`: put a file named `tigr_net_sys.tg` next to your
   program. A local file wins over the installed module, which selects Windows.

The content of `tigr_net_sys.tg`:

```text
from tigr_net.linux.sys import *
```

The program (use `tigr_net.now_ms()` for the clock: on Linux, DaoMai 0.2.7 cannot build a program that
imports both `time` and `tigr_net`):

```tigr
import tigr_net
from dns.linux.system import system_resolver
from dns.net_adapter import resolve_host

def main() -> None:
    r = system_resolver(tigr_net.now_ms())
    result = resolve_host(r, "example.com")
    if result.status == 0:
        print(result.addresses)
    else:
        print(result.error)

main()
```

```sh
daomai build --target linux-x64 lookup.tg -o lookup
```

## Choosing the server yourself

```tigr
from dns import Resolver, parse_resolv_conf, parse_hosts, TYPE_MX, mx_order
from dns.net_adapter import resolve_type

def main() -> None:
    conf = parse_resolv_conf("nameserver 1.1.1.1\n")
    r = Resolver(conf, parse_hosts(""), 4242)        # use a changing seed in real programs
    result = resolve_type(r, "iana.org", TYPE_MX)
    if result.status != 0:
        print(result.error)
        return
    for i in mx_order(result.records):
        print(result.records[i].numbers[0], result.records[i].target)

main()
```

## How it uses the network

Each UDP query opens a new connected socket, so the system drops datagrams from other addresses and
picks a new source port (RFC 5452). The resolver also checks the id, the question and the source.
A truncated UDP reply is retried over TCP on the same server.
