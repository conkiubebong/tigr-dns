# tigr-dns

DNS for Tigr: a message codec and a stub resolver that never touch a socket, `resolv.conf` and
hosts parsing, system configuration readers for Windows and Linux, and a blocking UDP/TCP adapter
over `tigr-net`. Tested on Windows x64 and Linux x64.

## Install

```sh
daomai install tigr-dns
```

The import name is `dns`. The one dependency is `tigr-net`, used only by `dns.net_adapter`.

## Quick start

```tigr
from dns import new_query, pack_message, parse_message

q = new_query(0x1234, "example.com", 1, 1, True, 1232)   # id, name, type, class, RD, EDNS size
packed = pack_message(q)                                  # Packed(error, data)
result = parse_message(packed.data)                       # ParseResult(error, message)
print(result.message.questions[0].name)                   # example.com.
```

## Imports

| Import | Gives | Page |
| --- | --- | --- |
| `dns` | everything below that does not depend on an operating system or `tigr-net` | [Index](dns/docs/README.md) |
| `dns.message` | messages, records, encode and decode | [Messages and records](dns/docs/messages.md) |
| `dns.resolver`, `dns.cache`, `dns.stream`, `dns.order` | resolver state machine, TTL cache, TCP framing, SRV/MX ordering | [Resolver](dns/docs/resolver.md) |
| `dns.config` | `resolv.conf`, hosts file, search list | [Configuration](dns/docs/configuration.md) |
| `dns.linux.system`, `dns.windows.system` | resolver configured from the running system | [Configuration](dns/docs/configuration.md) |
| `dns.net_adapter` | blocking lookups over UDP and TCP | [Network lookups](dns/docs/network.md) |

Full index: [dns/docs/README.md](dns/docs/README.md). Licence: MIT or Apache-2.0; upstream licences
are in [dns/LICENSE-UPSTREAM](dns/LICENSE-UPSTREAM).
