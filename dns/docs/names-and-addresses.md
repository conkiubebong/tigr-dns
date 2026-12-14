# Names and IP addresses

Names are text with RFC 4343 escapes (`\.`, `\\`, `\DDD`). Each label byte is one character from 0
to 255. Decoded names are absolute (trailing dot). Comparison ignores ASCII case.

```tigr
from dns import fqdn, canonical_name, name_equal, name_is_subdomain, is_valid_name, parse_name

def main() -> None:
    print(fqdn("example.com"))                              # example.com.
    print(canonical_name("Example.COM"))                    # example.com.
    print(name_equal("Example.COM", "example.com."))        # True
    print(name_is_subdomain("a.example.com", "example.com"))  # True
    print(is_valid_name("a..b"))                            # False
    print(parse_name("www.example.com").labels)             # ['www', 'example', 'com']

main()
```

`labels_to_name` is the reverse of `parse_name`; `pack_name` and `unpack_name` work on wire bytes;
`ascii_lower` folds case as DNS does. `parse_name` returns a `NameParse` and `unpack_name` a `NameRead`.

`is_valid_name` asks whether a name can be encoded. `is_domain_name` is the stricter host name check
the resolver applies before sending.

## Addresses

Addresses are byte lists: 4 for IPv4, 16 for IPv6. Parsing returns an empty list for invalid text
and rejects leading zeros in IPv4. IPv6 output follows RFC 5952.

```tigr
from dns import parse_ip, format_ip, reverse_name, split_zone

def main() -> None:
    print(format_ip(parse_ip("2001:DB8:0:0:0:0:0:1")))    # 2001:db8::1
    print(parse_ip("01.2.3.4"))                           # []
    print(reverse_name("192.0.2.1"))                      # 1.2.0.192.in-addr.arpa.
    parts = split_zone("fe80::1%eth0")
    print(parts.addr, parts.zone)                         # fe80::1 eth0

main()
```

`parse_ipv4`, `parse_ipv6`, `format_ipv4` and `format_ipv6` handle one family.
`join_host_port` and `split_host_port` (which returns a `HostPortText`) handle server texts such as
`[::1]:53`. `split_zone` returns a `ZoneSplit`.
