# Configuration

A `Resolver` needs a `ResolverConfig`, a `HostsTable` and a seed:
`Resolver(conf, hosts, seed)`.

## From the running system

`system_resolver(seed)` builds all of it. Import it from the module for your platform.

| Module | Reads |
| --- | --- |
| `dns.windows.system` | DNS servers (IPv4, at most 3) and DNS suffix from `GetNetworkParams`; the machine-wide `SearchList` registry value, else the suffix; `%SystemRoot%\System32\drivers\etc\hosts` |
| `dns.linux.system` | `/etc/resolv.conf`, `/etc/hosts`, the host name, and the `hosts:` line of `/etc/nsswitch.conf` |

Both also give `system_config()` and `system_hosts()` separately. When no server is found the
servers are `127.0.0.1` and `::1`.

```tigr
from dns.windows.system import system_config, windows_hosts_path

def main() -> None:
    conf = system_config()
    print(conf.servers)
    print(conf.search)
    print(windows_hosts_path())

main()
```

The Go resolver does not read these settings on Windows (it asks the system), so the Windows module
has no Go behavior to match.

## From text

The parsers in `dns.config` (also exported by `dns`) open no files.

```tigr
from dns import parse_resolv_conf, parse_hosts, name_list, hosts_lookup_addrs, hosts_lookup_names

def main() -> None:
    conf = parse_resolv_conf("nameserver 9.9.9.9\nsearch corp.example\noptions ndots:2 timeout:3\n")
    print(conf.servers)                     # ['9.9.9.9:53']
    print(conf.timeout_ms, conf.attempts)   # 3000 2
    print(name_list(conf, "db.internal"))   # search suffix first: fewer than 2 dots

    hosts = parse_hosts("10.0.0.5 db.internal db  # primary\n")
    print(hosts_lookup_addrs(hosts, "DB"))          # ['10.0.0.5']
    print(hosts_lookup_names(hosts, "10.0.0.5"))    # ['db.internal.', 'db']

main()
```

`parse_resolv_conf(text, hostname)` reads `nameserver` (at most 3, IP addresses only), `search`,
`domain` and these `options`: `ndots` (0 to 15), `timeout`, `attempts`, `rotate`,
`single-request`, `use-vc`, `trust-ad`. With no search list, the parent domain of `hostname` is used.

`parse_hosts` returns a `HostsTable`; `hosts_canonical_name(table, name)` gives the first name on the
line that defined `name`. The helpers `default_servers()`, `default_search(hostname)` and
`ensure_rooted(name)` are exported too.

## `ResolverConfig` fields

Set them after parsing, before creating the `Resolver`.

| Field | Default | Meaning |
| --- | --- | --- |
| `servers` | empty | `host:port` texts; IPv6 as `[addr]:53`. `Resolver` needs at least one |
| `search` | empty | suffixes, with trailing dot |
| `ndots` | 1 | dots needed to try a name as-is first |
| `timeout_ms` | 5000 | wait per query |
| `attempts` | 2 | rounds over all servers |
| `rotate` | `False` | start at a different server each time |
| `use_tcp` | `False` | TCP from the start |
| `trust_ad` | `False` | set the AD bit in queries |
| `edns_size` | 1232 | advertised UDP size; 0 sends no OPT record |
| `cache_size` | 512 | cache entries; 0 turns the cache off |
| `min_ttl_s`, `max_ttl_s` | 0, 86400 | clamp for cached TTLs |
| `max_cname_depth` | 8 | follow-up queries along a CNAME chain |
| `hosts_first` | `True` | consult the hosts table before DNS; see below |
| `localhost_builtin` | `True` | `localhost` and `*.localhost` answer `127.0.0.1` and `::1` without a query |

`single_request` is parsed, but a lookup always sends A and AAAA one after the other.

When `hosts_first` is `False` (on Linux: `nsswitch.conf` lists `dns` before `files`), the hosts table
is not consulted at all, not even after DNS fails.
