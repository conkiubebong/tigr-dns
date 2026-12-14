# Troubleshooting

**A Linux build of a program using `dns.net_adapter` fails or tries to use Winsock.** Add the
`tigr_net_sys.tg` file described in [Network lookups](network.md#linux).

**A Linux build reports `conflicting @extern signature for clock_gettime`.** The program imports both
`time` and `tigr_net` (seen with DaoMai 0.2.7). Use `tigr_net.now_ms()` instead of `time`.

**A name in the hosts file is not found on Linux.** If the `hosts:` line of `/etc/nsswitch.conf`
lists `dns` before `files`, the hosts table is not consulted. Set `r.conf.hosts_first = True`.

**"no such host" without any query.** The name failed `is_domain_name` (spaces, empty labels, all
digits), or it ends in `.onion`, which is never sent to DNS (RFC 7686).

**"i/o timeout".** No valid reply arrived from any server in all rounds. Check `r.conf.servers`.
The default wait is 5 seconds per query with 2 rounds, for each candidate name and type.

**The same answer comes back.** It is cached for its TTL. Call `r.cache.clear()` or set
`conf.cache_size = 0` before creating the resolver.

## Not supported

DNSSEC validation, DNS over TLS or HTTPS, mDNS, 0x20 case randomization, and concurrent A and AAAA
queries inside one lookup (start two lookups to overlap them). Addresses are not sorted by
RFC 6724, which depends on the routes of the machine.
