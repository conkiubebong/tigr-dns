# Resolver

The resolver is a state machine. It opens no socket and reads no clock: your program sends the
bytes and tells it what happened. [`dns.net_adapter`](network.md) does this for you with blocking
sockets; write your own loop for an event loop or a test.

## Driver loop

Start a lookup with `lookup_host`, `lookup` (one record type, no hosts file) or `lookup_addr`
(PTR). Then repeat until `lk.done`:

1. `next_action(r, lk, now_ms)` returns an `Action`.
2. For `ACT_SEND`, send `act.data` to `act.server` (`host:port`), over TCP when `act.tcp`. TCP data
   already has the 2-byte length prefix. `ACT_WAIT` means a query is still in flight, and `ACT_DONE` that the lookup has finished.
3. Report the outcome:

| Call | When |
| --- | --- |
| `on_datagram(r, lk, bytes, source, now_ms)` | a UDP reply; pass `""` to skip the source check |
| `on_stream_message(r, lk, bytes, now_ms)` | one TCP message without its length prefix |
| `on_timeout(r, lk, now_ms)` | `act.deadline_ms` passed |
| `on_io_error(r, lk, now_ms)` | connect or send failed |

This complete program plays the server itself, so it needs no network:

```tigr
from dns import Resolver, parse_resolv_conf, parse_hosts, lookup, next_action, on_datagram
from dns import parse_message, pack_message, a_record, ACT_SEND, TYPE_A

def main() -> None:
    conf = parse_resolv_conf("nameserver 192.0.2.53\n")
    r = Resolver(conf, parse_hosts(""), 42)
    lk = lookup(r, "example.com", TYPE_A, 0)
    while not lk.done:
        act = next_action(r, lk, 0)
        if act.kind == ACT_SEND:
            reply = parse_message(act.data).message
            reply.response = True
            reply.recursion_available = True
            reply.answers.append(a_record("example.com.", 60, "192.0.2.1"))
            on_datagram(r, lk, pack_message(reply).data, act.server, 1)
    print(lk.result.status, lk.result.addresses, lk.result.ttl_s)   # 0 ['192.0.2.1'] 60

main()
```

## Results

`lk.result` is a `LookupResult`:

| Field | Contents |
| --- | --- |
| `status`, `error` | 0 on success, else a status and a text |
| `addresses` | A and AAAA texts, in answer order with A first |
| `names` | PTR names |
| `records` | the answer records of the requested types |
| `chain`, `canonical` | CNAME records followed and the final owner name |
| `ttl_s` | smallest TTL of `records` |
| `from_cache`, `from_hosts`, `queries_sent` | where the answer came from |

| Status | Value | `status_text` |
| --- | --- | --- |
| `STATUS_OK` | 0 | ok |
| `STATUS_NXDOMAIN` | 1 | no such host |
| `STATUS_NODATA` | 2 | no data |
| `STATUS_TIMEOUT` | 3 | i/o timeout |
| `STATUS_SERVFAIL` | 4 | server misbehaving |
| `STATUS_BAD_RESPONSE` | 5 | invalid DNS response |
| `STATUS_INVALID_NAME` | 6 | invalid domain name |
| `STATUS_IO_ERROR` | 7 | network error |
| `STATUS_TOO_DEEP` | 8 | too many CNAME redirections |

`is_not_found(status)` is true for NXDOMAIN and no data. A name that fails `is_domain_name` (for
example one with a space) ends as "no such host" without a query.

## Behavior

The decisions follow the Go resolver (`net/dnsclient_unix.go`):

- Candidate names come from `ndots` and the search list.
- Each candidate gets `attempts` rounds over all servers: UDP, then TCP when the reply is truncated.
- NXDOMAIN and empty answers end a name. SERVFAIL, REFUSED, lame referrals and timeouts move to the
  next server.
- A packet with the wrong id, question or source is ignored until the deadline.

It is stricter than Go in one way: only the CNAME chain that starts at the question name is
accepted. A chain the server left incomplete is followed with a new query, up to `max_cname_depth`.

## Query ids

Ids come from a generator seeded by `seed`, which is not cryptographic. Pass a different seed on
each run; `reseed(r, entropy)` mixes in more.

## Cache

`Resolver` caches replies by name and type for their TTL; negative answers need an SOA record
(RFC 2308). `r.cache.clear()`, `r.cache.size()`, `r.cache.hits` and `r.cache.misses` are available.
`Cache`, `cache_key`, `cache_get`, `cache_put` and `response_ttl_s` can also be used alone (`cache_get` returns a `CacheHit`; entries are `CacheEntry` objects). Size and
TTL limits are in [Configuration](configuration.md#resolverconfig-fields).

## SRV and MX ordering

Records cannot be moved out of a result, so both functions return indices in the order to try them.
`srv_order(records, seed)` follows RFC 2782 (priority, then weighted random);
`mx_order(records)` sorts by preference.

```tigr
from dns import srv_name, srv_record, srv_order

def main() -> None:
    print(srv_name("sip", "tcp", "example.com"))    # _sip._tcp.example.com.
    records = [
        srv_record("_sip._tcp.example.com.", 60, 20, 0, 5060, "backup.example.com."),
        srv_record("_sip._tcp.example.com.", 60, 10, 5, 5060, "main.example.com."),
    ]
    for i in srv_order(records, 1):
        print(records[i].target)                    # main first, then backup

main()
```

## TCP framing

`tcp_frame(msg)` adds the length prefix. `StreamReader` collects bytes in any chunking and returns
whole messages; an empty list means more bytes are needed.

```tigr
from dns import tcp_frame, StreamReader

def main() -> None:
    frame = tcp_frame([1, 2, 3])
    reader = StreamReader()
    reader.feed(frame[0:2])
    print(reader.next_message())    # []
    reader.feed(frame[2:])
    print(reader.next_message())    # [1, 2, 3]

main()
```

`reader.overflow` becomes true when more than `max_buffered` bytes (default 131072) wait.
