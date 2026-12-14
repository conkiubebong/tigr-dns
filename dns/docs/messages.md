# Messages and records

`dns.message` (also exported by `dns`) converts between `Message` objects and bytes. Bytes are
`list[int]` values from 0 to 255.

## Encode and decode

```tigr
from dns import new_query, pack_message, parse_message, a_record, mx_record, txt_record
from dns import record_text, rcode_name, full_rcode

def main() -> None:
    reply = new_query(7, "example.com", 1, 1, True, 1232)
    reply.response = True
    reply.answers.append(a_record("example.com.", 300, "192.0.2.1"))
    reply.answers.append(mx_record("example.com.", 300, 10, "mail.example.com."))
    reply.answers.append(txt_record("example.com.", 300, ["hello"]))

    packed = pack_message(reply)
    if packed.error != "":
        print(packed.error)
        return
    result = parse_message(packed.data)
    if result.error != "":
        print(result.error)
        return
    print(rcode_name(full_rcode(result.message)))    # NOERROR
    for rr in result.message.answers:
        print(record_text(rr))                       # name, ttl, class, type, data

main()
```

| Function | Result |
| --- | --- |
| `new_query(id, name, qtype, qclass, recursion_desired, udp_size)` | a query `Message`; `udp_size` above 0 adds EDNS0 |
| `pack_message(m, compress=True)` | `Packed(error, data)` |
| `pack_truncated(m, limit)` | fits `limit` bytes by dropping records; sets TC when answers or authority are lost |
| `pack_query(id, name, qtype, udp_size, recursion_desired)` | bytes; empty list for an invalid name |
| `parse_message(data)` | `ParseResult(error, message)` |
| `unpack_message(data)` | `Message`; raises `DnsError` on bad input |

## Record fields

Each `Record` has `name`, `rtype`, `rclass`, `ttl` and the data fields for its type:

| Type | Constructor | Fields |
| --- | --- | --- |
| A, AAAA | `a_record`, `aaaa_record` | `address` (text) |
| NS, CNAME, PTR | `ns_record`, `cname_record`, `ptr_record` | `target` |
| MX | `mx_record` | `numbers[0]` preference, `target` exchange |
| SRV | `srv_record` | `numbers` priority, weight, port; `target` |
| SOA | `soa_record` | `target` mname, `rname`, `numbers` serial, refresh, retry, expire, minimum |
| TXT | `txt_record` | `strings` (one character per byte) |
| other | `Record(name, rtype)` | `rdata` (raw bytes, RFC 3597) |

`type_name`, `type_from_name`, `class_name` and `rcode_name` convert numbers and mnemonics.
`record_data_text` gives the data part of `record_text`.

## Message fields and constants

`Message` has `id`, `response`, `opcode`, `authoritative`, `truncated`, `recursion_desired`,
`recursion_available`, `authentic_data`, `checking_disabled`, `rcode` (the 4 header bits), `questions`
(`Question(name, qtype, qclass)`), `answers`, `authority`, `additional` and `edns`.

Numbers have names: `TYPE_*`, `CLASS_*`, `RCODE_*`, `OPCODE_*`, `EDNS_DO`, `HEADER_SIZE` and
`MAX_MESSAGE`. `clone_record(rr)` copies a record, and `question_matches(q, name, qtype, qclass)`
compares a question ignoring case.

## EDNS0

The OPT record is not a `Record`. It is `message.edns`: `present`, `udp_size`, `ext_rcode`,
`version`, `dnssec_ok` and `options` (`EdnsOption(code, data)`). `full_rcode` combines the extended
and header response codes.

## What the decoder rejects

Short headers, counts that cannot fit the bytes, bad or truncated names, compression pointers that
do not point strictly backwards (at most 127 are followed), names over 255 bytes, rdata that does
not match its length, and misplaced or duplicate OPT records. Bytes after the last record are
ignored, as Go and Rust do.
