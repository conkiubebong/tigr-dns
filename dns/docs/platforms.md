# Platforms

| Part | Windows x64 | Linux x64 |
| --- | --- | --- |
| Codec, names, parsers, resolver, cache | tested, `daomai run` and native | tested, native build (run in WSL Debian) |
| System configuration | `dns.windows.system`, native and `daomai run` | `dns.linux.system`, native build |
| `dns.net_adapter` | tested, native build | tested, native build |

macOS, Android and ARM are not tested.

- Each system module builds only for its own platform.
- On Linux, select the `tigr_net` system layer as shown in [Network lookups](network.md#linux).
- The core uses no tuples and raises no exceptions (results carry an `error` text), so it builds on
  the Linux back end. The exception is `unpack_message`, which raises `DnsError`.
- A native Linux program has an empty `sys.argv`.
