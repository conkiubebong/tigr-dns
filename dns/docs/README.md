# tigr_dns documentation

## Use

| Page | Contents |
| --- | --- |
| [Network lookups](network.md) | resolve a name with real sockets |
| [Configuration](configuration.md) | system settings, `resolv.conf`, hosts file, search list |
| [Resolver](resolver.md) | the driver loop, results, errors, cache, SRV/MX ordering, TCP framing |
| [Messages and records](messages.md) | build, encode and decode DNS messages |
| [Names and IP addresses](names-and-addresses.md) | name escapes and comparison, IPv4/IPv6 text, reverse names |

## Reference

| Page | Contents |
| --- | --- |
| [Platforms](platforms.md) | what was verified where |
| [Troubleshooting](troubleshooting.md) | common surprises |
| [Architecture](developers/architecture.md) | design decisions and differences from Go and hickory |
| [Tests and benchmark](developers/testing.md) | how to run the suites and how the golden data was made |
