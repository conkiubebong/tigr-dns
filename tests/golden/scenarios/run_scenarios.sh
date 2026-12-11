#!/bin/bash
# Record the Go resolver's behavior against a miekg/dns test server.
# Runs every scenario inside a private user + mount + network namespace (unshare -Urmn):
# /etc/resolv.conf and /etc/hosts are bind-mounted from a temp dir, the only network is
# the namespace's own loopback, and nothing on the host is modified.
# Usage: bash run_scenarios.sh OUTDIR   (needs a linux/amd64 `gostub` built next to it)
set -e
here="$(cd "$(dirname "$0")" && pwd)"
out="${1:-$here/../transcripts}"
mkdir -p "$out"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for name in $("$here/gostub" list); do
  dir="$work/$name"
  "$here/gostub" prep "$name" "$dir"
  unshare -Urmn bash -c '
    set -e
    mount --bind "$1/resolv.conf" /etc/resolv.conf
    mount --bind "$1/hosts" /etc/hosts
    ip link set lo up
    for ip in $(cat "$1/ips"); do ip addr add "$ip/8" dev lo 2>/dev/null || true; done
    exec "$2/gostub" run "$3"
  ' _ "$dir" "$here" "$name" > "$out/go_$name.txt"
  echo "recorded $name: $(grep -c '^q ' "$out/go_$name.txt") queries"
done