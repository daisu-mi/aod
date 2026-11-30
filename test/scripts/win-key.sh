#!/bin/sh
# Usage: win-key.sh key...   sends keys to the Windows guest through the QEMU monitor (for example: ret, meta_l-r)
cd "$(dirname "$0")"
for k in "$@"; do printf 'sendkey %s\n' "$k" | nc -U -q 1 win-mon.sock >/dev/null 2>&1; done
