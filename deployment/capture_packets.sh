#!/usr/bin/env bash
set -euo pipefail

interface=$1
directory=$2
while true; do
    filename="$directory/traffic-$(date +%Y%m%d-%H%M%S).pcap"
    partial="$filename.part"
    status=0
    timeout --signal=INT --kill-after=5s 30s \
        /usr/bin/tcpdump -i "$interface" -nn -s 0 -U -w "$partial" 'ip or ip6' || status=$?
    if [[ "$status" != 0 && "$status" != 124 ]]; then
        printf 'Packet capture failed with status %s\n' "$status" >&2
        exit "$status"
    fi
    if (( $(stat -c %s -- "$partial") > 24 )); then
        mv -- "$partial" "$filename"
    else
        unlink "$partial"
    fi
done
