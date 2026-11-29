#!/usr/bin/env bash
# Run Suricata with only our custom rules against a pcap and write logs to logs/<name>/
# usage: scripts/run_ids.sh pcaps/attacks.pcap [outdir]
set -euo pipefail
PCAP="${1:?usage: run_ids.sh <pcap> [outdir]}"
OUT="${2:-logs/$(basename "${PCAP%.pcap}")}"
rm -rf "$OUT"; mkdir -p "$OUT"
suricata -r "$PCAP" -c /etc/suricata/suricata.yaml -S rules/local.rules -l "$OUT" -k none \
         --set vars.address-groups.HOME_NET="[192.168.0.0/16,10.0.0.0/8,172.16.0.0/12]" >"$OUT/suricata.stdout" 2>&1
echo "alerts: $(grep -c '"event_type":"alert"' "$OUT/eve.json" || true)  (log: $OUT/eve.json)"
