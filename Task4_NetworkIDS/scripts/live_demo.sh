#!/usr/bin/env bash
# Live demo on the loopback interface (needs root). Starts a local web server, runs Suricata
# on 'lo', then attacks ONLY 127.0.0.1 with nmap and curl. Do not point this at other hosts.
set -u
OUT=logs/live; rm -rf "$OUT"; mkdir -p "$OUT"
python3 -m http.server 8088 --bind 127.0.0.1 >/dev/null 2>&1 & WEB=$!
suricata --pcap=lo -c /etc/suricata/suricata.yaml -S rules/local.rules -l "$OUT" -k none \
  --set vars.address-groups.HOME_NET="[127.0.0.0/8]" >"$OUT/suricata.stdout" 2>&1 & SUR=$!
sleep 8                                           # let Suricata load the rules
nmap -sS -p 1-200 --max-rate 500 127.0.0.1 >/dev/null 2>&1                          # port scan
for i in $(seq 1 8); do curl -s -o /dev/null "http://127.0.0.1:8088/" -H "Host: x" ; done
curl -s -o /dev/null "http://127.0.0.1:8088/item?id=1%20UNION%20SELECT%20user,pass%20FROM%20users"
curl -s -o /dev/null "http://127.0.0.1:8088/file?name=../../../../etc/passwd"
curl -s -o /dev/null -A "sqlmap/1.7" "http://127.0.0.1:8088/"
sleep 4
kill -INT $SUR; sleep 3; kill $WEB 2>/dev/null
echo "live alerts: $(grep -c '"event_type":"alert"' "$OUT/eve.json")"
