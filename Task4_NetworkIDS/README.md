# CodeAlpha_NetworkIDS

**CodeAlpha Cyber Security Internship – Task 4: Network Intrusion Detection System**

A network IDS built on **Suricata 7** with a custom rule set mapped to **MITRE ATT&CK**, an automated **response mechanism** (firewall blocking), a **dashboard** that visualises the alerts, and automated tests that prove each rule works and that normal traffic stays quiet.

```
 traffic (live NIC or pcap)
        │
        ▼
 ┌───────────────┐  rules/local.rules   ┌──────────────┐   eve.json    ┌─────────────────────┐
 │   Suricata    │ ───── 14 rules ────▶ │   alerts     │ ───────────▶  │ scripts/responder.py │──▶ iptables DROP (auto-expiring)
 └───────────────┘                      └──────────────┘      │        └─────────────────────┘
                                                              └──────▶ scripts/dashboard.py ──▶ evidence/dashboard.html
```

## Task checklist
| Requirement | Where |
|---|---|
| Set up a network IDS with Suricata | Suricata 7.0.3 (`apt install suricata`), run via `scripts/run_ids.sh` / `scripts/live_demo.sh` |
| Configure rules and alerts for suspicious activity | `rules/local.rules` – 14 rules, sid 1000001–1000022 |
| Monitor traffic continuously | live mode on an interface (see below); `eve.json` is the event stream |
| Implement response mechanisms | `scripts/responder.py` – policy-based auto-block with whitelist and expiry |
| Visualise detected attacks (optional) | `scripts/dashboard.py` → `evidence/dashboard.html` / `.png` |

## Detection rules
| SID | Detects | ATT&CK | Logic |
|---|---|---|---|
| 1000001 | TCP SYN port scan | T1046 | ≥20 SYNs from one source in 5 s |
| 1000002 | ICMP ping sweep | T1018 | ≥5 echo requests from one source in 10 s |
| 1000003 | SSH brute force | T1110 | ≥5 new connections to port 22 in 60 s |
| 1000004 | Cleartext FTP password | T1552 | `PASS ` command to port 21 |
| 1000005 | Telnet session | T1021 | data on port 23 (cleartext remote shell) |
| 1000010 | SQL injection (UNION SELECT) | T1190 | HTTP URI content match |
| 1000011 | SQL injection (`' OR 1=1`) | T1190 | URI regex, URL-encoding aware |
| 1000012 | Path traversal | T1190 | `../`, `%2e%2e%2f` in URI |
| 1000013 | Cross-site scripting | T1190 | `<script` / `%3Cscript` in URI |
| 1000014 | OS command injection | T1059 | `; cat`, `\| id`, backticks… in URI |
| 1000015 | Attack-tool user-agent | T1595 | sqlmap, Nikto, masscan, gobuster, hydra… |
| 1000020 | Malware download (EICAR test file) | T1105 | file content match on HTTP responses |
| 1000021 | DNS tunnelling / DGA-style name | T1071.004 | DNS label ≥ 40 random chars |
| 1000022 | Suspicious TLD lookup | T1583 | `.xyz`, `.top`, `.zip` |

## Results
Tested two ways:

1. **Reproducible lab traffic** (`scripts/generate_traffic.py` → `pcaps/`): fictional attackers from RFC 5737 documentation IPs run a port scan, ping sweep, SSH brute force, 7 web attacks, cleartext FTP/Telnet, an EICAR download and suspicious DNS.
   **All 14 rules fire (15 alerts); the benign capture (browsing, DNS, HTTPS, one SSH login, ping) produces 0 false positives.**
2. **Live capture on the loopback interface** with real tools (`scripts/live_demo.sh`): a real `nmap -sS` scan plus `curl` requests (UNION SELECT, path traversal, `sqlmap` user-agent) were detected as they happened (`evidence/alerts_live_demo_fast.log`).

Evidence: `evidence/dashboard.png`, `evidence/alerts_attacks_fast.log`, `evidence/response_actions.jsonl`.

![dashboard](evidence/dashboard.png)

## Response mechanism (`scripts/responder.py`)
Reads Suricata alerts from `eve.json` and decides per source IP:

| Situation | Action |
|---|---|
| External source triggers a recon / brute-force / web-attack / malware rule | **block** with `iptables -I INPUT -s <ip> -j DROP` |
| Internal or whitelisted host raises an alert (e.g. cleartext FTP, odd DNS) | **report** for analyst follow-up, never auto-block |
| Alert from a non-blocking class | log only |

Safety features: **dry-run by default** (`--enforce` needed to touch the firewall), whitelist, `--min-alerts` (require N distinct rules before blocking), **auto-expiring blocks** (`--ttl`), and an audit log of every decision. Verified with real iptables: the DROP rule was inserted and then removed after the TTL.

## Run it
```bash
sudo apt install suricata python3-pip && pip install -r requirements.txt

python3 scripts/generate_traffic.py                   # build lab pcaps
scripts/run_ids.sh pcaps/attacks.pcap                 # detect  -> logs/attacks/eve.json
python3 scripts/responder.py logs/attacks/eve.json    # respond (dry-run)
python3 scripts/dashboard.py logs/attacks/eve.json evidence/dashboard.html
python3 -m pytest -q tests                            # rule regression tests

# Continuous monitoring of a real interface (own network only):
sudo suricata -i eth0 -c /etc/suricata/suricata.yaml -S rules/local.rules -l /var/log/suricata
sudo python3 scripts/responder.py /var/log/suricata/eve.json --follow --enforce --whitelist <your-admin-ip>
```
Loopback demo: `sudo scripts/live_demo.sh` (attacks only 127.0.0.1).

## Limitations and what I'd improve (honest notes)
- Attack traffic is **simulated**; real networks bring noise. Thresholds (e.g. 20 SYNs/5 s) need tuning per environment, and a vulnerability scanner or load balancer would trigger recon rules, so they belong on the whitelist.
- Suricata is a signature/threshold engine: it won't catch encrypted payload attacks (HTTPS) without TLS inspection, and URL-matching rules can be evaded by exotic encodings.
- The responder blocks with `iptables` on the host; true **inline IPS** would use Suricata `drop` rules with NFQUEUE/AF_PACKET inline mode, which I did not set up here.
- Next steps: ship `eve.json` to Wazuh/Elastic for long-term dashboards, add the free ET Open rule set via `suricata-update` alongside the custom rules, and add JA3/TLS rules.

*Use only on networks you own or are authorised to monitor.*
