# codealpha_tasks

**CodeAlpha Cyber Security Internship – November batch – task submission**
Vrajkumar Patel

Three of the four tasks are completed (the minimum required is two). Each task is in its own folder with its own README, tests and write-up.

| Task | Folder | What it is | Standalone repo |
|---|---|---|---|
| 1 | [Task1_NetworkSniffer](Task1_NetworkSniffer) | Python/Scapy packet sniffer: IPs, ports, protocols, TCP flags, DNS, payload preview, cleartext-traffic warnings | [CodeAlpha_NetworkSniffer](https://github.com/VrajPatel2211/CodeAlpha_NetworkSniffer) |
| 3 | [Task3_SecureCodingReview](Task3_SecureCodingReview) | Security audit of a Flask app (Bandit + manual review): 8 vulnerability classes, CWE mapping, fixes, 12 exploit/fix tests | [CodeAlpha_SecureCodingReview](https://github.com/VrajPatel2211/CodeAlpha_SecureCodingReview) |
| 4 | [Task4_NetworkIDS](Task4_NetworkIDS) | Suricata IDS: 14 custom rules mapped to MITRE ATT&CK, automatic iptables response, alert dashboard, regression tests | [CodeAlpha_NetworkIDS](https://github.com/VrajPatel2211/CodeAlpha_NetworkIDS) |

Task 2 (Phishing Awareness Training) was not attempted.

## Quick start
```bash
# Task 1: analyse the included sample capture
cd Task1_NetworkSniffer && pip install -r requirements.txt && python3 sniffer.py -r samples/sample.pcap -p

# Task 3: run the exploit/fix tests
cd Task3_SecureCodingReview && pip install -r requirements.txt && python3 -m pytest -q tests

# Task 4: needs Suricata (sudo apt install suricata)
cd Task4_NetworkIDS && python3 scripts/generate_traffic.py && scripts/run_ids.sh pcaps/attacks.pcap
```
Details, results and honest limitations are in each folder's README (for example, the Task 4 attack traffic is simulated plus a live test on localhost).
