#!/usr/bin/env python3
"""Automated intrusion response for Suricata alerts (eve.json).

Policy
  * Only alerts from our custom rules whose category is in BLOCK_CATEGORIES trigger a block.
  * Never block whitelisted/internal addresses (policy violations from internal hosts
    are *reported* for investigation instead).
  * A source is blocked once it has produced >= --min-alerts qualifying alerts.
  * Blocks are time-limited (--ttl seconds) so a mistake is not permanent.
  * Default mode is --dry-run: it prints the iptables command it WOULD run.
    Use --enforce (root) to actually add DROP rules.

Every decision is appended to logs/response_actions.jsonl for the audit trail.

  python3 scripts/responder.py logs/attacks/eve.json            # replay, dry-run
  sudo python3 scripts/responder.py /var/log/suricata/eve.json --follow --enforce
"""
import argparse
import ipaddress
import json
import subprocess
import sys
import time
from collections import defaultdict

# Suricata category names for classtypes attempted-recon, attempted-admin, web-application-attack, trojan-activity
BLOCK_CATEGORIES = {"Attempted Information Leak", "Attempted Administrator Privilege Gain",
                    "Web Application Attack", "A Network Trojan was detected"}
INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8")]
ACTION_LOG = "logs/response_actions.jsonl"


def is_internal(ip):
    a = ipaddress.ip_address(ip)
    return any(a in n for n in INTERNAL)


def iptables(action, ip, enforce):
    cmd = ["iptables", action, "INPUT", "-s", ip, "-j", "DROP"]
    if not enforce:
        return "dry-run: " + " ".join(cmd)
    subprocess.run(cmd, check=True)
    return "executed: " + " ".join(cmd)


def log_action(entry):
    entry["time"] = time.strftime("%Y-%m-%dT%H:%M:%S")
    with open(ACTION_LOG, "a") as f:
        f.write(json.dumps(entry) + "\n")
    print(f"[{entry['action'].upper():<7}] {entry['ip']:<16} {entry['detail']}")


class Responder:
    def __init__(self, min_alerts, ttl, enforce, whitelist):
        self.min_alerts, self.ttl, self.enforce = min_alerts, ttl, enforce
        self.whitelist = set(whitelist)
        self.counts = defaultdict(set)      # ip -> set of distinct signature ids
        self.blocked = {}                   # ip -> unblock time

    def handle(self, ev, now=None):
        if ev.get("event_type") != "alert":
            return
        now = now or time.time()
        a, ip = ev["alert"], ev["src_ip"]
        sid, sig, cat = a["signature_id"], a["signature"], a.get("category", "")
        if not sig.startswith("CA-IDS"):
            return
        if ip in self.whitelist or is_internal(ip):
            log_action({"action": "report", "ip": ip, "sid": sid, "detail": f"internal/whitelisted host, investigate (not blocked): {sig}"})
            return
        if cat not in BLOCK_CATEGORIES:
            log_action({"action": "log", "ip": ip, "sid": sid, "detail": f"not a blocking class ({cat}): {sig}"})
            return
        self.counts[ip].add(sid)
        if ip in self.blocked:
            return
        if len(self.counts[ip]) >= self.min_alerts:
            detail = iptables("-I", ip, self.enforce)
            self.blocked[ip] = now + self.ttl
            log_action({"action": "block", "ip": ip, "sid": sid, "detail": f"{detail} | reason: {len(self.counts[ip])} distinct rules, last: {sig} | auto-unblock in {self.ttl}s"})
        else:
            log_action({"action": "watch", "ip": ip, "sid": sid, "detail": f"{len(self.counts[ip])}/{self.min_alerts} rules triggered: {sig}"})

    def expire(self, now=None):
        now = now or time.time()
        for ip, until in list(self.blocked.items()):
            if now >= until:
                log_action({"action": "unblock", "ip": ip, "sid": 0, "detail": iptables("-D", ip, self.enforce)})
                del self.blocked[ip]
                self.counts.pop(ip, None)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("eve", help="path to Suricata eve.json")
    p.add_argument("--follow", action="store_true", help="keep tailing the file (live mode)")
    p.add_argument("--enforce", action="store_true", help="really run iptables (needs root); default is dry-run")
    p.add_argument("--min-alerts", type=int, default=1, help="distinct rules a source must trigger before blocking")
    p.add_argument("--ttl", type=int, default=3600, help="seconds before a block is removed")
    p.add_argument("--whitelist", nargs="*", default=[], help="IPs that must never be blocked")
    args = p.parse_args()

    r = Responder(args.min_alerts, args.ttl, args.enforce, args.whitelist)
    with open(args.eve) as f:
        while True:
            line = f.readline()
            if line:
                try:
                    r.handle(json.loads(line))
                except json.JSONDecodeError:
                    pass
            elif args.follow:
                r.expire()
                time.sleep(0.5)
            else:
                break
    print(f"\nblocked sources: {sorted(r.blocked) or 'none'}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(0)
