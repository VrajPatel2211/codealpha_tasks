#!/usr/bin/env python3
"""
CodeAlpha Cyber Security Internship - Task 1: Basic Network Sniffer

Captures live network traffic (or reads a saved .pcap file) and prints, for
every packet: timestamp, source/destination IP and port, protocol, TCP flags,
and a safe preview of the payload. Optionally writes a summary table at the end
and saves the capture to a .pcap file for later analysis in Wireshark.

Only use this on networks you own or have explicit permission to monitor.
"""
import argparse
import sys
from collections import Counter
from datetime import datetime

from scapy.all import (
    ARP, DNS, DNSQR, ICMP, IP, IPv6, TCP, UDP, Raw,
    PcapWriter, rdpcap, sniff,
)

# Well-known ports -> application protocol name (used to label traffic)
PORT_NAMES = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP", 53: "DNS",
    67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP",
    161: "SNMP", 443: "HTTPS", 445: "SMB", 993: "IMAPS", 995: "POP3S",
    3306: "MySQL", 3389: "RDP", 8080: "HTTP-ALT",
}
# Protocols that send data unencrypted: worth flagging when learning
CLEARTEXT = {"FTP", "TELNET", "HTTP", "POP3", "SMTP", "IMAP", "HTTP-ALT"}

TCP_FLAGS = {"F": "FIN", "S": "SYN", "R": "RST", "P": "PSH",
             "A": "ACK", "U": "URG", "E": "ECE", "C": "CWR"}

stats = Counter()


def app_protocol(sport, dport):
    """Guess the application protocol from either port."""
    return PORT_NAMES.get(dport) or PORT_NAMES.get(sport) or ""


def payload_preview(raw_bytes, limit):
    """Return a printable preview: ASCII where possible, '.' otherwise."""
    chunk = raw_bytes[:limit]
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
    more = f" ... (+{len(raw_bytes) - limit} bytes)" if len(raw_bytes) > limit else ""
    return text + more


def describe(pkt, show_payload, payload_len):
    """Turn one scapy packet into a (summary_line, extra_lines) pair."""
    ts = datetime.fromtimestamp(float(pkt.time)).strftime("%H:%M:%S.%f")[:-3]
    extra = []

    if pkt.haslayer(ARP):
        a = pkt[ARP]
        op = "who-has" if a.op == 1 else "is-at" if a.op == 2 else str(a.op)
        stats["ARP"] += 1
        return f"{ts}  ARP   {op} {a.pdst} (from {a.psrc} / {a.hwsrc})", extra

    if pkt.haslayer(IP):
        ip = pkt[IP]
        src, dst, ttl = ip.src, ip.dst, ip.ttl
    elif pkt.haslayer(IPv6):
        ip = pkt[IPv6]
        src, dst, ttl = ip.src, ip.dst, ip.hlim
    else:
        stats["OTHER"] += 1
        return f"{ts}  OTHER {pkt.summary()}", extra

    proto, flags, app = "OTHER", "", ""

    if pkt.haslayer(TCP):
        t = pkt[TCP]
        proto = "TCP"
        flags = " [" + ",".join(TCP_FLAGS[f] for f in str(t.flags) if f in TCP_FLAGS) + "]"
        app = app_protocol(t.sport, t.dport)
        src_str, dst_str = f"{src}:{t.sport}", f"{dst}:{t.dport}"
    elif pkt.haslayer(UDP):
        u = pkt[UDP]
        proto = "UDP"
        app = app_protocol(u.sport, u.dport)
        src_str, dst_str = f"{src}:{u.sport}", f"{dst}:{u.dport}"
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
        i = pkt[ICMP]
        flags = f" type={i.type} code={i.code}"
        src_str, dst_str = src, dst
    else:
        proto = f"IP-proto-{getattr(ip, 'proto', getattr(ip, 'nh', '?'))}"
        src_str, dst_str = src, dst

    stats[proto] += 1
    if app:
        stats[app] += 1

    label = f"{proto}/{app}" if app else proto
    line = f"{ts}  {label:<10} {src_str} -> {dst_str}{flags} len={len(pkt)} ttl={ttl}"

    # DNS queries are very informative: show the name being looked up
    if pkt.haslayer(DNS) and pkt.haslayer(DNSQR):
        q = pkt[DNSQR].qname.decode(errors="replace").rstrip(".")
        kind = "response" if pkt[DNS].qr else "query"
        extra.append(f"    DNS {kind}: {q}")

    if app in CLEARTEXT:
        extra.append(f"    ! {app} is unencrypted - payload is readable by anyone on the path")

    if show_payload and pkt.haslayer(Raw):
        raw = bytes(pkt[Raw].load)
        extra.append(f"    payload ({len(raw)} bytes): {payload_preview(raw, payload_len)}")

    return line, extra


def handle(pkt, args, writer):
    stats["TOTAL"] += 1
    line, extra = describe(pkt, args.payload, args.payload_len)
    print(line)
    for e in extra:
        print(e)
    if writer is not None:
        writer.write(pkt)


def print_summary():
    print("\n=== Capture summary ===")
    print(f"Total packets: {stats['TOTAL']}")
    for name, count in stats.most_common():
        if name != "TOTAL":
            print(f"  {name:<12} {count}")


def build_parser():
    p = argparse.ArgumentParser(description="Basic network sniffer (CodeAlpha Task 1)")
    p.add_argument("-i", "--iface", help="interface to sniff on (default: scapy default)")
    p.add_argument("-c", "--count", type=int, default=0, help="stop after N packets (0 = until Ctrl+C)")
    p.add_argument("-f", "--filter", default="", help="BPF filter, e.g. 'tcp port 80' or 'udp port 53'")
    p.add_argument("-r", "--read", metavar="PCAP", help="analyse a saved .pcap instead of sniffing live")
    p.add_argument("-w", "--write", metavar="PCAP", help="also save captured packets to a .pcap file")
    p.add_argument("-p", "--payload", action="store_true", help="show a preview of packet payloads")
    p.add_argument("--payload-len", type=int, default=64, help="max payload bytes to preview (default 64)")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    writer = PcapWriter(args.write, append=False, sync=True) if args.write else None

    try:
        if args.read:
            for pkt in rdpcap(args.read):
                handle(pkt, args, writer)
        else:
            print(f"Sniffing on {args.iface or 'default interface'} "
                  f"(filter: {args.filter or 'none'}) - press Ctrl+C to stop")
            sniff(iface=args.iface, filter=args.filter or None, count=args.count,
                  prn=lambda pkt: handle(pkt, args, writer), store=False)
    except PermissionError:
        sys.exit("Permission denied: live capture needs root/Administrator "
                 "(try: sudo python3 sniffer.py ...)")
    except ImportError as exc:
        sys.exit(f"{exc}\nBPF filters (-f) need libpcap: install it "
                 "(Linux: sudo apt install libpcap-dev | macOS: built in | Windows: install Npcap) "
                 "or run without -f.")
    except KeyboardInterrupt:
        pass
    finally:
        if writer is not None:
            writer.close()
        print_summary()


if __name__ == "__main__":
    main()
