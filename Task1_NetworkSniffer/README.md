# CodeAlpha_NetworkSniffer

**CodeAlpha Cyber Security Internship – Task 1: Basic Network Sniffer**

A Python packet sniffer built on [Scapy](https://scapy.net/). It captures live traffic (or reads a saved `.pcap`) and shows how data moves through the network, layer by layer.

## What it shows for each packet
- Timestamp, **source → destination IP** and port
- **Protocol** (TCP, UDP, ICMP, ARP) plus the application protocol guessed from the port (HTTP, DNS, SSH, FTP...)
- **TCP flags** (SYN, ACK, PSH, FIN...), packet length and TTL
- **DNS query names**
- A safe **payload preview** (printable ASCII only) with `-p`
- A warning when traffic uses an **unencrypted protocol** (HTTP, FTP, Telnet, POP3...)
- A protocol **summary table** when the capture ends

## Setup
```bash
pip install -r requirements.txt
```
BPF filters (`-f`) need libpcap: `sudo apt install libpcap-dev` (Linux), built in on macOS, [Npcap](https://npcap.com/) on Windows.

## Usage
```bash
# Live capture, 20 packets, show payloads (needs root/Administrator)
sudo python3 sniffer.py -c 20 -p

# Only web and DNS traffic on Wi-Fi, saved to a pcap for Wireshark
sudo python3 sniffer.py -i wlan0 -f "tcp port 80 or udp port 53" -w capture.pcap

# Analyse a saved capture with no root needed (a sample is included)
python3 sniffer.py -r samples/sample.pcap -p
```
| Flag | Meaning |
|---|---|
| `-i` | interface to sniff on |
| `-c` | stop after N packets |
| `-f` | BPF filter, e.g. `tcp port 80` |
| `-r` | read a `.pcap` instead of sniffing |
| `-w` | save packets to a `.pcap` |
| `-p` | show payload preview (`--payload-len` sets max bytes) |

## Example output (`samples/sample.pcap`)
```
UDP/DNS    192.168.1.10:51000 -> 8.8.8.8:53 len=71 ttl=64
    DNS query: example.com
TCP/HTTP   192.168.1.10:51234 -> 93.184.216.34:80 [PSH,ACK] len=119 ttl=64
    ! HTTP is unencrypted - payload is readable by anyone on the path
    payload (65 bytes): GET /index.html HTTP/1.1..Host: example.com..User-Agent: demo...
```

## What I learned
- A packet is nested layers (Ethernet → IP → TCP/UDP → application data); Scapy lets you inspect each layer.
- A TCP connection starts with SYN → SYN/ACK → ACK, visible as flags in the output.
- Cleartext protocols expose credentials and content to anyone who can see the traffic, which is why HTTPS/SSH matter.
- On the loopback interface each packet appears twice (outgoing and incoming copy); this is normal.

## Tests
```bash
pip install pytest && python3 -m pytest -q tests
```

## Legal / ethical note
Only capture traffic on networks you own or are explicitly authorised to monitor.
