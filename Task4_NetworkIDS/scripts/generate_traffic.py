#!/usr/bin/env python3
"""Generate reproducible lab traffic as pcap files (no real network needed).

  pcaps/attacks.pcap  - simulated attacks from documentation-range IPs (RFC 5737)
  pcaps/benign.pcap   - normal browsing/DNS, used to check for false positives

All addresses are fictional lab addresses; nothing is sent on a real network.
"""
import os
import random
from scapy.all import DNS, DNSQR, Ether, ICMP, IP, TCP, UDP, Raw, wrpcap

random.seed(7)
os.makedirs("pcaps", exist_ok=True)
T0 = 1_700_000_000.0           # fixed start so output is reproducible

WEB, SSH_HOST, FTP_HOST, TELNET_HOST = "192.168.1.10", "192.168.1.11", "192.168.1.12", "192.168.1.13"


class Capture:
    def __init__(self, start=T0):
        self.pkts, self.t = [], start

    def add(self, pkt, dt=0.01):
        self.t += dt
        pkt.time = self.t
        self.pkts.append(pkt)

    def tcp_session(self, src, dst, dport, client=(), server=(), sport=None, close=True, gap=0.02):
        """Full TCP handshake + alternating client/server payloads + teardown."""
        sport = sport or random.randint(40000, 60000)
        c_seq, s_seq = random.randint(1, 2**31), random.randint(1, 2**31)
        base = lambda s, d, sp, dp: Ether() / IP(src=s, dst=d)
        self.add(base(src, dst, sport, dport) / TCP(sport=sport, dport=dport, flags="S", seq=c_seq), gap)
        self.add(base(dst, src, dport, sport) / TCP(sport=dport, dport=sport, flags="SA", seq=s_seq, ack=c_seq + 1), gap)
        c_seq += 1; s_seq += 1
        self.add(base(src, dst, sport, dport) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq), gap)
        for i in range(max(len(client), len(server))):
            if i < len(client):
                data = client[i]
                self.add(base(src, dst, sport, dport) / TCP(sport=sport, dport=dport, flags="PA", seq=c_seq, ack=s_seq) / Raw(data), gap)
                c_seq += len(data)
                self.add(base(dst, src, dport, sport) / TCP(sport=dport, dport=sport, flags="A", seq=s_seq, ack=c_seq), gap)
            if i < len(server):
                data = server[i]
                self.add(base(dst, src, dport, sport) / TCP(sport=dport, dport=sport, flags="PA", seq=s_seq, ack=c_seq) / Raw(data), gap)
                s_seq += len(data)
                self.add(base(src, dst, sport, dport) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq, ack=s_seq), gap)
        if close:
            self.add(base(src, dst, sport, dport) / TCP(sport=sport, dport=dport, flags="FA", seq=c_seq, ack=s_seq), gap)
            self.add(base(dst, src, dport, sport) / TCP(sport=dport, dport=sport, flags="FA", seq=s_seq, ack=c_seq + 1), gap)
            self.add(base(src, dst, sport, dport) / TCP(sport=sport, dport=dport, flags="A", seq=c_seq + 1, ack=s_seq + 1), gap)

    def http_get(self, src, path, ua="Mozilla/5.0", dst=WEB, response=b"<html>ok</html>", gap=0.02):
        req = f"GET {path} HTTP/1.1\r\nHost: shop.lab\r\nUser-Agent: {ua}\r\nAccept: */*\r\n\r\n".encode()
        resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(response) + response
        self.tcp_session(src, dst, 80, [req], [resp], gap=gap)

    def dns(self, src, name, dst="192.168.1.1"):
        sport = random.randint(30000, 60000)
        q = Ether() / IP(src=src, dst=dst) / UDP(sport=sport, dport=53) / DNS(id=random.randint(1, 65000), rd=1, qd=DNSQR(qname=name))
        self.add(q, 0.05)

    def wait(self, seconds):
        self.t += seconds


def attacks():
    c = Capture()

    # 1. Port scan (nmap-style SYN scan) from 203.0.113.50 -> web server, 60 ports in ~1s
    for port in range(1, 61):
        sport = 44444
        c.add(Ether() / IP(src="203.0.113.50", dst=WEB) / TCP(sport=sport, dport=port, flags="S", seq=1000 + port), 0.015)
        c.add(Ether() / IP(src=WEB, dst="203.0.113.50") / TCP(sport=port, dport=sport, flags="RA", seq=0, ack=1001 + port), 0.001)
    c.wait(5)

    # 2. Ping sweep from 203.0.113.51 across the subnet
    for host in range(1, 21):
        c.add(Ether() / IP(src="203.0.113.51", dst=f"192.168.1.{host}") / ICMP(type=8, id=77, seq=host) / Raw(b"abcdefgh"), 0.1)
    c.wait(5)

    # 3. SSH brute force from 198.51.100.23: 15 connections in ~20s
    for _ in range(15):
        c.tcp_session("198.51.100.23", SSH_HOST, 22, client=[b"SSH-2.0-libssh_0.9.6\r\n"], server=[b"SSH-2.0-OpenSSH_8.9\r\n"], gap=0.05)
        c.wait(1.2)
    c.wait(5)

    # 4. Web attacks from 198.51.100.77
    atk = "198.51.100.77"
    c.http_get(atk, "/products.php?id=1%20UNION%20SELECT%20username,password%20FROM%20users--")
    c.http_get(atk, "/login.php?user=admin'%20OR%20'1'='1&pass=x")
    c.http_get(atk, "/download?file=../../../../etc/passwd")
    c.http_get(atk, "/search?q=%3Cscript%3Ealert(document.cookie)%3C/script%3E")
    c.http_get(atk, "/ping?host=127.0.0.1;cat%20/etc/passwd")
    c.http_get(atk, "/index.php", ua="sqlmap/1.7.2#stable (https://sqlmap.org)")
    c.http_get(atk, "/", ua="Mozilla/5.00 (Nikto/2.1.6) (Evasions:None) (Test:Port Scanner)")
    c.wait(5)

    # 5. Cleartext FTP login + Telnet from internal host 192.168.1.50
    c.tcp_session("192.168.1.50", FTP_HOST, 21, client=[b"USER admin\r\n", b"PASS Winter2024!\r\n"],
                  server=[b"331 Password required\r\n", b"230 Login successful\r\n"])
    c.tcp_session("192.168.1.50", TELNET_HOST, 23, client=[b"root\r\n", b"toor\r\n"], server=[b"login: ", b"Password: "])
    c.wait(5)

    # 6. Malware download (EICAR test file) by internal host 192.168.1.60 from external server
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    req = b"GET /invoice.exe HTTP/1.1\r\nHost: files.example.net\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    resp = b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n" % len(eicar) + eicar
    c.tcp_session("192.168.1.60", "192.0.2.80", 80, [req], [resp])
    c.wait(2)

    # 7. DNS: DGA/tunnelling-style long label and a suspicious TLD
    c.dns("192.168.1.60", "a9f3k2j4h5g6d7s8a1q2w3e4r5t6y7u8i9o0p1z2x3c4v5b6.evil-c2.com")
    c.dns("192.168.1.60", "free-gift-card.xyz")

    wrpcap("pcaps/attacks.pcap", c.pkts)
    print(f"attacks.pcap: {len(c.pkts)} packets")


def benign():
    c = Capture(T0 + 100000)
    for i in range(10):
        c.http_get("192.168.1.100", random.choice(["/", "/products?id=%d" % i, "/about", "/css/site.css", "/img/logo.png"]))
        c.wait(2)
    for name in ["www.google.com", "github.com", "update.microsoft.com", "pypi.org", "www.bbc.co.uk"]:
        c.dns("192.168.1.100", name)
    for _ in range(3):   # a few HTTPS connections: SYN + handshake only
        c.tcp_session("192.168.1.100", "142.250.80.46", 443, client=[b"\x16\x03\x01\x00\x05hello"], server=[b"\x16\x03\x03\x00\x05world"])
    # a legitimate admin ssh login: one connection
    c.tcp_session("192.168.1.100", SSH_HOST, 22, client=[b"SSH-2.0-OpenSSH_9.0\r\n"], server=[b"SSH-2.0-OpenSSH_8.9\r\n"])
    # a normal ping check
    c.add(Ether() / IP(src="192.168.1.100", dst="192.168.1.1") / ICMP(type=8), 0.1)
    wrpcap("pcaps/benign.pcap", c.pkts)
    print(f"benign.pcap: {len(c.pkts)} packets")


if __name__ == "__main__":
    attacks()
    benign()
