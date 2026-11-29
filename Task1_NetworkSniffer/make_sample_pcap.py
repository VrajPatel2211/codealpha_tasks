"""Generate a small sample capture (samples/sample.pcap) so the sniffer can be
demonstrated and tested without root access or live traffic."""
from scapy.all import ARP, DNS, DNSQR, Ether, ICMP, IP, TCP, UDP, Raw, wrpcap

pkts = [
    Ether() / ARP(op=1, psrc="192.168.1.10", pdst="192.168.1.1", hwsrc="aa:bb:cc:dd:ee:01"),
    Ether() / IP(src="192.168.1.10", dst="8.8.8.8") / UDP(sport=51000, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com")),
    Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=51234, dport=80, flags="S"),
    Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=51234, dport=80, flags="PA")
        / Raw(b"GET /index.html HTTP/1.1\r\nHost: example.com\r\nUser-Agent: demo\r\n\r\n"),
    Ether() / IP(src="192.168.1.10", dst="93.184.216.34") / TCP(sport=51240, dport=443, flags="S"),
    Ether() / IP(src="192.168.1.10", dst="1.1.1.1") / ICMP(type=8),
    Ether() / IP(src="192.168.1.20", dst="192.168.1.5") / TCP(sport=40000, dport=21, flags="PA") / Raw(b"USER admin\r\n"),
]
wrpcap("samples/sample.pcap", pkts)
print(f"wrote {len(pkts)} packets to samples/sample.pcap")
