import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from scapy.all import DNS, DNSQR, Ether, IP, TCP, UDP, Raw
import sniffer


def test_http_packet_flagged_cleartext_with_payload():
    pkt = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=5000, dport=80, flags="PA") / Raw(b"GET / HTTP/1.1")
    line, extra = sniffer.describe(pkt, True, 64)
    assert "TCP/HTTP" in line and "10.0.0.1:5000 -> 10.0.0.2:80" in line
    assert any("unencrypted" in e for e in extra)
    assert any("GET / HTTP/1.1" in e for e in extra)


def test_payload_hidden_by_default():
    pkt = Ether() / IP() / TCP(dport=80) / Raw(b"secret")
    _, extra = sniffer.describe(pkt, False, 64)
    assert not any("secret" in e for e in extra)


def test_dns_query_name_shown():
    pkt = Ether() / IP() / UDP(dport=53) / DNS(rd=1, qd=DNSQR(qname="example.com"))
    _, extra = sniffer.describe(pkt, False, 64)
    assert any("example.com" in e for e in extra)


def test_payload_preview_truncates_and_sanitises():
    assert sniffer.payload_preview(b"A\x00B" + b"x" * 100, 5) == "A.Bxx ... (+98 bytes)"
