"""Regression tests: every custom rule must fire on attacks.pcap, and benign.pcap must stay silent.
Requires suricata on PATH:  python3 -m pytest -q tests"""
import json, pathlib, subprocess, sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
EXPECTED_SIDS = {1000001, 1000002, 1000003, 1000004, 1000005, 1000010, 1000011, 1000012,
                 1000013, 1000014, 1000015, 1000020, 1000021, 1000022}


def run(pcap, tmp_path):
    if not (ROOT / "pcaps" / pcap).exists():
        subprocess.run([sys.executable, "scripts/generate_traffic.py"], cwd=ROOT, check=True, capture_output=True)
    out = tmp_path / pcap
    subprocess.run(["scripts/run_ids.sh", f"pcaps/{pcap}", str(out)], cwd=ROOT, check=True, capture_output=True)
    alerts = [json.loads(l) for l in open(out / "eve.json") if '"event_type":"alert"' in l]
    return {a["alert"]["signature_id"] for a in alerts}


def test_all_rules_fire_on_attacks(tmp_path):
    assert run("attacks.pcap", tmp_path) == EXPECTED_SIDS


def test_no_false_positives_on_benign_traffic(tmp_path):
    assert run("benign.pcap", tmp_path) == set()


def test_rules_file_loads():
    r = subprocess.run(["suricata", "-T", "-c", "/etc/suricata/suricata.yaml", "-S", str(ROOT / "rules/local.rules"), "-l", "/tmp"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
