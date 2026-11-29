#!/usr/bin/env python3
"""Build a self-contained HTML dashboard (no external libraries) from Suricata eve.json.

  python3 scripts/dashboard.py logs/attacks/eve.json evidence/dashboard.html
Optional: --actions logs/response_actions.jsonl to show which sources were blocked.
"""
import argparse
import html
import json
import re
from collections import Counter, defaultdict
from datetime import datetime

MITRE_RE = re.compile(r"CA-IDS (\w+)")


def load(eve_path):
    alerts = []
    for line in open(eve_path):
        try:
            e = json.loads(line)
        except json.JSONDecodeError:
            continue
        if e.get("event_type") == "alert":
            a = e["alert"]
            tech = ""
            meta = a.get("metadata", {}) or {}
            if "mitre_technique" in meta:
                tech = meta["mitre_technique"][0]
            alerts.append({
                "ts": datetime.strptime(e["timestamp"][:19], "%Y-%m-%dT%H:%M:%S"),
                "src": e["src_ip"], "dst": e["dest_ip"], "sid": a["signature_id"],
                "sig": a["signature"].replace("CA-IDS ", ""), "cat": a.get("category", ""),
                "tech": tech,
            })
    return sorted(alerts, key=lambda x: x["ts"])


def hbar(items, width=560, label_w=250, color="var(--series-1)", unit="alerts"):
    """Horizontal bar chart as SVG. items = [(label, value, tooltip)]"""
    if not items:
        return "<p class=muted>no data</p>"
    row, gap = 26, 8
    h = len(items) * (row + gap) + 6
    vmax = max(v for _, v, _ in items)
    plot_w = width - label_w - 40
    out = [f'<svg viewBox="0 0 {width} {h}" role="img" class="chart">']
    for i, (label, v, tip) in enumerate(items):
        y = 3 + i * (row + gap)
        w = max(3, plot_w * v / vmax)
        out.append(f'<text x="{label_w - 10}" y="{y + row / 2 + 4}" text-anchor="end" class="lbl">{html.escape(label)}</text>')
        out.append(f'<rect x="{label_w}" y="{y}" width="{w:.1f}" height="{row}" rx="3" fill="{color}" class="mark" data-tip="{html.escape(tip)}"/>')
        out.append(f'<text x="{label_w + w + 6}" y="{y + row / 2 + 4}" class="val">{v}</text>')
    out.append("</svg>")
    return "".join(out)


def timeline(alerts, bucket=10, width=560, height=170):
    if not alerts:
        return ""
    t0 = alerts[0]["ts"]
    n = int((alerts[-1]["ts"] - t0).total_seconds() // bucket) + 1
    counts = Counter(int((a["ts"] - t0).total_seconds() // bucket) for a in alerts)
    vmax = max(counts.values())
    left, bottom, top = 34, 24, 10
    pw, ph = width - left - 10, height - bottom - top
    bw = pw / n
    out = [f'<svg viewBox="0 0 {width} {height}" role="img" class="chart">']
    for frac in (0, 0.5, 1):
        y = top + ph * (1 - frac)
        out.append(f'<line x1="{left}" x2="{width - 10}" y1="{y}" y2="{y}" class="grid"/>')
        out.append(f'<text x="{left - 6}" y="{y + 4}" text-anchor="end" class="axis">{round(vmax * frac)}</text>')
    for i in range(n):
        v = counts.get(i, 0)
        if not v:
            continue
        hh = ph * v / vmax
        t = t0.timestamp() + i * bucket
        label = f"{datetime.fromtimestamp(t).strftime('%H:%M:%S')} +{bucket}s: {v} alert(s)"
        out.append(f'<rect x="{left + i * bw + 1:.1f}" y="{top + ph - hh:.1f}" width="{max(bw - 2, 2):.1f}" height="{hh:.1f}" rx="2" fill="var(--series-1)" class="mark" data-tip="{label}"/>')
    for i in range(0, n, max(1, n // 6)):
        t = datetime.fromtimestamp(t0.timestamp() + i * bucket).strftime("%H:%M:%S")
        out.append(f'<text x="{left + i * bw}" y="{height - 6}" class="axis">{t}</text>')
    out.append("</svg>")
    return "".join(out)


def build(alerts, blocked):
    by_sig = Counter(a["sig"] for a in alerts)
    by_src = Counter(a["src"] for a in alerts)
    rules_by_src = defaultdict(set)
    for a in alerts:
        rules_by_src[a["src"]].add(a["sig"])
    by_tech = Counter(a["tech"] for a in alerts if a["tech"])
    tech_sigs = defaultdict(set)
    for a in alerts:
        tech_sigs[a["tech"]].add(a["sig"])

    sig_items = [(s, n, f"{s}: {n} alert(s)") for s, n in by_sig.most_common()]
    src_items = [(f"{ip}{'  ⛔' if ip in blocked else ''}", n,
                  f"{ip}: {n} alert(s), {len(rules_by_src[ip])} distinct rule(s)" + (" - BLOCKED" if ip in blocked else ""))
                 for ip, n in by_src.most_common()]
    tech_items = [(t, n, f"{t}: " + "; ".join(sorted(tech_sigs[t]))) for t, n in by_tech.most_common()]

    rows = "".join(
        f"<tr><td>{a['ts'].strftime('%H:%M:%S')}</td><td>{a['src']}</td><td>{a['dst']}</td>"
        f"<td>{a['sid']}</td><td>{html.escape(a['sig'])}</td><td>{a['tech']}</td></tr>" for a in alerts)

    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>CodeAlpha NIDS dashboard</title>
<style>
:root {{ color-scheme: light; --surface:#ffffff; --page:#f6f6f6; --text:#191919; --text2:#666666; --grid:#e6e6e6; --series-1:#257de0; --crit:#ec4647; }}
@media (prefers-color-scheme: dark) {{ :root {{ color-scheme: dark; --surface:#191919; --page:#101010; --text:#efefef; --text2:#9c9c9c; --grid:#333333; --series-1:#338ced; --crit:#eb6263; }} }}
body {{ margin:0; background:var(--page); color:var(--text); font:14px/1.45 system-ui,sans-serif; }}
main {{ max-width:1100px; margin:0 auto; padding:24px 16px 48px; }}
h1 {{ font-size:22px; margin:0 0 4px; }} h2 {{ font-size:15px; margin:0 0 10px; }}
.muted {{ color:var(--text2); }}
.tiles {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; margin:18px 0; }}
.tile, .card {{ background:var(--surface); border-radius:10px; padding:14px 16px; box-shadow:0 0 0 1px var(--grid); }}
.tile b {{ display:block; font-size:30px; line-height:1.1; }}
.grid2 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(480px,1fr)); gap:14px; }}
.chart {{ width:100%; height:auto; display:block; }}
.lbl {{ fill:var(--text); font-size:12px; }} .val {{ fill:var(--text); font-size:12px; font-weight:600; }}
.axis {{ fill:var(--text2); font-size:11px; }} .grid {{ stroke:var(--grid); stroke-width:1; }}
.mark:hover {{ opacity:.75; }}
table {{ border-collapse:collapse; width:100%; font-size:13px; }}
th,td {{ text-align:left; padding:6px 8px; border-bottom:1px solid var(--grid); }} th {{ color:var(--text2); font-weight:600; }}
details summary {{ cursor:pointer; font-weight:600; }}
#tip {{ position:fixed; pointer-events:none; background:var(--text); color:var(--surface); padding:6px 9px; border-radius:6px; font-size:12px; max-width:340px; display:none; z-index:9; }}
</style></head><body><main>
<h1>Network Intrusion Detection - Suricata dashboard</h1>
<div class="muted">Source: Suricata 7 eve.json &middot; custom CA-IDS rules &middot; lab traffic (documentation IP ranges)</div>
<div class="tiles">
 <div class="tile"><span class="muted">Total alerts</span><b>{len(alerts)}</b></div>
 <div class="tile"><span class="muted">Distinct rules fired</span><b>{len(by_sig)}</b></div>
 <div class="tile"><span class="muted">Source IPs alerting</span><b>{len(by_src)}</b></div>
 <div class="tile"><span class="muted">Sources auto-blocked</span><b style="color:var(--crit)">{len(blocked)}</b></div>
</div>
<div class="grid2">
 <div class="card"><h2>Alerts by detection rule</h2>{hbar(sig_items, width=640, label_w=345)}</div>
 <div class="card"><h2>Alerts by source IP <span class="muted">(⛔ = blocked by responder)</span></h2>{hbar(src_items, label_w=150)}
 <h2 style="margin-top:18px">Alerts over time <span class="muted">(10 s buckets)</span></h2>{timeline(alerts)}</div>
 <div class="card"><h2>MITRE ATT&amp;CK techniques observed</h2>{hbar(tech_items, label_w=90)}</div>
 <div class="card"><h2>Reading this dashboard</h2><p class="muted">External sources that trigger recon, brute-force, web-attack or malware rules are blocked
 automatically; internal hosts raising policy alerts (cleartext FTP/Telnet, suspicious DNS) are reported for analyst follow-up instead of blocked.</p></div>
</div>
<div class="card" style="margin-top:14px"><details><summary>Table view - all {len(alerts)} alerts</summary>
<table><thead><tr><th>Time</th><th>Source</th><th>Destination</th><th>SID</th><th>Signature</th><th>ATT&amp;CK</th></tr></thead><tbody>{rows}</tbody></table></details></div>
</main><div id="tip"></div>
<script>
const tip=document.getElementById('tip');
document.querySelectorAll('.mark').forEach(m=>{{
  m.addEventListener('mousemove',e=>{{tip.textContent=m.dataset.tip;tip.style.display='block';tip.style.left=(e.clientX+12)+'px';tip.style.top=(e.clientY+12)+'px';}});
  m.addEventListener('mouseleave',()=>tip.style.display='none');
}});
</script></body></html>"""


def main():
    p = argparse.ArgumentParser()
    p.add_argument("eve"); p.add_argument("out")
    p.add_argument("--actions", default="logs/response_actions.jsonl")
    a = p.parse_args()
    alerts = load(a.eve)
    blocked = set()
    try:
        for line in open(a.actions):
            r = json.loads(line)
            if r["action"] == "block":
                blocked.add(r["ip"])
    except FileNotFoundError:
        pass
    open(a.out, "w").write(build(alerts, blocked))
    print(f"wrote {a.out} ({len(alerts)} alerts, {len(blocked)} blocked sources)")


if __name__ == "__main__":
    main()
