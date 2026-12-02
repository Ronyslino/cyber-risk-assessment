"""CLI: python -m assess [--inventory file.yaml] [--report out.html] [--scan HOST]"""
import argparse, json
from .core import load, assess
from . import scan

ap = argparse.ArgumentParser()
ap.add_argument("--inventory")
ap.add_argument("--report", help="write an HTML report")
ap.add_argument("--json", help="write findings as JSON")
ap.add_argument("--scan", help="live port/TLS check of a host you are authorised to test (e.g. 127.0.0.1)")
a = ap.parse_args()
if a.scan:
    print("open ports:", scan.ports(a.scan)); print("TLS days left:", scan.tls_days_left(a.scan)); raise SystemExit
r = assess(load(a.inventory))
print(f"{r['company']} · posture {r['posture']}/100 · findings {len(r['findings'])} {dict(r['ratings'])}")
for f in r["findings"][:10]:
    print(f"  {f['score']:>2} {f['rating']:8} {f['asset']} {f['asset_name']:22} {f['title']}")
if a.json:
    json.dump(r["findings"], open(a.json, "w"), indent=2, default=str)
if a.report:
    from app import render_report
    open(a.report, "w").write(render_report(r)); print("report written to", a.report)
