"""Load the inventory, run checks, aggregate risk."""
from __future__ import annotations
from collections import Counter
from datetime import date
from pathlib import Path
import yaml
from .checks import run_checks

ROOT = Path(__file__).resolve().parents[1]


def load(path=None) -> dict:
    return yaml.safe_load(Path(path or ROOT / "data" / "assets.yaml").read_text())


def assess(inv: dict) -> dict:
    today = inv.get("assessment_date") or date.today()
    findings = [f for a in inv["assets"] for f in run_checks(a, today)]
    findings.sort(key=lambda f: (-f["score"], f["asset"]))
    per_asset = {a["id"]: sum(f["score"] for f in findings if f["asset"] == a["id"]) for a in inv["assets"]}
    heat = Counter((f["likelihood"], f["impact"]) for f in findings)
    ratings = Counter(f["rating"] for f in findings)
    # posture: 100 minus the average of each asset's worst risk (as % of the 25-point maximum)
    worst = [max([f["score"] for f in findings if f["asset"] == a["id"]] or [0]) for a in inv["assets"]]
    posture = round(100 - sum(worst) / (25 * len(worst)) * 100)
    return dict(company=inv["company"], date=today, assets=inv["assets"], findings=findings, per_asset=per_asset,
                heat=heat, ratings=ratings, posture=posture)
