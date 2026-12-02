"""Checks run against each asset of the inventory. Each returns findings with likelihood (1-5) and a fix."""
from __future__ import annotations
from datetime import date

EOL = ("Windows Server 2012", "Windows Server 2008", "Windows 7", "Ubuntu 18.04", "CentOS 7")
RISKY_PORTS = {22: "SSH", 23: "Telnet", 445: "SMB", 3389: "RDP", 1433: "MS SQL", 3306: "MySQL", 5000: "NAS admin (HTTP)", 5900: "VNC"}


def _f(asset, cid, title, likelihood, fix, evidence=""):
    impact = asset["criticality"]
    score = likelihood * impact
    rating = "critical" if score >= 20 else "high" if score >= 12 else "medium" if score >= 6 else "low"
    return dict(asset=asset["id"], asset_name=asset["name"], check=cid, title=title, likelihood=likelihood,
                impact=impact, score=score, rating=rating, fix=fix, evidence=evidence)


def run_checks(asset: dict, today: date) -> list[dict]:
    out, a = [], asset
    os_ = a.get("os", "")
    if any(os_.startswith(e) for e in EOL):
        out.append(_f(a, "C01", "Operating system is end of life", 5, "Migrate to a supported OS version or isolate the system.", os_))
    if "last_patch" in a:
        age = (today - a["last_patch"]).days
        if age > 90:
            out.append(_f(a, "C02", f"No security updates for {age} days", 4 if a["exposure"] == "internet" else 3,
                          "Apply pending updates and set a monthly patch window.", f"last patch {a['last_patch']}"))
        elif age > 30:
            out.append(_f(a, "C02", f"Updates older than 30 days ({age} days)", 2, "Apply pending updates.", f"last patch {a['last_patch']}"))
    if not a.get("mfa_admin", True):
        out.append(_f(a, "C03", "Administrator accounts without MFA", 4 if a["exposure"] == "internet" else 3,
                      "Enforce MFA for every admin login.", "mfa_admin: false"))
    if "mfa_users" in a and a["mfa_users"] < 0.95:
        out.append(_f(a, "C04", f"Only {int(a['mfa_users'] * 100)}% of users have MFA", 4,
                      "Enforce MFA for all users (conditional access).", f"coverage {a['mfa_users']:.0%}"))
    if not a.get("backup", True):
        out.append(_f(a, "C05", "No backup", 3, "Back up the data and test a restore.", "backup: false"))
    if a.get("backup_tested") is False:
        out.append(_f(a, "C06", "Backups never tested", 2, "Run and document a restore test every quarter.", "backup_tested: false"))
    if a.get("offline_copy") is False:
        out.append(_f(a, "C07", "No offline/immutable copy of backups", 3, "Keep one immutable or offline copy (3-2-1-1 rule).", "offline_copy: false"))
    for p in a.get("ports", []):
        if p in RISKY_PORTS and (a["exposure"] == "internet" or p in (23, 5900)):
            out.append(_f(a, "C08", f"{RISKY_PORTS[p]} ({p}) reachable from the internet", 4,
                          "Close the port or put it behind the VPN / allow-list.", f"port {p} open"))
        elif p in (3389, 5000) and a["exposure"] == "internal":
            out.append(_f(a, "C09", f"{RISKY_PORTS[p]} ({p}) open to the whole internal network", 2,
                          "Restrict to an admin network segment.", f"port {p} open"))
    if "tls_expiry" in a:
        days = (a["tls_expiry"] - today).days
        if days < 30:
            out.append(_f(a, "C10", f"TLS certificate expires in {days} days", 3, "Renew the certificate; automate with ACME.", str(a["tls_expiry"])))
    h = a.get("headers")
    if h:
        missing = [k for k, v in h.items() if not v]
        if missing:
            names = {"hsts": "HSTS", "csp": "Content-Security-Policy", "xfo": "X-Frame-Options"}
            out.append(_f(a, "C11", "Missing security headers: " + ", ".join(names[m] for m in missing), 2 if len(missing) < 3 else 3,
                          "Add the missing HTTP security headers.", ", ".join(missing)))
    if a.get("disk_encryption") is False:
        out.append(_f(a, "C12", "Disk encryption disabled", 3, "Enable BitLocker/FileVault with key escrow.", "disk_encryption: false"))
    if a.get("edr") is False:
        out.append(_f(a, "C13", "No endpoint protection (EDR)", 3, "Deploy an EDR agent and monitor it.", "edr: false"))
    return out
