# cyber-risk-assessment — asset inventory, automated checks and a risk report

![tests](https://github.com/Ronyslino/cyber-risk-assessment/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.11%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

A lightweight **Cybersecurity Assessment** tool for small and mid-sized companies. You describe your assets in one YAML
file, the tool runs **13 security checks** on each of them, scores every finding as **likelihood × impact**, and produces a
**risk dashboard**, a **heat map** and a **report with a remediation plan** you can hand to management.

![Dashboard](docs/screenshots/dashboard.png)

## Features

- **Asset inventory** (`data/assets.yaml`): owner, business criticality (1–5), data classification, internet exposure, OS, patch date, MFA, backups, open ports, TLS, HTTP headers.
- **13 checks**: end-of-life OS, patch age, admin MFA, user MFA coverage, missing / untested / non-immutable backups,
  risky services exposed (RDP, SSH, SMB, databases, NAS admin), TLS expiry, HTTP security headers, disk encryption, EDR.
- **Risk model**: likelihood (1–5) × impact (1–5) → 1–25, rated low / medium / high / critical, with a fix and a due date.
- **Posture score** (0–100) for the whole company.
- **Report**: executive summary, heat map, method and remediation plan — viewable in the browser or downloaded as a standalone HTML file.
- **Live check** (optional): TCP ports and TLS certificate expiry of a host **you are authorised to test**.

## Architecture

```mermaid
flowchart LR
  Y[assets.yaml] --> C[13 checks per asset]
  L[Live check<br/>ports · TLS · headers] -.optional.-> C
  C --> R[Risk = likelihood × impact]
  R --> D[Dashboard + heat map]
  R --> P[Report + remediation plan]
```

## Quick start

```bash
git clone https://github.com/Ronyslino/cyber-risk-assessment.git
cd cyber-risk-assessment
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python app.py                                   # http://127.0.0.1:5000
```

CLI:

```bash
python -m assess                                # summary in the terminal
python -m assess --report reports/report.html   # standalone HTML report
python -m assess --json reports/findings.json   # machine-readable findings
python -m assess --scan 127.0.0.1               # live ports + TLS (authorised hosts only)
pytest -q
```

## Try it

1. Open the **Dashboard**: posture, heat map and top risks of the sample company.
2. **Findings** lists all 21 findings with evidence and the recommended fix.
3. **Report → Download HTML** gives a document you can send by e-mail.
4. Edit `data/assets.yaml` (for example, set `mfa_admin: true` on the *Customer portal*), reload, and watch the risk drop.
5. **Live check** `127.0.0.1` while the app is running: port 5000 shows as open.

## Expected results (sample inventory)

| Item | Value |
|---|---|
| Assets | 8 |
| Findings | 21 — 5 critical, 9 high, 7 medium |
| Security posture | 44 / 100 |
| Most exposed asset | Customer portal (90 risk points) |
| Critical findings | portal unpatched for 152 days · portal admin without MFA · SSH open to the internet · Windows Server 2012 R2 (end of life) · VPN unpatched for 185 days |

## Screenshots

| Findings | Report |
|---|---|
| ![Findings](docs/screenshots/findings.png) | ![Report](docs/screenshots/report.png) |
| **Asset inventory** | **Live check** |
| ![Assets](docs/screenshots/assets.png) | ![Scan](docs/screenshots/scan.png) |

## Project structure

```
assess/checks.py   the 13 checks and the risk formula
assess/core.py     loads the inventory, aggregates risk, computes posture
assess/scan.py     optional live checks (ports, TLS, headers)
app.py             Flask dashboard and report
data/assets.yaml   sample inventory (fictional company)
tests/             pytest suite
```

## Limitations

- Checks are based on what the inventory declares; the live check covers ports and TLS only (no vulnerability scanning).
- The scoring model is intentionally simple and transparent; adapt the weights to your own risk methodology (ISO 27005, NIST 800-30).
- Use the live check only on systems you own or have written permission to test.

## Author

**Ronys Lino Madeira** — AI & cybersecurity engineer, founder of [TOVSEC](https://tovsec.com). MIT licence.
