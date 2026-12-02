from datetime import date
from assess.core import load, assess
from assess.checks import run_checks


def test_sample_inventory_results():
    r = assess(load())
    assert len(r["findings"]) == 21
    assert r["ratings"]["critical"] == 5 and r["ratings"]["high"] == 9
    assert r["posture"] == 44


def test_eol_os_is_critical_on_critical_asset():
    a = dict(id="X", name="x", criticality=4, exposure="internal", os="Windows Server 2012 R2")
    f = run_checks(a, date(2026, 12, 1))
    assert f[0]["check"] == "C01" and f[0]["score"] == 20 and f[0]["rating"] == "critical"


def test_clean_asset_has_no_findings():
    a = dict(id="Y", name="y", criticality=5, exposure="internet", os="Ubuntu 24.04", last_patch=date(2026, 11, 25),
             mfa_admin=True, backup=True, ports=[443], tls_expiry=date(2027, 6, 1), headers=dict(hsts=True, csp=True, xfo=True))
    assert run_checks(a, date(2026, 12, 1)) == []


def test_internet_rdp_flagged():
    a = dict(id="Z", name="z", criticality=3, exposure="internet", ports=[3389])
    assert [f["check"] for f in run_checks(a, date(2026, 12, 1))] == ["C08"]
