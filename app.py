"""Web dashboard and HTML report.  Run: python app.py  ->  http://127.0.0.1:5000"""
import os
from flask import Flask, render_template, request, Response
from assess.core import load, assess
from assess import scan

app = Flask(__name__)


def render_report(r):
    with app.app_context():
        return render_template("report.html", r=r, page="report", standalone=True)


@app.route("/")
def dashboard():
    return render_template("dashboard.html", r=assess(load()), page="dash")


@app.route("/assets")
def assets():
    return render_template("assets.html", r=assess(load()), page="assets")


@app.route("/findings")
def findings():
    return render_template("findings.html", r=assess(load()), page="findings")


@app.route("/report")
def report():
    return render_template("report.html", r=assess(load()), page="report")


@app.route("/report.html")
def report_download():
    return Response(render_report(assess(load())), mimetype="text/html",
                    headers={"Content-Disposition": "attachment; filename=risk-report.html"})


@app.route("/scan")
def live_scan():
    host = request.args.get("host", "127.0.0.1")
    res = None
    if request.args.get("go"):
        res = dict(ports=scan.ports(host), tls=scan.tls_days_left(host))
    return render_template("scan.html", host=host, res=res, page="scan")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
