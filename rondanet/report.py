"""Laporan HTML, CSV, dan JSON."""

from __future__ import annotations

import base64
import csv
import io
import shlex
from collections import Counter
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from . import __version__
from .db import Database
from .results import SEVERITIES, SEVERITY_LABELS

STATUS_LABELS = {"open": "Terbuka", "accepted": "Diterima", "fixed": "Selesai"}
_env = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates"), autoescape=True)
_env.filters["waktu"] = lambda s: (
    datetime.fromisoformat(s).astimezone().strftime("%d-%m-%Y %H:%M") if s else "")
_env.filters["perintah"] = lambda c: shlex.join(c.get("argv", []))

# Logo ditanam di dalam laporan supaya tetap tampil setelah berkasnya disimpan atau dikirim.
_LOGO = "data:image/webp;base64," + base64.b64encode(
    (Path(__file__).parent / "web" / "logo.webp").read_bytes()).decode()


def collect(db: Database, job: int | None = None, host: str | None = None,
            status: str | None = "open") -> dict:
    where, args = [], []
    sql = "SELECT f.* FROM findings f"
    if job:
        sql += " JOIN job_findings j ON j.finding_id=f.id"
        where.append("j.job_id=?")
        args.append(job)
    if host:
        where.append("f.host=?")
        args.append(host)
    if status:
        where.append("f.status=?")
        args.append(status)
    if where:
        sql += " WHERE " + " AND ".join(where)
    findings = db.all(sql, args)
    findings.sort(key=lambda f: (SEVERITIES.index(f["severity"]), f["host"], f["port"] or 0))

    if job:
        jobs = db.all("SELECT * FROM jobs WHERE id=?", [job])
    else:
        jobs = db.all("SELECT * FROM jobs WHERE status='done' AND tool!='installer' "
                      "ORDER BY id DESC LIMIT 100")
    hosts = [] if job else db.all("SELECT * FROM hosts" + (" WHERE ip=?" if host else ""),
                                  [host] if host else [])
    services: dict[str, list] = {}
    for s in db.all("SELECT * FROM services WHERE state='open' ORDER BY port"):
        services.setdefault(s["ip"], []).append(s)
    for h in hosts:
        h["services"] = services.get(h["ip"], [])
    return {"findings": findings, "jobs": jobs, "hosts": hosts}


def as_html(data: dict, title: str) -> str:
    counts = Counter(f["severity"] for f in data["findings"])
    return _env.get_template("report.html").render(
        **data, title=title, counts=counts, labels=SEVERITY_LABELS, severities=SEVERITIES,
        statuses=STATUS_LABELS, made=datetime.now().strftime("%d-%m-%Y %H:%M"),
        version=__version__, logo=_LOGO)


def as_csv(data: dict) -> str:
    buf = io.StringIO()
    out = csv.writer(buf)
    out.writerow(["tingkat", "judul", "host", "port", "rincian", "saran", "status", "tool",
                  "pertama_terlihat", "terakhir_terlihat"])
    for f in data["findings"]:
        out.writerow([_cell(v) for v in (
            SEVERITY_LABELS[f["severity"]], f["title"], f["host"], f["port"] or "", f["detail"],
            f["fix"], STATUS_LABELS[f["status"]], f["tool"], f["first_seen"], f["last_seen"])])
    return buf.getvalue()


def _cell(value) -> str:
    # Teks dari jaringan bisa diawali "=" dan dijalankan Excel sebagai rumus.
    text = str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text
