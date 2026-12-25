"""Simpan hasil ke inventaris dan catat apa yang berubah sejak pemindaian sebelumnya."""

from __future__ import annotations

import ipaddress

from .db import Database, now
from .results import SEVERITIES, HostSeen, Results


def record(db: Database, job_id: int, tool: str, results: Results) -> None:
    with db.lock:
        baseline = db.one("SELECT 1 AS x FROM hosts LIMIT 1") is not None
        for host in results.hosts:
            _host(db, job_id, host, baseline)
        for f in results.findings:
            _finding(db, job_id, tool, f)


def _event(db: Database, kind: str, ip: str | None, message: str, job_id: int) -> None:
    db.insert("events", at=now(), kind=kind, ip=ip, message=message, job_id=job_id)


def _host(db: Database, job_id: int, host: HostSeen, baseline: bool) -> None:
    try:
        ipaddress.ip_address(host.ip)
    except ValueError:
        return
    at = now()
    known = db.one("SELECT * FROM hosts WHERE ip=?", [host.ip])
    mac = host.mac.lower() if host.mac else None
    if known is None:
        db.insert("hosts", ip=host.ip, mac=mac, vendor=host.vendor, hostname=host.hostname,
                  os=host.os, first_seen=at, last_seen=at)
        if baseline:
            who = " ".join(filter(None, [host.hostname, host.vendor and f"({host.vendor})"]))
            _event(db, "host_new", host.ip, f"Perangkat baru {host.ip} {who}".strip(), job_id)
    else:
        if mac and known["mac"] and known["mac"] != mac:
            _event(db, "mac_changed", host.ip,
                   f"MAC {host.ip} berubah dari {known['mac']} menjadi {mac}", job_id)
        db.update("hosts", host.ip, "ip", mac=mac or known["mac"],
                  vendor=host.vendor or known["vendor"],
                  hostname=host.hostname or known["hostname"], os=host.os or known["os"],
                  last_seen=at)

    scanned_before = bool(known and known["scanned_at"])
    old = {(s["proto"], s["port"]): s
           for s in db.all("SELECT * FROM services WHERE ip=?", [host.ip])}
    for svc in host.services:
        prev = old.pop((svc.proto, svc.port), None)
        label = f"{svc.port}/{svc.proto}" + (f" {svc.name}" if svc.name else "")
        if prev is None:
            db.insert("services", ip=host.ip, proto=svc.proto, port=svc.port, name=svc.name,
                      product=svc.product, state="open", first_seen=at, last_seen=at)
        else:
            db.run("UPDATE services SET state='open', name=?, product=?, last_seen=? "
                   "WHERE ip=? AND proto=? AND port=?",
                   [svc.name or prev["name"], svc.product or prev["product"], at, host.ip,
                    svc.proto, svc.port])
        if scanned_before and (prev is None or prev["state"] != "open"):
            _event(db, "port_open", host.ip, f"Port {label} terbuka di {host.ip}", job_id)
    for (proto, port), prev in old.items():
        covered = any(lo <= port <= hi for lo, hi in host.scanned.get(proto, []))
        if covered and prev["state"] == "open":
            db.run("UPDATE services SET state='closed' WHERE ip=? AND proto=? AND port=?",
                   [host.ip, proto, port])
            _event(db, "port_closed", host.ip, f"Port {port}/{proto} di {host.ip} kini tertutup",
                   job_id)
    if host.services or host.scanned:
        db.update("hosts", host.ip, "ip", scanned_at=at)


def _finding(db: Database, job_id: int, tool: str, f) -> None:
    severity = f.severity if f.severity in SEVERITIES else "info"
    mark, at = f.fingerprint(), now()
    known = db.one("SELECT * FROM findings WHERE fingerprint=?", [mark])
    if known is None:
        fid = db.insert("findings", fingerprint=mark, tool=tool, severity=severity, title=f.title,
                        detail=f.detail, fix=f.fix, host=f.host, port=f.port, first_seen=at,
                        last_seen=at)
    else:
        fid = known["id"]
        status = known["status"]
        if status == "fixed":
            status = "open"
            _event(db, "finding_back", f.host, f"Muncul lagi: {f.title} di {f.host}", job_id)
        db.update("findings", fid, severity=severity, detail=f.detail, fix=f.fix, last_seen=at,
                  status=status)
    db.run("INSERT OR IGNORE INTO job_findings VALUES (?, ?)", [job_id, fid])
