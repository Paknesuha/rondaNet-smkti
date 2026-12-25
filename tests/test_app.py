import asyncio
import json
import sys
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

from rondanet import inventory, report, scheduler, utils
from rondanet.db import Database, now
from rondanet.results import Finding, HostSeen, Results, Service
from rondanet.server import create_app
from rondanet.toolspec import Command, Param, Tool
from rondanet.tools import TOOLS

from .conftest import TOKEN


@pytest.fixture
def fake(monkeypatch):
    """Tool palsu yang menjalankan potongan Python, supaya uji tidak bergantung pada tool luar."""
    def add(code, **extra):
        opts = {"targets": (), "params": [], **extra}
        tool = Tool("palsu", "Palsu", "pertahanan", "", lambda c: Command().add(
            sys.executable, "-c", code, why="x"), **opts)
        monkeypatch.setitem(TOOLS, "palsu", tool)
        return tool
    return add


def run(client, params=None):
    return client.post("/api/tools/palsu/run", json={"params": params or {}})


# --- penjagaan akses ---------------------------------------------------------------------------

def test_guard(tmp_path):
    app = create_app(tmp_path, TOKEN, schedule=False)
    with TestClient(app, base_url="http://127.0.0.1:8899") as c:
        assert c.get("/api/overview").status_code == 401
        assert c.get("/", follow_redirects=False).headers["location"] == "/login"
        assert c.get("/login", params={"token": "salah"}).status_code == 401
        res = c.get("/login", params={"token": TOKEN}, follow_redirects=False)
        assert "HttpOnly" in res.headers["set-cookie"] and "samesite=strict" in res.headers["set-cookie"].lower()
        assert c.get("/api/overview").status_code == 200
        # Situs lain tidak bisa menambahkan header ini tanpa izin CORS.
        assert c.post("/api/tools/ss/run", json={}).status_code == 403
        # DNS rebinding: host asing yang mengarah ke 127.0.0.1
        assert c.get("/api/overview", headers={"Host": "jahat.id"}).status_code == 403
        assert "script-src 'self'" in c.get("/").headers["content-security-policy"]


def test_scope_needs_confirmation(client):
    body = {"value": "10.0.0.0/24", "basis": "lab"}
    assert client.post("/api/scopes", json=body).status_code == 422
    assert client.post("/api/scopes", json={**body, "basis": " ", "confirmed": True}).status_code == 422


def test_run_requires_scope(client, allow, monkeypatch):
    monkeypatch.setattr(TOOLS["headers"], "build", TOOLS["headers"].build)
    params = {"target": "http://10.1.2.3/"}
    res = client.post("/api/tools/headers/run", json={"params": params})
    assert res.status_code == 409 and "belum ada" in res.json()["detail"]
    allow("10.1.2.3", expires="2020-01-01")
    res = client.post("/api/tools/headers/run", json={"params": params})
    assert res.status_code == 409 and "kedaluwarsa" in res.json()["detail"]
    preview = client.post("/api/tools/headers/preview", json={"params": params}).json()
    assert "kedaluwarsa" in preview["blocker"] and "http://10.1.2.3/" in preview["command"]


# --- menjalankan tugas -------------------------------------------------------------------------

def test_job_output_and_stream(client, fake, wait):
    fake("print('halo \\u2713'); print('\\x1b[31mmerah\\x1b[0m')")
    job = wait(run(client).json()["job"])
    assert job["status"] == "done"
    body = client.get(f"/api/jobs/{job['id']}/stream").text
    text = "".join(json.loads(ln[6:]) for ln in body.splitlines()
                   if ln.startswith("data: ") and "halo" in ln)
    assert text == "halo ✓\nmerah\n"
    assert body.rstrip().endswith('event: end\ndata: "done"')
    offset = [ln[4:] for ln in body.splitlines() if ln.startswith("id: ")][-1]
    again = client.get(f"/api/jobs/{job['id']}/stream", headers={"Last-Event-ID": offset}).text
    assert "halo" not in again
    assert client.get(f"/api/jobs/{job['id']}/files/output.txt").status_code == 200
    assert client.get(f"/api/jobs/{job['id']}/files/..%2f..%2ftoken").status_code == 404


def test_failure_cancel_and_timeout(client, fake, wait):
    fake("import sys; print('rusak'); sys.exit(3)")
    job = wait(run(client).json()["job"])
    assert (job["status"], job["exit_code"], job["message"]) == ("failed", 3, "rusak")

    fake("import time; time.sleep(60)")
    job_id = run(client).json()["job"]
    assert client.delete(f"/api/jobs/{job_id}").status_code == 409
    assert client.post(f"/api/jobs/{job_id}/cancel").status_code == 200
    assert wait(job_id)["status"] == "cancelled"
    assert client.delete(f"/api/jobs/{job_id}").status_code == 200

    fake("import time; time.sleep(60)", timeout=1)
    assert wait(run(client).json()["job"])["status"] == "timeout"


def test_cancel_kills_grandchildren(client, fake, wait, tmp_path):
    mark = tmp_path / "hidup"
    fake("import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',"
         f"\"import time;time.sleep(6);open({str(mark)!r},'w')\"]); time.sleep(60)")
    job_id = run(client).json()["job"]
    import time
    time.sleep(1)
    client.post(f"/api/jobs/{job_id}/cancel")
    wait(job_id)
    time.sleep(6.5)
    assert not mark.exists()


def test_missing_binary(client, fake):
    fake("", binary="tidak-ada-sama-sekali")
    res = run(client)
    assert res.status_code == 409 and "belum terpasang" in res.json()["detail"]


def test_stale_jobs_marked_after_restart(tmp_path):
    db = Database(tmp_path / "rondanet.db")
    db.insert("jobs", tool="nmap", title="Nmap", params={}, command={}, status="running",
              created=now())
    db.close()
    with TestClient(create_app(tmp_path, TOKEN, schedule=False),
                    base_url="http://127.0.0.1") as c:
        c.get("/login", params={"token": TOKEN})
        assert c.get("/api/jobs/1").json()["status"] == "failed"


# --- inventaris, temuan, laporan ---------------------------------------------------------------

@pytest.fixture
def db(tmp_path):
    db = Database(tmp_path / "x.db")
    for _ in range(4):
        db.insert("jobs", tool="nmap", title="Nmap", params={}, command={"argv": ["nmap", "a b"]},
                  status="done", created=now(), started=now())
    return db


def seen(ip, *ports, mac=None):
    return Results(hosts=[HostSeen(ip, mac=mac, services=[Service("tcp", p) for p in ports],
                                   scanned={"tcp": [(1, 1000)]})])


def test_changes(db):
    def kinds():
        return [e["kind"] for e in db.all("SELECT * FROM events ORDER BY id")]
    inventory.record(db, 1, "nmap", seen("10.0.0.1", 22, 80, mac="AA:AA:AA:AA:AA:AA"))
    assert kinds() == []  # pemindaian pertama menjadi acuan, bukan perubahan
    inventory.record(db, 2, "nmap", seen("10.0.0.1", 22, 443, mac="aa:aa:aa:aa:aa:aa"))
    assert kinds() == ["port_open", "port_closed"]
    inventory.record(db, 3, "nmap", seen("10.0.0.1", 22, 80, 443, mac="bb:bb:bb:bb:bb:bb"))
    inventory.record(db, 3, "nmap", seen("10.0.0.2"))
    assert kinds()[2:] == ["mac_changed", "port_open", "host_new"]


def test_ports_outside_scan_stay_open(db):
    inventory.record(db, 1, "nmap", seen("10.0.0.1", 22, 8080))
    inventory.record(db, 2, "nmap", seen("10.0.0.1", 22))
    state = {s["port"]: s["state"] for s in db.all("SELECT * FROM services")}
    assert state == {22: "open", 8080: "open"}


def test_findings_deduplicate_and_reopen(db):
    res = Results([Finding("high", "Celah", "10.0.0.1", 80)])
    inventory.record(db, 1, "nmap", res)
    inventory.record(db, 2, "nmap", res)
    row, = db.all("SELECT * FROM findings")
    db.update("findings", row["id"], status="accepted")
    inventory.record(db, 3, "nmap", res)
    assert db.one("SELECT status FROM findings")["status"] == "accepted"
    db.update("findings", row["id"], status="fixed")
    inventory.record(db, 4, "nmap", res)
    assert db.one("SELECT status FROM findings")["status"] == "open"
    assert len(report.collect(db, job=2, status=None)["findings"]) == 1


def test_report_escapes_network_text(db):
    inventory.record(db, 1, "nmap", Results([
        Finding("low", "<script>alert(1)</script>", "h", None, "=cmd|' /C calc'!A0")]))
    data = report.collect(db)
    page = report.as_html(data, "Judul")
    assert page.count("https://smktiannajiyah.sch.id") == 1
    assert page.count('src="data:image/webp;base64,') == 1
    assert "<script>" not in page and "&lt;script&gt;" in page and "nmap &#39;a b&#39;" in page
    assert ",'=cmd" in report.as_csv(data)


# --- jadwal, unggahan, alat bantu --------------------------------------------------------------

def test_scheduler(db):
    class FakeRunner:
        calls = 0

        def submit(self, *_):
            self.calls += 1
            return 1
    runner = FakeRunner()
    at = datetime.now(timezone.utc)
    db.insert("schedules", tool="nmap", params={}, every_minutes=60,
              next_run=scheduler._iso(at), created=now())
    assert scheduler.tick(db, runner, at) == [1]
    assert scheduler.tick(db, runner, at + timedelta(minutes=59)) == []
    db.update("jobs", 1, status="running")
    assert scheduler.tick(db, runner, at + timedelta(minutes=61)) == []
    assert "belum selesai" in db.one("SELECT last_error FROM schedules")["last_error"]
    assert runner.calls == 1


def test_schedule_rechecks_scope(client, allow, fake):
    fake("", targets=("ip",), params=[Param("target", "Target", "target", required=True)])
    sid = allow("10.0.0.1")
    body = {"tool": "palsu", "params": {"target": "10.0.0.1"}, "every_minutes": 60}
    assert client.post("/api/schedules", json=body).status_code == 200
    client.delete(f"/api/scopes/{sid}")

    async def once():
        return scheduler.tick(client.app.state.db, client.app.state.runner,
                              datetime.now(timezone.utc) + timedelta(seconds=5))
    assert asyncio.run(once()) == []
    assert "belum ada" in client.get("/api/schedules").json()[0]["last_error"]


def test_upload(client):
    good = b"\xd4\xc3\xb2\xa1" + b"\0" * 40
    res = client.put("/api/captures/..%2F..%2Fjahat.pcap", content=good)
    if res.status_code == 200:
        assert "/" not in res.json()["capture"]
    assert client.put("/api/captures/uji.pcap", content=good).json()["capture"] == "unggahan-uji.pcap"
    assert client.put("/api/captures/uji.pcap", content=good).status_code == 409
    assert client.put("/api/captures/lain.pcap", content=b"GIF89a").status_code == 422
    assert client.put("/api/captures/kosong.pcap", content=b"").status_code == 422
    assert "unggahan-uji.pcap" in client.get("/api/tools").json()["captures"]


def test_utils():
    rows = dict(utils.subnet("192.168.10.70/26", 28)["rows"])
    assert rows["Jaringan"] == "192.168.10.64/26" and rows["Broadcast"] == "192.168.10.127"
    assert rows["Host yang bisa dipakai"] == "62"
    assert len(utils.subnet("192.168.10.70/26", 28)["subnets"]) == 4
    assert dict(utils.subnet("10.0.0.0/31")["rows"])["Host yang bisa dipakai"] == "2"
    for op, text in (("b64", "halo ✓"), ("hex", "ab"), ("url", "a b&c"), ("html", "<b>")):
        assert utils.codec(utils.codec(text, op + "e"), op + "d") == text
    assert utils.identify("$y$j9T$abc$def")[0]["name"] == "yescrypt"
    for bad in (lambda: utils.subnet("x"), lambda: utils.codec("%%%", "b64d"),
                lambda: utils.subnet("10.0.0.0/8", 24)):
        with pytest.raises(ValueError):
            bad()


def test_every_page_endpoint(client):
    for path in ("overview", "live", "connections", "tools", "jobs", "scopes", "hosts", "events",
                 "findings", "schedules", "report", "report?format=csv", "report?format=json"):
        assert client.get(f"/api/{path}").status_code == 200, path
