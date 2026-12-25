"""Server web lokal."""

from __future__ import annotations

import asyncio
import codecs
import hmac
import json
import re
import shlex
from contextlib import asynccontextmanager
from dataclasses import asdict
from datetime import date
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import (FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response,
                               StreamingResponse)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__, config, installer, report, scheduler, sysinfo, utils
from .db import Database, now
from .runner import ACTIVE, BlockedError, Runner, find_binary
from .scope import ScopeError, is_expired, normalise_scope
from .toolspec import ParamError
from .tools import CATEGORIES, GROUPS, TOOLS

WEB = Path(__file__).parent / "web"
COOKIE = "rondanet_session"
MAX_UPLOAD = 200 * 1024 * 1024
PCAP_MAGIC = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
              b"\x0a\x0d\x0d\x0a")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; "
       "connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")


class Guard:
    """Gerbang semua permintaan.

    Aplikasi ini menjalankan perintah di mesin pengguna, jadi situs lain yang terbuka di browser
    yang sama harus tidak bisa memanggilnya. Tiga lapis: nama host harus lokal (menahan DNS
    rebinding), sesi wajib ada, dan setiap perubahan wajib membawa header khusus (menahan CSRF).
    """

    def __init__(self, app, token: str):
        self.app, self.token = app, token

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request = Request(scope)
        path = scope["path"]

        async def guarded_send(message):
            if message["type"] == "http.response.start":
                have = {k.lower() for k, _ in message["headers"]}
                for k, v in ((b"content-security-policy", CSP), (b"x-content-type-options", "nosniff"),
                             (b"referrer-policy", "no-referrer"), (b"cache-control", "no-store")):
                    if k not in have:
                        message["headers"].append((k, v.encode()))
            await send(message)

        async def refuse(code: int, text: str):
            await JSONResponse({"detail": text}, code)(scope, receive, guarded_send)

        if request.url.hostname not in ("127.0.0.1", "localhost", "::1"):
            return await refuse(403, "RondaNet hanya melayani alamat lokal.")
        public = path == "/login" or path.startswith("/static/")
        if not public:
            if not hmac.compare_digest(request.cookies.get(COOKIE, "").encode(),
                                       self.token.encode()):
                if path == "/":
                    return await RedirectResponse("/login", 303)(scope, receive, guarded_send)
                return await refuse(401, "Sesi berakhir. Buka kembali tautan dari terminal.")
            if scope["method"] not in ("GET", "HEAD") and \
                    request.headers.get("x-rondanet") != "1":
                return await refuse(403, "Permintaan ditolak.")
        await self.app(scope, receive, guarded_send)


class RunBody(BaseModel):
    params: dict[str, Any] = {}


class ScopeBody(BaseModel):
    value: str = Field(max_length=300)
    name: str = Field("", max_length=100)
    basis: str = Field(max_length=500)
    subdomains: bool = False
    expires: date | None = None
    confirmed: bool = False


class FindingBody(BaseModel):
    status: str | None = Field(None, pattern="^(open|accepted|fixed)$")
    note: str | None = Field(None, max_length=2000)


class HostBody(BaseModel):
    label: str = Field("", max_length=100)


class ScheduleBody(BaseModel):
    tool: str
    params: dict[str, Any] = {}
    every_minutes: int = Field(ge=15, le=60 * 24 * 90)


class ToggleBody(BaseModel):
    enabled: bool


class InstallBody(BaseModel):
    tools: list[str] = Field(min_length=1)


class UtilBody(BaseModel):
    text: str = Field(max_length=200_000)
    op: str = ""
    split: int | None = None


def create_app(data: Path, token: str, schedule: bool = True) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.db = db = Database(data / "rondanet.db")
        app.state.runner = runner = Runner(db, data)
        app.state.stopping = False
        task = asyncio.create_task(scheduler.loop(db, runner)) if schedule else None
        yield
        app.state.stopping = True
        if task:
            task.cancel()
        await runner.shutdown()
        db.close()

    app = FastAPI(title="RondaNet", version=__version__, lifespan=lifespan, docs_url=None,
                  redoc_url=None, openapi_url=None)
    app.add_middleware(Guard, token=token)
    app.mount("/static", StaticFiles(directory=WEB), name="static")

    def db() -> Database:
        return app.state.db

    def runner() -> Runner:
        return app.state.runner

    @app.exception_handler(ParamError)
    @app.exception_handler(ScopeError)
    @app.exception_handler(BlockedError)
    async def bad_input(_: Request, exc: Exception):
        return JSONResponse({"detail": str(exc)}, 409 if isinstance(exc, BlockedError) else 422)

    def found(row: dict | None) -> dict:
        if row is None:
            raise HTTPException(404, "Data tidak ditemukan.")
        return row

    # --- masuk ---------------------------------------------------------------------------------

    @app.get("/login")
    async def login(request: Request):
        given = request.query_params.get("token", "")
        if given and hmac.compare_digest(given.encode(), token.encode()):
            res = RedirectResponse("/", 303)
            res.set_cookie(COOKIE, token, httponly=True, samesite="strict", path="/")
            return res
        return HTMLResponse((WEB / "login.html").read_text(), 401 if given else 200)

    @app.get("/")
    async def index():
        return FileResponse(WEB / "index.html")

    # --- gambaran umum -------------------------------------------------------------------------

    @app.get("/api/overview")
    def overview():
        d = db()
        return {
            "version": __version__, "system": sysinfo.overview(),
            "severity": {r["severity"]: r["n"] for r in d.all(
                "SELECT severity, COUNT(*) n FROM findings WHERE status='open' GROUP BY severity")},
            "top": d.all("SELECT * FROM findings WHERE status='open' ORDER BY CASE severity "
                         "WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
                         "WHEN 'low' THEN 3 ELSE 4 END, last_seen DESC LIMIT 6"),
            "events": d.all("SELECT * FROM events ORDER BY id DESC LIMIT 12"),
            "jobs": d.all("SELECT id,tool,title,target,status,created,started,finished FROM jobs "
                          "ORDER BY id DESC LIMIT 6"),
            "hosts": d.one("SELECT COUNT(*) n FROM hosts")["n"],
            "scopes": d.one("SELECT COUNT(*) n FROM scopes")["n"],
            "tools": {"ready": sum(bool(find_binary(t)) for t in TOOLS.values()),
                      "total": len(TOOLS)},
        }

    @app.get("/api/live")
    def live():
        return sysinfo.live()

    @app.get("/api/connections")
    def connections():
        return sysinfo.connections()

    # --- tool ----------------------------------------------------------------------------------

    @app.get("/api/tools")
    def tools():
        return {
            "categories": CATEGORIES,
            "tools": [{
                "id": t.id, "name": t.name, "category": t.category, "summary": t.summary,
                "installed": bool(find_binary(t)), "scoped": t.scoped and bool(t.targets),
                "params": [p.public() for p in t.params], "learn": t.learn,
                "profiles": [asdict(p) for p in t.profiles],
            } for t in TOOLS.values()],
            "interfaces": [i["name"] for i in sysinfo.interfaces() if i["up"]],
            "captures": sorted(runner().captures(), reverse=True),
        }

    @app.post("/api/tools/{tool_id}/preview")
    def preview(tool_id: str, body: RunBody):
        ready = runner().prepare(tool_id, body.params)
        parts = list(ready.command.parts)
        if ready.use_sudo:
            parts.insert(0, {"text": "sudo -n", "why": "Tool ini butuh hak root"})
        return {"command": " ".join(p["text"] for p in parts), "parts": parts,
                "blocker": ready.blocker}

    @app.post("/api/tools/{tool_id}/run")
    async def run(tool_id: str, body: RunBody):
        return {"job": runner().submit(tool_id, body.params)}

    # --- tugas ---------------------------------------------------------------------------------

    @app.get("/api/jobs")
    def jobs(limit: int = 200, tool: str = ""):
        sql = ("SELECT id,tool,title,target,status,message,created,started,finished,schedule_id,"
               "(SELECT COUNT(*) FROM job_findings WHERE job_id=jobs.id) findings FROM jobs")
        args: list[Any] = []
        if tool:
            sql += " WHERE tool=?"
            args.append(tool)
        return db().all(sql + " ORDER BY id DESC LIMIT ?", [*args, max(1, min(limit, 1000))])

    @app.get("/api/jobs/{job_id}")
    def job(job_id: int):
        row = found(db().one("SELECT * FROM jobs WHERE id=?", [job_id]))
        row["command_text"] = shlex.join(row["command"].get("argv", []))
        row["findings"] = report.collect(db(), job=job_id, status=None)["findings"]
        folder = runner().jobs_dir / str(job_id)
        row["files"] = [{"name": p.name, "size": p.stat().st_size} for p in sorted(folder.glob("*"))
                        if p.is_file() and not p.is_symlink() and p.stat().st_size]
        return row

    @app.get("/api/jobs/{job_id}/stream")
    async def stream(job_id: int, request: Request):
        found(db().one("SELECT id FROM jobs WHERE id=?", [job_id]))
        path = runner().jobs_dir / str(job_id) / "output.txt"
        last = request.headers.get("last-event-id", "")
        start = int(last) if last.isdigit() else 0

        async def events():
            offset, decoder = start, codecs.getincrementaldecoder("utf-8")("replace")
            idle = 0
            while not app.state.stopping:
                row = db().one("SELECT status FROM jobs WHERE id=?", [job_id])
                over = row is None or row["status"] not in ACTIVE
                chunk = b""
                if path.exists():
                    with open(path, "rb") as fh:
                        fh.seek(offset)
                        chunk = fh.read(262144)
                if chunk:
                    idle = 0
                    offset += len(chunk)
                    text = decoder.decode(chunk)
                    mark = offset - len(decoder.getstate()[0])
                    yield f"id: {mark}\ndata: {json.dumps(text)}\n\n"
                    continue
                if over:
                    yield f"event: end\ndata: {json.dumps(row['status'] if row else 'deleted')}\n\n"
                    return
                idle += 1
                if idle % 50 == 0:
                    yield ": tunggu\n\n"
                await asyncio.sleep(0.3)

        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"X-Accel-Buffering": "no"})

    @app.get("/api/jobs/{job_id}/files/{name}")
    def job_file(job_id: int, name: str):
        folder = runner().jobs_dir / str(job_id)
        match = next((p for p in folder.glob("*") if p.name == name and p.is_file()
                      and not p.is_symlink()), None)
        if match is None:
            raise HTTPException(404, "Berkas tidak ditemukan.")
        return FileResponse(match, filename=f"rondanet-{job_id}-{name}",
                            media_type="application/octet-stream")

    @app.post("/api/jobs/{job_id}/cancel")
    async def cancel(job_id: int):
        if not await runner().cancel(job_id):
            raise HTTPException(409, "Tugas ini sudah selesai.")
        return {"ok": True}

    @app.delete("/api/jobs/{job_id}")
    async def delete_job(job_id: int):
        if not runner().delete(job_id):
            raise HTTPException(404, "Tugas tidak ditemukan.")
        return {"ok": True}

    # --- target --------------------------------------------------------------------------------

    @app.get("/api/scopes")
    def scopes():
        rows = db().all("SELECT * FROM scopes ORDER BY name, value")
        for r in rows:
            r["expired"] = is_expired(r)
        known = {r["value"] for r in rows}
        hints = [n for n in sysinfo.local_networks()
                 if n["value"] not in known and f"{n['value']}/32" not in known]
        return {"scopes": rows, "suggestions": hints}

    @app.post("/api/scopes")
    def add_scope(body: ScopeBody):
        if not body.confirmed:
            raise ScopeError("Nyatakan dulu bahwa Anda berhak menguji target ini.")
        if not body.basis.strip():
            raise ScopeError("Isi dasar izin, misalnya “milik sendiri” atau nomor surat tugas.")
        kind, value = normalise_scope(body.value)
        if db().one("SELECT 1 x FROM scopes WHERE value=?", [value]):
            raise ScopeError(f"{value} sudah ada di daftar.")
        return {"id": db().insert(
            "scopes", kind=kind, value=value, name=body.name.strip() or value,
            basis=body.basis.strip(), subdomains=int(body.subdomains and kind == "domain"),
            expires=body.expires.isoformat() if body.expires else None, created=now())}

    @app.delete("/api/scopes/{scope_id}")
    def delete_scope(scope_id: int):
        if not db().run("DELETE FROM scopes WHERE id=?", [scope_id]).rowcount:
            raise HTTPException(404, "Target tidak ditemukan.")
        return {"ok": True}

    # --- inventaris dan temuan -----------------------------------------------------------------

    @app.get("/api/hosts")
    def hosts():
        rows = db().all("SELECT * FROM hosts")
        services: dict[str, list] = {}
        for s in db().all("SELECT * FROM services ORDER BY proto, port"):
            services.setdefault(s["ip"], []).append(s)
        counts = {r["host"]: r["n"] for r in db().all(
            "SELECT host, COUNT(*) n FROM findings WHERE status='open' AND severity!='info' "
            "GROUP BY host")}
        for r in rows:
            r["services"], r["findings"] = services.get(r["ip"], []), counts.get(r["ip"], 0)
        return rows

    @app.patch("/api/hosts/{ip}")
    def label_host(ip: str, body: HostBody):
        if not db().update("hosts", ip, "ip", label=body.label.strip()):
            raise HTTPException(404, "Perangkat tidak ditemukan.")
        return {"ok": True}

    @app.delete("/api/hosts/{ip}")
    def delete_host(ip: str):
        if not db().run("DELETE FROM hosts WHERE ip=?", [ip]).rowcount:
            raise HTTPException(404, "Perangkat tidak ditemukan.")
        return {"ok": True}

    @app.get("/api/events")
    def events():
        return db().all("SELECT * FROM events ORDER BY id DESC LIMIT 200")

    @app.get("/api/findings")
    def findings():
        return report.collect(db(), status=None)["findings"]

    @app.patch("/api/findings/{fid}")
    def edit_finding(fid: int, body: FindingBody):
        values = body.model_dump(exclude_none=True)
        if values and not db().update("findings", fid, **values):
            raise HTTPException(404, "Temuan tidak ditemukan.")
        return {"ok": True}

    @app.get("/api/report")
    def make_report(format: str = "html", job: int | None = None, host: str | None = None,
                    status: str = "open"):
        data = report.collect(db(), job, host, None if status == "all" else status)
        stem = f"laporan-rondanet-{date.today().isoformat()}" + (f"-tugas-{job}" if job else "")
        title = "Laporan keamanan jaringan" + (f": {host}" if host else "")
        attach = {"Content-Disposition": f'attachment; filename="{stem}.{format}"'}
        if format == "csv":
            return Response("\ufeff" + report.as_csv(data), media_type="text/csv", headers=attach)
        if format == "json":
            return JSONResponse(data, headers=attach)
        if format != "html":
            raise HTTPException(422, "Format laporan tidak dikenal.")
        return HTMLResponse(report.as_html(data, title), headers={
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
                                       "img-src data:; frame-ancestors 'none'"})

    # --- jadwal --------------------------------------------------------------------------------

    @app.get("/api/schedules")
    def schedules():
        rows = db().all("SELECT * FROM schedules ORDER BY id")
        for r in rows:
            r["title"] = TOOLS[r["tool"]].name if r["tool"] in TOOLS else r["tool"]
        return rows

    @app.post("/api/schedules")
    def add_schedule(body: ScheduleBody):
        ready = runner().prepare(body.tool, body.params)
        if ready.blocker:
            raise BlockedError(ready.blocker)
        return {"id": db().insert(
            "schedules", tool=body.tool, params=body.params, every_minutes=body.every_minutes,
            next_run=now(), created=now())}

    @app.patch("/api/schedules/{sid}")
    def toggle_schedule(sid: int, body: ToggleBody):
        if not db().update("schedules", sid, enabled=int(body.enabled)):
            raise HTTPException(404, "Jadwal tidak ditemukan.")
        return {"ok": True}

    @app.delete("/api/schedules/{sid}")
    def delete_schedule(sid: int):
        if not db().run("DELETE FROM schedules WHERE id=?", [sid]).rowcount:
            raise HTTPException(404, "Jadwal tidak ditemukan.")
        return {"ok": True}

    # --- rekaman, instaler, alat bantu ---------------------------------------------------------

    @app.put("/api/captures/{name}")
    async def upload(name: str, request: Request):
        stem = re.sub(r"[^A-Za-z0-9_-]+", "-", Path(name).stem).strip("-")[:60] or "rekaman"
        dest = runner().uploads / f"{stem}.pcap"
        if dest.exists():
            raise HTTPException(409, f"Sudah ada rekaman bernama {stem}. Ganti nama berkasnya.")
        size, tmp = 0, dest.with_suffix(".part")
        try:
            with open(tmp, "wb") as fh:
                async for chunk in request.stream():
                    if size == 0 and chunk and not chunk.startswith(PCAP_MAGIC):
                        raise HTTPException(422, "Berkas ini bukan pcap atau pcapng.")
                    size += len(chunk)
                    if size > MAX_UPLOAD:
                        raise HTTPException(413, "Berkas lebih besar dari 200 MB.")
                    fh.write(chunk)
            if not size:
                raise HTTPException(422, "Berkas kosong.")
            tmp.rename(dest)
        finally:
            tmp.unlink(missing_ok=True)
        return {"capture": f"unggahan-{dest.name}"}

    @app.get("/api/installer")
    def installer_state():
        return {
            "manager": installer.manager(), "groups": GROUPS,
            "can_install": config.can_sudo_silently(),
            "items": [asdict(i) for i in installer.survey(check_repo=True)],
        }

    @app.post("/api/installer")
    async def run_installer(body: InstallBody):
        unknown = [t for t in body.tools if t not in TOOLS or TOOLS[t].binary is None]
        if unknown:
            raise HTTPException(422, "Tool tidak dikenal.")
        if not await asyncio.to_thread(config.can_sudo_silently):
            raise BlockedError("Pemasangan butuh hak root. Salin perintahnya ke terminal.")
        return {"job": runner().submit_install(body.tools)}

    @app.post("/api/utils/{name}")
    def util(name: str, body: UtilBody):
        try:
            match name:
                case "subnet":
                    return utils.subnet(body.text, body.split)
                case "hash":
                    return {"rows": utils.hashes(body.text)}
                case "identify":
                    return {"matches": utils.identify(body.text)}
                case "codec":
                    return {"text": utils.codec(body.text, body.op)}
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        raise HTTPException(404, "Alat tidak dikenal.")

    return app
