"""Menyusun, memeriksa, dan menjalankan tool sebagai proses anak."""

from __future__ import annotations

import asyncio
import logging
import os
import re
import shutil
import signal
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import psutil

from . import config, inventory
from .db import Database, now
from .scope import ScopeError, Target, require_scope
from .toolspec import Command, Context, ParamError, Tool, validate
from .tools import TOOLS

log = logging.getLogger("rondanet")

MAX_OUTPUT = 8 * 1024 * 1024
ANSI = re.compile(rb"\x1b\[[0-9;?]*[A-Za-z]")
ACTIVE = ("queued", "running")


class BlockedError(Exception):
    """Tugas tidak bisa dijalankan. Pesannya menjelaskan apa yang harus dilakukan pengguna."""


@dataclass
class Prepared:
    tool: Tool
    params: dict[str, Any]
    target: Target | None
    command: Command
    context: Context
    use_sudo: bool
    blocker: str | None  # alasan tugas belum bisa dijalankan


def find_binary(tool: Tool) -> str | None:
    if tool.binary is None:
        return sys.executable
    return next((p for p in map(config.which, tool.binary.split("|")) if p), None)


class Runner:
    def __init__(self, db: Database, data: Path, parallel: int = 3):
        self.db, self.data = db, data
        self.jobs_dir, self.uploads = data / "jobs", data / "uploads"
        self.jobs_dir.mkdir(exist_ok=True)
        self.uploads.mkdir(exist_ok=True)
        self.slots = asyncio.Semaphore(parallel)
        self.tasks: dict[int, asyncio.Task] = {}
        self.procs: dict[int, asyncio.subprocess.Process] = {}
        self.cancelled: set[int] = set()
        self._sudo: tuple[float, bool] = (0.0, False)
        # Tugas yang tertinggal dari proses lama tidak mungkin masih berjalan.
        db.run("UPDATE jobs SET status='failed', finished=?, message='Aplikasi berhenti saat tugas "
               "ini berjalan.' WHERE status IN ('queued','running')", [now()])

    # --- persiapan -----------------------------------------------------------------------------

    def captures(self) -> dict[str, Path]:
        found = {f"tugas-{p.parent.name}": p for p in self.jobs_dir.glob("*/rekaman.pcap")
                 if p.stat().st_size > 24}
        found.update({f"unggahan-{p.name}": p for p in self.uploads.glob("*.pcap*")})
        return found

    def _can_sudo(self) -> bool:
        at, value = self._sudo
        if time.monotonic() - at > 20 or not at:
            value = config.can_sudo_silently()
            self._sudo = (time.monotonic(), value)
        return value

    def prepare(self, tool_id: str, raw: dict[str, Any], workdir: Path | None = None) -> Prepared:
        tool = TOOLS.get(tool_id)
        if tool is None:
            raise ParamError("Tool tidak dikenal.")
        params, target = validate(tool, raw, sorted(psutil.net_if_addrs()), self.captures())
        binary = find_binary(tool)
        ctx = Context(params, target, workdir or self.jobs_dir / "ID",
                      binary or (tool.binary or "").split("|")[0])
        command = tool.build(ctx)

        blocker, use_sudo = None, False
        if target and tool.scoped:
            try:
                require_scope(self.db.all("SELECT * FROM scopes"), target)
            except ScopeError as exc:
                blocker = str(exc)
        if binary is None:
            blocker = f"{tool.name} belum terpasang. Pasang di halaman Instaler."
        need = tool.needs_for(params)
        if need and not config.is_root() and not (need == "raw" and config.has_raw_net()):
            use_sudo = self._can_sudo()
            if not use_sudo and blocker is None:
                blocker = ("Perlu hak raw socket. Tutup RondaNet, lalu jalankan lagi dengan: "
                           "rondanet serve --raw" if need == "raw" else
                           "Perlu hak root. Jalankan perintah ini sendiri di terminal: "
                           f"sudo {command.text}")
        return Prepared(tool, params, target, command, ctx, use_sudo, blocker)

    # --- siklus hidup --------------------------------------------------------------------------

    def submit(self, tool_id: str, raw: dict[str, Any], schedule_id: int | None = None) -> int:
        first = self.prepare(tool_id, raw)
        if first.blocker:
            raise BlockedError(first.blocker)
        job_id = self.db.insert(
            "jobs", tool=tool_id, title=first.tool.name,
            target=first.target.value if first.target else None, params=first.params, command={},
            status="queued", created=now(), schedule_id=schedule_id)
        workdir = self.jobs_dir / str(job_id)
        workdir.mkdir()
        ready = self.prepare(tool_id, raw, workdir)
        argv = (["sudo", "-n"] if ready.use_sudo else []) + ready.command.argv
        self.db.update("jobs", job_id, command={"argv": argv, "parts": ready.command.parts})
        self._start(job_id, self._execute(job_id, argv, ready.command, workdir, ready.tool.timeout,
                                          ready))
        return job_id

    def submit_install(self, tools: list[str]) -> int:
        argv = [sys.executable, "-m", "rondanet", "install-tools", "--yes", "--non-interactive",
                "--tools", ",".join(tools)]
        cmd = Command().add(*argv, why="Pasang paket lewat pengelola paket distro")
        job_id = self.db.insert("jobs", tool="installer", title="Instaler", target=None,
                                params={"tools": tools}, command={"argv": argv, "parts": cmd.parts},
                                status="queued", created=now())
        workdir = self.jobs_dir / str(job_id)
        workdir.mkdir()
        self._start(job_id, self._execute(job_id, argv, cmd, workdir, 3600, None))
        return job_id

    def _start(self, job_id: int, coro) -> None:
        task = asyncio.create_task(coro)
        self.tasks[job_id] = task
        task.add_done_callback(lambda _: self.tasks.pop(job_id, None))

    async def _execute(self, job_id: int, argv: list[str], command: Command, workdir: Path,
                       timeout: int, ready: Prepared | None) -> None:
        output = workdir / "output.txt"
        output.touch()
        try:
            async with self.slots:
                if job_id in self.cancelled:
                    self._finish(job_id, "cancelled", None, "Dibatalkan sebelum mulai.")
                    return
                self.db.update("jobs", job_id, status="running", started=now())
                env = config.child_env(bool(ready and ready.tool.line_buffered))
                code, timed_out = await self._spawn(job_id, argv, command, workdir, output, timeout,
                                                    env)
            message = None
            if job_id in self.cancelled:
                status, message = "cancelled", "Dihentikan pengguna. Hasil bisa tidak lengkap."
            elif timed_out:
                status, message = "timeout", f"Dihentikan setelah {timeout // 60} menit."
            elif command.ok_codes is None or code in command.ok_codes:
                status = "done"
            else:
                status, message = "failed", self._last_line(output) or f"Kode keluar {code}."
            if ready and ready.tool.parse:
                try:
                    await asyncio.to_thread(self._collect, job_id, ready, output)
                except Exception:  # keluaran tool pihak ketiga bisa berbentuk apa saja
                    log.exception("Gagal membaca hasil tugas %s", job_id)
                    message = message or "Hasil mentah tersimpan, tetapi temuannya gagal dibaca."
            self._finish(job_id, status, code, message)
        except asyncio.CancelledError:
            self._finish(job_id, "failed", None, "Aplikasi dihentikan saat tugas ini berjalan.")
            raise
        except Exception as exc:
            log.exception("Tugas %s gagal", job_id)
            self._finish(job_id, "failed", None, f"Tidak bisa dijalankan: {exc}")
        finally:
            self.cancelled.discard(job_id)

    async def _spawn(self, job_id: int, argv: list[str], command: Command, workdir: Path,
                     output: Path, timeout: int,
                     env: dict[str, str]) -> tuple[int, bool]:
        artifact = open(workdir / command.stdout_file, "wb") if command.stdout_file else None
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv, stdin=asyncio.subprocess.DEVNULL,
                stdout=artifact or asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE if artifact else asyncio.subprocess.STDOUT,
                cwd=workdir, env=env, start_new_session=True)
        finally:
            if artifact:
                artifact.close()
        self.procs[job_id] = proc
        pump = asyncio.create_task(self._pump(job_id, proc.stderr if artifact else proc.stdout,
                                              output))
        timed_out = False
        try:
            if job_id in self.cancelled:
                await self._kill(proc)
            try:
                await asyncio.wait_for(proc.wait(), timeout)
            except asyncio.TimeoutError:
                timed_out = True
                await self._kill(proc)
            try:
                await asyncio.wait_for(asyncio.shield(pump), 5)
            except asyncio.TimeoutError:  # cucu proses masih memegang pipa
                self._signal(proc, signal.SIGKILL)
            return proc.returncode, timed_out
        finally:
            if proc.returncode is None:
                self._signal(proc, signal.SIGKILL)
            pump.cancel()
            self.procs.pop(job_id, None)

    async def _pump(self, job_id: int, stream: asyncio.StreamReader, output: Path) -> None:
        size = 0
        with open(output, "ab", buffering=0) as fh:
            while chunk := await stream.read(65536):
                if size >= MAX_OUTPUT:
                    continue  # tetap dikuras agar proses tidak macet
                chunk = ANSI.sub(b"", chunk)
                fh.write(chunk)
                size += len(chunk)
                if size >= MAX_OUTPUT:
                    fh.write("\n[Keluaran dipotong pada 8 MB]\n".encode())
                    self.db.update("jobs", job_id, truncated=1)

    def _signal(self, proc: asyncio.subprocess.Process, sig: signal.Signals) -> None:
        try:
            os.killpg(proc.pid, sig)
        except ProcessLookupError:
            pass
        except PermissionError:  # proses berjalan sebagai root lewat sudo
            asyncio.create_task(asyncio.create_subprocess_exec(
                "sudo", "-n", "kill", f"-{sig.name[3:]}", "--", f"-{proc.pid}",
                stdin=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL))

    async def _kill(self, proc: asyncio.subprocess.Process) -> None:
        for sig, wait in ((signal.SIGINT, 3), (signal.SIGTERM, 3), (signal.SIGKILL, 5)):
            self._signal(proc, sig)
            try:
                await asyncio.wait_for(proc.wait(), wait)
                return
            except asyncio.TimeoutError:
                continue

    async def cancel(self, job_id: int) -> bool:
        if job_id not in self.tasks:
            return False
        self.cancelled.add(job_id)
        proc = self.procs.get(job_id)
        if proc:
            await self._kill(proc)
        return True

    async def shutdown(self) -> None:
        for proc in list(self.procs.values()):
            self._signal(proc, signal.SIGTERM)
        tasks = list(self.tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    # --- hasil ---------------------------------------------------------------------------------

    def _collect(self, job_id: int, ready: Prepared, output: Path) -> None:
        results = ready.tool.parse(ready.context, output.read_text(errors="replace"))
        if results:
            inventory.record(self.db, job_id, ready.tool.id, results)

    def _finish(self, job_id: int, status: str, code: int | None, message: str | None) -> None:
        self.db.update("jobs", job_id, status=status, exit_code=code, message=message,
                       finished=now())

    @staticmethod
    def _last_line(output: Path) -> str:
        with open(output, "rb") as fh:
            fh.seek(max(0, output.stat().st_size - 4096))
            lines = fh.read().decode(errors="replace").splitlines()
        return next((ln.strip()[:300] for ln in reversed(lines) if ln.strip()), "")

    def delete(self, job_id: int) -> bool:
        if job_id in self.tasks:
            raise BlockedError("Hentikan tugas ini sebelum menghapusnya.")
        shutil.rmtree(self.jobs_dir / str(int(job_id)), ignore_errors=True)
        return self.db.run("DELETE FROM jobs WHERE id=?", [job_id]).rowcount > 0
