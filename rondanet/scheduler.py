"""Pemindaian berkala. Izin target diperiksa ulang setiap kali jadwal berjalan."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone

from .db import Database
from .runner import ACTIVE, BlockedError, Runner
from .toolspec import ParamError

log = logging.getLogger("rondanet")


def _iso(when: datetime) -> str:
    return when.isoformat(timespec="seconds")


def next_after(minutes: int, at: datetime | None = None) -> str:
    return _iso((at or datetime.now(timezone.utc)) + timedelta(minutes=minutes))


def tick(db: Database, runner: Runner, at: datetime | None = None) -> list[int]:
    at = at or datetime.now(timezone.utc)
    started = []
    for item in db.all("SELECT * FROM schedules WHERE enabled=1 AND next_run<=?", [_iso(at)]):
        values = {"next_run": next_after(item["every_minutes"], at), "last_error": None}
        last = db.one("SELECT status FROM jobs WHERE id=?", [item["last_job"]])
        if last and last["status"] in ACTIVE:
            values["last_error"] = "Dilewati karena pemindaian sebelumnya belum selesai."
        else:
            try:
                values["last_job"] = runner.submit(item["tool"], item["params"], item["id"])
                started.append(values["last_job"])
            except (BlockedError, ParamError) as exc:
                values["last_error"] = str(exc)
        db.update("schedules", item["id"], **values)
    return started


async def loop(db: Database, runner: Runner, every: float = 15) -> None:
    while True:
        try:
            tick(db, runner)
        except Exception:
            log.exception("Penjadwal gagal pada satu putaran")
        await asyncio.sleep(every)
