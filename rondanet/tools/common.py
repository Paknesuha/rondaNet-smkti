from __future__ import annotations

import sys
from pathlib import Path

from ..toolspec import Command, Context, Param

DATA = Path(__file__).resolve().parent.parent / "data"

WORDLISTS = {
    "bawaan": str(DATA / "web-paths.txt"),
    "dirb": "/usr/share/dirb/wordlists/common.txt",
    "seclists": "/usr/share/seclists/Discovery/Web-Content/common.txt",
}


def pkg(apt: str, dnf: str | None = None, pacman: str | None = None) -> dict[str, list[str]]:
    """Nama paket per pengelola paket. Kosong berarti tidak diketahui tersedia."""
    out = {"apt": apt.split()}
    if dnf:
        out["dnf"] = dnf.split()
    if pacman:
        out["pacman"] = pacman.split()
    return out


def target_param(help: str, label: str = "Target") -> Param:
    return Param("target", label, "target", required=True, help=help)


def builtin(module: str, c: Context) -> Command:
    cmd = Command()
    cmd.add(sys.executable, "-m", f"rondanet.builtin.{module}", why="Modul bawaan RondaNet")
    cmd.add("--out", c.file("findings.json"), why="Simpan temuan untuk dibaca aplikasi")
    return cmd
