"""Pemasang tool. Katalog di rondanet/tools adalah satu-satunya sumber nama paket."""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass

from . import config
from .runner import find_binary
from .tools import TOOLS

MANAGERS = {
    "apt": {"bin": "apt-get", "refresh": ["apt-get", "update"],
            "install": ["apt-get", "install", "-y", "--no-install-recommends"]},
    "dnf": {"bin": "dnf", "refresh": None, "install": ["dnf", "install", "-y"]},
    "pacman": {"bin": "pacman", "refresh": None,
               # -Syu, bukan -Sy: Arch tidak mendukung pembaruan sebagian.
               "install": ["pacman", "-Syu", "--needed", "--noconfirm"]},
}


@dataclass
class Item:
    tool: str
    name: str
    group: str
    installed: str | None
    packages: list[str]
    available: bool | None
    note: str


def manager() -> str | None:
    return next((n for n, m in MANAGERS.items() if config.which(m["bin"])), None)


def _available(pm: str, packages: list[str]) -> bool:
    env = {**os.environ, "LC_ALL": "C", "PATH": config.search_path()}

    def ok(pkg: str) -> bool:
        if pm == "apt":
            res = subprocess.run(["apt-cache", "policy", pkg], capture_output=True, text=True,
                                 env=env)
            return "Candidate:" in res.stdout and "Candidate: (none)" not in res.stdout
        cmd = ["dnf", "-q", "info", pkg] if pm == "dnf" else ["pacman", "-Si", pkg]
        return subprocess.run(cmd, capture_output=True, env=env).returncode == 0

    return all(ok(p) for p in packages)


def survey(check_repo: bool = False) -> list[Item]:
    pm = manager()
    out = []
    for tool in TOOLS.values():
        if tool.binary is None:
            continue
        path = find_binary(tool)
        packages = tool.packages.get(pm or "", [])
        available = None
        if path is None and check_repo and pm:
            available = bool(packages) and _available(pm, packages)
        out.append(Item(tool.id, tool.name, tool.group, path, packages, available,
                        tool.install_note))
    return out


def _run(cmd: list[str], interactive: bool) -> int:
    prefix: list[str] = []
    if not config.is_root():
        prefix = ["sudo"] if interactive else ["sudo", "-n"]
    if "apt-get" in cmd[0]:
        prefix += ["env", "DEBIAN_FRONTEND=noninteractive"]
    print("$", " ".join(prefix + cmd), flush=True)
    try:
        return subprocess.run(prefix + cmd, stdin=None if interactive else subprocess.DEVNULL,
                              env={**os.environ, "PATH": config.search_path()}).returncode
    except FileNotFoundError as exc:
        print(f"Tidak ditemukan: {exc.filename}")
        return 127


def install(ids: list[str], interactive: bool = True, dry_run: bool = False) -> int:
    pm = manager()
    if pm is None:
        print("Pengelola paket tidak dikenal. RondaNet mendukung apt, dnf, dan pacman.")
        return 2
    if not dry_run and not config.is_root() and not interactive and not config.can_sudo_silently():
        print("Pemasangan butuh hak root. Jalankan di terminal:\n  rondanet install-tools --tools "
              + ",".join(ids))
        return 1
    spec = MANAGERS[pm]
    if spec["refresh"] and not dry_run and _run(spec["refresh"], interactive) != 0:
        print("Daftar paket gagal diperbarui. Melanjutkan dengan daftar yang ada.")

    wanted = [i for i in survey() if i.tool in ids]
    todo, missing = [], []
    for item in wanted:
        if item.installed:
            print(f"  sudah ada   {item.name} ({item.installed})")
        elif not item.packages or not _available(pm, item.packages):
            missing.append(item)
        else:
            todo.append(item)
    packages = list(dict.fromkeys(p for i in todo for p in i.packages))
    if dry_run:
        print("  akan dipasang:", " ".join(packages) or "tidak ada")
    elif packages and _run(spec["install"] + packages, interactive) != 0:
        # Satu paket bermasalah tidak boleh menggagalkan yang lain.
        print("Pemasangan sekaligus gagal. Mencoba satu per satu.")
        for item in todo:
            _run(spec["install"] + item.packages, interactive)

    failed = []
    if not dry_run:
        print()
        for item in todo:
            path = find_binary(TOOLS[item.tool])
            print(f"  {'terpasang ' if path else 'GAGAL     '}  {item.name}")
            if not path:
                failed.append(item)
    for item in missing:
        print(f"  tidak ada di repositori distro ini: {item.name}. {item.note}".rstrip())
    return 1 if failed else 0
