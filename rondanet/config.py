"""Lokasi data dan hak akses proses."""

from __future__ import annotations

import functools
import os
import shutil
import subprocess
from pathlib import Path

CAP_NET_ADMIN = 12
CAP_NET_RAW = 13

# Banyak tool jaringan berada di sbin, yang sering tidak ada di PATH pengguna biasa.
EXTRA_PATHS = ["/usr/local/sbin", "/usr/sbin", "/sbin", "/usr/local/bin", "/usr/bin", "/bin"]


def data_dir() -> Path:
    base = os.environ.get("RONDANET_DATA")
    if base:
        path = Path(base)
    else:
        xdg = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
        path = Path(xdg) / "rondanet"
    path.mkdir(parents=True, exist_ok=True)
    path.chmod(0o700)  # hasil pemindaian adalah data sensitif
    return path


def search_path() -> str:
    parts = [p for p in os.environ.get("PATH", "").split(os.pathsep) if p]
    return os.pathsep.join(parts + [p for p in EXTRA_PATHS if p not in parts])


def which(binary: str) -> str | None:
    return shutil.which(binary, path=search_path())


def is_root() -> bool:
    return os.geteuid() == 0


def effective_caps() -> int:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("CapEff:"):
                return int(line.split()[1], 16)
    except (OSError, ValueError):
        pass
    return 0


def has_raw_net() -> bool:
    """Benar bila proses ini (dan anaknya) boleh memakai raw socket."""
    caps = effective_caps()
    return bool(caps >> CAP_NET_RAW & 1 and caps >> CAP_NET_ADMIN & 1)


def can_sudo_silently() -> bool:
    if is_root():
        return True
    sudo = which("sudo")
    if not sudo:
        return False
    try:
        return (
            subprocess.run([sudo, "-n", "true"], capture_output=True, timeout=5).returncode == 0
        )
    except (OSError, subprocess.TimeoutExpired):
        return False


@functools.lru_cache
def _line_buffer_env() -> dict[str, str]:
    """Variabel yang dipasang perintah stdbuf, agar baris perintah yang terlihat tetap bersih."""
    stdbuf = which("stdbuf")
    if not stdbuf:
        return {}
    out = subprocess.run([stdbuf, "-oL", "env"], capture_output=True, text=True).stdout
    pairs = (ln.split("=", 1) for ln in out.splitlines() if "=" in ln)
    return {k: v for k, v in pairs if k in ("LD_PRELOAD", "_STDBUF_O")}


def child_env(line_buffered: bool = False) -> dict[str, str]:
    """Lingkungan untuk tool yang dijalankan: seminimal mungkin, tanpa warna terminal."""
    keep = ("HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TZ", "XDG_DATA_HOME", "RONDANET_DATA",
            "SSL_CERT_FILE", "PYTHONPATH", "VIRTUAL_ENV")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.setdefault("LANG", "C.UTF-8")
    env.update(PATH=search_path(), TERM="dumb", NO_COLOR="1", COLUMNS="160", PYTHONUNBUFFERED="1")
    if has_raw_net() and not is_root():
        env["NMAP_PRIVILEGED"] = "1"
    if line_buffered:
        env.update(_line_buffer_env())
    return env
