"""Cari serangan penebakan kata sandi di log SSH mesin ini."""

from __future__ import annotations

import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from ..config import child_env, which
from ..results import Finding
from .base import parser, save

LOGS = ("/var/log/auth.log", "/var/log/secure")
FAIL = re.compile(r"sshd(?:-session)?\[\d+\]: Failed \S+ for (?:invalid user )?(.*?) from "
                  r"([0-9a-fA-F.:]+) port")
OK = re.compile(r"sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from ([0-9a-fA-F.:]+) port")
REPEAT = re.compile(r"message repeated (\d+) times: \[ ?(.*)\]")


def _when(line: str, now: datetime) -> datetime | None:
    """Kenali cap waktu ISO (rsyslog baru, journalctl) dan gaya lama “Jan  2 03:04:05”."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", line)
    if m:
        return datetime.fromisoformat(m[1])
    try:
        when = datetime.strptime(f"{now.year} {line[:15]}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
    # Format lama tidak memuat tahun. Tanggal di masa depan berarti tahun lalu.
    return when.replace(year=now.year - 1) if when > now + timedelta(days=1) else when


def analyse(lines, hours: int, threshold: int, now: datetime | None = None):
    now = now or datetime.now()
    since = now - timedelta(hours=hours)
    fails, users, wins = Counter(), defaultdict(Counter), []
    suspicious = []
    for line in lines:
        when = _when(line, now)
        if when is None or when < since:
            continue
        times = 1
        rep = REPEAT.search(line)
        if rep:
            times = int(rep[1])
            line = re.sub(r"message repeated.*", rep[2], line)
        if m := FAIL.search(line):
            fails[m[2]] += times
            users[m[2]][m[1] or "(kosong)"] += times
        elif m := OK.search(line):
            wins.append((when, m[1], m[2], m[3]))
            if fails[m[3]] >= threshold:
                suspicious.append((when, m[2], m[3], fails[m[3]]))
    findings = [
        Finding("critical", f"Login berhasil sebagai {user} setelah banyak kegagalan", ip, 22,
                f"{count} kali gagal sebelum berhasil pada {when:%Y-%m-%d %H:%M}.",
                "Tanyakan ke pemilik akun. Bila bukan dia, putuskan sesinya, ganti kata sandi dan "
                "kunci SSH, lalu periksa mesin ini.")
        for when, user, ip, count in suspicious]
    findings += [
        Finding("medium", "Penebakan kata sandi SSH", ip, 22,
                f"{n} kali gagal. Nama yang dicoba: "
                + ", ".join(u for u, _ in users[ip].most_common(8)) + ".",
                "Blokir IP ini, pasang fail2ban, dan matikan login dengan kata sandi.")
        for ip, n in fails.most_common(50) if n >= threshold]
    return fails, users, wins, findings


def read_lines(hours: int) -> tuple[str, list[str]] | None:
    for name in LOGS:
        try:
            rotated = Path(name + ".1")
            text = rotated.read_text(errors="replace") if rotated.exists() else ""
            return name, (text + Path(name).read_text(errors="replace")).splitlines()
        except OSError:
            continue
    ctl = which("journalctl")
    if ctl:
        res = subprocess.run(
            [ctl, "--no-pager", "-o", "short-iso", "-t", "sshd", "-t", "sshd-session", "--since",
             f"-{hours}h"], capture_output=True, text=True, timeout=120, env=child_env())
        lines = [ln for ln in res.stdout.splitlines() if "]: " in ln]
        if lines:
            return "journald", lines
    return None


def main() -> int:
    ap = parser(__doc__)
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--threshold", type=int, default=10)
    args = ap.parse_args()
    source = read_lines(args.hours)
    if source is None:
        print("Log SSH tidak ditemukan atau tidak bisa dibaca. Bila log-nya ada, tambahkan "
              "pengguna ini ke grup adm atau systemd-journal, lalu masuk ulang.", file=sys.stderr)
        return 1
    name, lines = source
    fails, users, wins, findings = analyse(lines, args.hours, args.threshold)
    print(f"Sumber: {name}, {args.hours} jam terakhir\n")
    print(f"Gagal login: {sum(fails.values())} dari {len(fails)} alamat")
    for ip, n in fails.most_common(20):
        print(f"  {n:>6}  {ip:<40}{', '.join(u for u, _ in users[ip].most_common(5))}")
    print(f"\nLogin berhasil: {len(wins)}")
    for when, method, user, ip in wins[-20:]:
        print(f"  {when:%Y-%m-%d %H:%M}  {user:<16}{ip:<40}{method}")
    save(args.out, findings)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
