"""Audit pengerasan mesin ini. Hanya membaca, tidak mengubah apa pun."""

from __future__ import annotations

import glob
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

import psutil

from ..config import child_env, which
from ..results import Finding
from .base import parser, save

HOST = "mesin ini"


@dataclass
class Check:
    area: str
    title: str
    passed: bool | None  # None: tidak bisa diperiksa
    severity: str = "low"
    detail: str = ""
    fix: str = ""


SYSCTL = [
    # (kunci, nilai yang diterima, tingkat, judul)
    ("net.ipv4.conf.all.accept_redirects", ("0",), "medium", "Menolak ICMP redirect"),
    ("net.ipv4.conf.all.send_redirects", ("0",), "low", "Tidak mengirim ICMP redirect"),
    ("net.ipv4.conf.all.accept_source_route", ("0",), "medium", "Menolak source routing"),
    ("net.ipv4.conf.all.rp_filter", ("1", "2"), "medium", "Reverse path filter aktif"),
    ("net.ipv4.tcp_syncookies", ("1", "2"), "medium", "SYN cookies aktif"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", ("1",), "low", "Mengabaikan ping broadcast"),
    ("net.ipv4.ip_forward", ("0",), "low", "Penerusan paket mati (kecuali router)"),
    ("kernel.randomize_va_space", ("2",), "medium", "ASLR penuh"),
    ("kernel.kptr_restrict", ("1", "2"), "low", "Alamat kernel disembunyikan"),
    ("kernel.dmesg_restrict", ("1",), "low", "dmesg dibatasi untuk root"),
    ("fs.protected_symlinks", ("1",), "medium", "Perlindungan symlink aktif"),
    ("fs.protected_hardlinks", ("1",), "medium", "Perlindungan hardlink aktif"),
]


def check_sysctl(root: Path = Path("/proc/sys")) -> list[Check]:
    out = []
    for key, good, sev, title in SYSCTL:
        try:
            value = (root / key.replace(".", "/")).read_text().strip()
        except OSError:
            out.append(Check("Kernel", title, None, detail=key))
            continue
        out.append(Check("Kernel", title, value in good, sev, f"{key} = {value}",
                         f"Tulis “{key} = {good[0]}” di /etc/sysctl.d/99-rondanet.conf lalu "
                         "jalankan sysctl --system."))
    return out


def parse_sshd(texts: list[str]) -> dict[str, str]:
    """sshd memakai nilai pertama yang ditemukan. Blok Match dilewati."""
    conf: dict[str, str] = {}
    for text in texts:
        for line in text.splitlines():
            m = re.match(r"\s*([A-Za-z]+)[\s=]+\"?([^\"#]+)", line)
            if not m or line.lstrip().startswith("#"):
                continue
            if m[1].lower() == "match":
                break
            conf.setdefault(m[1].lower(), m[2].strip().lower())
    return conf


def judge_sshd(conf: dict[str, str]) -> list[Check]:
    fix = "Atur di /etc/ssh/sshd_config, uji dengan sshd -t, lalu muat ulang layanan ssh."
    root = conf.get("permitrootlogin", "prohibit-password")
    pw = conf.get("passwordauthentication", "yes")
    tries = conf.get("maxauthtries", "6")
    return [
        Check("SSH", "Login root dengan kata sandi dilarang", root != "yes", "high",
              f"PermitRootLogin {root}", f"PermitRootLogin no. {fix}"),
        Check("SSH", "Login hanya dengan kunci", pw == "no", "medium",
              f"PasswordAuthentication {pw}",
              f"Pastikan kunci Anda sudah berfungsi, lalu PasswordAuthentication no. {fix}"),
        Check("SSH", "Kata sandi kosong ditolak", conf.get("permitemptypasswords", "no") == "no",
              "critical", "", f"PermitEmptyPasswords no. {fix}"),
        Check("SSH", "Percobaan login dibatasi", tries.isdigit() and int(tries) <= 6, "low",
              f"MaxAuthTries {tries}", f"MaxAuthTries 4. {fix}"),
        Check("SSH", "X11 forwarding mati", conf.get("x11forwarding", "no") == "no", "low", "",
              f"X11Forwarding no. {fix}"),
    ]


def check_ssh() -> list[Check]:
    main = Path("/etc/ssh/sshd_config")
    if not main.exists():
        return [Check("SSH", "Server SSH tidak terpasang", True)]
    try:
        # Berkas drop-in di-Include dari baris pertama pada distro modern, jadi menang lebih dulu.
        parts = [Path(p).read_text() for p in sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf"))]
        return judge_sshd(parse_sshd(parts + [main.read_text()]))
    except OSError as exc:
        return [Check("SSH", "Konfigurasi SSH", None, detail=str(exc))]


def check_accounts(passwd: str, shadow: str | None) -> list[Check]:
    roots = [ln.split(":")[0] for ln in passwd.splitlines()
             if ln.count(":") >= 6 and ln.split(":")[2] == "0"]
    out = [Check("Akun", "Hanya root yang memiliki UID 0", roots == ["root"], "critical",
                 ", ".join(roots), "Hapus atau ubah UID akun selain root.")]
    if shadow is None:
        out.append(Check("Akun", "Tidak ada kata sandi kosong", None,
                         detail="/etc/shadow hanya bisa dibaca root"))
    else:
        empty = [ln.split(":")[0] for ln in shadow.splitlines()
                 if ":" in ln and ln.split(":")[1] == ""]
        out.append(Check("Akun", "Tidak ada kata sandi kosong", not empty, "critical",
                         ", ".join(empty), "Kunci akun dengan passwd -l NAMA."))
    return out


def check_firewall() -> Check:
    title = "Firewall memfilter lalu lintas masuk"
    nft = which("nft")
    if nft:
        res = subprocess.run([nft, "list", "ruleset"], capture_output=True, text=True, timeout=10,
                             env=child_env())
        if res.returncode == 0:
            ok = bool(re.search(r"hook input", res.stdout)) and \
                bool(re.search(r"policy drop|\b(drop|reject)\b", res.stdout))
            return Check("Firewall", title, ok, "high", "",
                         "Aktifkan ufw, firewalld, atau nftables dengan kebijakan bawaan drop. "
                         "Izinkan SSH lebih dulu agar tidak terkunci di luar.")
    return Check("Firewall", title, None, detail="Butuh hak CAP_NET_ADMIN untuk membaca aturan")


def check_listeners() -> Check:
    title = "Tidak ada layanan berisiko yang terbuka ke jaringan"
    risky = {23: "telnet", 21: "ftp", 111: "rpcbind", 2375: "docker", 3306: "mysql",
             5432: "postgresql", 6379: "redis", 9200: "elasticsearch", 11211: "memcached",
             27017: "mongodb"}
    try:
        conns = psutil.net_connections("inet")
    except psutil.Error:
        return Check("Layanan", title, None)
    bad = sorted({c.laddr.port for c in conns if c.status == psutil.CONN_LISTEN
                  and c.laddr.ip in ("0.0.0.0", "::") and c.laddr.port in risky})
    return Check("Layanan", title, not bad, "high",
                 ", ".join(f"{risky[p]} ({p})" for p in bad),
                 "Ikat layanan ke 127.0.0.1 atau batasi sumbernya di firewall.")


def check_files() -> list[Check]:
    out = []
    for path, limit in (("/etc/passwd", 0o644), ("/etc/shadow", 0o640), ("/etc/sudoers", 0o440)):
        try:
            mode = Path(path).stat().st_mode & 0o777
        except OSError:
            continue
        out.append(Check("Berkas", f"Izin {path} tepat", not mode & ~limit, "high",
                         f"mode {mode:o}", f"chmod {limit:o} {path}"))
    return out


def check_updates() -> Check:
    title = "Pembaruan keamanan otomatis aktif"
    apt = Path("/etc/apt/apt.conf.d")
    if apt.is_dir():
        text = "\n".join(p.read_text(errors="replace") for p in apt.iterdir()
                         if p.is_file() and not p.name.endswith((".dpkg-old", ".bak")))
        ok = bool(re.search(r'^\s*APT::Periodic::Unattended-Upgrade\s+"[1-9]', text, re.M))
        return Check("Pembaruan", title, ok, "medium", "",
                     "Pasang unattended-upgrades lalu jalankan dpkg-reconfigure "
                     "unattended-upgrades.")
    return Check("Pembaruan", title, None, detail="Hanya diperiksa di distro berbasis apt")


def run_checks() -> list[Check]:
    try:
        shadow = Path("/etc/shadow").read_text()
    except OSError:
        shadow = None
    return [*check_sysctl(), *check_ssh(), *check_accounts(Path("/etc/passwd").read_text(), shadow),
            check_firewall(), check_listeners(), *check_files(), check_updates()]


def main() -> int:
    args = parser(__doc__).parse_args()
    checks, area = run_checks(), None
    for c in checks:
        if c.area != area:
            area = c.area
            print(f"\n{area}")
        mark = {True: "LULUS ", False: "GAGAL ", None: "LEWATI"}[c.passed]
        print(f"  {mark}  {c.title}" + (f"  ({c.detail})" if c.detail else ""))
    judged = [c for c in checks if c.passed is not None]
    print(f"\n{sum(bool(c.passed) for c in judged)} dari {len(judged)} pemeriksaan lulus, "
          f"{len(checks) - len(judged)} dilewati.")
    save(args.out, [Finding(c.severity, f"Belum terpenuhi: {c.title}", HOST, None, c.detail, c.fix)
                    for c in checks if c.passed is False])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
