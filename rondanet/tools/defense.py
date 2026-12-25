"""Pertahanan: memeriksa mesin tempat RondaNet berjalan. Tidak ada yang diubah."""

from __future__ import annotations

from .. import parsers
from ..toolspec import Command, Context, Param, Tool
from .common import builtin, pkg

FINDINGS = lambda c, out: parsers.builtin_json(c.file("findings.json"))  # noqa: E731


def hardening(c: Context) -> Command:
    return builtin("hardening", c)


def authlog(c: Context) -> Command:
    cmd = builtin("authlog", c)
    cmd.add("--hours", c["hours"], why="Rentang waktu yang diperiksa")
    return cmd.add("--threshold", c["threshold"], why="Jumlah gagal yang dianggap serangan")


def arpwatch(c: Context) -> Command:
    cmd = builtin("arpwatch", c)
    return cmd.add("--seconds", c["seconds"], why="Lama pemantauan tabel ARP")


def ss(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Pembaca soket kernel")
    if c["view"] == "listen":
        cmd.add("-tulpn", why="TCP dan UDP, hanya yang mendengarkan, dengan nama proses")
    elif c["view"] == "established":
        cmd.add("-tupn", "state", "established", why="Koneksi TCP dan UDP yang sedang berjalan")
    else:
        cmd.add("-s", why="Ringkasan jumlah soket")
    return cmd


def nft(c: Context) -> Command:
    return (Command().add(c.binary, why="Pengelola firewall nftables")
            .add("-a", why="Tampilkan nomor handle tiap aturan")
            .add("list", "ruleset", why="Baca seluruh aturan. Tidak ada yang diubah"))


def lynis(c: Context) -> Command:
    cmd = Command(ok_codes=None).add(c.binary, "audit", "system", why="Audit seluruh sistem")
    cmd.add("--quick", why="Jangan berhenti menunggu tombol")
    cmd.add("--no-colors", why="Tanpa kode warna")
    cmd.add("--report-file", c.file("lynis.dat"), why="Hasil terstruktur")
    return cmd.add("--log-file", c.file("lynis.log"), why="Log rinci")


def chkrootkit(c: Context) -> Command:
    return (Command(ok_codes=None).add(c.binary, why="Pemeriksa tanda rootkit")
            .add("-q", why="Tampilkan hanya yang mencurigakan"))


def fail2ban(c: Context) -> Command:
    cmd = Command().add(c.binary, "status", why="Baca status fail2ban")
    return cmd.add(c["jail"], why="Rincian satu jail") if c["jail"] else cmd


TOOLS = [
    Tool(
        id="hardening", name="Audit pengerasan", category="pertahanan", scoped=False,
        summary="Periksa kernel, SSH, akun, firewall, dan port terbuka di mesin ini.",
        build=hardening, timeout=120, parse=FINDINGS,
        learn={
            "what": "Membaca berkas konfigurasi dan parameter kernel, lalu membandingkannya dengan "
                    "praktik yang umum dianjurkan seperti CIS Benchmark.",
            "read": ["LULUS, GAGAL, atau LEWATI bila berkasnya tidak bisa dibaca.",
                     "Nilai tiap saran sesuai fungsi mesin. Router memang perlu ip_forward."],
            "docs": "https://www.cisecurity.org/cis-benchmarks",
        },
    ),
    Tool(
        id="authlog", name="Log login", category="pertahanan", scoped=False,
        summary="Temukan percobaan menebak kata sandi SSH dan login yang berhasil sesudahnya.",
        build=authlog, timeout=180, parse=FINDINGS,
        params=[Param("hours", "Rentang (jam)", "int", 24, min=1, max=720),
                Param("threshold", "Batas gagal per IP", "int", 10, min=3, max=1000)],
        learn={
            "what": "Membaca /var/log/auth.log, /var/log/secure, atau journald.",
            "read": ["Banyak gagal dari satu IP adalah hal biasa di server publik.",
                     "Login berhasil dari IP yang sebelumnya banyak gagal harus segera diperiksa."],
            "docs": "https://www.openssh.com/manual.html",
        },
    ),
    Tool(
        id="arpwatch", name="Pantau ARP", category="pertahanan", scoped=False,
        summary="Deteksi ARP spoofing dengan mengamati perubahan MAC, terutama gateway.",
        build=arpwatch, timeout=3700, parse=FINDINGS,
        params=[Param("seconds", "Durasi (detik)", "int", 60, min=5, max=3600)],
        learn={
            "what": "Penyerang di jaringan lokal bisa mengaku sebagai gateway agar lalu lintas "
                    "melewati mesinnya. Tandanya, MAC gateway tiba-tiba berubah.",
            "read": ["Satu MAC untuk banyak IP bisa wajar pada router atau mesin virtual.",
                     "MAC gateway yang berubah tanpa penggantian perangkat adalah tanda bahaya."],
            "docs": "https://datatracker.ietf.org/doc/html/rfc826",
        },
    ),
    Tool(
        id="ss", name="Soket (ss)", category="pertahanan", binary="ss", scoped=False,
        summary="Lihat port yang mendengarkan dan koneksi aktif beserta prosesnya.",
        build=ss, timeout=30, packages=pkg("iproute2", "iproute", "iproute2"),
        params=[Param("view", "Tampilan", "choice", "listen", choices=[
            ("listen", "Port yang mendengarkan"), ("established", "Koneksi aktif"),
            ("summary", "Ringkasan")])],
        learn={
            "what": "Mengambil data soket langsung dari kernel lewat netlink.",
            "read": ["127.0.0.1 hanya bisa diakses mesin ini. 0.0.0.0 dan [::] terbuka ke jaringan.",
                     "Nama proses milik pengguna lain hanya terlihat oleh root."],
            "docs": "https://man7.org/linux/man-pages/man8/ss.8.html",
        },
    ),
    Tool(
        id="nft", name="Aturan firewall", category="pertahanan", binary="nft", scoped=False,
        summary="Baca seluruh aturan nftables yang aktif.",
        build=nft, needs="raw", timeout=30, packages=pkg("nftables", "nftables", "nftables"),
        learn={
            "what": "nftables menyaring paket di kernel. ufw, firewalld, dan iptables-nft menulis "
                    "aturannya ke tempat yang sama.",
            "read": ["Kosong berarti tidak ada firewall aktif di mesin ini.",
                     "Perhatikan policy pada chain input. “drop” lebih aman daripada “accept”."],
            "docs": "https://wiki.nftables.org/",
        },
    ),
    Tool(
        id="lynis", name="Lynis", category="pertahanan", binary="lynis", scoped=False,
        summary="Audit keamanan sistem yang menyeluruh, lebih dari 200 pemeriksaan.",
        build=lynis, timeout=1800, group="lanjutan",
        parse=lambda c, out: parsers.lynis_report(c.file("lynis.dat")),
        packages=pkg("lynis", "lynis", "lynis"),
        learn={
            "what": "Skrip shell yang memeriksa boot, akun, layanan, izin berkas, dan lainnya.",
            "read": ["Hardening index adalah angka pembanding untuk mesin yang sama dari waktu ke "
                     "waktu, bukan nilai mutlak.",
                     "Tanpa root, sebagian pemeriksaan dilewati."],
            "docs": "https://cisofy.com/documentation/lynis/",
        },
    ),
    Tool(
        id="chkrootkit", name="chkrootkit", category="pertahanan", binary="chkrootkit",
        scoped=False, summary="Cari jejak rootkit yang dikenal di mesin ini.",
        build=chkrootkit, needs="root", timeout=1800, group="lanjutan",
        parse=lambda c, out: parsers.chkrootkit(out),
        packages=pkg("chkrootkit", "chkrootkit", None),
        learn={
            "what": "Memeriksa tanda pada berkas sistem dan membandingkan daftar proses dari "
                    "beberapa sumber.",
            "read": ["Positif palsu sering terjadi. Periksa sebelum memasang ulang.",
                     "Hasil bersih tidak membuktikan mesin aman, karena rootkit bisa berbohong "
                     "kepada pemeriksanya."],
            "docs": "http://www.chkrootkit.org/",
        },
    ),
    Tool(
        id="fail2ban", name="Status fail2ban", category="pertahanan", binary="fail2ban-client",
        scoped=False, summary="Lihat IP yang sedang diblokir fail2ban.",
        build=fail2ban, needs="root", timeout=30, group="layanan",
        packages=pkg("fail2ban", "fail2ban", "fail2ban"),
        params=[Param("jail", "Jail", "text", pattern=r"[A-Za-z0-9_-]+",
                      help="Kosongkan untuk melihat semua jail. Contoh: sshd.")],
        learn={
            "what": "fail2ban membaca log dan memblokir IP yang berulang kali gagal login.",
            "read": ["Currently banned: IP yang sedang diblokir.",
                     "Pastikan IP kantor Anda ada di ignoreip agar tidak memblokir diri sendiri."],
            "docs": "https://github.com/fail2ban/fail2ban/wiki",
        },
    ),
]
