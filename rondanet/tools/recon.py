"""Informasi: DNS, registrasi domain, rute, dan identitas situs."""

from __future__ import annotations

from .. import parsers
from ..toolspec import Command, Context, Param, Profile, Tool
from .common import DATA, pkg, target_param

RECORDS = ["A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA", "DNSKEY", "PTR"]


def dig(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Klien DNS")
    if c["server"]:
        cmd.add(f"@{c['server']}", why="Tanya langsung ke server DNS ini")
    if c.target.kind == "ip":
        cmd.add("-x", c.target.value, why="Cari nama dari alamat IP (PTR)")
    else:
        cmd.add(c.target.value, c["record"], why="Nama dan jenis catatan yang dicari")
    if c["trace"]:
        cmd.add("+trace", why="Telusuri dari root server sampai server yang berwenang")
    if c["dnssec"]:
        cmd.add("+dnssec", why="Sertakan tanda tangan DNSSEC")
    return cmd


def whois(c: Context) -> Command:
    return (Command(ok_codes=None).add(c.binary, why="Basis data registrasi")
            .add(c.target.value, why="Domain atau IP"))


def traceroute(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Pelacak rute")
    if c.target.is_v6:
        cmd.add("-6", why="Target memakai IPv6")
    cmd.add("-n", why="Tampilkan IP tanpa mencari nama host")
    cmd.add("-w", "2", why="Tunggu balasan tiap hop paling lama 2 detik")
    cmd.add("-m", c["hops"], why="Batas jumlah hop")
    return cmd.add(c.target.value, why="Tujuan")


def mtr(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Gabungan ping dan traceroute")
    cmd.add("--report", "--report-wide", why="Jalankan sekali lalu cetak laporan")
    cmd.add("--report-cycles", c["cycles"], why="Jumlah ping per hop")
    cmd.add("--show-ips", why="Tampilkan nama sekaligus IP")
    return cmd.add(c.target.value, why="Tujuan")


def dnsrecon(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Enumerasi DNS")
    cmd.add("-d", c.target.value, why="Domain yang diperiksa")
    cmd.add("-t", c["mode"], why={
        "std": "Catatan standar: SOA, NS, A, AAAA, MX, SRV",
        "axfr": "Coba zone transfer di semua server NS",
        "brt": "Cari subdomain dari daftar kata"}[c["mode"]])
    if c["mode"] == "brt":
        cmd.add("-D", DATA / "subdomains.txt", why="Daftar kata bawaan RondaNet")
    if c["server"]:
        cmd.add("-n", c["server"], why="Server DNS yang ditanya")
    return cmd.add("-j", c.file("dns.json"), why="Hasil terstruktur")


def whatweb(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Pengenal teknologi situs")
    cmd.add("--color=never", why="Tanpa kode warna")
    cmd.add("--no-errors", why="Sembunyikan galat koneksi")
    cmd.add("--follow-redirect=never", why="Jangan mengikuti pengalihan ke host di luar izin")
    cmd.add("-a", c["level"], why="Tingkat keaktifan: 1 satu permintaan, 3 permintaan tambahan")
    cmd.add("-v", why="Jelaskan tiap plugin yang cocok")
    return cmd.add(c.target.value, why="Target")


def wafw00f(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Pendeteksi web application firewall")
    cmd.add("-a", why="Cari semua WAF yang cocok, jangan berhenti di yang pertama")
    cmd.add("-r", why="Jangan mengikuti pengalihan")
    return cmd.add(c.target.value, why="Target")


SERVER = Param("server", "Server DNS", "text", pattern=r"[A-Za-z0-9][A-Za-z0-9.:-]*",
               help="Kosongkan untuk memakai DNS mesin ini. Contoh: 9.9.9.9.")

TOOLS = [
    Tool(
        id="dig", name="Dig", category="informasi", binary="dig", scoped=False,
        summary="Tanyakan catatan DNS secara langsung.",
        build=dig, targets=("domain", "ip"), timeout=60,
        packages=pkg("bind9-dnsutils", "bind-utils", "bind"),
        params=[target_param("Domain, atau IP untuk pencarian balik."),
                Param("record", "Jenis catatan", "choice", "A", choices=[(r, r) for r in RECORDS]),
                SERVER,
                Param("trace", "Telusuri dari root", "bool", False),
                Param("dnssec", "Tampilkan DNSSEC", "bool", False)],
        profiles=[
            Profile("alamat", "Alamat", "IP sebuah domain.", {"record": "A"}),
            Profile("surel", "Surel", "Server penerima surel.", {"record": "MX"}),
            Profile("teks", "SPF dan TXT", "Kebijakan SPF dan verifikasi domain.",
                    {"record": "TXT"}),
            Profile("telusur", "Telusur", "Jalur delegasi dari root server.",
                    {"record": "A", "trace": True}),
        ],
        learn={
            "what": "DNS menerjemahkan nama menjadi catatan. Dig menampilkan jawaban mentah "
                    "beserta flag protokolnya.",
            "read": ["status NOERROR dengan ANSWER 0: namanya ada, jenis catatannya tidak ada.",
                     "Flag aa: jawaban berasal dari server yang berwenang.",
                     "Flag ad: jawaban lolos validasi DNSSEC."],
            "try": "Cari TXT untuk _dmarc.domainanda.id. Tanpa DMARC, surel atas nama domain itu "
                   "mudah dipalsukan.",
            "docs": "https://bind9.readthedocs.io/en/latest/manpages.html#dig-dns-lookup-utility",
        },
    ),
    Tool(
        id="whois", name="Whois", category="informasi", binary="whois", scoped=False,
        summary="Lihat pemilik, registrar, dan masa berlaku domain atau blok IP.",
        build=whois, targets=("domain", "ip"), timeout=60,
        packages=pkg("whois", "whois", "whois"),
        params=[target_param("Domain atau IP publik.")],
        learn={
            "what": "Membaca basis data publik registrar domain dan registri IP seperti APNIC.",
            "read": ["Expiry Date: domain yang lupa diperpanjang bisa diambil orang lain.",
                     "Abuse contact: alamat untuk melaporkan serangan dari sebuah IP."],
            "docs": "https://github.com/rfc1036/whois",
        },
    ),
    Tool(
        id="traceroute", name="Traceroute", category="informasi", binary="traceroute",
        scoped=False, summary="Lacak router yang dilewati menuju sebuah host.",
        build=traceroute, targets=("domain", "ip"), timeout=180,
        packages=pkg("traceroute", "traceroute", "traceroute"),
        params=[target_param("Domain atau IP tujuan."),
                Param("hops", "Hop maksimum", "int", 30, min=1, max=64)],
        learn={
            "what": "Paket dikirim dengan TTL 1, 2, 3, dan seterusnya. Router yang menghabiskan TTL "
                    "membalas ICMP Time Exceeded, sehingga alamatnya terlihat.",
            "read": ["Tanda * berarti router itu tidak membalas, belum tentu ada gangguan.",
                     "Lonjakan latensi hanya berarti bila bertahan sampai hop terakhir."],
            "docs": "https://man7.org/linux/man-pages/man8/traceroute.8.html",
        },
    ),
    Tool(
        id="mtr", name="MTR", category="informasi", binary="mtr", scoped=False,
        summary="Ukur kehilangan paket dan latensi di tiap hop.",
        build=mtr, targets=("domain", "ip"), timeout=300,
        packages=pkg("mtr-tiny", "mtr", "mtr"),
        params=[target_param("Domain atau IP tujuan."),
                Param("cycles", "Jumlah ping", "int", 10, min=3, max=100)],
        learn={
            "what": "Mengulang traceroute terus-menerus lalu menghitung statistik per hop.",
            "read": ["Loss% di tengah rute tetapi 0% di tujuan: router hanya membatasi balasan ICMP.",
                     "Loss% yang berlanjut sampai tujuan: gangguan nyata mulai dari hop pertama "
                     "yang kehilangan paket."],
            "docs": "https://github.com/traviscross/mtr",
        },
    ),
    Tool(
        id="dnsrecon", name="DNSRecon", category="informasi", binary="dnsrecon",
        summary="Petakan catatan DNS, uji zone transfer, dan cari subdomain.",
        build=dnsrecon, targets=("domain",), timeout=900, group="lanjutan",
        parse=lambda c, out: parsers.dns_records(c.file("dns.json"), c.target.host),
        packages=pkg("dnsrecon", None, "dnsrecon"),
        params=[target_param("Domain utama, misalnya contoh.id.", "Domain"),
                Param("mode", "Pemeriksaan", "choice", "std", choices=[
                    ("std", "Catatan standar"), ("axfr", "Zone transfer"),
                    ("brt", "Cari subdomain")]),
                SERVER],
        learn={
            "what": "Zone transfer (AXFR) dirancang untuk menyalin zona antar server DNS. Bila "
                    "terbuka untuk umum, seluruh peta host internal ikut terbaca.",
            "read": ["Zone Transfer was successful: ini celah yang harus ditutup.",
                     "Subdomain lama yang terlupakan sering menjadi titik masuk."],
            "docs": "https://github.com/darkoperator/dnsrecon",
        },
    ),
    Tool(
        id="whatweb", name="WhatWeb", category="informasi", binary="whatweb",
        summary="Kenali server, CMS, dan pustaka yang dipakai sebuah situs.",
        build=whatweb, targets=("url", "domain", "ip"), timeout=300, group="web",
        packages=pkg("whatweb", None, "whatweb"),
        params=[target_param("URL situs, misalnya https://contoh.id/."),
                Param("level", "Tingkat", "choice", "1",
                      choices=[("1", "Halus, satu permintaan"), ("3", "Aktif, lebih teliti")])],
        learn={
            "what": "Mencocokkan header, cookie, dan isi HTML dengan ribuan pola teknologi.",
            "read": ["Nomor versi yang terlihat umum memudahkan pencarian celah. Sembunyikan bila "
                     "bisa, tetapi memperbarui tetap yang utama."],
            "docs": "https://github.com/urbanadventurer/WhatWeb",
        },
    ),
    Tool(
        id="wafw00f", name="wafw00f", category="informasi", binary="wafw00f",
        summary="Cek apakah situs dilindungi web application firewall.",
        build=wafw00f, targets=("url", "domain"), timeout=180, group="web",
        packages=pkg("wafw00f", None, "wafw00f"),
        params=[target_param("URL situs.")],
        learn={
            "what": "Mengirim permintaan normal dan permintaan yang mencurigakan, lalu "
                    "membandingkan balasannya.",
            "read": ["WAF di depan situs bisa membuat hasil tool lain menyesatkan: yang diuji "
                     "adalah WAF-nya, bukan aplikasinya."],
            "docs": "https://github.com/EnableSecurity/wafw00f",
        },
    ),
]
