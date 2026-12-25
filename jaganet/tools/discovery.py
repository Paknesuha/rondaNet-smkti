"""Pemindaian: perangkat aktif, port, dan layanan."""

from __future__ import annotations

from .. import parsers
from ..toolspec import Command, Context, Param, Profile, Tool
from .common import pkg, target_param

TIMING = [("2", "T2, pelan dan sopan"), ("3", "T3, normal"), ("4", "T4, cepat untuk LAN")]

NMAP_SCRIPTS = {
    "none": ("Tidak ada", None),
    "default": ("Bawaan (default)", "default"),
    # Skrip broadcast dan external dikecualikan karena menghubungi host di luar target berizin.
    "safe": ("Aman (default dan safe)", "(default or safe) and not (broadcast or external)"),
    "vuln": ("Pemeriksaan kerentanan", "vuln and not (dos or exploit or brute or broadcast)"),
    "ssl": ("Sertifikat dan cipher TLS", "ssl-cert,ssl-enum-ciphers"),
    "smb": ("Informasi SMB", "smb-os-discovery,smb-protocols,smb-security-mode,smb2-security-mode"),
}


def nmap(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Pemindai jaringan")
    if c.target.is_v6:
        cmd.add("-6", why="Target memakai IPv6")
    technique = c["technique"]
    if technique == "ping":
        cmd.add("-sn", why="Hanya cari host yang hidup, port tidak dipindai")
    else:
        cmd.add(*{
            "connect": ("-sT",), "syn": ("-sS",), "udp": ("-sU",)}[technique],
            why={"connect": "TCP connect: menyelesaikan handshake penuh, tidak butuh hak khusus",
                 "syn": "SYN scan: hanya mengirim SYN lalu RST, lebih cepat dan jarang tercatat "
                        "di log aplikasi",
                 "udp": "UDP scan: lambat, karena port tertutup dibatasi laju balasan ICMP-nya",
                 }[technique])
        ports = c["ports"]
        if ports == "custom":
            cmd.add("-p", c["port_list"] or "1-1024", why="Port yang Anda tentukan")
        elif ports == "all":
            cmd.add("-p-", why="Semua 65.535 port")
        else:
            cmd.add("--top-ports", ports, why=f"{ports} port yang paling sering terbuka")
        if c["version"]:
            cmd.add("-sV", why="Kenali nama dan versi layanan di tiap port terbuka")
        if c["os"]:
            cmd.add("-O", why="Tebak sistem operasi dari ciri tumpukan TCP/IP")
        expr = NMAP_SCRIPTS[c["scripts"]][1]
        if expr:
            cmd.add("--script", expr, why="Skrip NSE yang dijalankan pada port terbuka")
        if c["skip_ping"]:
            cmd.add("-Pn", why="Anggap semua host hidup walau tidak menjawab ping")
        if c.target.kind != "cidr":
            cmd.add("-v", why="Laporkan tiap port terbuka begitu ditemukan")
        cmd.add("--reason", why="Tampilkan alasan nmap menyimpulkan status tiap port")
    cmd.add(f"-T{c['timing']}", why="Kecepatan pemindaian")
    cmd.add("--stats-every", "15s", why="Laporkan kemajuan tiap 15 detik")
    cmd.add("-oX", c.file("nmap.xml"), why="Hasil terstruktur untuk inventaris")
    return cmd.add(c.target.value, why="Target")


def nmap_needs(p: dict) -> str | None:
    if p.get("technique") in ("syn", "udp"):
        return "raw"
    return "raw" if p.get("os") and p.get("technique") != "ping" else None


def arp_scan(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Pemindai ARP")
    if c["interface"]:
        cmd.add(f"--interface={c['interface']}", why="Antarmuka yang dipakai mengirim")
    cmd.add(f"--retry={c['retry']}", why="Jumlah percobaan per alamat")
    return cmd.add(c.target.value, why="Jaringan lokal yang dipindai")


def fping(c: Context) -> Command:
    cmd = Command(ok_codes=(0, 1)).add(c.binary, why="Ping banyak host sekaligus")
    cmd.add("-a", why="Tampilkan hanya host yang hidup")
    cmd.add("-e", why="Sertakan waktu balasan")
    cmd.add("-r", "1", why="Ulangi satu kali bila tidak dijawab")
    cmd.add("-s", why="Ringkasan di akhir")
    if c.target.kind == "cidr":
        cmd.add("-g", why="Bangkitkan semua alamat dari CIDR")
    return cmd.add(c.target.value, why="Target")


def masscan(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Pemindai port asinkron")
    cmd.add("-p", c["port_list"], why="Port yang dipindai")
    cmd.add("--rate", c["rate"], why="Paket per detik. Dibatasi agar tidak membebani jaringan")
    cmd.add("--wait", "3", why="Tunggu balasan terakhir selama 3 detik")
    cmd.add("-oL", c.file("masscan.txt"), why="Hasil berbentuk daftar")
    return cmd.add(c.target.value, why="Target")


def nbtscan(c: Context) -> Command:
    cmd = Command(ok_codes=None).add(c.binary, why="Pembaca nama NetBIOS")
    cmd.add("-q", why="Tanpa banner dan pesan galat")
    cmd.add("-s", "|", why="Pisahkan kolom dengan |")
    return cmd.add(c.target.value, why="Target")


def smbclient(c: Context) -> Command:
    cmd = Command(ok_codes=None).add(c.binary, why="Klien SMB")
    cmd.add("-N", why="Tanpa kata sandi (sesi anonim)")
    cmd.add("-g", why="Keluaran yang mudah dibaca mesin")
    return cmd.add("-L", c.target.value, why="Tampilkan daftar share di host ini")


def snmpwalk(c: Context) -> Command:
    cmd = Command(ok_codes=None).add(c.binary, why="Pembaca pohon SNMP")
    cmd.add("-v2c", why="SNMP versi 2c, tanpa enkripsi")
    cmd.add("-c", c["community"], why="Community string yang diuji")
    cmd.add("-t", "2", "-r", "1", why="Tunggu 2 detik, ulangi sekali")
    return cmd.add(c.target.value, "1.3.6.1.2.1.1", why="Target dan cabang “system” dari MIB-2")


def ssh_audit(c: Context) -> Command:
    cmd = Command(ok_codes=(0, 2, 3)).add(c.binary, why="Pemeriksa konfigurasi SSH")
    cmd.add("-n", why="Tanpa kode warna")
    cmd.add("-p", c["port"], why="Port SSH")
    return cmd.add(c.target.value, why="Server SSH")


NET = "Satu IP, domain, atau jaringan CIDR, misalnya 192.168.1.0/24."

TOOLS = [
    Tool(
        id="nmap", name="Nmap", line_buffered=True, category="pemindaian", binary="nmap",
        summary="Temukan host, port terbuka, versi layanan, dan celah yang dikenal.",
        build=nmap, needs=nmap_needs, targets=("ip", "cidr", "domain"), timeout=4 * 3600,
        parse=lambda c, out: parsers.nmap_xml(c.file("nmap.xml")),
        packages=pkg("nmap", "nmap", "nmap"),
        params=[
            target_param(NET),
            Param("technique", "Teknik", "choice", "connect", choices=[
                ("ping", "Cari host hidup saja"), ("connect", "TCP connect"),
                ("syn", "TCP SYN (butuh raw socket)"), ("udp", "UDP (butuh raw socket)")]),
            Param("ports", "Port", "choice", "1000", choices=[
                ("100", "100 teratas"), ("1000", "1.000 teratas"), ("all", "Semua port"),
                ("custom", "Tentukan sendiri")]),
            Param("port_list", "Daftar port", "ports", help="Contoh: 22,80,443 atau 1-1024.",
                  show_if={"ports": "custom"}),
            Param("version", "Kenali versi layanan", "bool", False),
            Param("os", "Tebak sistem operasi (butuh raw socket)", "bool", False),
            Param("scripts", "Skrip NSE", "choice", "none",
                  choices=[(k, v[0]) for k, v in NMAP_SCRIPTS.items()],
                  help="Pemeriksaan kerentanan mengirim nama dan versi layanan ke vulners.com "
                       "bila versi layanan ikut dikenali."),
            Param("timing", "Kecepatan", "choice", "4", choices=TIMING),
            Param("skip_ping", "Lewati ping", "bool", False,
                  help="Pakai bila host memblokir ping."),
        ],
        profiles=[
            Profile("host", "Cari host", "Perangkat apa saja yang hidup?", {"technique": "ping"}),
            Profile("cepat", "Cepat", "100 port teratas, selesai dalam hitungan detik per host.",
                    {"technique": "connect", "ports": "100"}),
            Profile("layanan", "Layanan", "1.000 port dengan versi layanan.",
                    {"technique": "connect", "ports": "1000", "version": True,
                     "scripts": "default"}),
            Profile("lengkap", "Lengkap", "Semua port, versi, dan sistem operasi.",
                    {"technique": "syn", "ports": "all", "version": True, "os": True,
                     "scripts": "default"}),
            Profile("celah", "Celah", "Cocokkan layanan dengan kerentanan yang dikenal. "
                    "Bisa 10 menit per host.",
                    {"technique": "connect", "ports": "1000", "version": True,
                     "scripts": "vuln"}),
            Profile("udp", "UDP", "100 port UDP teratas.",
                    {"technique": "udp", "ports": "100", "version": False}),
        ],
        learn={
            "what": "Nmap mengirim paket ke tiap port lalu menafsirkan balasannya. SYN-ACK berarti "
                    "terbuka, RST berarti tertutup, dan tanpa balasan biasanya berarti firewall "
                    "membuang paketnya (filtered).",
            "read": ["Kolom STATE: open, closed, atau filtered.",
                     "Kolom REASON menunjukkan paket yang menjadi dasar kesimpulan.",
                     "Baris VERSION berasal dari banner dan respons layanan, bukan dari paket yang "
                     "terpasang, jadi bisa meleset."],
            "try": "Pindai host yang sama dengan TCP connect dan SYN sambil merekam lalu lintasnya "
                   "di Tcpdump. Bandingkan jumlah paket per port.",
            "docs": "https://nmap.org/book/man.html",
        },
    ),
    Tool(
        id="arp-scan", name="arp-scan", line_buffered=True, category="pemindaian",
        binary="arp-scan",
        summary="Daftar semua perangkat di segmen lokal, termasuk yang memblokir ping.",
        build=arp_scan, needs="raw", targets=("ip", "cidr"), timeout=600,
        parse=lambda c, out: parsers.arp_scan(out),
        packages=pkg("arp-scan", "arp-scan", "arp-scan"),
        params=[
            target_param("Jaringan yang terhubung langsung, misalnya 192.168.1.0/24."),
            Param("interface", "Antarmuka", "interface", help="Kosongkan untuk memilih otomatis."),
            Param("retry", "Percobaan", "int", 2, min=1, max=5),
        ],
        learn={
            "what": "ARP bekerja di lapisan 2. Perangkat wajib menjawab permintaan ARP agar bisa "
                    "berkomunikasi, sehingga firewall di perangkat itu tidak menyembunyikannya.",
            "read": ["Kolom: IP, alamat MAC, lalu vendor menurut awalan OUI.",
                     "Tanda DUP berarti satu IP dijawab lebih dari sekali. Bila MAC-nya berbeda, "
                     "curigai konflik IP atau ARP spoofing."],
            "try": "Bandingkan jumlah host dengan profil “Cari host” di Nmap.",
            "docs": "https://github.com/royhills/arp-scan/wiki",
        },
    ),
    Tool(
        id="fping", name="fping", category="pemindaian", binary="fping",
        summary="Ping satu jaringan penuh dalam beberapa detik.",
        build=fping, targets=("ip", "cidr", "domain"), timeout=900,
        parse=lambda c, out: parsers.alive_hosts(out),
        packages=pkg("fping", "fping", "fping"),
        params=[target_param(NET)],
        learn={
            "what": "Mengirim ICMP echo ke banyak alamat secara bergiliran tanpa menunggu balasan "
                    "satu per satu.",
            "read": ["Hanya host yang menjawab yang tampil.",
                     "Tidak tampil bukan berarti mati. Windows, misalnya, memblokir ping secara "
                     "bawaan."],
            "docs": "https://fping.org/fping.1.html",
        },
    ),
    Tool(
        id="masscan", name="Masscan", category="pemindaian", binary="masscan",
        summary="Sapu port tertentu di jaringan besar dengan laju yang diatur.",
        build=masscan, needs="raw", targets=("ip", "cidr"), timeout=3600, group="lanjutan",
        parse=lambda c, out: parsers.masscan_list(c.file("masscan.txt")),
        packages=pkg("masscan", "masscan", "masscan"),
        params=[
            target_param("Satu IP atau jaringan CIDR."),
            Param("port_list", "Port", "ports", "22,80,443,445,3389", required=True),
            Param("rate", "Paket per detik", "int", 500, min=10, max=5000,
                  help="Mulai dari 500. Laju tinggi bisa membuat router kecil kewalahan."),
        ],
        learn={
            "what": "Masscan memakai tumpukan TCP/IP sendiri dan memisahkan pengirim dari penerima, "
                    "sehingga lajunya tidak bergantung pada waktu balasan.",
            "read": ["Masscan hanya menyatakan port terbuka. Lanjutkan dengan Nmap untuk mengenali "
                     "layanannya.",
                     "Laju terlalu tinggi membuat paket hilang dan hasil menjadi kurang lengkap."],
            "docs": "https://github.com/robertdavidgraham/masscan",
        },
    ),
    Tool(
        id="ssh-audit", name="ssh-audit", category="pemindaian", binary="ssh-audit",
        summary="Nilai kekuatan algoritma dan versi server SSH.",
        build=ssh_audit, targets=("ip", "domain"), timeout=300, group="lanjutan",
        parse=lambda c, out: parsers.ssh_audit(out, c.target.host, c["port"]),
        packages=pkg("ssh-audit", "ssh-audit", "ssh-audit"),
        params=[target_param("Satu server SSH."),
                Param("port", "Port", "int", 22, min=1, max=65535)],
        learn={
            "what": "Membaca daftar algoritma yang ditawarkan server saat handshake, sebelum login.",
            "read": ["[fail]: hentikan pemakaiannya. [warn]: rencanakan penggantian.",
                     "Bagian (rec) berisi perubahan yang disarankan untuk sshd_config."],
            "docs": "https://github.com/jtesta/ssh-audit",
        },
    ),
    Tool(
        id="nbtscan", name="nbtscan", category="pemindaian", binary="nbtscan",
        summary="Baca nama komputer Windows dan Samba lewat NetBIOS.",
        build=nbtscan, targets=("ip", "cidr"), timeout=600, group="lanjutan",
        parse=lambda c, out: parsers.nbtscan(out),
        packages=pkg("nbtscan", "nbtscan", "nbtscan"),
        params=[target_param("Satu IP atau jaringan CIDR.")],
        learn={
            "what": "Mengirim kueri status NetBIOS ke UDP 137.",
            "read": ["Kolom: IP, nama komputer, layanan, pengguna, dan MAC.",
                     "Bila banyak perangkat menjawab, pertimbangkan mematikan NetBIOS over TCP/IP."],
            "docs": "https://github.com/resurrecting-open-source-projects/nbtscan",
        },
    ),
    Tool(
        id="smbclient", name="Daftar share SMB", category="pemindaian", binary="smbclient",
        summary="Periksa share apa yang terlihat tanpa login.",
        build=smbclient, targets=("ip", "domain"), timeout=120, group="lanjutan",
        parse=lambda c, out: parsers.smb_shares(out, c.target.host),
        packages=pkg("smbclient", "samba-client", "smbclient"),
        params=[target_param("Satu server berkas Windows atau Samba.")],
        learn={
            "what": "Membuka sesi anonim ke server SMB dan meminta daftar share.",
            "read": ["NT_STATUS_ACCESS_DENIED adalah hasil yang baik: sesi anonim ditolak.",
                     "Share berakhiran $ adalah share administratif."],
            "docs": "https://www.samba.org/samba/docs/current/man-html/smbclient.1.html",
        },
    ),
    Tool(
        id="snmpwalk", name="Uji SNMP", category="pemindaian", binary="snmpwalk",
        summary="Periksa apakah perangkat masih menjawab community string bawaan.",
        build=snmpwalk, targets=("ip", "domain"), timeout=120, group="lanjutan",
        parse=lambda c, out: parsers.snmp_walk(out, c.target.host),
        packages=pkg("snmp", "net-snmp-utils", "net-snmp"),
        params=[target_param("Satu router, switch, atau printer."),
                Param("community", "Community string", "choice", "public",
                      choices=[("public", "public"), ("private", "private")])],
        learn={
            "what": "SNMP v1 dan v2c memakai community string sebagai kata sandi yang dikirim "
                    "sebagai teks biasa. Banyak perangkat masih memakai nilai pabrik “public”.",
            "read": ["Timeout berarti tidak ada jawaban: SNMP mati atau string-nya berbeda.",
                     "Bila data muncul, siapa pun di jaringan bisa membacanya juga."],
            "docs": "http://www.net-snmp.org/docs/man/snmpwalk.html",
        },
    ),
]
