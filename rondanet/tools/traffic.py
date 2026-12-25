"""Lalu lintas: merekam dan membaca paket."""

from __future__ import annotations

from .. import parsers
from ..toolspec import Command, Context, Param, Profile, Tool
from .common import pkg

FILTERS = {
    "semua": ("Semua paket", ""),
    "dns": ("DNS", "port 53"),
    "web": ("HTTP dan HTTPS", "tcp port 80 or tcp port 443"),
    "arp": ("ARP", "arp"),
    "icmp": ("ICMP", "icmp or icmp6"),
    "dhcp": ("DHCP", "udp port 67 or udp port 68"),
    "syn": ("Percobaan koneksi (SYN)", "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"),
    "teks": ("Protokol tanpa enkripsi", "tcp port 21 or tcp port 23 or tcp port 80 or "
             "tcp port 110 or tcp port 143"),
    "custom": ("Tulis filter sendiri", ""),
}

ANALYSES = {
    "phs": ("Hierarki protokol", ["-q", "-z", "io,phs"], "Statistik protokol bertingkat"),
    "conv": ("Percakapan IP", ["-q", "-z", "conv,ip"], "Pasangan host yang berkomunikasi"),
    "ports": ("Percakapan TCP", ["-q", "-z", "conv,tcp"], "Pasangan host dan port TCP"),
    "dns": ("Kueri DNS", ["-Y", "dns.flags.response == 0", "-T", "fields", "-e", "frame.time_relative",
                          "-e", "ip.src", "-e", "dns.qry.name"], "Nama yang dicari tiap host"),
    "http": ("Permintaan HTTP", ["-Y", "http.request", "-T", "fields", "-e", "ip.src", "-e",
                                 "http.request.method", "-e", "http.host", "-e",
                                 "http.request.uri"], "Permintaan HTTP tanpa enkripsi"),
    "tls": ("Nama server TLS (SNI)", ["-Y", "tls.handshake.extensions_server_name", "-T", "fields",
                                      "-e", "ip.src", "-e", "ip.dst", "-e",
                                      "tls.handshake.extensions_server_name"],
            "Situs HTTPS yang dibuka, terlihat dari SNI"),
    "expert": ("Anomali", ["-q", "-z", "expert"], "Retransmisi, reset, dan paket rusak"),
    "ringkas": ("Daftar paket", ["-c", "2000"], "2.000 paket pertama"),
}


def _filter(c: Context) -> str:
    return (c["filter_text"] or "") if c["filter"] == "custom" else FILTERS[c["filter"]][1]


def tcpdump(c: Context) -> Command:
    # Berkas ditulis oleh RondaNet lewat stdout. Profil AppArmor tcpdump di Ubuntu melarang
    # penulisan ke folder tersembunyi seperti ~/.local.
    cmd = Command(stdout_file="rekaman.pcap", ok_codes=(0, 124)).add(
        "timeout", "--signal=INT", c["seconds"], why="Berhenti setelah sekian detik")
    cmd.add(c.binary, why="Perekam paket")
    cmd.add("-i", c["interface"], why="Antarmuka yang direkam")
    cmd.add("-n", why="Jangan mencari nama host, agar rekaman tidak tercampur kueri DNS sendiri")
    cmd.add("-c", c["packets"], why="Berhenti setelah sekian paket")
    if c["headers_only"]:
        cmd.add("-s", "96", why="Simpan 96 byte pertama tiap paket: header tanpa sebagian besar isi")
    cmd.add("-U", "-w", "-", why="Tulis paket mentah ke berkas rekaman")
    flt = _filter(c)
    return cmd.add(flt, why="Filter BPF") if flt else cmd


def tshark_live(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Wireshark versi terminal")
    cmd.add("-i", c["interface"], why="Antarmuka yang dipantau")
    cmd.add("-n", "-l", why="Tanpa pencarian nama, tampilkan tiap paket seketika")
    cmd.add("-a", f"duration:{c['seconds']}", why="Berhenti setelah sekian detik")
    flt = _filter(c)
    return cmd.add("-f", flt, why="Filter BPF") if flt else cmd


def tshark_read(c: Context) -> Command:
    label, args, why = ANALYSES[c["analysis"]]
    cmd = Command().add(c.binary, why="Wireshark versi terminal")
    cmd.add("-r", c["capture"], why="Berkas rekaman yang dibaca")
    cmd.add("-n", why="Tanpa pencarian nama")
    return cmd.add(*args, why=why)


IFACE = Param("interface", "Antarmuka", "interface", required=True)
FILTER = [
    Param("filter", "Filter", "choice", "semua", choices=[(k, v[0]) for k, v in FILTERS.items()]),
    Param("filter_text", "Filter BPF", "text", show_if={"filter": "custom"},
          help="Contoh: host 192.168.1.10 and not port 22."),
]

TOOLS = [
    Tool(
        id="tcpdump", name="Tcpdump", category="lalulintas", binary="tcpdump", scoped=False,
        summary="Rekam paket ke berkas pcap untuk dibaca di sini atau di Wireshark.",
        build=tcpdump, needs="raw", timeout=3900, packages=pkg("tcpdump", "tcpdump", "tcpdump"),
        params=[IFACE, *FILTER,
                Param("seconds", "Durasi (detik)", "int", 60, min=1, max=3600),
                Param("packets", "Paket maksimum", "int", 10000, min=1, max=1000000),
                Param("headers_only", "Header saja", "bool", True,
                      help="Melindungi privasi pengguna jaringan dan menghemat ruang.")],
        learn={
            "what": "Menyalin paket yang melewati kartu jaringan. Di jaringan berswitch, Anda hanya "
                    "melihat lalu lintas mesin sendiri dan broadcast, kecuali port switch "
                    "dicerminkan (SPAN).",
            "read": ["Setelah selesai, buka tool Baca rekaman dan pilih berkasnya.",
                     "Rekaman bisa memuat data pribadi orang lain. Rekam seperlunya, lalu hapus."],
            "docs": "https://www.tcpdump.org/manpages/tcpdump.1.html",
        },
    ),
    Tool(
        id="tshark-live", name="Pantau paket", category="lalulintas", binary="tshark",
        scoped=False, summary="Lihat paket mengalir langsung, satu baris per paket.",
        build=tshark_live, needs="raw", timeout=700, packages=pkg("tshark", "wireshark-cli",
                                                                  "wireshark-cli"),
        params=[IFACE, *FILTER, Param("seconds", "Durasi (detik)", "int", 30, min=1, max=600)],
        learn={
            "what": "Menafsirkan tiap paket dengan mesin yang sama seperti Wireshark.",
            "read": ["Kolom: nomor, waktu, asal, tujuan, protokol, panjang, dan ringkasan isi."],
            "try": "Pilih filter ARP, lalu jalankan arp-scan di tab lain.",
            "docs": "https://www.wireshark.org/docs/man-pages/tshark.html",
        },
    ),
    Tool(
        id="tshark-read", name="Baca rekaman", category="lalulintas", binary="tshark",
        scoped=False, summary="Urai berkas pcap: protokol, percakapan, DNS, HTTP, dan anomali.",
        build=tshark_read, timeout=900, packages=pkg("tshark", "wireshark-cli", "wireshark-cli"),
        parse=lambda c, out: (parsers.tshark_hierarchy(out) if c["analysis"] == "phs" else None),
        params=[Param("capture", "Rekaman", "capture", required=True,
                      help="Rekam dengan Tcpdump atau unggah berkas pcap."),
                Param("analysis", "Analisis", "choice", "phs",
                      choices=[(k, v[0]) for k, v in ANALYSES.items()])],
        profiles=[Profile(k, ANALYSES[k][0], ANALYSES[k][2], {"analysis": k})
                  for k in ("phs", "conv", "dns", "http", "tls", "expert")],
        learn={
            "what": "Membaca pcap tanpa menyentuh jaringan, sehingga aman diulang berkali-kali.",
            "read": ["Mulai dari Hierarki protokol. Protokol yang tidak Anda kenal layak ditelusuri.",
                     "Percakapan IP dengan byte keluar yang besar ke alamat asing bisa menandakan "
                     "kebocoran data.",
                     "Kueri DNS berulang ke nama acak bisa menandakan malware."],
            "docs": "https://www.wireshark.org/docs/man-pages/tshark.html",
        },
    ),
]
