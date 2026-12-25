"""Web dan TLS. Semua tool dijaga agar tidak mengikuti pengalihan ke host lain."""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from .. import parsers
from ..toolspec import Command, Context, Param, ParamError, Tool
from .common import WORDLISTS, builtin, pkg, target_param

WORDLIST = Param("wordlist", "Daftar kata", "choice", "bawaan", choices=[
    ("bawaan", "Bawaan RondaNet (ringkas)"), ("dirb", "dirb common.txt"),
    ("seclists", "SecLists common.txt")], help="dirb dan SecLists harus terpasang lebih dulu.")
URL = "URL lengkap, misalnya https://contoh.id/."


def headers(c: Context) -> Command:
    return builtin("headers", c).add(c.target.value, why="Situs yang diperiksa")


def tlscheck(c: Context) -> Command:
    dest = c.target if c.target.kind == "url" else replace(c.target, port=c["port"] or 443)
    return builtin("tlscheck", c).add(dest.hostport, why="Host dan port TLS")


def wordlist(c: Context) -> str:
    path = WORDLISTS[c["wordlist"]]
    if not Path(path).is_file():
        raise ParamError(f"Daftar kata belum terpasang di {path}. Pilih daftar bawaan, atau pasang "
                         "paket dirb/seclists.")
    return path


def nikto(c: Context) -> Command:
    cmd = Command(ok_codes=(0, 1)).add(c.binary, why="Pemindai server web")
    cmd.add("-host", c.target.value, why="Target")
    cmd.add("-nointeractive", why="Jangan menunggu tombol keyboard")
    cmd.add("-ask", "no", why="Jangan menawarkan pengiriman data ke pembuat Nikto")
    cmd.add("-Tuning", "x6", why="Semua pemeriksaan kecuali denial of service")
    return cmd.add("-maxtime", f"{c['minutes']}m", why="Batas waktu per host")


def gobuster(c: Context) -> Command:
    cmd = Command().add(c.binary, "dir", why="Pencari direktori dan berkas")
    cmd.add("--url", c.target.value, why="Alamat dasar")
    cmd.add("--wordlist", wordlist(c), why="Daftar nama yang dicoba")
    if c["extensions"]:
        cmd.add("--extensions", c["extensions"], why="Coba juga dengan ekstensi ini")
    cmd.add("--threads", c["threads"], why="Permintaan yang berjalan bersamaan")
    if c.target.scheme == "https":
        cmd.add("--no-tls-validation", why="Tetap berjalan pada sertifikat buatan sendiri")
    return cmd.add("--no-progress", "--no-color", why="Keluaran bersih")


def ffuf(c: Context) -> Command:
    url = c.target.value.split("?")[0]
    url += "" if url.endswith("/") else "/"
    cmd = Command().add(c.binary, why="Fuzzer web")
    cmd.add("-u", url + "FUZZ", why="FUZZ diganti dengan tiap kata")
    cmd.add("-w", wordlist(c), why="Daftar kata")
    cmd.add("-ac", why="Kenali dan abaikan halaman “tidak ditemukan” palsu")
    # ffuf 1.1 di Debian 12 belum mengenal -rate. Jeda per thread ada di keduanya.
    threads = min(10, c["rate"])
    cmd.add("-t", threads, "-p", f"{threads / c['rate']:.3f}",
            why=f"{threads} thread dengan jeda, paling banyak {c['rate']} permintaan per detik")
    return cmd.add("-of", "json", "-o", c.file("ffuf.json"), why="Hasil terstruktur")


def sqlmap(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Penguji SQL injection")
    cmd.add("-u", c.target.value, why="URL dengan parameter yang diuji")
    cmd.add("--batch", why="Jawab semua pertanyaan dengan nilai bawaan")
    cmd.add("--level", c["level"], why="Banyaknya titik uji, 1 sampai 3")
    cmd.add("--risk", "1", why="Hanya payload yang tidak mengubah data")
    cmd.add("--technique", "BEU", why="Boolean, error, dan UNION. Teknik yang membebani server "
                                      "dengan jeda waktu tidak dipakai")
    if c["forms"]:
        cmd.add("--forms", why="Uji juga formulir di halaman ini")
    cmd.add("--ignore-redirects", why="Jangan mengikuti pengalihan")
    cmd.add("--disable-coloring", why="Tanpa kode warna")
    return cmd.add("--output-dir", c.file("sqlmap"), why="Simpan sesi di folder tugas ini")


def sslscan(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Pemindai protokol dan cipher TLS")
    cmd.add("--no-colour", why="Tanpa kode warna")
    cmd.add(f"--xml={c.file('sslscan.xml')}", why="Hasil terstruktur")
    return cmd.add(c.target.hostport, why="Host dan port")


def testssl(c: Context) -> Command:
    cmd = Command(ok_codes=None).add(c.binary, why="Audit TLS menyeluruh")
    cmd.add("--quiet", "--color", "0", "--warnings", "batch", why="Tanpa banner, warna, dan "
                                                                 "pertanyaan")
    cmd.add("--connect-timeout", "10", "--openssl-timeout", "10", why="Jangan menunggu selamanya")
    if c["mode"] == "protokol":
        cmd.add("--protocols", "--server-defaults", why="Hanya protokol dan sertifikat")
    elif c["mode"] == "celah":
        cmd.add("--vulnerable", why="Hanya kerentanan TLS yang dikenal")
    cmd.add("--jsonfile", c.file("testssl.json"), why="Hasil terstruktur")
    return cmd.add(c.target.hostport, why="Host dan port")


def nuclei(c: Context) -> Command:
    cmd = Command().add(c.binary, why="Pemindai berbasis templat")
    cmd.add("-u", c.target.value, why="Target")
    cmd.add("-severity", {"tinggi": "high,critical", "sedang": "medium,high,critical",
                          "semua": "info,low,medium,high,critical"}[c["severity"]],
            why="Tingkat keparahan templat yang dijalankan")
    cmd.add("-exclude-tags", "dos,fuzz,bruteforce,intrusive", why="Lewati templat yang mengganggu")
    cmd.add("-no-interactsh", why="Jangan memakai server pihak ketiga untuk uji out-of-band")
    cmd.add("-disable-redirects", why="Jangan mengikuti pengalihan")
    cmd.add("-rate-limit", c["rate"], why="Permintaan per detik")
    cmd.add("-no-color", "-stats", why="Tanpa warna, dengan laporan kemajuan")
    return cmd.add("-jsonl-export", c.file("nuclei.jsonl"), why="Hasil terstruktur")


TOOLS = [
    Tool(
        id="headers", name="Header keamanan", category="web",
        summary="Periksa HSTS, CSP, cookie, dan header pelindung lain.",
        build=headers, targets=("url",), timeout=60,
        parse=lambda c, out: parsers.builtin_json(c.file("findings.json")),
        params=[target_param(URL, "URL")],
        learn={
            "what": "Header respons memberi tahu browser perlindungan apa yang harus dipasang. "
                    "Modul ini meminta satu halaman lalu menilai header dan cookie-nya.",
            "read": ["Header yang hilang bukan celah dengan sendirinya. Ia menghapus satu lapis "
                     "pertahanan bila celah lain muncul.",
                     "HSTS hanya berlaku lewat HTTPS."],
            "docs": "https://owasp.org/www-project-secure-headers/",
        },
    ),
    Tool(
        id="tlscheck", name="Cek sertifikat", category="web",
        summary="Lihat masa berlaku, penerbit, dan kecocokan nama sertifikat TLS.",
        build=tlscheck, targets=("url", "domain", "ip"), timeout=60,
        parse=lambda c, out: parsers.builtin_json(c.file("findings.json")),
        params=[target_param("Domain, IP, atau URL https."),
                Param("port", "Port", "int", 443, min=1, max=65535,
                      help="Diabaikan bila target berupa URL.")],
        learn={
            "what": "Membuka koneksi TLS, membaca sertifikat, lalu mencoba memvalidasinya dengan "
                    "daftar CA mesin ini.",
            "read": ["Jadwalkan pemeriksaan ini mingguan agar sertifikat tidak kedaluwarsa "
                     "diam-diam."],
            "docs": "https://letsencrypt.org/docs/",
        },
    ),
    Tool(
        id="sslscan", name="sslscan", category="web", binary="sslscan", group="web",
        summary="Daftar protokol dan cipher TLS yang diterima server.",
        build=sslscan, targets=("url", "domain", "ip"), timeout=600,
        parse=lambda c, out: parsers.sslscan_xml(c.file("sslscan.xml"), c.target.host,
                                                 c.target.tls_port),
        packages=pkg("sslscan", "sslscan", "sslscan"),
        params=[target_param("Domain, IP, atau URL https.")],
        learn={
            "what": "Mencoba handshake dengan tiap protokol dan cipher, lalu mencatat yang diterima.",
            "read": ["TLS 1.0 dan 1.1 sudah tidak didukung browser modern.",
                     "Preferred: cipher yang dipilih server bila klien mendukung semuanya."],
            "docs": "https://github.com/rbsec/sslscan",
        },
    ),
    Tool(
        id="testssl", name="testssl.sh", category="web", binary="testssl|testssl.sh", group="web",
        summary="Audit TLS paling lengkap, termasuk ROBOT, BEAST, dan Heartbleed.",
        build=testssl, targets=("url", "domain", "ip"), timeout=1800,
        parse=lambda c, out: parsers.testssl_json(c.file("testssl.json"), c.target.host),
        packages=pkg("testssl.sh", "testssl", "testssl.sh"),
        params=[target_param("Domain, IP, atau URL https."),
                Param("mode", "Cakupan", "choice", "protokol", choices=[
                    ("protokol", "Protokol dan sertifikat"), ("celah", "Kerentanan TLS"),
                    ("lengkap", "Semua, bisa beberapa menit")])],
        learn={
            "what": "Skrip bash yang membawa OpenSSL sendiri agar bisa menguji protokol yang sudah "
                    "dihapus dari OpenSSL modern.",
            "read": ["“potentially VULNERABLE” perlu diperiksa manual. BREACH, misalnya, hanya "
                     "relevan bila halaman memuat rahasia dan masukan pengguna sekaligus."],
            "docs": "https://testssl.sh/",
        },
    ),
    Tool(
        id="nikto", name="Nikto", category="web", binary="nikto|nikto.pl", group="web",
        summary="Cari berkas berbahaya dan salah konfigurasi server web.",
        build=nikto, targets=("url",), timeout=3700,
        parse=lambda c, out: parsers.nikto(out, c.target.host, c.target.port),
        packages=pkg("nikto", "nikto", "nikto"),
        install_note="Di Debian, paket ini ada di komponen non-free. Di Ubuntu ada di multiverse.",
        params=[target_param(URL, "URL"),
                Param("minutes", "Batas waktu (menit)", "int", 10, min=1, max=60)],
        learn={
            "what": "Mengirim ribuan permintaan ke jalur yang dikenal bermasalah. Sangat berisik dan "
                    "pasti terlihat di log server.",
            "read": ["Anggap tiap baris sebagai petunjuk, bukan bukti.",
                     "Buka jalurnya sendiri di browser sebelum melaporkannya."],
            "try": "Jalankan ke server latihan sambil membuka access.log. Seperti apa jejaknya, dan "
                   "aturan apa yang bisa mendeteksinya?",
            "docs": "https://github.com/sullo/nikto/wiki",
        },
    ),
    Tool(
        id="gobuster", name="Gobuster", category="web", binary="gobuster", group="web",
        summary="Temukan direktori dan berkas yang tidak ditautkan.",
        build=gobuster, targets=("url",), timeout=3600,
        parse=lambda c, out: parsers.gobuster(out, c.target.host, c.target.port),
        packages=pkg("gobuster", None, "gobuster"),
        params=[target_param(URL, "URL"), WORDLIST,
                Param("extensions", "Ekstensi", "text", pattern=r"[a-z0-9]+(,[a-z0-9]+)*",
                      help="Dipisah koma, misalnya php,bak,zip."),
                Param("threads", "Permintaan bersamaan", "int", 10, min=1, max=40)],
        learn={
            "what": "Mencoba tiap nama dari daftar kata dan mencatat kode status selain 404.",
            "read": ["200 bisa dibuka, 301 biasanya direktori, 403 ada tetapi dilarang.",
                     "Bila semua jalur menjawab 200, server memakai halaman galat palsu. Pakai ffuf, "
                     "yang bisa menyaringnya otomatis."],
            "docs": "https://github.com/OJ/gobuster",
        },
    ),
    Tool(
        id="ffuf", name="ffuf", category="web", binary="ffuf", group="web",
        summary="Pencarian konten dengan penyaringan otomatis dan laju terkendali.",
        build=ffuf, targets=("url",), timeout=3600,
        parse=lambda c, out: parsers.ffuf_json(c.file("ffuf.json"), c.target.host, c.target.port),
        packages=pkg("ffuf", None, "ffuf"),
        params=[target_param(URL, "URL"), WORDLIST,
                Param("rate", "Permintaan per detik", "int", 50, min=1, max=500)],
        learn={
            "what": "Mengganti kata FUZZ di URL dengan tiap entri daftar kata.",
            "read": ["Size, Words, dan Lines membantu membedakan halaman asli dari halaman galat."],
            "docs": "https://github.com/ffuf/ffuf/wiki",
        },
    ),
    Tool(
        id="sqlmap", name="sqlmap (deteksi)", category="web", binary="sqlmap", group="web",
        summary="Uji apakah parameter URL rentan SQL injection. Hanya deteksi.",
        build=sqlmap, targets=("url",), timeout=3600,
        parse=lambda c, out: parsers.sqlmap(out, c.target.host, c.target.port),
        packages=pkg("sqlmap", "sqlmap", "sqlmap"),
        params=[target_param("URL dengan parameter, misalnya https://contoh.id/item?id=1.", "URL"),
                Param("level", "Ketelitian", "choice", "1",
                      choices=[("1", "1, parameter URL"), ("2", "2, tambah cookie"),
                               ("3", "3, tambah header")]),
                Param("forms", "Uji formulir di halaman", "bool", False)],
        learn={
            "what": "Menyisipkan potongan SQL ke parameter, lalu melihat apakah respons berubah "
                    "sesuai logika SQL tersebut.",
            "read": ["“is vulnerable” diikuti Type dan Payload: itulah buktinya.",
                     "Pengambilan isi basis data sengaja tidak disediakan di RondaNet."],
            "try": "Pasang DVWA atau Juice Shop di mesin sendiri sebagai sasaran latihan.",
            "docs": "https://github.com/sqlmapproject/sqlmap/wiki/Usage",
        },
    ),
    Tool(
        id="nuclei", name="Nuclei", category="web", binary="nuclei", group="web",
        summary="Cocokkan target dengan ribuan templat kerentanan dari komunitas.",
        build=nuclei, targets=("url",), timeout=7200,
        parse=lambda c, out: parsers.nuclei_jsonl(c.file("nuclei.jsonl"), c.target.host,
                                                  c.target.port),
        packages=pkg("nuclei", None, "nuclei"),
        install_note="Tersedia di repositori Kali. Untuk distro lain, unduh rilis resmi dari "
                     "github.com/projectdiscovery/nuclei/releases dan taruh di /usr/local/bin.",
        params=[target_param(URL, "URL"),
                Param("severity", "Tingkat", "choice", "sedang", choices=[
                    ("tinggi", "Tinggi dan kritis"), ("sedang", "Sedang ke atas"),
                    ("semua", "Semua termasuk info")]),
                Param("rate", "Permintaan per detik", "int", 50, min=1, max=300)],
        learn={
            "what": "Tiap templat YAML mendeskripsikan satu permintaan dan ciri respons yang "
                    "menandakan celah.",
            "read": ["Templat diunduh dari GitHub saat pertama kali dijalankan.",
                     "Baca isi templat yang cocok untuk memahami apa yang sebenarnya diuji."],
            "docs": "https://docs.projectdiscovery.io/tools/nuclei/overview",
        },
    ),
]
