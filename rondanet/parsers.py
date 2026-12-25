"""Pembaca keluaran tool. Semua teks di sini berasal dari jaringan dan dianggap tidak tepercaya."""

from __future__ import annotations

import json
import re
from pathlib import Path

from defusedxml import ElementTree

from .results import Finding, HostSeen, Results, Service

# port -> (tingkat, judul, saran). Dipakai saat nmap/masscan menemukan port terbuka.
RISKY_PORTS: dict[tuple[str, int], tuple[str, str, str]] = {
    ("tcp", 21): ("medium", "FTP aktif, data dikirim tanpa enkripsi",
                  "Ganti dengan SFTP atau FTPS, lalu tutup port 21."),
    ("tcp", 23): ("high", "Telnet aktif, kata sandi terkirim sebagai teks biasa",
                  "Matikan Telnet dan gunakan SSH untuk administrasi jarak jauh."),
    ("tcp", 512): ("high", "Layanan rexec aktif", "Matikan layanan r-commands dan gunakan SSH."),
    ("tcp", 513): ("high", "Layanan rlogin aktif", "Matikan layanan r-commands dan gunakan SSH."),
    ("tcp", 514): ("high", "Layanan rsh aktif", "Matikan layanan r-commands dan gunakan SSH."),
    ("tcp", 445): ("medium", "Berbagi berkas SMB terbuka",
                   "Batasi port 445 ke jaringan internal yang membutuhkan dan matikan SMBv1."),
    ("tcp", 1433): ("medium", "Basis data MSSQL bisa dijangkau dari jaringan",
                    "Izinkan hanya server aplikasi lewat firewall."),
    ("tcp", 2049): ("medium", "Berbagi berkas NFS terbuka",
                    "Batasi klien di /etc/exports dan di firewall."),
    ("tcp", 2375): ("critical", "API Docker terbuka tanpa TLS",
                    "Matikan listener TCP 2375. Siapa pun yang menjangkaunya bisa menguasai host."),
    ("tcp", 3306): ("medium", "Basis data MySQL/MariaDB bisa dijangkau dari jaringan",
                    "Atur bind-address ke 127.0.0.1 atau batasi lewat firewall."),
    ("tcp", 3389): ("medium", "Remote Desktop terbuka",
                    "Akses lewat VPN dan aktifkan Network Level Authentication."),
    ("tcp", 5432): ("medium", "Basis data PostgreSQL bisa dijangkau dari jaringan",
                    "Batasi listen_addresses dan pg_hba.conf ke host yang perlu."),
    ("tcp", 5900): ("medium", "VNC terbuka", "Akses VNC hanya lewat VPN atau terowongan SSH."),
    ("tcp", 6379): ("high", "Redis bisa dijangkau dari jaringan",
                    "Bind ke 127.0.0.1, aktifkan ACL/kata sandi, dan batasi lewat firewall."),
    ("tcp", 9200): ("high", "Elasticsearch bisa dijangkau dari jaringan",
                    "Aktifkan fitur keamanan bawaan dan batasi lewat firewall."),
    ("tcp", 11211): ("high", "Memcached bisa dijangkau dari jaringan",
                     "Bind ke 127.0.0.1 dan matikan UDP."),
    ("tcp", 27017): ("high", "MongoDB bisa dijangkau dari jaringan",
                     "Aktifkan otorisasi dan batasi bindIp."),
    ("udp", 69): ("medium", "TFTP aktif tanpa autentikasi", "Matikan bila tidak dipakai."),
    ("udp", 161): ("low", "SNMP aktif", "Gunakan SNMPv3 dan ganti community string bawaan."),
}


def _read(path: str | Path) -> str:
    try:
        return Path(path).read_text(errors="replace")
    except OSError:
        return ""


def _ranges(text: str) -> list[tuple[int, int]]:
    out = []
    for piece in filter(None, (text or "").split(",")):
        low, _, high = piece.partition("-")
        if low.isdigit() and (high or low).isdigit():
            out.append((int(low), int(high or low)))
    return out


def port_findings(host: HostSeen) -> list[Finding]:
    out = []
    for svc in host.services:
        risk = RISKY_PORTS.get((svc.proto, svc.port))
        if risk:
            detail = " ".join(filter(None, [svc.name, svc.product]))
            out.append(Finding(risk[0], risk[1], host.ip, svc.port, detail, risk[2]))
    return out


def nmap_xml(path: str | Path) -> Results:
    res = Results()
    text = _read(path)
    if not text.strip():
        return res
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError:
        # Pemindaian yang dihentikan meninggalkan XML tanpa penutup; ambil host yang sudah lengkap.
        end = text.rfind("</host>")
        if end < 0:
            return res
        try:
            root = ElementTree.fromstring(text[: end + 7] + "</nmaprun>")
        except ElementTree.ParseError:
            return res

    scanned = {i.get("protocol", "tcp"): _ranges(i.get("services", ""))
               for i in root.iter("scaninfo")}
    for node in root.iter("host"):
        status = node.find("status")
        if status is not None and status.get("state") != "up":
            continue
        host = HostSeen(ip="")
        for addr in node.iter("address"):
            if addr.get("addrtype") == "mac":
                host.mac, host.vendor = addr.get("addr"), addr.get("vendor")
            else:
                host.ip = addr.get("addr", "")
        if not host.ip:
            continue
        name = node.find("hostnames/hostname")
        if name is not None:
            host.hostname = name.get("name")
        guess = node.find("os/osmatch")
        if guess is not None:
            host.os = f"{guess.get('name')} ({guess.get('accuracy')}%)"
        if node.find("ports") is not None:
            host.scanned = scanned
        for port in node.iterfind("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            attrs = svc.attrib if svc is not None else {}
            product = " ".join(filter(None, (attrs.get(k) for k in ("product", "version",
                                                                    "extrainfo"))))
            number = int(port.get("portid"))
            host.services.append(Service(port.get("protocol"), number, attrs.get("name", ""),
                                         product))
            res.findings += _nmap_scripts(port.iterfind("script"), host.ip, number)
        res.findings += _nmap_scripts(node.iterfind("hostscript/script"), host.ip, None)
        res.findings += port_findings(host)
        res.hosts.append(host)
    return res


def _nmap_scripts(scripts, ip: str, port: int | None) -> list[Finding]:
    out = []
    for script in scripts:
        sid, text = script.get("id", ""), (script.get("output") or "").strip()
        states = {e.text for e in script.iterfind(".//elem[@key='state']")}
        if sid == "vulners":
            scores = [float(e.text) for e in script.iterfind(".//elem[@key='cvss']")
                      if re.fullmatch(r"\d+(\.\d+)?", e.text or "")]
            top = max(scores, default=0)
            if top:
                sev = ("critical" if top >= 9 else "high" if top >= 7 else
                       "medium" if top >= 4 else "low")
                out.append(Finding(sev, f"Versi layanan cocok dengan CVE yang dikenal (CVSS {top})",
                                   ip, port, text[:2000],
                                   "Pasang pembaruan. Pencocokan hanya berdasarkan nomor versi, jadi "
                                   "periksa dulu apakah distro sudah menambal tanpa menaikkan versi."))
        elif any(s and s.startswith(("VULNERABLE", "LIKELY VULNERABLE")) for s in states):
            title = script.find(".//elem[@key='title']")
            name = title.text if title is not None and title.text else sid
            out.append(Finding("high", f"Rentan: {name}", ip, port, text[:2000],
                               "Pasang pembaruan vendor, lalu pindai ulang untuk memastikan."))
        elif sid == "http-git" and "repository found" in text:
            out.append(Finding("high", "Repositori .git terbuka", ip, port, text[:1000],
                               "Blokir akses ke .git di server web, lalu ganti semua rahasia yang "
                               "pernah tersimpan di repositori itu."))
        elif sid == "ftp-anon" and "Anonymous FTP login allowed" in text:
            out.append(Finding("high", "FTP mengizinkan login anonim", ip, port, text[:1000],
                               "Matikan akses anonim di konfigurasi server FTP."))
        elif sid == "smb-security-mode" and "message_signing: disabled" in text:
            out.append(Finding("medium", "Penandatanganan pesan SMB mati", ip, port, text[:1000],
                               "Wajibkan SMB signing untuk mencegah serangan relay."))
    return out


def arp_scan(text: str) -> Results:
    res, macs = Results(), {}
    for line in text.splitlines():
        m = re.match(r"^(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fA-F:]{17})\s*(.*)$", line)
        if not m:
            continue
        ip, mac, vendor = m[1], m[2].lower(), re.sub(r"\s*\(DUP:.*\)$", "", m[3]).strip()
        vendor = "" if vendor.startswith("(Unknown") else vendor
        if ip in macs and macs[ip] != mac:
            res.findings.append(Finding(
                "high", "Satu IP dijawab oleh dua alamat MAC", ip, None,
                f"{ip} dijawab oleh {macs[ip]} dan {mac}.",
                "Periksa konflik IP atau ARP spoofing. Cocokkan MAC dengan inventaris perangkat."))
        if ip not in macs:
            macs[ip] = mac
            res.hosts.append(HostSeen(ip, mac=mac, vendor=vendor or None))
    return res


def alive_hosts(text: str) -> Results:
    ips = dict.fromkeys(re.findall(r"^(\d+\.\d+\.\d+\.\d+)\b(?!.*unreachable)", text, re.M))
    return Results(hosts=[HostSeen(ip) for ip in ips])


def nbtscan(text: str) -> Results:
    res = Results()
    for line in text.splitlines():
        f = [x.strip() for x in line.split("|")]
        if len(f) >= 5 and re.fullmatch(r"[\d.]+", f[0]):
            res.hosts.append(HostSeen(f[0], mac=f[4].lower() or None, hostname=f[1] or None))
    return res


def masscan_list(path: str | Path) -> Results:
    hosts: dict[str, HostSeen] = {}
    for line in _read(path).splitlines():
        f = line.split()
        if len(f) >= 4 and f[0] == "open" and f[2].isdigit():
            hosts.setdefault(f[3], HostSeen(f[3])).services.append(Service(f[1], int(f[2])))
    res = Results(hosts=list(hosts.values()))
    for host in res.hosts:
        res.findings += port_findings(host)
    return res


SENSITIVE_PATHS = [
    (r"\.git(/|$)", "high", "Repositori .git terbuka", "Blokir akses ke .git di server web, "
     "lalu ganti semua rahasia yang pernah tersimpan di repositori itu."),
    (r"\.env(\.|$)", "critical", "Berkas .env terbuka", "Pindahkan .env ke luar document root dan "
     "ganti semua kredensial di dalamnya."),
    (r"\.(sql|bak|old|tar|gz|zip|7z|dump)$", "high", "Berkas cadangan bisa diunduh",
     "Hapus cadangan dari document root."),
    (r"(phpinfo|info)\.php$", "medium", "Halaman phpinfo terbuka", "Hapus berkas phpinfo."),
    (r"server-status$", "medium", "Halaman server-status terbuka", "Batasi ke 127.0.0.1."),
    (r"(phpmyadmin|adminer)", "medium", "Panel basis data terbuka",
     "Batasi lewat VPN atau daftar IP."),
    (r"\.(htpasswd|htaccess)$", "high", "Berkas konfigurasi Apache terbuka",
     "Tolak akses ke berkas berawalan titik."),
]


def _path_finding(path: str, code: int, host: str, port: int | None) -> Finding | None:
    if code != 200:
        return None
    clean = path.split("?")[0]
    for pattern, sev, title, fix in SENSITIVE_PATHS:
        if re.search(pattern, clean, re.I):
            return Finding(sev, title, host, port, f"{path} menjawab dengan kode {code}.", fix)
    return None


def gobuster(text: str, host: str, port: int | None) -> Results:
    res = Results()
    for path, code in re.findall(r"^(/\S*)\s+\(Status: (\d+)\)", text, re.M):
        found = _path_finding(path, int(code), host, port)
        if found:
            res.findings.append(found)
    return res


def ffuf_json(path: str | Path, host: str, port: int | None) -> Results:
    res = Results()
    try:
        rows = json.loads(_read(path) or "{}").get("results") or []
    except (ValueError, AttributeError):
        return res
    for row in rows:
        found = _path_finding("/" + str(row.get("input", {}).get("FUZZ", "")).lstrip("/"),
                              int(row.get("status", 0)), host, port)
        if found:
            res.findings.append(found)
    return res


NIKTO_NOISE = re.compile(
    r"^(Target |Start Time|End Time|Server:|No CGI|\d+ (items|host|requests)|Allowed HTTP Methods|"
    r"Root page|Platform:|ERROR|Scan terminated|Retrieved )", re.I)


def nikto(text: str, host: str, port: int | None) -> Results:
    res, seen = Results(), set()
    for line in re.findall(r"^\+ (.+)$", text, re.M):
        line = line.strip()
        if NIKTO_NOISE.match(line) or line in seen:
            continue
        seen.add(line)
        # Nikto tidak memberi tingkat keparahan. Hanya temuan berkode OSVDB/CVE yang dinaikkan.
        serious = re.search(r"CVE-\d{4}-\d+|OSVDB-(?!0\b|3092\b|3268\b|3233\b)\d+", line)
        title = line if len(line) <= 110 else line[:107] + "…"
        res.findings.append(Finding(
            "medium" if serious else "low", f"Nikto: {title}", host, port, line,
            "Periksa manual sebelum bertindak. Nikto sering memberi hasil positif palsu."))
    return res


def ssh_audit(text: str, host: str, port: int) -> Results:
    text = re.sub(r"\x1b\[[0-9;]*m", "", text)
    fails = re.findall(r"^\((kex|key|enc|mac)\) (\S+).*?-- \[fail\] (.+)$", text, re.M)
    res = Results()
    if fails:
        names = {"kex": "pertukaran kunci", "key": "kunci host", "enc": "cipher", "mac": "MAC"}
        lines = [f"{names[k]}: {alg} ({why.strip()})" for k, alg, why in fails]
        res.findings.append(Finding(
            "medium", "SSH masih menawarkan algoritma lemah", host, port, "\n".join(lines),
            "Batasi KexAlgorithms, Ciphers, MACs, dan HostKeyAlgorithms di sshd_config sesuai "
            "rekomendasi di keluaran ssh-audit."))
    for cve, why in re.findall(r"^\(cve\) (CVE-\S+)\s+-- (.+)$", text, re.M):
        res.findings.append(Finding("high", f"Versi SSH terdampak {cve}", host, port, why.strip(),
                                    "Perbarui OpenSSH, lalu pastikan distro belum menambalnya."))
    return res


CERT_FIX = "Terbitkan ulang sertifikat dari CA tepercaya dengan nama host yang benar."
TESTSSL_NAMES = {
    "SSLv2": ("SSLv2 masih aktif", None), "SSLv3": ("SSLv3 masih aktif", None),
    "TLS1": ("TLS 1.0 masih aktif", None), "TLS1_1": ("TLS 1.1 masih aktif", None),
    "cert_chain_of_trust": ("rantai sertifikat tidak dipercaya", CERT_FIX),
    "cert_trust": ("nama host tidak cocok dengan sertifikat", CERT_FIX),
    "cert_subjectAltName": ("sertifikat tanpa Subject Alternative Name", CERT_FIX),
    "cert_keySize": ("kunci sertifikat terlalu pendek", CERT_FIX),
    "cert_expirationStatus": ("sertifikat segera atau sudah kedaluwarsa",
                              "Perbarui sertifikat dan otomatiskan pembaruannya."),
    "cert_notAfter": ("batas akhir sertifikat sudah dekat",
                      "Perbarui sertifikat dan otomatiskan pembaruannya."),
    "cert_revocation": ("sertifikat tanpa informasi pencabutan", CERT_FIX),
    "DNS_CAArecord": ("catatan DNS CAA tidak ada",
                      "Tambahkan catatan CAA yang menyebut CA yang Anda pakai."),
}
TESTSSL_LEVEL = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}


def testssl_json(path: str | Path, host: str) -> Results:
    text = _read(path)
    try:
        rows = json.loads(text)
    except ValueError:
        # Berkas JSON testssl belum ditutup bila pemindaian dihentikan.
        rows = []
        for chunk in re.findall(r"\{[^{}]*\}", text):
            try:
                rows.append(json.loads(chunk))
            except ValueError:
                continue
    res = Results()
    for row in rows if isinstance(rows, list) else []:
        sev = TESTSSL_LEVEL.get(row.get("severity", ""))
        if not sev or row.get("id", "").startswith(("scanProblem", "engine_problem")):
            continue
        port = str(row.get("port", ""))
        cve = f" ({row['cve']})" if row.get("cve") else ""
        name, fix = TESTSSL_NAMES.get(row.get("id"), (row.get("id"), None))
        res.findings.append(Finding(
            sev, f"TLS: {name}{cve}", host, int(port) if port.isdigit() else None,
            str(row.get("finding", "")),
            fix or "Sesuaikan protokol dan cipher server dengan profil Intermediate dari Mozilla SSL "
            "Configuration Generator."))
    return res


OLD_TLS = {("ssl", "2"): ("critical", "SSLv2"), ("ssl", "3"): ("high", "SSLv3"),
           ("tls", "1.0"): ("medium", "TLS 1.0"), ("tls", "1.1"): ("medium", "TLS 1.1")}


def sslscan_xml(path: str | Path, host: str, port: int | None) -> Results:
    res = Results()
    try:
        root = ElementTree.fromstring(_read(path) or "<x/>")
    except ElementTree.ParseError:
        return res
    for p in root.iter("protocol"):
        old = OLD_TLS.get((p.get("type"), p.get("version")))
        if old and p.get("enabled") == "1":
            res.findings.append(Finding(old[0], f"Protokol usang {old[1]} masih aktif", host, port,
                                        "", "Aktifkan hanya TLS 1.2 dan TLS 1.3."))
    for h in root.iter("heartbleed"):
        if h.get("vulnerable") == "1":
            res.findings.append(Finding("critical", "Rentan Heartbleed (CVE-2014-0160)", host, port,
                                        "", "Perbarui OpenSSL, ganti kunci privat dan sertifikat."))
            break
    weak = sorted({c.get("cipher") for c in root.iter("cipher")
                   if c.get("strength") in ("weak", "null", "anonymous")
                   or int(c.get("bits") or 256) < 112})
    if weak:
        res.findings.append(Finding("medium", "Cipher TLS lemah masih diterima", host, port,
                                    "\n".join(weak), "Hapus cipher ini dari konfigurasi server."))
    return res


def sqlmap(text: str, host: str, port: int | None) -> Results:
    res = Results()
    for block in re.findall(r"^Parameter: (.+?)(?=^Parameter:|^---|\Z)", text, re.M | re.S):
        name = block.splitlines()[0].strip()
        if not any(f.title.endswith(name) for f in res.findings):
            res.findings.append(Finding(
                "critical", f"SQL injection pada parameter {name}", host, port, block[:1500].strip(),
                "Gunakan parameterized query atau ORM. Jangan menyambung masukan pengguna ke SQL."))
    return res


def smb_shares(text: str, host: str) -> Results:
    shares = [ln.split("|")[1] for ln in text.splitlines() if ln.startswith("Disk|")]
    public = [s for s in shares if not s.endswith("$")]
    if not public:
        return Results()
    return Results([Finding("medium", "Daftar share SMB terlihat tanpa login", host, 445,
                            ", ".join(public),
                            "Atur “restrict anonymous = 2” dan “map to guest = never” di Samba.")])


def snmp_walk(text: str, host: str) -> Results:
    if not re.search(r"^\S+ = \w", text, re.M):
        return Results()
    return Results([Finding("high", "SNMP menjawab community string yang diuji", host, 161,
                            text[:1000], "Ganti ke SNMPv3 dengan autentikasi dan enkripsi, atau "
                            "batasi SNMP ke server pemantauan.")])


def dns_records(path: str | Path, host: str) -> Results:
    try:
        rows = json.loads(_read(path) or "[]")
    except ValueError:
        return Results()
    res = Results()
    if any(isinstance(r, dict) and str(r.get("zone_transfer", "")).lower() == "success"
           for r in rows):
        res.findings.append(Finding(
            "high", "Zone transfer DNS terbuka", host, 53, "Seluruh isi zona bisa diunduh siapa pun.",
            "Batasi AXFR ke IP server DNS sekunder."))
    return res


NUCLEI_LEVEL = {"critical", "high", "medium", "low", "info"}


def nuclei_jsonl(path: str | Path, host: str, port: int | None) -> Results:
    res = Results()
    for line in _read(path).splitlines():
        try:
            row = json.loads(line)
        except ValueError:
            continue
        info = row.get("info", {})
        sev = info.get("severity", "info")
        res.findings.append(Finding(
            sev if sev in NUCLEI_LEVEL else "info", f"Nuclei: {info.get('name', '?')}", host, port,
            f"{row.get('template-id', '')} {row.get('matched-at', '')}".strip(),
            info.get("remediation") or "Baca rujukan templat ini, lalu perbaiki dan pindai ulang."))
    return res


CLEARTEXT = {"telnet": ("high", "Telnet"), "ftp": ("medium", "FTP"), "pop": ("medium", "POP3"),
             "imap": ("medium", "IMAP"), "http": ("info", "HTTP"), "snmp": ("low", "SNMP"),
             "ldap": ("low", "LDAP"), "rsh": ("high", "rsh"), "tftp": ("medium", "TFTP")}


def tshark_hierarchy(text: str) -> Results:
    res, seen = Results(), set()
    for name, frames in re.findall(r"^\s*([a-z0-9_-]+)\s+frames:(\d+)", text, re.M):
        risk = CLEARTEXT.get(name)
        if risk and name not in seen:
            seen.add(name)
            res.findings.append(Finding(
                risk[0], f"Lalu lintas {risk[1]} tanpa enkripsi terekam", "rekaman", None,
                f"{frames} frame {risk[1]}.", "Pindahkan ke versi terenkripsi protokol ini."))
    return res


def lynis_report(path: str | Path) -> Results:
    text, res = _read(path), Results()
    for kind, sev in (("warning", "medium"), ("suggestion", "low")):
        for row in re.findall(rf"^{kind}\[\]=(.+)$", text, re.M):
            f = [x for x in row.split("|")]
            title = f[1] if len(f) > 1 else row
            hint = next((x.removeprefix("text:") for x in f[2:] if x and x != "-"), "")
            res.findings.append(Finding(sev, f"Lynis {f[0]}: {title}", "mesin ini", None, hint,
                                        f"Lihat rincian dengan: lynis show details {f[0]}"))
    return res


def chkrootkit(text: str) -> Results:
    res = Results()
    for line in text.splitlines():
        if re.search(r"\bINFECTED\b", line) and "not infected" not in line:
            res.findings.append(Finding(
                "critical", "chkrootkit menandai kemungkinan rootkit", "mesin ini", None,
                line.strip(), "Pastikan dulu bukan positif palsu dengan membandingkan checksum "
                "paket. Bila benar, isolasi mesin dan pasang ulang dari media bersih."))
    return res


def builtin_json(path: str | Path) -> Results:
    """Modul bawaan menulis temuannya sendiri ke findings.json."""
    try:
        rows = json.loads(_read(path) or "[]")
    except ValueError:
        return Results()
    return Results([Finding(**row) for row in rows])
