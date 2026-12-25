"""Periksa header keamanan dan cookie satu halaman web, tanpa mengikuti pengalihan."""

from __future__ import annotations

import http.client
import re
import ssl
import sys
from urllib.parse import urlsplit

from ..results import Finding
from .base import parser, save

CHECKS = [
    ("content-security-policy", "medium", "Content-Security-Policy tidak ada",
     "Tambahkan CSP. Mulai dari Content-Security-Policy-Report-Only: default-src 'self'."),
    ("x-content-type-options", "low", "X-Content-Type-Options tidak ada",
     "Tambahkan X-Content-Type-Options: nosniff."),
    ("referrer-policy", "low", "Referrer-Policy tidak ada",
     "Tambahkan Referrer-Policy: strict-origin-when-cross-origin."),
    ("permissions-policy", "info", "Permissions-Policy tidak ada",
     "Matikan fitur browser yang tidak dipakai, misalnya camera=(), microphone=()."),
]


def analyse(url: str, status: int, headers: list[tuple[str, str]]) -> list[Finding]:
    parts = urlsplit(url)
    https = parts.scheme == "https"
    host, port = parts.hostname or "", parts.port or (443 if https else 80)
    have: dict[str, str] = {}
    for k, v in headers:
        have.setdefault(k.lower(), v)
    out = [Finding(sev, title, host, port, "", fix)
           for name, sev, title, fix in CHECKS if name not in have]

    csp = have.get("content-security-policy", "")
    if "x-frame-options" not in have and "frame-ancestors" not in csp:
        out.append(Finding("medium", "Halaman bisa dibingkai situs lain (clickjacking)", host, port,
                           "", "Tambahkan frame-ancestors 'self' di CSP."))
    if re.search(r"script-src[^;]*'unsafe-(inline|eval)'", csp):
        out.append(Finding("low", "CSP masih mengizinkan skrip inline", host, port, csp,
                           "Ganti 'unsafe-inline' dengan nonce atau hash."))
    if https:
        hsts = have.get("strict-transport-security", "")
        age = re.search(r"max-age=\"?(\d+)", hsts)
        if not hsts:
            out.append(Finding("medium", "HSTS tidak aktif", host, port, "",
                               "Tambahkan Strict-Transport-Security: max-age=31536000."))
        elif not age or int(age[1]) < 15552000:
            out.append(Finding("low", "Masa HSTS terlalu pendek", host, port, hsts,
                               "Naikkan max-age ke sedikitnya 15552000 (180 hari)."))
    elif not (300 <= status < 400 and have.get("location", "").startswith("https://")):
        out.append(Finding("high", "Situs dilayani lewat HTTP tanpa dialihkan ke HTTPS", host, port,
                           "", "Pasang sertifikat TLS, lalu alihkan semua permintaan HTTP."))

    for name in ("server", "x-powered-by", "x-aspnet-version"):
        if re.search(r"\d+\.\d+", have.get(name, "")):
            out.append(Finding("info", f"Header {name} membocorkan nomor versi", host, port,
                               have[name], "Sembunyikan versi, dan tetap pasang pembaruan."))
    if have.get("access-control-allow-origin") == "*" and \
            have.get("access-control-allow-credentials", "").lower() == "true":
        out.append(Finding("medium", "CORS terlalu longgar", host, port, "",
                           "Sebutkan origin yang diizinkan satu per satu."))
    for k, v in headers:
        if k.lower() != "set-cookie":
            continue
        name = v.split("=", 1)[0].strip()
        flags = {a.strip().split("=")[0].lower() for a in v.split(";")[1:]}
        missing = [label for flag, label in (("secure", "Secure"), ("httponly", "HttpOnly"),
                                             ("samesite", "SameSite")) if flag not in flags]
        if missing:
            out.append(Finding("low", f"Cookie {name} tanpa {', '.join(missing)}", host, port, "",
                               "Lengkapi atribut cookie, terutama untuk cookie sesi."))
    return out


def fetch(url: str) -> tuple[int, str, list[tuple[str, str]]]:
    parts = urlsplit(url)
    if parts.scheme == "https":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False  # sertifikat dinilai oleh modul Cek sertifikat
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(parts.hostname, parts.port, timeout=15, context=ctx)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port, timeout=15)
    try:
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        conn.request("GET", path, headers={"User-Agent": "Mozilla/5.0 RondaNet", "Accept": "*/*"})
        res = conn.getresponse()
        return res.status, res.reason, res.getheaders()
    finally:
        conn.close()


def main() -> int:
    ap = parser(__doc__)
    ap.add_argument("url")
    args = ap.parse_args()
    try:
        status, reason, headers = fetch(args.url)
    except (OSError, http.client.HTTPException) as exc:
        print(f"Tidak bisa membuka {args.url}: {exc}", file=sys.stderr)
        return 1
    print(f"HTTP {status} {reason}\n")
    for k, v in headers:
        print(f"{k}: {v}")
    findings = analyse(args.url, status, headers)
    print("\nPenilaian")
    for f in findings:
        print(f"  [{f.severity}] {f.title}")
    if 300 <= status < 400:
        print("\nHalaman ini mengalihkan. Periksa juga alamat tujuannya.")
    save(args.out, findings)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
