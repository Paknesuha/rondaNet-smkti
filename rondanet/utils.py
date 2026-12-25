"""Alat bantu perhitungan yang tidak menyentuh jaringan."""

from __future__ import annotations

import base64
import binascii
import hashlib
import html
import ipaddress
import re
from urllib.parse import quote, unquote


def subnet(text: str, split: int | None = None) -> dict:
    try:
        iface = ipaddress.ip_interface(text.strip())
    except ValueError as exc:
        raise ValueError("Tulis seperti 192.168.10.5/26 atau 10.0.0.1/255.255.252.0.") from exc
    net = iface.network
    v4, total = net.version == 4, net.num_addresses
    narrow = net.prefixlen >= net.max_prefixlen - 1  # /31 dan /32 tidak punya alamat broadcast
    first = net[0] if narrow or not v4 else net[1]
    last = net[-1] if narrow or not v4 else net[-2]
    rows = [
        ("Jaringan", str(net)), ("Alamat", str(iface.ip)),
        ("Netmask", str(net.netmask)), ("Wildcard", str(net.hostmask)),
        ("Host pertama", str(first)), ("Host terakhir", str(last)),
        ("Broadcast", str(net.broadcast_address) if v4 and not narrow else "tidak ada"),
        ("Jumlah alamat", str(total)),
        ("Host yang bisa dipakai", str(total if narrow or not v4 else total - 2)),
        ("Jenis", "privat" if net.is_private else "publik"),
    ]
    out = {"rows": rows, "subnets": []}
    if split is not None:
        if not net.prefixlen <= split <= net.max_prefixlen:
            raise ValueError(f"Prefix baru harus di antara {net.prefixlen} dan "
                             f"{net.max_prefixlen}.")
        if split - net.prefixlen > 10:
            raise ValueError("Paling banyak 1.024 subnet sekali hitung.")
        out["subnets"] = [str(s) for s in net.subnets(new_prefix=split)]
    return out


def hashes(text: str) -> list[tuple[str, str]]:
    raw = text.encode()
    return [(n.upper().replace("_", "-"), hashlib.new(n, raw, usedforsecurity=False).hexdigest())
            for n in ("md5", "sha1", "sha256", "sha512", "sha3_256", "blake2b")]


HASHES = [
    (r"\$2[abxy]\$\d\d\$[./A-Za-z0-9]{53}", "bcrypt", "Layak dipakai untuk kata sandi."),
    (r"\$argon2(id|i|d)\$.+", "Argon2", "Pilihan terbaik untuk kata sandi saat ini."),
    (r"\$y\$.+", "yescrypt", "Bawaan distro Linux modern."),
    (r"\$6\$.+", "SHA-512 crypt", "Masih layak bila jumlah putarannya tinggi."),
    (r"\$5\$.+", "SHA-256 crypt", "Masih layak bila jumlah putarannya tinggi."),
    (r"\$1\$.+", "MD5 crypt", "Usang. Ganti ke yescrypt atau Argon2."),
    (r"\*[0-9A-F]{40}", "MySQL 4.1+", "SHA-1 ganda tanpa salt, mudah ditebak."),
    (r"[0-9a-fA-F]{32}", "MD5 atau NTLM", "Terlalu cepat dihitung untuk kata sandi."),
    (r"[0-9a-fA-F]{40}", "SHA-1", "Jangan dipakai untuk tanda tangan maupun kata sandi."),
    (r"[0-9a-fA-F]{64}", "SHA-256 atau SHA3-256", "Baik untuk integritas, bukan kata sandi."),
    (r"[0-9a-fA-F]{96}", "SHA-384", "Baik untuk integritas, bukan kata sandi."),
    (r"[0-9a-fA-F]{128}", "SHA-512 atau BLAKE2b", "Baik untuk integritas, bukan kata sandi."),
]


def identify(text: str) -> list[dict[str, str]]:
    text = text.strip()
    return [{"name": n, "note": note} for rx, n, note in HASHES if re.fullmatch(rx, text)]


def codec(text: str, op: str) -> str:
    try:
        match op:
            case "b64e":
                return base64.b64encode(text.encode()).decode()
            case "b64d":
                clean = re.sub(r"\s", "", text).replace("-", "+").replace("_", "/")
                return base64.b64decode(clean + "=" * (-len(clean) % 4), validate=True).decode(
                    errors="replace")
            case "hexe":
                return text.encode().hex(" ")
            case "hexd":
                return bytes.fromhex(re.sub(r"0x|[\s:]", "", text)).decode(errors="replace")
            case "urle":
                return quote(text, safe="")
            case "urld":
                return unquote(text)
            case "htmle":
                return html.escape(text)
            case "htmld":
                return html.unescape(text)
    except (ValueError, binascii.Error) as exc:
        raise ValueError("Masukan tidak cocok dengan format yang dipilih.") from exc
    raise ValueError("Operasi tidak dikenal.")
