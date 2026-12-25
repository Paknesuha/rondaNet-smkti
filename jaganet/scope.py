"""Target dan daftar izin.

Semua target dinormalkan di sini sebelum menyentuh baris perintah. Karena bentuknya
dibatasi ketat, target tidak pernah bisa terbaca sebagai opsi oleh tool di bawahnya.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import date
from urllib.parse import urlsplit

MAX_HOSTS = 65536  # setara /16

LABEL = r"(?!-)[a-z0-9_-]{1,63}(?<!-)"
# Label terakhir wajib diawali huruf supaya "127.1" atau "0x7f.1" tidak lolos sebagai domain.
DOMAIN_RE = re.compile(rf"^(?:{LABEL}\.)*[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?$")
URL_SAFE_RE = re.compile(r"^[A-Za-z0-9\-._~:/?\[\]@!$&'()*+,;=%]*$")


class ScopeError(ValueError):
    """Target tidak sah atau belum diizinkan. Pesannya ditampilkan ke pengguna."""


@dataclass(frozen=True)
class Target:
    kind: str  # ip | cidr | domain | url
    value: str  # bentuk yang diserahkan ke tool
    host: str
    port: int | None = None
    scheme: str | None = None
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None

    @property
    def is_v6(self) -> bool:
        return bool(self.network and self.network.version == 6)

    @property
    def tls_port(self) -> int:
        # http://situs/ berarti pengguna ingin memeriksa sisi HTTPS dari situs yang sama.
        return 443 if self.port is None or (self.scheme, self.port) == ("http", 80) else self.port

    @property
    def hostport(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.tls_port}"


def _domain(text: str) -> str:
    name = text.lower().rstrip(".")
    if not name.isascii():
        try:
            name = name.encode("idna").decode()
        except UnicodeError as exc:
            raise ScopeError(f"Nama domain “{text}” tidak sah.") from exc
    if len(name) > 253 or not DOMAIN_RE.match(name):
        raise ScopeError(
            f"“{text}” bukan IP, jaringan CIDR, domain, atau URL yang sah. "
            "Contoh: 192.168.1.10, 192.168.1.0/24, contoh.id, https://contoh.id/"
        )
    return name


def _ip_network(text: str):
    try:
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None


def parse_target(text: str) -> Target:
    text = (text or "").strip()
    if not text:
        raise ScopeError("Target belum diisi.")
    if len(text) > 2000 or text.startswith("-") or re.search(r"[\s\x00-\x1f\x7f]", text):
        raise ScopeError("Target tidak boleh diawali “-” atau memuat spasi.")

    if "://" in text:
        return _parse_url(text)

    if text.lower().rstrip(".") == "localhost":
        text = "127.0.0.1"
    net = _ip_network(text) if "%" not in text else None
    if net is not None:
        if net.num_addresses == 1:
            addr = str(net.network_address)
            return Target("ip", addr, addr, network=net)
        if net.num_addresses > MAX_HOSTS:
            raise ScopeError("Jaringan terlalu besar. Batasnya 65.536 alamat (/16).")
        return Target("cidr", str(net), str(net), network=net)
    name = _domain(text)
    return Target("domain", name, name)


def _parse_url(text: str) -> Target:
    if not URL_SAFE_RE.match(text):
        raise ScopeError("URL memuat karakter yang tidak diizinkan. Gunakan bentuk %-encoded.")
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise ScopeError(f"URL tidak sah: {exc}") from exc
    if parts.scheme not in ("http", "https"):
        raise ScopeError("Hanya URL http:// dan https:// yang didukung.")
    if parts.username is not None or parts.password is not None:
        raise ScopeError("Jangan sertakan nama pengguna atau kata sandi di URL.")
    if not parts.hostname:
        raise ScopeError("URL tidak memuat nama host.")
    inner = parse_target(parts.hostname)
    if inner.kind == "cidr":
        raise ScopeError("URL harus menunjuk ke satu host.")
    # URL disusun ulang agar host yang diperiksa pasti sama dengan host yang dituju tool.
    host = f"[{inner.host}]" if inner.is_v6 else inner.host
    netloc = host if port is None else f"{host}:{port}"
    url = f"{parts.scheme}://{netloc}{parts.path or '/'}"
    if parts.query:
        url += f"?{parts.query}"
    return Target("url", url, inner.host, port or (443 if parts.scheme == "https" else 80),
                  parts.scheme, inner.network)


def normalise_scope(text: str) -> tuple[str, str]:
    """Kembalikan (jenis, nilai) untuk disimpan sebagai izin."""
    target = parse_target(text)
    if target.kind == "url":
        target = parse_target(target.host)
    if target.kind == "domain":
        return "domain", target.value
    return "network", str(target.network)


def is_expired(scope: dict, today: date | None = None) -> bool:
    if not scope.get("expires"):
        return False
    return date.fromisoformat(scope["expires"]) < (today or date.today())


def covers(scope: dict, target: Target) -> bool:
    if scope["kind"] == "network":
        if target.network is None:
            return False
        net = ipaddress.ip_network(scope["value"])
        return net.version == target.network.version and target.network.subnet_of(net)
    if target.network is not None:
        return False
    host, name = target.host, scope["value"]
    return host == name or bool(scope.get("subdomains")) and host.endswith("." + name)


def find_scope(scopes: list[dict], target: Target) -> dict | None:
    for scope in scopes:
        if covers(scope, target) and not is_expired(scope):
            return scope
    return None


def require_scope(scopes: list[dict], target: Target) -> dict:
    scope = find_scope(scopes, target)
    if scope:
        return scope
    if any(covers(s, target) for s in scopes):
        raise ScopeError(f"Izin untuk {target.host} sudah kedaluwarsa. Perbarui di halaman Target.")
    raise ScopeError(
        f"{target.host} belum ada di daftar target berizin. Tambahkan dulu di halaman Target."
    )
