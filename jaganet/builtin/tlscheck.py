"""Baca dan nilai sertifikat TLS sebuah server."""

from __future__ import annotations

import socket
import ssl
import sys
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from ..results import Finding
from .base import parser, save


def _connect(host: str, port: int, verify: bool):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=10) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            return tls.getpeercert(binary_form=True), tls.version(), tls.cipher()


def analyse(cert: x509.Certificate, host: str, port: int, trust_error: str | None,
            now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    left = (cert.not_valid_after_utc - now).days
    out = []
    until = f"Berlaku sampai {cert.not_valid_after_utc:%Y-%m-%d}."
    if cert.not_valid_after_utc < now:
        out.append(Finding("critical", "Sertifikat sudah kedaluwarsa", host, port, until,
                           "Perbarui sekarang dan otomatiskan dengan certbot atau acme.sh."))
    elif left < 21:
        out.append(Finding("high" if left < 7 else "medium", "Sertifikat segera kedaluwarsa", host,
                           port, f"{until} Sisa {left} hari.",
                           "Perbarui dan pastikan pembaruan otomatis berjalan."))
    if cert.not_valid_before_utc > now:
        out.append(Finding("high", "Sertifikat belum berlaku", host, port,
                           f"Mulai {cert.not_valid_before_utc:%Y-%m-%d}.",
                           "Periksa jam server dan masa berlaku sertifikat."))
    if trust_error and "expired" not in trust_error:
        out.append(Finding("medium", "Sertifikat tidak lolos validasi", host, port, trust_error,
                           "Pakai sertifikat dari CA tepercaya, kirim rantai lengkap, dan pastikan "
                           "nama host tercantum. Untuk CA internal, pasang CA itu di klien."))
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey) and key.key_size < 2048:
        out.append(Finding("high", f"Kunci RSA hanya {key.key_size} bit", host, port, "",
                           "Buat ulang dengan ECDSA P-256 atau RSA 2048 bit ke atas."))
    algo = cert.signature_hash_algorithm
    if algo and algo.name in ("md5", "sha1"):
        out.append(Finding("high", f"Sertifikat ditandatangani dengan {algo.name.upper()}", host,
                           port, "", "Terbitkan ulang dengan SHA-256."))
    return out


def main() -> int:
    ap = parser(__doc__)
    ap.add_argument("target", help="host:port")
    args = ap.parse_args()
    host, _, port_text = args.target.rpartition(":")
    host, port = host.strip("[]"), int(port_text)
    try:
        der, version, cipher = _connect(host, port, verify=False)
    except (OSError, ssl.SSLError) as exc:
        print(f"Tidak bisa membuka TLS ke {args.target}: {exc}", file=sys.stderr)
        return 1
    trust_error = None
    try:
        _connect(host, port, verify=True)
    except ssl.SSLCertVerificationError as exc:
        trust_error = exc.verify_message
    except OSError as exc:
        trust_error = str(exc)

    cert = x509.load_der_x509_certificate(der)
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = ", ".join(str(n.value) for n in ext)
    except x509.ExtensionNotFound:
        names = "(tidak ada)"
    key = cert.public_key()
    kind = (f"RSA {key.key_size} bit" if isinstance(key, rsa.RSAPublicKey) else
            f"ECDSA {key.curve.name}" if isinstance(key, ec.EllipticCurvePublicKey) else
            type(key).__name__)
    left = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
    for label, value in [
        ("Subjek", cert.subject.rfc4514_string()), ("Penerbit", cert.issuer.rfc4514_string()),
        ("Nama host", names), ("Mulai", f"{cert.not_valid_before_utc:%Y-%m-%d %H:%M} UTC"),
        ("Berakhir", f"{cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC ({left} hari lagi)"),
        ("Kunci", kind), ("Protokol", version), ("Cipher", cipher[0]),
        ("Validasi", trust_error or "dipercaya oleh CA mesin ini"),
    ]:
        print(f"{label:<11}{value}")
    findings = analyse(cert, host, port, trust_error)
    for f in findings:
        print(f"  [{f.severity}] {f.title}")
    save(args.out, findings)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
