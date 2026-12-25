from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from rondanet.builtin import arpwatch, authlog, hardening, headers, tlscheck

NOW = datetime(2025, 3, 2, 12, 0, 0)


def test_authlog_bruteforce_then_success():
    fail = "Mar  2 11:0{}:00 srv sshd[1]: Failed password for invalid user admin from 203.0.113.9 port 1 ssh2"
    lines = [fail.format(i) for i in range(5)]
    lines.append("Mar  2 11:10:00 srv sshd[1]: message repeated 4 times: [ Failed password for root "
                 "from 203.0.113.9 port 2 ssh2]")
    lines.append("Mar  2 11:11:00 srv sshd[1]: Accepted password for root from 203.0.113.9 port 3 ssh2")
    lines.append("2025-03-02T11:12:00+07:00 srv sshd-session[2]: Accepted publickey for ani from "
                 "10.0.0.2 port 3 ssh2")
    lines.append("Feb 20 11:11:00 srv sshd[1]: Failed password for x from 198.51.100.1 port 3 ssh2")
    fails, users, wins, findings = authlog.analyse(lines, 24, 9, NOW)
    assert fails == {"203.0.113.9": 9} and len(wins) == 2
    assert [f.severity for f in findings] == ["critical", "medium"]


def test_authlog_year_rollover():
    when = authlog._when("Dec 31 23:00:00 srv sshd[1]: x", datetime(2025, 1, 1, 1))
    assert when == datetime(2024, 12, 31, 23)


def test_sshd_first_value_wins_and_match_ignored():
    conf = hardening.parse_sshd(["PermitRootLogin no\n", "#PasswordAuthentication no\n"
                                 "PermitRootLogin yes\nMatch User x\nPasswordAuthentication no\n"])
    assert conf == {"permitrootlogin": "no"}
    result = {c.title: c.passed for c in hardening.judge_sshd(conf)}
    assert result["Login root dengan kata sandi dilarang"]
    assert not result["Login hanya dengan kunci"]


def test_accounts():
    passwd = "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/:/bin/sh\nani:x:1000:1000::/:/bin/sh\n"
    checks = hardening.check_accounts(passwd, "root:*:1::::::\nani::1::::::\n")
    assert [c.passed for c in checks] == [False, False] and checks[1].detail == "ani"
    assert hardening.check_accounts(passwd, None)[1].passed is None


def test_arp_gateway_change():
    head = "IP HW Flags MAC Mask Dev\n"
    row = "{} 0x1 0x2 {} * eth0\n"
    w = arpwatch.Watcher({"10.0.0.1"})
    w.feed(arpwatch.arp_table(head + row.format("10.0.0.1", "aa:aa:aa:aa:aa:aa")))
    assert w.findings() == []
    evil = "bb:bb:bb:bb:bb:bb"
    w.feed(arpwatch.arp_table(head + row.format("10.0.0.1", evil) + row.format("10.0.0.7", evil)))
    assert [f.severity for f in w.findings()] == ["critical", "high"]


def test_gateway_parsing():
    text = "Iface Destination Gateway Flags\neth0 00000000 0100000A 0003\neth0 0000000A 00000000 0001\n"
    assert arpwatch.gateways(text) == {"10.0.0.1"}


def test_headers():
    bad = headers.analyse("http://h/", 200, [("Set-Cookie", "s=1; HttpOnly")])
    titles = [f.title for f in bad]
    assert "Cookie s tanpa Secure, SameSite" in titles
    assert any("tanpa dialihkan" in t for t in titles)
    good = headers.analyse("https://h/", 200, [
        ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
        ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
        ("Permissions-Policy", "camera=()"), ("Strict-Transport-Security", "max-age=31536000")])
    assert good == []


def test_certificate_expiry():
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "h")])

    def cert(days):
        return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1)
                .not_valid_before(now - timedelta(days=90))
                .not_valid_after(now + timedelta(days=days, hours=1)).sign(key, hashes.SHA256()))

    def severity(days):
        return [f.severity for f in tlscheck.analyse(cert(days), "h", 443, None)]

    assert severity(-1) == ["critical"] and severity(3) == ["high"]
    assert severity(15) == ["medium"] and severity(80) == []
