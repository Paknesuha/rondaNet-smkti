from datetime import date

import pytest

from rondanet.scope import ScopeError, covers, is_expired, normalise_scope, parse_target


@pytest.mark.parametrize("text,kind,value", [
    ("192.168.1.5", "ip", "192.168.1.5"),
    ("192.168.1.5/24", "cidr", "192.168.1.0/24"),
    ("Contoh.ID.", "domain", "contoh.id"),
    ("localhost", "ip", "127.0.0.1"),
    ("2001:db8::1", "ip", "2001:db8::1"),
    ("https://contoh.id", "url", "https://contoh.id/"),
    ("https://contoh.id:8443/a?id=1&x=%27", "url", "https://contoh.id:8443/a?id=1&x=%27"),
    ("http://[::1]:80/", "url", "http://[::1]:80/"),
])
def test_valid_targets(text, kind, value):
    target = parse_target(text)
    assert (target.kind, target.value) == (kind, value)


@pytest.mark.parametrize("text", [
    "", "-oN/etc/passwd", "--script=x", "a b", "a;id", "$(id)", "10.0.0.0/8", "0.0.0.0/0",
    "127.1", "0x7f.1", "2130706433", "http://user:pw@contoh.id/", "ftp://contoh.id/",
    "http://contoh.id\\@jahat.id/", "http://", "contoh.id/24", "http://10.0.0.0%2f8/", "a\nb",
    "https://-x/", "http://contoh.id:99999/",
])
def test_rejected_targets(text):
    with pytest.raises(ScopeError):
        parse_target(text)


def scope(value, **extra):
    kind, value = normalise_scope(value)
    return {"kind": kind, "value": value, **extra}


def test_network_scope():
    net = scope("192.168.1.0/24")
    assert covers(net, parse_target("192.168.1.77"))
    assert covers(net, parse_target("http://192.168.1.77:8080/"))
    assert covers(net, parse_target("192.168.1.128/25"))
    assert not covers(net, parse_target("192.168.0.0/16"))
    assert not covers(net, parse_target("192.168.2.1"))
    assert not covers(net, parse_target("contoh.id"))
    assert not covers(net, parse_target("2001:db8::1"))


def test_domain_scope():
    exact, wide = scope("contoh.id"), scope("contoh.id", subdomains=1)
    assert covers(exact, parse_target("https://contoh.id/x"))
    assert not covers(exact, parse_target("www.contoh.id"))
    assert covers(wide, parse_target("a.b.contoh.id"))
    assert not covers(wide, parse_target("bukancontoh.id"))
    assert not covers(wide, parse_target("contoh.id.jahat.com"))


def test_expiry():
    assert is_expired({"expires": "2024-01-01"}, date(2024, 1, 2))
    assert not is_expired({"expires": "2024-01-02"}, date(2024, 1, 2))
    assert not is_expired({"expires": None})


def test_tls_port():
    assert parse_target("http://contoh.id/").tls_port == 443
    assert parse_target("https://contoh.id:8443/").hostport == "contoh.id:8443"
    assert parse_target("::1").hostport == "[::1]:443"
