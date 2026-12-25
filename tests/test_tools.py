"""Setiap tool di katalog harus bisa disusun, dan tidak ada masukan yang lolos menjadi opsi."""

from pathlib import Path

import pytest

from rondanet.toolspec import Context, ParamError, clean_ports, validate
from rondanet.tools import CATEGORIES, GROUPS, TOOLS

SAMPLE = {"ip": "10.0.0.5", "cidr": "10.0.0.0/24", "domain": "contoh.id",
          "url": "https://contoh.id/item?id=1"}


def build(tool, raw, tmp_path):
    captures = {"tugas-1": tmp_path / "x.pcap"}
    params, target = validate(tool, raw, ["lo", "eth0"], captures)
    return tool.build(Context(params, target, tmp_path, tool.binary or "python"))


def base(tool, kind=None):
    raw = {}
    for p in tool.params:
        if p.type == "target":
            raw[p.name] = SAMPLE[kind or tool.targets[0]]
        elif p.type == "interface":
            raw[p.name] = "eth0"
        elif p.type == "capture":
            raw[p.name] = "tugas-1"
    return raw


@pytest.mark.parametrize("tool", TOOLS.values(), ids=TOOLS)
def test_catalog_entry(tool, tmp_path):
    assert tool.category in CATEGORIES and tool.group in GROUPS
    assert tool.learn["what"] and tool.learn["read"] and tool.learn["docs"].startswith("http")
    assert tool.binary is None or tool.packages["apt"]
    for kind in tool.targets or (None,):
        cmd = build(tool, base(tool, kind), tmp_path)
        assert all(isinstance(a, str) and a for a in cmd.argv)
        assert all(p["why"] for p in cmd.parts)
    for profile in tool.profiles:
        assert set(profile.params) <= {p.name for p in tool.params}
        build(tool, {**base(tool), **profile.params}, tmp_path)
    # Setiap pilihan harus menghasilkan perintah, kecuali daftar kata yang belum terpasang.
    for p in tool.params:
        for value, _ in p.choices:
            try:
                build(tool, {**base(tool), p.name: value}, tmp_path)
            except ParamError:
                assert p.name == "wordlist"


@pytest.mark.parametrize("tool", TOOLS.values(), ids=TOOLS)
def test_no_option_injection(tool, tmp_path):
    for p in tool.params:
        if p.type in ("int", "bool"):
            continue
        with pytest.raises(ParamError):
            raw = {**base(tool), p.name: "--jahat"}
            for k, v in (p.show_if or {}).items():
                raw[k] = v
            build(tool, raw, tmp_path)


def test_unknown_param_and_kind(tmp_path):
    with pytest.raises(ParamError, match="tidak dikenal"):
        build(TOOLS["nmap"], {"target": "10.0.0.1", "extra": "-iL /etc/passwd"}, tmp_path)
    with pytest.raises(ParamError, match="menerima"):
        build(TOOLS["nikto"], {"target": "10.0.0.0/24"}, tmp_path)


def test_ports():
    assert clean_ports("22, 80,1-1024") == "22,80,1-1024"
    for bad in ("0", "70000", "80-22", "a", "1,,2", "22;id"):
        with pytest.raises(ParamError):
            clean_ports(bad)


def test_redirects_stay_in_scope(tmp_path):
    """Tool yang bisa mengikuti pengalihan harus dilarang melakukannya."""
    flags = {"whatweb": "--follow-redirect=never", "wafw00f": "-r", "sqlmap": "--ignore-redirects",
             "nuclei": "-disable-redirects"}
    for tid, flag in flags.items():
        assert flag in build(TOOLS[tid], base(TOOLS[tid], "url"), tmp_path).argv


def test_nmap_needs():
    needs = TOOLS["nmap"].needs_for
    assert needs({"technique": "syn"}) == "raw" == needs({"technique": "connect", "os": True})
    assert needs({"technique": "connect"}) is None


def test_wordlists_are_bundled():
    data = Path(__file__).parent.parent / "rondanet" / "data"
    for name in ("web-paths.txt", "subdomains.txt"):
        words = (data / name).read_text().split()
        assert len(words) > 90 and len(words) == len(set(words))
