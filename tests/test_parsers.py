import json

from rondanet import parsers

NMAP = """<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun>
<scaninfo type="connect" protocol="tcp" numservices="3" services="22-23,6379"/>
<host><status state="up"/><address addr="10.0.0.5" addrtype="ipv4"/>
<address addr="AA:BB:CC:00:11:22" addrtype="mac" vendor="Mikrotik"/>
<hostnames><hostname name="router.lan"/></hostnames>
<ports>
<port protocol="tcp" portid="23"><state state="open"/><service name="telnet"/></port>
<port protocol="tcp" portid="22"><state state="open"/>
 <service name="ssh" product="OpenSSH" version="8.2"/>
 <script id="vulners" output="CVE-X 9.8"><table><table><elem key="cvss">9.8</elem></table></table></script>
</port>
<port protocol="tcp" portid="6379"><state state="closed"/></port></ports>
<hostscript><script id="smb-vuln" output="..."><table key="CVE">
 <elem key="title">MS17-010</elem><elem key="state">VULNERABLE</elem></table></script></hostscript>
</host>
<host><status state="down"/><address addr="10.0.0.9" addrtype="ipv4"/></host></nmaprun>"""


def titles(res):
    return [(f.severity, f.title) for f in res.findings]


def test_nmap(tmp_path):
    path = tmp_path / "n.xml"
    path.write_text(NMAP)
    res = parsers.nmap_xml(path)
    host, = res.hosts
    assert (host.ip, host.vendor, host.hostname) == ("10.0.0.5", "Mikrotik", "router.lan")
    assert {s.port for s in host.services} == {22, 23}
    assert host.scanned == {"tcp": [(22, 23), (6379, 6379)]}
    found = titles(res)
    assert any(s == "critical" and "9.8" in t for s, t in found)
    assert ("high", "Rentan: MS17-010") in found
    assert any("Telnet" in t for _, t in found)


def test_nmap_interrupted_and_hostile(tmp_path):
    path = tmp_path / "n.xml"
    path.write_text(NMAP[: NMAP.index('<host><status state="down"')])
    assert len(parsers.nmap_xml(path).hosts) == 1
    path.write_text("bukan xml")
    assert not parsers.nmap_xml(path).hosts
    assert not parsers.nmap_xml(tmp_path / "tidak-ada").hosts


def test_arp_scan_conflict():
    res = parsers.arp_scan("10.0.0.1\taa:aa:aa:aa:aa:aa\tCisco\n"
                           "10.0.0.1\tbb:bb:bb:bb:bb:bb\tX (DUP: 2)\n"
                           "10.0.0.2\tcc:cc:cc:cc:cc:cc\t(Unknown)\nEnding arp-scan\n")
    assert [h.ip for h in res.hosts] == ["10.0.0.1", "10.0.0.2"]
    assert res.hosts[0].vendor == "Cisco" and res.hosts[1].vendor is None
    assert res.findings[0].severity == "high"


def test_fping():
    res = parsers.alive_hosts("10.0.0.1 (0.1 ms)\n10.0.0.7 is unreachable\n       2 alive\n")
    assert [h.ip for h in res.hosts] == ["10.0.0.1"]


def test_masscan(tmp_path):
    path = tmp_path / "m"
    path.write_text("#masscan\nopen tcp 6379 10.0.0.2 1700000000\n# end\n")
    res = parsers.masscan_list(path)
    assert res.hosts[0].services[0].port == 6379 and "Redis" in res.findings[0].title


def test_web_paths(tmp_path):
    out = "/.env  (Status: 200) [Size: 3]\n/.git/HEAD (Status: 403) [Size: 3]\n/a (Status: 200)\n"
    assert titles(parsers.gobuster(out, "h", 80)) == [("critical", "Berkas .env terbuka")]
    path = tmp_path / "f.json"
    path.write_text(json.dumps({"results": [{"input": {"FUZZ": "db.sql"}, "status": 200}]}))
    assert parsers.ffuf_json(path, "h", 80).findings[0].severity == "high"


def test_sqlmap_once_per_parameter():
    out = "---\nParameter: id (GET)\n    Type: boolean\n    Payload: id=1 AND 1=1\n---\n"
    res = parsers.sqlmap(out + out, "h", 80)
    assert titles(res) == [("critical", "SQL injection pada parameter id (GET)")]
    assert not parsers.sqlmap("all tested parameters do not appear to be injectable", "h", 80).findings


def test_testssl_truncated(tmp_path):
    path = tmp_path / "t.json"
    path.write_text('[{"id":"BEAST","port":"443","severity":"LOW","finding":"x","cve":"CVE-1"},'
                    '{"id":"ok","port":"443","severity":"OK","finding":""}')
    assert titles(parsers.testssl_json(path, "h")) == [("low", "TLS: BEAST (CVE-1)")]


def test_sslscan(tmp_path):
    path = tmp_path / "s.xml"
    path.write_text('<document><ssltest><protocol type="ssl" version="3" enabled="1"/>'
                    '<protocol type="tls" version="1.1" enabled="0"/>'
                    '<cipher bits="256" cipher="A" strength="strong"/></ssltest></document>')
    assert titles(parsers.sslscan_xml(path, "h", 443)) == [
        ("high", "Protokol usang SSLv3 masih aktif")]


def test_other_parsers(tmp_path):
    path = tmp_path / "x"
    path.write_text("warning[]=FIRE-4512|iptables kosong|-|-|\nsuggestion[]=SSH-7408|Perketat|MaxAuthTries|-|\n")
    assert [s for s, _ in titles(parsers.lynis_report(path))] == ["medium", "low"]
    path.write_text(json.dumps([{"type": "info", "zone_transfer": "success", "ns_server": "1"}]))
    assert parsers.dns_records(path, "h").findings[0].severity == "high"
    assert parsers.smb_shares("Disk|data|\nDisk|C$|\nIPC|IPC$|\n", "h").findings[0].detail == "data"
    assert parsers.snmp_walk("Timeout: No Response from 10.0.0.1", "h").findings == []
    assert parsers.snmp_walk("SNMPv2-MIB::sysDescr.0 = STRING: RouterOS", "h").findings
    assert parsers.chkrootkit("Checking `ls'... not infected\n").findings == []
    assert parsers.chkrootkit("Checking `ls'... INFECTED\n").findings
    assert titles(parsers.tshark_hierarchy("eth frames:9 bytes:1\n  telnet frames:4 bytes:9\n"))[0][0] == "high"
