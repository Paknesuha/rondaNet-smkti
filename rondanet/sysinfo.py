"""Keadaan mesin ini: antarmuka, beban, dan koneksi."""

from __future__ import annotations

import ipaddress
import platform
import socket
import time

import psutil

from . import config

VIRTUAL = ("docker", "br-", "veth", "virbr", "lxc", "cni", "flannel")


def os_name() -> str:
    try:
        return platform.freedesktop_os_release().get("PRETTY_NAME", "Linux")
    except OSError:
        return "Linux"


def interfaces() -> list[dict]:
    stats = psutil.net_if_stats()
    out = []
    for name, addrs in psutil.net_if_addrs().items():
        item = {"name": name, "up": bool(stats.get(name) and stats[name].isup),
                "speed": stats[name].speed if name in stats else 0, "mac": None, "addresses": []}
        for a in addrs:
            if a.family == psutil.AF_LINK:
                item["mac"] = a.address
            elif a.family == socket.AF_INET:
                bits = ipaddress.ip_network(f"0.0.0.0/{a.netmask or '255.255.255.255'}").prefixlen
                item["addresses"].append(f"{a.address}/{bits}")
            elif a.family == socket.AF_INET6:
                item["addresses"].append(a.address.split("%")[0])
        out.append(item)
    return out


def local_networks() -> list[dict]:
    """Jaringan yang terhubung langsung, sebagai saran target."""
    out = [{"value": "127.0.0.1", "name": "Mesin ini"}]
    for item in interfaces():
        if item["name"] == "lo" or not item["up"]:
            continue
        for addr in item["addresses"]:
            if ":" in addr:
                continue
            net = ipaddress.ip_interface(addr).network
            if net.is_private and 1 < net.num_addresses <= 65536:
                virtual = item["name"].startswith(VIRTUAL)
                out.append({"value": str(net),
                            "name": f"Jaringan {'virtual ' if virtual else ''}{item['name']}"})
    return out


def overview() -> dict:
    return {
        "hostname": socket.gethostname(), "os": os_name(), "kernel": platform.release(),
        "boot": psutil.boot_time(), "interfaces": interfaces(), "networks": local_networks(),
        "root": config.is_root(), "raw": config.is_root() or config.has_raw_net(),
    }


def live() -> dict:
    mem = psutil.virtual_memory()
    return {
        "t": time.time(), "cpu": psutil.cpu_percent(None), "mem": mem.percent,
        "net": {n: [c.bytes_recv, c.bytes_sent]
                for n, c in psutil.net_io_counters(pernic=True).items()},
    }


def connections() -> list[dict]:
    names: dict[int, str] = {}
    out = []
    try:
        conns = psutil.net_connections("inet")
    except psutil.AccessDenied:
        return []
    for c in conns:
        if c.pid and c.pid not in names:
            try:
                names[c.pid] = psutil.Process(c.pid).name()
            except psutil.Error:
                names[c.pid] = ""
        local, remote = c.laddr, c.raddr
        exposed = bool(local) and c.status == psutil.CONN_LISTEN and \
            not ipaddress.ip_address(local.ip.split("%")[0]).is_loopback
        out.append({
            "proto": "tcp" if c.type == socket.SOCK_STREAM else "udp",
            "local": local.ip if local else "", "lport": local.port if local else 0,
            "remote": remote.ip if remote else "", "rport": remote.port if remote else 0,
            "status": c.status if c.status != "NONE" else "", "pid": c.pid,
            "process": names.get(c.pid, "") if c.pid else "", "exposed": exposed,
        })
    return out
