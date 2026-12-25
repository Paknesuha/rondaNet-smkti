"""Amati tabel ARP kernel untuk menemukan tanda ARP spoofing."""

from __future__ import annotations

import socket
import struct
import time
from collections import defaultdict
from pathlib import Path

from ..results import Finding
from .base import parser, save


def gateways(text: str) -> set[str]:
    out = set()
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) > 3 and f[1] == "00000000" and int(f[3], 16) & 2:
            out.add(socket.inet_ntoa(struct.pack("<L", int(f[2], 16))))
    return out


def arp_table(text: str) -> dict[tuple[str, str], str]:
    out = {}
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) >= 6 and int(f[2], 16) & 2 and f[3] != "00:00:00:00:00:00":
            out[(f[0], f[5])] = f[3].lower()
    return out


class Watcher:
    def __init__(self, gates: set[str]):
        self.gates = gates
        self.seen: dict[tuple[str, str], str] = {}
        self.changes: list[tuple[str, str, str]] = []

    def feed(self, table: dict[tuple[str, str], str]) -> list[tuple[str, str, str]]:
        new = [(ip, self.seen[(ip, dev)], mac) for (ip, dev), mac in table.items()
               if self.seen.get((ip, dev), mac) != mac]
        self.seen.update(table)
        self.changes += new
        return new

    def findings(self) -> list[Finding]:
        out = []
        for ip, old, new in self.changes:
            gate = ip in self.gates
            out.append(Finding(
                "critical" if gate else "high",
                "MAC gateway berubah saat dipantau" if gate else "MAC sebuah host berubah",
                ip, None, f"Dari {old} menjadi {new}.",
                "Cocokkan dengan label fisik perangkat. Aktifkan Dynamic ARP Inspection di switch "
                "dan cari port yang memakai MAC baru itu."))
        owners = defaultdict(set)
        for (ip, dev), mac in self.seen.items():
            owners[(mac, dev)].add(ip)
        for (mac, _), ips in owners.items():
            if len(ips) > 1 and ips & self.gates:
                gate = sorted(ips & self.gates)[0]
                others = ", ".join(sorted(ips - {gate}))
                out.append(Finding(
                    "high", "MAC gateway juga dipakai alamat lain", gate, None,
                    f"{mac} dipakai oleh {gate} dan {others}.",
                    "Wajar bila router memiliki beberapa IP. Bila alamat lain itu komputer biasa, "
                    "komputer tersebut mungkin sedang menyamar sebagai gateway."))
        return out


def main() -> int:
    ap = parser(__doc__)
    ap.add_argument("--seconds", type=int, default=60)
    args = ap.parse_args()
    arp, route = Path("/proc/net/arp"), Path("/proc/net/route")
    watcher = Watcher(gateways(route.read_text()))
    print(f"Gateway: {', '.join(sorted(watcher.gates)) or 'tidak ada'}")
    end, first = time.monotonic() + args.seconds, True
    while True:
        for ip, old, new in watcher.feed(arp_table(arp.read_text())):
            print(f"BERUBAH  {ip}  {old} menjadi {new}", flush=True)
        if first:
            for (ip, dev), mac in sorted(watcher.seen.items()):
                print(f"  {ip:<18}{mac}  {dev}", flush=True)
            first = False
        if time.monotonic() >= end:
            break
        time.sleep(1)
    print(f"\nSelesai. {len(watcher.seen)} tetangga dikenal, {len(watcher.changes)} perubahan.")
    save(args.out, watcher.findings())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
