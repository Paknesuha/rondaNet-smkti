"""Bentuk hasil yang sama untuk semua tool: temuan dan pengamatan host."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_LABELS = {"critical": "Kritis", "high": "Tinggi", "medium": "Sedang", "low": "Rendah",
                   "info": "Info"}


@dataclass
class Finding:
    severity: str
    title: str
    host: str
    port: int | None = None
    detail: str = ""
    fix: str = ""

    def fingerprint(self) -> str:
        """Tool tidak ikut dihitung, supaya celah yang sama dari dua tool menjadi satu temuan."""
        raw = "\x1f".join([self.host, str(self.port or ""), self.title])
        return hashlib.sha256(raw.encode()).hexdigest()


@dataclass
class Service:
    proto: str
    port: int
    name: str = ""
    product: str = ""


@dataclass
class HostSeen:
    ip: str
    mac: str | None = None
    vendor: str | None = None
    hostname: str | None = None
    os: str | None = None
    services: list[Service] = field(default_factory=list)
    # Rentang port yang benar-benar dipindai, agar port yang hilang bisa dinyatakan tertutup.
    scanned: dict[str, list[tuple[int, int]]] = field(default_factory=dict)


@dataclass
class Results:
    findings: list[Finding] = field(default_factory=list)
    hosts: list[HostSeen] = field(default_factory=list)
