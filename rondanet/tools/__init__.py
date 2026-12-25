"""Katalog tool. Menambah tool baru cukup dengan menambah entri di salah satu modul kategori."""

from ..toolspec import Tool
from . import defense, discovery, recon, traffic, web

CATEGORIES = {
    "pemindaian": "Pemindaian",
    "informasi": "Informasi",
    "web": "Web dan TLS",
    "lalulintas": "Lalu lintas",
    "pertahanan": "Pertahanan",
}

GROUPS = {
    "inti": "Tool utama untuk semua pengguna",
    "web": "Pengujian aplikasi web dan TLS",
    "lanjutan": "Enumerasi layanan dan audit mesin",
    "layanan": "Memasang layanan yang berjalan terus di latar belakang (fail2ban)",
}

TOOLS: dict[str, Tool] = {
    t.id: t for t in (*discovery.TOOLS, *recon.TOOLS, *web.TOOLS, *traffic.TOOLS, *defense.TOOLS)
}
