"""Bahasa kecil untuk mendeskripsikan tool: parameter, profil, dan cara menyusun perintah."""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .scope import ScopeError, Target, parse_target


class ParamError(ValueError):
    pass


@dataclass
class Param:
    name: str
    label: str
    type: str  # target | choice | int | bool | text | ports | interface | capture
    default: Any = None
    help: str = ""
    choices: list[tuple[str, str]] = field(default_factory=list)
    min: int | None = None
    max: int | None = None
    pattern: str | None = None
    required: bool = False
    show_if: dict[str, str] | None = None  # hanya tampil bila parameter lain bernilai ini

    def public(self) -> dict[str, Any]:
        return {
            "name": self.name, "label": self.label, "type": self.type, "default": self.default,
            "help": self.help, "min": self.min, "max": self.max, "required": self.required,
            "choices": [{"value": v, "label": lbl} for v, lbl in self.choices],
            "show_if": self.show_if,
        }


@dataclass
class Command:
    """Perintah yang tersusun, beserta alasan tiap potongannya."""

    argv: list[str] = field(default_factory=list)
    parts: list[dict[str, str]] = field(default_factory=list)
    stdout_file: str | None = None  # simpan stdout sebagai berkas (mis. pcap), bukan sebagai log
    ok_codes: tuple[int, ...] | None = (0,)  # None: kode keluar tidak menandakan kegagalan

    def add(self, *tokens: Any, why: str = "") -> "Command":
        words = [str(t) for t in tokens]
        self.argv += words
        self.parts.append({"text": shlex.join(words), "why": why})
        return self

    @property
    def text(self) -> str:
        return shlex.join(self.argv)


@dataclass
class Context:
    params: dict[str, Any]
    target: Target | None
    workdir: Path
    binary: str

    def __getitem__(self, key: str) -> Any:
        return self.params.get(key)

    def file(self, name: str) -> str:
        return str(self.workdir / name)


@dataclass
class Profile:
    id: str
    label: str
    help: str
    params: dict[str, Any]


@dataclass
class Tool:
    id: str
    name: str
    category: str
    summary: str
    build: Callable[[Context], Command]
    binary: str | None = None  # None: modul bawaan
    params: list[Param] = field(default_factory=list)
    profiles: list[Profile] = field(default_factory=list)
    targets: tuple[str, ...] = ()
    scoped: bool = True
    # "raw": butuh raw socket; "root": butuh root penuh. Bisa bergantung pada parameter.
    needs: str | None | Callable[[dict[str, Any]], str | None] = None
    timeout: int = 1800
    parse: Callable[[Context, str], "Any"] | None = None
    packages: dict[str, list[str]] = field(default_factory=dict)
    group: str = "inti"
    learn: dict[str, Any] = field(default_factory=dict)
    install_note: str = ""
    line_buffered: bool = False  # tool menahan stdout bila bukan terminal, jadi paksa per baris

    def needs_for(self, params: dict[str, Any]) -> str | None:
        return self.needs(params) if callable(self.needs) else self.needs

    def param(self, name: str) -> Param | None:
        return next((p for p in self.params if p.name == name), None)


PORT_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
_TEXT_FORBIDDEN = re.compile(r"[\x00-\x1f\x7f]")


def clean_ports(text: str) -> str:
    text = re.sub(r"\s+", "", text)
    if len(text) > 500 or not PORT_RE.match(text):
        raise ParamError("Tulis port seperti 22,80,443 atau 1-1024.")
    for piece in text.split(","):
        nums = [int(n) for n in piece.split("-")]
        if any(not 1 <= n <= 65535 for n in nums) or nums != sorted(nums):
            raise ParamError(f"Rentang port “{piece}” tidak sah. Port berada di antara 1 dan 65535.")
    return text


def validate(tool: Tool, raw: dict[str, Any], interfaces: list[str],
             captures: dict[str, Path]) -> tuple[dict[str, Any], Target | None]:
    """Ubah masukan pengguna menjadi nilai yang aman dipakai menyusun perintah."""
    known = {p.name for p in tool.params}
    extra = set(raw) - known
    if extra:
        raise ParamError(f"Parameter tidak dikenal: {', '.join(sorted(map(str, extra)))}")

    out: dict[str, Any] = {}
    target: Target | None = None
    for p in tool.params:
        value = raw.get(p.name, p.default)
        if isinstance(value, str):
            value = value.strip()
        hidden = p.show_if and any(str(raw.get(k, _default(tool, k))) != v
                                   for k, v in p.show_if.items())
        if hidden:
            out[p.name] = p.default
            continue
        if value in (None, ""):
            if p.required:
                raise ParamError(f"{p.label} belum diisi.")
            out[p.name] = None
            continue
        if p.type == "target":
            try:
                target = parse_target(str(value))
            except ScopeError as exc:
                raise ParamError(str(exc)) from exc
            if target.kind not in tool.targets:
                raise ParamError(f"{tool.name} menerima {describe_kinds(tool.targets)}, "
                                 f"bukan {KIND_LABELS[target.kind]}.")
            out[p.name] = target.value
        elif p.type == "choice":
            if str(value) not in {v for v, _ in p.choices}:
                raise ParamError(f"Pilihan untuk {p.label} tidak sah.")
            out[p.name] = str(value)
        elif p.type == "int":
            try:
                number = int(value)
            except (TypeError, ValueError) as exc:
                raise ParamError(f"{p.label} harus berupa angka.") from exc
            if (p.min is not None and number < p.min) or (p.max is not None and number > p.max):
                raise ParamError(f"{p.label} harus di antara {p.min} dan {p.max}.")
            out[p.name] = number
        elif p.type == "bool":
            out[p.name] = value is True or str(value).lower() in ("true", "1", "on")
        elif p.type == "ports":
            out[p.name] = clean_ports(str(value))
        elif p.type == "interface":
            if value not in interfaces:
                raise ParamError(f"Antarmuka “{value}” tidak ada di mesin ini.")
            out[p.name] = value
        elif p.type == "capture":
            if value not in captures:
                raise ParamError("Berkas rekaman tidak ditemukan.")
            out[p.name] = str(captures[value])
        elif p.type == "text":
            text = str(value)
            if len(text) > 300 or _TEXT_FORBIDDEN.search(text) or text.startswith("-"):
                raise ParamError(f"{p.label} memuat karakter yang tidak diizinkan.")
            if p.pattern and not re.fullmatch(p.pattern, text):
                raise ParamError(f"Format {p.label} tidak sah. {p.help}".strip())
            out[p.name] = text
        else:  # pragma: no cover - kesalahan penulisan spesifikasi
            raise AssertionError(p.type)
    return out, target


def _default(tool: Tool, name: str) -> Any:
    p = tool.param(name)
    return p.default if p else None


KIND_LABELS = {"ip": "alamat IP", "cidr": "jaringan CIDR", "domain": "domain", "url": "URL"}


def describe_kinds(kinds: tuple[str, ...]) -> str:
    names = [KIND_LABELS[k] for k in kinds]
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " atau " + names[-1]
