"""Perintah baris: serve, install-tools, doctor, dan url."""

from __future__ import annotations

import argparse
import os
import secrets
import shutil
import socket
import sys
import webbrowser

from . import __version__, config, installer
from .tools import CATEGORIES, GROUPS, TOOLS

CAPS = "+net_raw,+net_admin"


def token_path():
    return config.data_dir() / "token"


def link(port: int, token: str) -> str:
    return f"http://127.0.0.1:{port}/login?token={token}"


def elevate(args) -> int:
    """Jalankan ulang sebagai pengguna yang sama, hanya dengan dua hak jaringan tambahan."""
    if not shutil.which("sudo") or not config.which("setpriv"):
        print("Mode --raw butuh sudo dan setpriv (paket util-linux).", file=sys.stderr)
        return 1
    keep = [f"{k}={os.environ[k]}" for k in
            ("HOME", "USER", "LANG", "XDG_DATA_HOME", "RONDANET_DATA", "PYTHONPATH", "DISPLAY",
             "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS")
            if k in os.environ]
    cmd = ["sudo", "setpriv", f"--reuid={os.getuid()}", f"--regid={os.getgid()}", "--init-groups",
           f"--inh-caps={CAPS}", f"--ambient-caps={CAPS}", "env", *keep,
           f"PATH={config.search_path()}", sys.executable, "-m", "rondanet", "serve", "--port",
           str(args.port)] + (["--open"] if args.open else [])
    print("Meminta hak raw socket lewat sudo. RondaNet tetap berjalan sebagai pengguna Anda.",
          flush=True)
    os.execvp("sudo", cmd)


def serve(args) -> int:
    if args.raw and not config.is_root() and not config.has_raw_net():
        return elevate(args)
    import uvicorn

    from .server import create_app

    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            probe.bind(("127.0.0.1", args.port))
        except OSError:
            print(f"Port {args.port} sedang dipakai. Coba: rondanet serve --port {args.port + 1}",
                  file=sys.stderr)
            return 1
    token = secrets.token_urlsafe(32)
    fd = os.open(token_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(f"{args.port} {token}")
    url = link(args.port, token)
    raw = config.is_root() or config.has_raw_net()
    print(f"\nRondaNet {__version__}\n\n  Buka:  {url}\n\n"
          f"  Raw socket: {'aktif' if raw else 'mati (jalankan dengan --raw untuk SYN scan, arp-scan, dan rekaman paket)'}\n"
          "  Hentikan dengan Ctrl+C\n", flush=True)
    if config.is_root():
        print("  Berjalan sebagai root. Untuk pemakaian sehari-hari, pakai pengguna biasa dan "
              "--raw.\n", flush=True)
    if args.open:
        webbrowser.open(url)
    uvicorn.run(create_app(config.data_dir(), token), host="127.0.0.1", port=args.port,
                log_level="warning", access_log=False, timeout_graceful_shutdown=3)
    return 0


def show_url(_) -> int:
    try:
        port, token = token_path().read_text().split()
    except (OSError, ValueError):
        print("RondaNet belum pernah dijalankan. Mulai dengan: rondanet serve", file=sys.stderr)
        return 1
    print(link(int(port), token))
    return 0


def install_tools(args) -> int:
    available = {t.id: t for t in TOOLS.values() if t.binary}
    if args.tools:
        ids = [i.strip() for i in args.tools.split(",") if i.strip()]
        unknown = [i for i in ids if i not in available]
        if unknown:
            print(f"Tidak dikenal: {', '.join(unknown)}\nPilihan: {', '.join(available)}",
                  file=sys.stderr)
            return 2
    else:
        groups = [g for g in GROUPS if g != "layanan"] if args.all else (args.group or ["inti"])
        ids = [i for i, t in available.items() if t.group in groups]
    print("Tool yang diminta:", ", ".join(available[i].name for i in ids))
    if not (args.yes or args.dry_run):
        if input("Lanjutkan? [y/T] ").strip().lower() not in ("y", "ya"):
            return 0
    return installer.install(ids, interactive=not args.non_interactive, dry_run=args.dry_run)


def doctor(_) -> int:
    from .runner import find_binary

    print(f"RondaNet {__version__}, Python {sys.version.split()[0]}")
    print(f"Data        {config.data_dir()}")
    print(f"Paket       {installer.manager() or 'pengelola paket tidak dikenal'}")
    print(f"Raw socket  {'aktif' if config.is_root() or config.has_raw_net() else 'mati'}")
    missing = 0
    for cat, label in CATEGORIES.items():
        print(f"\n{label}")
        for t in TOOLS.values():
            if t.category == cat:
                path = find_binary(t)
                missing += path is None
                where = "bawaan" if t.binary is None else path or f"belum ada (grup {t.group})"
                print(f"  {'ok' if path else '--'}  {t.name:<22}{where}")
    print(f"\n{missing} tool belum terpasang." if missing else "\nSemua tool siap.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="rondanet",
                                 description="Pusat kendali keamanan jaringan untuk Linux.")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd")
    p = sub.add_parser("serve", help="Jalankan aplikasi web lokal")
    p.add_argument("--port", type=int, default=8899)
    p.add_argument("--raw", action="store_true",
                   help="Minta hak raw socket lewat sudo tanpa menjalankan aplikasi sebagai root")
    p.add_argument("--open", action="store_true", help="Buka browser otomatis")
    p.set_defaults(func=serve)
    p = sub.add_parser("install-tools", help="Pasang tool jaringan dari repositori distro")
    p.add_argument("--group", action="append", choices=list(GROUPS),
                   help="Grup tool, boleh diulang. Bawaan: inti")
    p.add_argument("--all", action="store_true", help="Semua grup kecuali layanan")
    p.add_argument("--tools", help="Id tool dipisah koma, misalnya nmap,tcpdump")
    p.add_argument("--yes", "-y", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="Tampilkan rencana tanpa memasang")
    p.add_argument("--non-interactive", action="store_true", help=argparse.SUPPRESS)
    p.set_defaults(func=install_tools)
    sub.add_parser("doctor", help="Periksa tool dan hak akses").set_defaults(func=doctor)
    sub.add_parser("url", help="Tampilkan tautan masuk").set_defaults(func=show_url)
    args = ap.parse_args(argv)
    if not args.cmd:
        ap.print_help()
        return 0
    try:
        return args.func(args)
    except KeyboardInterrupt:
        return 130
