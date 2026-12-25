#!/usr/bin/env bash
# Pemasang JagaNet: aplikasi (tanpa root) dan tool jaringan (dengan sudo).
set -euo pipefail

APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/jaganet-app"
BIN_DIR="$HOME/.local/bin"
SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TOOLS=(--all)
WITH_TOOLS=1
SERVICE=0
YES=()

usage() {
  cat <<'TXT'
Pemakaian: ./install.sh [opsi]

  (tanpa opsi)      Pasang aplikasi dan semua tool, kecuali yang menjalankan layanan
  --core            Hanya tool utama (nmap, tcpdump, tshark, dig, dan sejenisnya)
  --no-tools        Hanya aplikasinya
  --service         Jalankan JagaNet otomatis lewat systemd, dengan hak raw socket
  --yes             Jangan bertanya sebelum memasang tool
  --uninstall       Hapus aplikasi. Data hasil pemindaian dan tool tetap ada
  --help            Tampilkan bantuan ini
TXT
}

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf 'Gagal: %s\n' "$*" >&2; exit 1; }
as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }

uninstall() {
  if [ -f /etc/systemd/system/jaganet.service ]; then
    as_root systemctl disable --now jaganet.service || true
    as_root rm -f /etc/systemd/system/jaganet.service
    as_root systemctl daemon-reload || true
  fi
  rm -rf -- "$APP_DIR"
  rm -f -- "$BIN_DIR/jaganet"
  say "JagaNet dihapus."
  echo "Hasil pemindaian masih ada di ${XDG_DATA_HOME:-$HOME/.local/share}/jaganet"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --core) TOOLS=(--group inti) ;;
    --no-tools) WITH_TOOLS=0 ;;
    --service) SERVICE=1 ;;
    --yes|-y) YES=(--yes) ;;
    --uninstall) uninstall; exit 0 ;;
    --help|-h) usage; exit 0 ;;
    *) usage; die "opsi tidak dikenal: $1" ;;
  esac
  shift
done

[ "$(uname -s)" = Linux ] || die "JagaNet hanya untuk Linux."
if [ "$(id -u)" -eq 0 ] && [ -n "${SUDO_USER:-}" ]; then
  die "jalankan tanpa sudo. Skrip ini meminta sudo sendiri saat diperlukan."
fi

say "Memeriksa Python"
need_packages() {
  command -v python3 >/dev/null || return 0
  ! python3 -c 'import venv, ensurepip' 2>/dev/null
}
if need_packages; then
  if command -v apt-get >/dev/null; then
    as_root apt-get update && as_root apt-get install -y python3 python3-venv
  elif command -v dnf >/dev/null; then
    as_root dnf install -y python3
  elif command -v pacman >/dev/null; then
    as_root pacman -Syu --needed --noconfirm python
  else
    die "pasang Python 3.10 atau lebih baru beserta modul venv."
  fi
fi
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' \
  || die "butuh Python 3.10 atau lebih baru, yang ada $(python3 -V)."
python3 -V

say "Memasang aplikasi ke $APP_DIR"
mkdir -p "$APP_DIR" "$BIN_DIR"
python3 -m venv --clear "$APP_DIR/venv"
"$APP_DIR/venv/bin/pip" install --quiet --disable-pip-version-check "$SRC"
ln -sfn "$APP_DIR/venv/bin/jaganet" "$BIN_DIR/jaganet"
JAGANET="$APP_DIR/venv/bin/jaganet"
"$JAGANET" --version

if [ "$WITH_TOOLS" -eq 1 ]; then
  say "Memasang tool jaringan"
  "$JAGANET" install-tools "${TOOLS[@]}" "${YES[@]}" \
    || echo "Sebagian tool gagal dipasang. Lihat daftar di atas; JagaNet tetap bisa dipakai."
fi

if [ "$SERVICE" -eq 1 ]; then
  say "Memasang layanan systemd"
  command -v systemctl >/dev/null || die "systemd tidak ditemukan."
  unit="$(mktemp)"
  sed -e "s|@USER@|$(id -un)|g" -e "s|@HOME@|$HOME|g" -e "s|@BIN@|$JAGANET|g" \
    "$SRC/packaging/jaganet.service" > "$unit"
  as_root install -m 644 "$unit" /etc/systemd/system/jaganet.service
  rm -f "$unit"
  as_root systemctl daemon-reload
  as_root systemctl enable --now jaganet.service
  sleep 2
fi

say "Selesai"
case ":$PATH:" in
  *":$BIN_DIR:"*) CMD=jaganet ;;
  *) CMD="$BIN_DIR/jaganet"
     echo "Tambahkan $BIN_DIR ke PATH agar cukup mengetik jaganet saja." ;;
esac
if [ "$SERVICE" -eq 1 ]; then
  echo "JagaNet berjalan. Tampilkan tautan masuk dengan: $CMD url"
else
  echo "Jalankan dengan: $CMD serve --raw --open"
fi
