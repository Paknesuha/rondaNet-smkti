#!/usr/bin/env bash
# Pemasang RondaNet: aplikasi (tanpa root) dan tool jaringan (dengan sudo).
set -euo pipefail

APP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/rondanet-app"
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
  --service         Jalankan RondaNet otomatis lewat systemd, dengan hak raw socket
  --yes             Jangan bertanya sebelum memasang tool
  --uninstall       Hapus aplikasi. Data hasil pemindaian dan tool tetap ada
  --help            Tampilkan bantuan ini
TXT
}

say() { printf '\n\033[1m%s\033[0m\n' "$*"; }
die() { printf 'Gagal: %s\n' "$*" >&2; exit 1; }
as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }

uninstall() {
  if [ -f /etc/systemd/system/rondanet.service ]; then
    as_root systemctl disable --now rondanet.service || true
    as_root rm -f /etc/systemd/system/rondanet.service
    as_root systemctl daemon-reload || true
  fi
  rm -rf -- "$APP_DIR"
  rm -f -- "$BIN_DIR/rondanet"
  say "RondaNet dihapus."
  echo "Hasil pemindaian masih ada di ${XDG_DATA_HOME:-$HOME/.local/share}/rondanet"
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

[ "$(uname -s)" = Linux ] || die "RondaNet hanya untuk Linux."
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
ln -sfn "$APP_DIR/venv/bin/rondanet" "$BIN_DIR/rondanet"
RONDANET="$APP_DIR/venv/bin/rondanet"
"$RONDANET" --version

if [ "$WITH_TOOLS" -eq 1 ]; then
  say "Memasang tool jaringan"
  "$RONDANET" install-tools "${TOOLS[@]}" "${YES[@]}" \
    || echo "Sebagian tool gagal dipasang. Lihat daftar di atas; RondaNet tetap bisa dipakai."
fi

if [ "$SERVICE" -eq 1 ]; then
  say "Memasang layanan systemd"
  command -v systemctl >/dev/null || die "systemd tidak ditemukan."
  unit="$(mktemp)"
  sed -e "s|@USER@|$(id -un)|g" -e "s|@HOME@|$HOME|g" -e "s|@BIN@|$RONDANET|g" \
    "$SRC/packaging/rondanet.service" > "$unit"
  as_root install -m 644 "$unit" /etc/systemd/system/rondanet.service
  rm -f "$unit"
  as_root systemctl daemon-reload
  as_root systemctl enable --now rondanet.service
  sleep 2
fi

say "Selesai"
case ":$PATH:" in
  *":$BIN_DIR:"*) CMD=rondanet ;;
  *) CMD="$BIN_DIR/rondanet"
     echo "Tambahkan $BIN_DIR ke PATH agar cukup mengetik rondanet saja." ;;
esac
if [ "$SERVICE" -eq 1 ]; then
  echo "RondaNet berjalan. Tampilkan tautan masuk dengan: $CMD url"
else
  echo "Jalankan dengan: $CMD serve --raw --open"
fi
