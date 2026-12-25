# RondaNet

<img src="rondanet/web/logo.webp" alt="Logo RondaNet: robot putih biru yang tersenyum" width="180">

Pusat kendali keamanan jaringan untuk Linux. RondaNet menjalankan tool asli yang juga dipakai di Kali
Linux dari satu tampilan web, menjelaskan setiap bagian perintahnya, lalu mengubah hasilnya menjadi
inventaris perangkat, daftar temuan, dan laporan.

Dibuat untuk admin jaringan dan pelajar tingkat mahir.

## Pasang dan jalankan

Butuh Python 3.10 atau lebih baru. Jalankan tanpa `sudo`; skripnya meminta sendiri saat diperlukan.

```bash
./install.sh
```

```bash
~/.local/bin/rondanet serve --raw --open
```

Setelah terbuka: daftarkan jaringan di **Target**, lalu buka **Tool**, pilih **Nmap**, dan mulai dari
profil "Cari host".

Pilihan pemasangan:

| Opsi | Hasil |
|---|---|
| tanpa opsi | Aplikasi dan semua tool, kecuali fail2ban |
| `--core` | Aplikasi dan tool utama saja |
| `--no-tools` | Aplikasi saja |
| `--service` | Berjalan otomatis lewat systemd |
| `--uninstall` | Hapus aplikasi, hasil pemindaian tetap ada |

fail2ban tidak dipasang otomatis karena langsung menjalankan layanan yang bisa memblokir IP. Pasang
bila memang diinginkan:

```bash
rondanet install-tools --group layanan
```

## Isi

| Kategori | Tool |
|---|---|
| Pemindaian | Nmap, arp-scan, fping, Masscan, ssh-audit, nbtscan, smbclient, snmpwalk |
| Informasi | Dig, Whois, Traceroute, MTR, DNSRecon, WhatWeb, wafw00f |
| Web dan TLS | Header keamanan*, Cek sertifikat*, sslscan, testssl.sh, Nikto, Gobuster, ffuf, sqlmap (deteksi), Nuclei |
| Lalu lintas | Tcpdump, TShark langsung, TShark untuk membaca pcap |
| Pertahanan | Audit pengerasan*, Log login*, Pantau ARP*, ss, nftables, Lynis, chkrootkit, fail2ban |

\* modul bawaan, tidak perlu dipasang.

Halaman lain: jadwal pemindaian, perubahan jaringan (perangkat baru, port terbuka atau tertutup, MAC
berganti), koneksi aktif, kalkulator subnet, hash, pengubah format teks, dan panduan kerja.

## Hak akses

RondaNet tidak perlu berjalan sebagai root. `--raw` memakai `sudo` satu kali untuk memberi prosesnya
dua hak saja, `CAP_NET_RAW` dan `CAP_NET_ADMIN`, lalu kembali menjadi pengguna biasa. Hak itu
diperlukan untuk SYN scan, UDP scan, tebakan OS, arp-scan, Masscan, rekaman paket, dan membaca
firewall.

chkrootkit dan fail2ban butuh root penuh. RondaNet menjalankannya lewat `sudo -n` bila tersedia tanpa
kata sandi. Bila tidak, perintahnya ditampilkan untuk Anda jalankan sendiri.

Agar Log login bisa membaca `/var/log/auth.log`, masukkan pengguna Anda ke grup `adm` lalu masuk ulang.

## Pengaman

- Server hanya mendengarkan di 127.0.0.1. Setiap kali dijalankan, token masuknya baru.
- Tool yang memindai menolak target di luar daftar izin. Izin bisa diberi tanggal akhir dan diperiksa
  lagi setiap kali jadwal berjalan. Dig, Whois, Traceroute, dan MTR tidak dibatasi.
- Perintah dijalankan tanpa shell, dan semua masukan divalidasi, sehingga target tidak bisa menyelipkan
  opsi atau perintah lain.
- Tool web dilarang mengikuti pengalihan ke host lain.
- DoS, penebakan kata sandi, serangan Wi-Fi, dan pengambilan isi basis data sengaja tidak disediakan.

Untuk memakai RondaNet di server jauh, gunakan terowongan SSH, lalu buka tautan dari `rondanet url`:

```bash
ssh -L 8899:127.0.0.1:8899 pengguna@server
```

## Perintah lain

| Perintah | Guna |
|---|---|
| `rondanet doctor` | Periksa tool dan hak akses |
| `rondanet url` | Tampilkan lagi tautan masuk |
| `rondanet install-tools --tools nmap,tcpdump` | Pasang tool tertentu |
| `rondanet install-tools --all --dry-run` | Lihat rencana tanpa memasang |

Data tersimpan di `~/.local/share/rondanet`. Isinya sensitif: hasil pemindaian dan rekaman paket.

## Dukungan distro

| Distro | Keadaan |
|---|---|
| Ubuntu 24.04 | Diuji penuh |
| Debian 12 dan 13 | Nama paket dicocokkan dengan repositori resmi. Nikto butuh komponen `non-free` |
| Kali | Memakai jalur apt yang sama, belum diuji langsung |
| Fedora (dnf), Arch (pacman) | Nama paket disertakan, belum diuji |

Nuclei hanya ada di repositori Kali. Di distro lain, pasang dari rilis resminya. Paket yang tidak
ditemukan dilewati dan disebutkan di akhir pemasangan.

## Mengembangkan

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]' && .venv/bin/pytest
```

Tool baru cukup ditambahkan sebagai satu entri `Tool(...)` di `rondanet/tools/`. Formulir, penjelasan
perintah, instaler, dan jadwalnya mengikuti dari sana. Bila hasilnya perlu dibaca menjadi temuan,
tambahkan pembacanya di `rondanet/parsers.py`.

## Lisensi

[MIT](LICENSE). Font Barlow dan IBM Plex Mono disertakan di bawah SIL Open Font License.

[smktiannajiyah.sch.id](https://smktiannajiyah.sch.id)
