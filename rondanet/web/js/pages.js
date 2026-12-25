import { act, ago, api, ask, copyButton, h, head, toast, when } from './util.js';

export async function scopes(ctx) {
  const { scopes: rows, suggestions } = await api('scopes');
  const f = {
    value: h('input', { id: 'v', required: true, autocomplete: 'off', placeholder: '192.168.1.0/24 atau contoh.id' }),
    name: h('input', { id: 'n', placeholder: 'Kantor pusat' }),
    basis: h('input', { id: 'b', required: true, placeholder: 'Milik sendiri, atau Surat tugas 12/IT/2026' }),
    expires: h('input', { id: 'e', type: 'date' }),
    sub: h('input', { type: 'checkbox' }), ok: h('input', { type: 'checkbox', required: true }),
  };
  const form = h('form', { class: 'grid sheet', onsubmit: act(async () => {
    await api('scopes', { method: 'POST', body: { value: f.value.value, name: f.name.value, basis: f.basis.value, expires: f.expires.value || null, subdomains: f.sub.checked, confirmed: f.ok.checked } });
    toast('Target ditambahkan.'); ctx.reload();
  }) }, h('h2', {}, 'Tambah target'),
  suggestions.length > 0 && h('div', { class: 'tight' }, h('span', { class: 'label' }, 'Terhubung ke mesin ini'), h('div', { class: 'row' }, suggestions.map((s) => h('button', { type: 'button', class: 'ghost', onclick: () => { f.value.value = s.value; f.name.value = s.name; f.basis.focus(); } }, `${s.name} ${s.value}`)))),
  h('div', { class: 'field' }, h('label', { for: 'v' }, 'IP, jaringan, atau domain'), f.value, h('small', {}, 'Paling besar /16.')),
  h('div', { class: 'pair' }, h('div', { class: 'field' }, h('label', { for: 'n' }, 'Nama'), f.name), h('div', { class: 'field' }, h('label', { for: 'e' }, 'Izin berlaku sampai'), f.expires)),
  h('div', { class: 'field' }, h('label', { for: 'b' }, 'Dasar izin'), f.basis),
  h('label', { class: 'check' }, f.sub, 'Untuk domain: sertakan semua subdomain'),
  h('label', { class: 'check' }, f.ok, 'Saya pemilik target ini atau memiliki izin tertulis untuk mengujinya'),
  h('div', {}, h('button', { class: 'primary' }, 'Tambah target')));
  return h('div', {}, head('Target', 'Pemindaian hanya berjalan ke alamat di daftar ini. Memindai sistem orang lain tanpa izin bisa melanggar UU ITE.'),
    h('div', { class: 'cols' }, form, h('section', {}, h('h2', {}, 'Target berizin'), rows.length ? h('ul', { class: 'plain' }, rows.map((r) => h('li', {},
      h('div', {}, h('h3', {}, r.name), h('p', {}, r.value + (r.subdomains ? ' dan subdomainnya' : '')), h('p', { class: `small ${r.expired ? 'bad' : 'soft'}` }, r.basis + (r.expires ? (r.expired ? `. Kedaluwarsa ${r.expires}` : `. Sampai ${r.expires}`) : ''))),
      h('button', { class: 'ghost danger', onclick: act(async () => {
        if (!await ask(`Cabut izin ${r.value}?`, 'Pemindaian dan jadwal ke target ini tidak akan berjalan lagi.', 'Cabut izin')) return;
        await api(`scopes/${r.id}`, { method: 'DELETE' }); toast('Izin dicabut.'); ctx.reload();
      }) }, 'Cabut')))) : h('p', { class: 'empty' }, 'Belum ada. Mulai dari jaringan yang terhubung ke mesin ini.'),
    h('p', { class: 'soft small' }, 'Dig, Whois, Traceroute, dan MTR tidak dibatasi daftar ini karena hanya memakai layanan publik atau diagnosis biasa.'))));
}

const EVERY = (m) => (m % 10080 === 0 ? `tiap ${m / 10080 > 1 ? `${m / 10080} ` : ''}minggu` : m % 1440 === 0 ? `tiap ${m / 1440 > 1 ? `${m / 1440} ` : ''}hari` : m % 60 === 0 ? `tiap ${m / 60 > 1 ? `${m / 60} ` : ''}jam` : `tiap ${m} menit`);

export async function schedules(ctx) {
  const rows = await api('schedules');
  return h('div', {}, head('Jadwal', 'Pemindaian berkala agar perangkat baru dan port yang berubah cepat diketahui.'), rows.length ? h('ul', { class: 'plain' }, rows.map((r) => h('li', {},
    h('div', {}, h('h3', {}, `${r.title} ${r.params.target || ''}`), h('p', {}, r.enabled ? `${EVERY(r.every_minutes)}, berikutnya ${when(r.next_run)}` : `${EVERY(r.every_minutes)}, dijeda`),
      r.last_error && h('p', { class: 'bad small' }, r.last_error), r.last_job && h('p', { class: 'small' }, h('a', { href: `#/jobs/${r.last_job}` }, 'Lihat hasil terakhir'))),
    h('div', { class: 'row' }, h('button', { class: 'ghost', onclick: act(async () => { await api(`schedules/${r.id}`, { method: 'PATCH', body: { enabled: !r.enabled } }); toast(r.enabled ? 'Jadwal dijeda.' : 'Jadwal dilanjutkan.'); ctx.reload(); }) }, r.enabled ? 'Jeda' : 'Lanjutkan'),
      h('button', { class: 'ghost danger', onclick: act(async () => { if (!await ask('Hapus jadwal ini?', 'Hasil yang sudah ada tetap tersimpan.', 'Hapus jadwal')) return; await api(`schedules/${r.id}`, { method: 'DELETE' }); toast('Jadwal dihapus.'); ctx.reload(); }) }, 'Hapus')))))
    : h('p', { class: 'empty' }, 'Belum ada jadwal. Buka sebuah ', h('a', { href: '#/tools' }, 'tool'), ', atur targetnya, lalu pilih Jadwalkan.'));
}

export async function connections(ctx) {
  const view = h('select', { 'aria-label': 'Tampilan', onchange: () => draw() }, [['listen', 'Port yang mendengarkan'], ['exposed', 'Hanya yang terbuka ke jaringan'], ['active', 'Koneksi aktif'], ['', 'Semua']].map(([v, t]) => h('option', { value: v }, t)));
  const q = h('input', { type: 'search', placeholder: 'Cari proses, IP, atau port', 'aria-label': 'Cari koneksi', oninput: () => draw() });
  const body = h('tbody'); const count = h('p', { class: 'soft small' });
  let rows = [];
  const addr = (ip, port) => (ip ? `${ip.includes(':') ? `[${ip}]` : ip}:${port}` : '');
  const draw = () => {
    const word = q.value.toLowerCase();
    const hit = rows.filter((r) => (view.value === 'listen' ? r.status === 'LISTEN' || (r.proto === 'udp' && !r.remote) : view.value === 'exposed' ? r.exposed : view.value === 'active' ? !!r.remote : true)
      && (!word || `${r.process} ${addr(r.local, r.lport)} ${addr(r.remote, r.rport)}`.toLowerCase().includes(word))).sort((a, b) => a.lport - b.lport);
    count.textContent = `${hit.length} soket`;
    body.replaceChildren(...hit.slice(0, 1000).map((r) => h('tr', {}, h('td', {}, r.proto), h('td', { class: 'nowrap' }, addr(r.local, r.lport)), h('td', { class: 'nowrap' }, addr(r.remote, r.rport)), h('td', {}, r.exposed ? 'Terbuka ke jaringan' : r.status === 'LISTEN' ? 'Hanya mesin ini' : r.status),
      h('td', {}, r.process ? `${r.process} (${r.pid})` : h('span', { class: 'soft' }, 'milik pengguna lain')))));
  };
  const load = async () => { if (document.hidden) return; rows = await api('connections'); if (ctx.alive()) draw(); };
  await load();
  const t = setInterval(() => load().catch(() => {}), 4000);
  ctx.onleave(() => clearInterval(t));
  return h('div', { class: 'stack' }, head('Koneksi', 'Soket di mesin ini, diperbarui tiap 4 detik.'), h('div', { class: 'row' }, view, q, count),
    h('div', { class: 'scroll' }, h('table', { class: 'sockets' }, h('thead', {}, h('tr', {}, ['Protokol', 'Alamat lokal', 'Alamat jauh', 'Keadaan', 'Proses'].map((x) => h('th', {}, x)))), body)));
}

export async function utils() {
  const post = (name, body) => api(`utils/${name}`, { method: 'POST', body });
  const facts = (rows) => h('dl', { class: 'facts' }, rows.map(([k, v]) => [h('dt', {}, k), h('dd', { class: 'mono' }, v)]));
  // Hitung ulang setelah berhenti mengetik. Jawaban lama yang datang terlambat diabaikan.
  const guard = (out, make) => {
    let timer; let n = 0;
    return () => { clearTimeout(timer); timer = setTimeout(async () => {
      const mine = ++n;
      const el = await make().catch((e) => h('p', { class: 'bad' }, e.message));
      if (mine === n) out.replaceChildren(el);
    }, 200); };
  };

  const net = h('input', { id: 'net', value: '192.168.10.0/24', spellcheck: 'false' }); const split = h('input', { id: 'split', type: 'number', min: 0, max: 128, placeholder: '26' }); const netOut = h('div');
  const doNet = guard(netOut, async () => { const r = await post('subnet', { text: net.value, split: split.value ? Number(split.value) : null });
    return h('div', { class: 'tight' }, facts(r.rows), r.subnets.length ? h('details', { open: r.subnets.length < 20 }, h('summary', {}, `${r.subnets.length} subnet`), h('pre', {}, r.subnets.join('\n'))) : ''); });
  net.oninput = doNet; split.oninput = doNet; doNet();

  const text = h('textarea', { id: 'code', rows: 3, spellcheck: 'false' }); const op = h('select', { 'aria-label': 'Operasi' }, [['b64e', 'Ke Base64'], ['b64d', 'Dari Base64'], ['hexe', 'Ke heksadesimal'], ['hexd', 'Dari heksadesimal'], ['urle', 'Ke URL-encoded'], ['urld', 'Dari URL-encoded'], ['htmle', 'Ke entitas HTML'], ['htmld', 'Dari entitas HTML']].map(([v, t]) => h('option', { value: v }, t)));
  const codeOut = h('div'); const doCode = guard(codeOut, async () => { if (!text.value) return h('p', { class: 'empty' }, 'Hasil tampil di sini.'); const r = await post('codec', { text: text.value, op: op.value }); return h('div', { class: 'tight' }, h('pre', { class: 'cmd' }, r.text), h('div', {}, copyButton(r.text))); });
  text.oninput = doCode; op.onchange = doCode; doCode();

  const plain = h('textarea', { id: 'plain', rows: 2, spellcheck: 'false' }); const hashOut = h('div'); const doHash = guard(hashOut, async () => facts((await post('hash', { text: plain.value })).rows)); plain.oninput = doHash; doHash();
  const unknown = h('input', { id: 'unknown', spellcheck: 'false', placeholder: '$y$j9T$…' }); const idOut = h('div');
  unknown.oninput = guard(idOut, async () => { if (!unknown.value) return h('span'); const { matches } = await post('identify', { text: unknown.value }); return matches.length ? h('ul', {}, matches.map((m) => h('li', {}, h('b', {}, m.name), `. ${m.note}`))) : h('p', { class: 'soft' }, 'Bentuk ini tidak dikenali.'); });

  return h('div', {}, head('Alat bantu', 'Dihitung di mesin ini. Tidak ada yang dikirim keluar atau disimpan.'), h('div', { class: 'cols' },
    h('section', { class: 'sheet tight' }, h('h2', {}, 'Hitung subnet'), h('div', { class: 'pair' }, h('div', { class: 'field' }, h('label', { for: 'net' }, 'Alamat dan prefix'), net), h('div', { class: 'field' }, h('label', { for: 'split' }, 'Bagi menjadi /'), split)), netOut),
    h('section', { class: 'sheet tight' }, h('h2', {}, 'Ubah format teks'), h('label', { for: 'code' }, 'Teks'), text, op, codeOut),
    h('section', { class: 'sheet tight' }, h('h2', {}, 'Hitung hash'), h('label', { for: 'plain' }, 'Teks'), plain, hashOut),
    h('section', { class: 'sheet tight' }, h('h2', {}, 'Kenali jenis hash'), h('label', { for: 'unknown' }, 'Hash'), unknown, idOut)));
}

const GUIDES = [
  ['Kenali jaringan sendiri', 'Untuk admin yang baru mengambil alih jaringan, atau latihan pertama di rumah.', [
    ['arp-scan', {}, 'Daftar semua perangkat di segmen lokal. Cocokkan jumlahnya dengan yang Anda ketahui.'],
    ['nmap', { technique: 'connect', ports: '1000', version: true, scripts: 'default' }, 'Pindai layanan tiap perangkat, lalu beri nama perangkatnya di halaman Perangkat.'],
    ['nmap', { technique: 'connect', ports: '1000', version: true, scripts: 'vuln' }, 'Cocokkan versi layanan dengan kerentanan yang dikenal.'],
    ['snmpwalk', {}, 'Uji router, switch, dan printer. Community string “public” masih sangat umum.']],
  'Jadwalkan langkah kedua setiap hari. Mulai hari berikutnya, perangkat baru dan port yang berubah tampil di Ringkasan.'],
  ['Audit situs web', 'Mulai dari yang paling halus ke yang paling berisik.', [
    ['headers', {}, 'Nilai header keamanan dan cookie dengan satu permintaan.'],
    ['tlscheck', {}, 'Pastikan sertifikat sah dan belum mendekati masa habis.'],
    ['testssl', { mode: 'lengkap' }, 'Periksa protokol dan cipher TLS.'],
    ['whatweb', {}, 'Kenali teknologi yang dipakai, lalu cari pembaruannya.'],
    ['gobuster', {}, 'Cari berkas yang seharusnya tidak terbuka, seperti .env dan cadangan.'],
    ['nikto', {}, 'Cari salah konfigurasi yang umum. Beri tahu pemilik log lebih dulu.'],
    ['sqlmap', {}, 'Uji halaman yang menerima parameter. Lakukan di server uji, bukan produksi.']],
  'Kumpulkan hasilnya lewat Temuan, lalu Buka laporan.'],
  ['Selidiki mesin yang mencurigakan', 'Kumpulkan bukti dulu, jangan langsung mematikan mesin. Isi memori akan hilang.', [
    ['ss', { view: 'established' }, 'Lihat koneksi aktif. Ke mana mesin ini berbicara, dan lewat proses apa?'],
    ['authlog', { hours: 168 }, 'Cari login yang berhasil setelah banyak kegagalan.'],
    ['tcpdump', {}, 'Rekam lalu lintas beberapa menit sebagai bukti.'],
    ['tshark-read', { analysis: 'conv' }, 'Cari alamat luar yang menerima banyak data.'],
    ['chkrootkit', {}, 'Periksa jejak rootkit yang dikenal.']],
  'Jalankan dari mesin lain bila memungkinkan. Tool di mesin yang sudah dikuasai penyerang bisa berbohong.'],
  ['Belajar membaca paket', 'Latihan aman di mesin sendiri.', [
    ['tcpdump', { interface: 'lo', filter: 'semua', seconds: 60, headers_only: false }, 'Mulai rekaman 60 detik di antarmuka lo.'],
    ['nmap', { technique: 'connect', ports: '100', target: '127.0.0.1' }, 'Selagi merekam, pindai mesin sendiri dari tab lain.'],
    ['tshark-read', { analysis: 'ports' }, 'Buka rekamannya. Berapa paket untuk port terbuka, dan berapa untuk port tertutup?'],
    ['tshark-read', { analysis: 'expert' }, 'Cari paket RST. Kenapa port tertutup membalas dengan RST?']],
  'Ulangi dengan teknik SYN. Paket mana yang hilang dari handshake?'],
  ['Kuatkan server Linux', 'Ukur, perbaiki, lalu ukur lagi.', [
    ['hardening', {}, 'Periksa kernel, SSH, akun, dan firewall.'],
    ['nft', {}, 'Baca aturan firewall yang benar-benar aktif.'],
    ['ssh-audit', { target: '127.0.0.1' }, 'Nilai algoritma server SSH.'],
    ['lynis', {}, 'Lakukan audit menyeluruh dan catat hardening index-nya.']],
  'Ubah satu hal setiap kali. Biarkan satu sesi SSH tetap terbuka saat mengubah sshd atau firewall.'],
];

export async function guides() {
  const { tools } = await api('tools');
  const name = (id, params) => {
    const tool = tools.find((t) => t.id === id);
    const same = tool?.profiles.find((pr) => Object.entries(pr.params).every(([k, v]) => String(params[k]) === String(v)));
    return same ? `${tool.name}, profil ${same.label}` : tool?.name || id;
  };
  return h('div', { class: 'stack' }, head('Panduan', 'Urutan kerja dari awal sampai akhir. Tiap langkah membuka tool dengan pengaturan yang sesuai.'),
    h('div', { class: 'cols' }, GUIDES.map(([title, text, steps, end]) => h('section', { class: 'sheet tight' }, h('h2', {}, title), h('p', { class: 'soft' }, text),
      h('ol', { class: 'steps' }, steps.map(([id, params, why]) => h('li', {}, h('h3', {}, h('a', { href: `#/tools/${id}?p=${encodeURIComponent(JSON.stringify(params))}` }, name(id, params))), h('p', {}, why)))), h('p', {}, end)))),
    h('section', { class: 'tight' }, h('h2', {}, 'Tempat berlatih yang sah'), h('p', {}, 'Pasang sasaran latihan di mesin sendiri, lalu daftarkan 127.0.0.1 sebagai target.'),
      h('pre', { class: 'cmd' }, 'docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop\ndocker run --rm -p 127.0.0.1:8080:80 vulnerables/web-dvwa'),
      h('p', {}, 'Proyek Nmap juga mengizinkan pemindaian ringan ke scanme.nmap.org, beberapa kali sehari saja.')));
}

export async function installer(ctx) {
  const d = await api('installer');
  const missing = d.items.filter((i) => !i.installed && i.available);
  const boxes = new Map(missing.map((i) => [i.tool, h('input', { type: 'checkbox', checked: i.group !== 'layanan', onchange: () => draw(), 'aria-label': `Pasang ${i.name}` })]));
  const cmd = h('pre', { class: 'cmd' }); const run = h('button', { class: 'primary', onclick: act(async () => {
    const { job } = await api('installer', { method: 'POST', body: { tools: chosen() } }); location.hash = `#/jobs/${job}`;
  }) });
  const chosen = () => [...boxes].filter(([, b]) => b.checked).map(([id]) => id);
  const draw = () => { const n = chosen(); cmd.textContent = `rondanet install-tools --tools ${n.join(',') || '…'}`; run.textContent = `Pasang ${n.length} tool`; run.disabled = !n.length || !d.can_install; };
  draw();
  return h('div', { class: 'stack' }, head('Instaler', d.manager ? `Tool dipasang dari repositori resmi distro lewat ${d.manager}.` : 'Pengelola paket distro ini tidak dikenal. Pasang tool secara manual.'),
    missing.length > 0 && h('div', { class: 'sheet tight' }, d.can_install ? h('div', {}, run) : h('p', {}, 'Pemasangan butuh hak root. Jalankan perintah ini di terminal, lalu muat ulang halaman ini.'), cmd, h('div', {}, copyButton(() => cmd.textContent, 'Salin perintah'))),
    Object.entries(d.groups).map(([g, label]) => h('section', {}, h('h2', {}, label), h('div', { class: 'scroll' }, h('table', {}, h('tbody', {}, d.items.filter((i) => i.group === g).map((i) => h('tr', {},
      h('td', {}, boxes.has(i.tool) ? h('label', { class: 'check' }, boxes.get(i.tool), i.name) : i.name), h('td', { class: 'mono' }, i.packages.join(' ')),
      h('td', {}, i.installed ? h('span', { class: 'ok' }, `Terpasang di ${i.installed}`) : i.available ? 'Bisa dipasang' : h('span', {}, h('span', { class: 'bad' }, 'Tidak ada di repositori ini. '), i.note))))))))));
}
