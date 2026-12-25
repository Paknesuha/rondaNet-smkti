import { ago, api, finding, h, rackLegend, s, state, unit } from './util.js';

const rate = (bytes) => {
  const b = bytes * 8;
  return b < 1e3 ? `${b.toFixed(0)} bit/dtk` : b < 1e6 ? `${(b / 1e3).toFixed(1)} kbit/dtk`
    : b < 1e9 ? `${(b / 1e6).toFixed(1)} Mbit/dtk` : `${(b / 1e9).toFixed(2)} Gbit/dtk`;
};

function headline(o) {
  const c = o.severity.critical || 0;
  const t = o.severity.high || 0;
  if (c || t) return [`${c + t} temuan perlu ditangani segera`, `${c} kritis dan ${t} tinggi, dari ${o.hosts} perangkat yang dikenal.`];
  if (!o.scopes) return ['Mulai dari jaringan Anda', 'Tiga langkah sampai pemindaian pertama selesai.'];
  if (!o.hosts) return ['Siap memindai', 'Target sudah terdaftar. Jalankan pemindaian pertama untuk mengisi inventaris.'];
  return ['Tidak ada temuan kritis atau tinggi', `${o.hosts} perangkat dikenal. Jadwalkan pemindaian agar perubahan cepat terlihat.`];
}

function firstSteps(o) {
  const step = (done, title, text, href, action) => h('li', { class: done ? 'past' : '' }, h('h3', {}, title), h('p', { class: 'soft' }, text),
    !done && h('p', {}, h('a', { class: 'button', href }, action)));
  return h('section', { class: 'sheet' }, h('ol', { class: 'steps' },
    step(o.scopes, 'Daftarkan target yang boleh diuji', 'RondaNet menolak memindai alamat di luar daftar ini.', '#/scopes', 'Buka Target'),
    step(o.tools.ready > o.tools.total * 0.6, 'Pasang tool', `${o.tools.ready} dari ${o.tools.total} tool siap dipakai.`, '#/installer', 'Buka Instaler'),
    step(o.hosts, 'Cari perangkat di jaringan', 'Pakai profil “Cari host” di Nmap, lalu lanjutkan ke profil “Layanan”.', '#/tools/nmap', 'Buka Nmap')));
}

// Grafik garis dua seri: terima dan kirim, 2 menit terakhir.
function chart(ctx, names) {
  let W = 640; const H = 176; const L = 88; const B = 20; const N = 60;
  const busiest = names.find((n) => n !== 'lo') || names[0];
  const pick = h('select', { 'aria-label': 'Antarmuka' }, names.map((n) => h('option', { value: n }, n)));
  pick.value = busiest;
  const svg = s('svg', { role: 'img', 'aria-label': 'Laju terima dan kirim dua menit terakhir' });
  const tip = h('div', { class: 'tip', hidden: true });
  const load = h('p', { class: 'soft small' }, 'Mengukur…');
  const table = h('tbody');
  let prev = null; let rows = []; let hover = null;

  const draw = () => {
    W = svg.clientWidth || W; // satuan SVG sama dengan piksel, supaya teks tidak ikut melar
    const top = Math.max(1250, ...rows.flatMap((r) => [r.rx, r.tx])) * 1.1;
    const x = (i) => L + ((W - L) * (i + N - rows.length)) / (N - 1);
    const y = (v) => H - B - ((H - B - 8) * v) / top;
    const line = (k) => rows.map((r, i) => `${i ? 'L' : 'M'}${x(i).toFixed(1)} ${y(r[k]).toFixed(1)}`).join('');
    svg.replaceChildren(
      ...[0, 0.5, 1].flatMap((f) => {
        const v = (top / 1.1) * f;
        const label = s('text', { x: L - 8, y: y(v) + 4, 'text-anchor': 'end' });
        label.textContent = f ? rate(v) : '0';
        return [s('line', { class: 'grid', x1: L, x2: W, y1: y(v), y2: y(v) }), label];
      }),
      s('path', { class: 'rx', d: line('rx') }), s('path', { class: 'tx', d: line('tx') }));
    for (const [text, at, anchor] of [['2 menit lalu', L, 'start'], ['sekarang', W, 'end']]) {
      const t = s('text', { x: at, y: H - 3, 'text-anchor': anchor }); t.textContent = text; svg.append(t);
    }
    const i = hover == null ? -1 : Math.round(hover * (N - 1)) - (N - rows.length);
    if (rows[i]) {
      svg.append(s('line', { class: 'cross', x1: x(i), x2: x(i), y1: 4, y2: H - B }));
      tip.hidden = false;
      tip.textContent = `${rows[i].at}  terima ${rate(rows[i].rx)}, kirim ${rate(rows[i].tx)}`;
      tip.style.left = `${Math.max(0, Math.min(x(i) + 10, W - tip.offsetWidth))}px`;
    } else tip.hidden = true;
    table.replaceChildren(...rows.slice(-10).reverse().map((r) => h('tr', {}, h('td', {}, r.at), h('td', {}, rate(r.rx)), h('td', {}, rate(r.tx)))));
  };
  svg.addEventListener('pointermove', (e) => {
    const box = svg.getBoundingClientRect();
    hover = ((e.clientX - box.left) / box.width - L / W) / (1 - L / W);
    draw();
  });
  svg.addEventListener('pointerleave', () => { hover = null; draw(); });
  pick.onchange = () => { prev = null; rows = []; draw(); };

  const tick = async () => {
    if (document.hidden) { prev = null; return; }
    const now = await api('live').catch(() => null);
    if (!now || !ctx.alive()) return;
    const cur = now.net[pick.value];
    if (prev && cur && prev.net[pick.value]) {
      const dt = now.t - prev.t;
      const [r0, t0] = prev.net[pick.value];
      rows.push({ at: new Date(now.t * 1000).toLocaleTimeString('id-ID'), rx: Math.max(0, cur[0] - r0) / dt, tx: Math.max(0, cur[1] - t0) / dt });
      rows = rows.slice(-N);
    }
    prev = now;
    load.textContent = `CPU ${now.cpu.toFixed(0)}%, memori ${now.mem.toFixed(0)}%`;
    draw();
  };
  tick();
  const timer = setInterval(tick, 2000);
  const resize = new ResizeObserver(() => draw());
  resize.observe(svg);
  ctx.onleave(() => { clearInterval(timer); resize.disconnect(); });

  return h('section', {}, h('div', { class: 'head' }, h('h2', {}, 'Lalu lintas mesin ini'), h('div', { class: 'row' }, load, pick)),
    h('div', { class: 'sheet tight' },
      h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'k-rx' }), 'Terima'), h('span', {}, h('i', { class: 'k-tx' }), 'Kirim')),
      h('div', { class: 'chart' }, svg, tip),
      h('details', {}, h('summary', { class: 'small' }, 'Lihat sebagai tabel'),
        h('table', {}, h('thead', {}, h('tr', {}, h('th', {}, 'Waktu'), h('th', {}, 'Terima'), h('th', {}, 'Kirim'))), table))));
}

export async function overview(ctx) {
  const [o, hosts] = await Promise.all([api('overview'), api('hosts')]);
  const [title, text] = headline(o);
  const busy = hosts.filter((x) => x.services.length).sort((a, b) => b.findings - a.findings || b.services.length - a.services.length).slice(0, 5);
  return h('div', { class: 'stack' },
    h('div', { class: 'head' }, h('div', {}, h('h1', {}, title), h('p', {}, text)),
      o.scopes ? h('a', { class: 'button primary', href: '#/tools/nmap' }, 'Pindai jaringan') : null),
    (!o.scopes || !o.hosts) && firstSteps(o),
    !o.system.raw && h('p', { class: 'note' }, 'Raw socket belum aktif, jadi SYN scan, arp-scan, dan rekaman paket belum bisa dipakai. Tutup RondaNet, lalu jalankan ', h('code', {}, 'rondanet serve --raw'), '.'),
    o.top.length > 0 && h('section', {}, h('h2', {}, 'Temuan teratas'), h('div', { class: 'tight' }, o.top.map((f) => finding(f, { onchange: ctx.reload }))),
      h('p', { class: 'small' }, h('a', { href: '#/findings' }, 'Lihat semua temuan'))),
    busy.length > 0 && h('section', { class: 'tight' }, h('h2', {}, 'Panel perangkat'), h('div', { class: 'rack' },
      busy.map((x) => unit(x, () => { location.hash = `#/hosts/${encodeURIComponent(x.ip)}`; }, 24))), rackLegend()),
    h('div', { class: 'cols' },
      h('section', {}, h('h2', {}, 'Perubahan jaringan'), o.events.length ? h('ul', { class: 'plain' }, o.events.slice(0, 8).map((e) => h('li', {}, h('span', {}, e.message), h('span', { class: 'soft small' }, ago(e.at)))))
        : h('p', { class: 'empty' }, 'Belum ada. Perubahan dicatat mulai pemindaian kedua: perangkat baru, port yang terbuka atau tertutup, dan MAC yang berganti.')),
      h('section', {}, h('h2', {}, 'Tugas terakhir'), o.jobs.length ? h('ul', { class: 'plain' }, o.jobs.map((j) => h('li', {}, h('a', { href: `#/jobs/${j.id}` }, `${j.title} ${j.target || ''}`), state(j.status))))
        : h('p', { class: 'empty' }, 'Belum ada tugas.'))),
    chart(ctx, o.system.interfaces.filter((i) => i.up).map((i) => i.name)));
}
