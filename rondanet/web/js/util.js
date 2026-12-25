// Semua teks dari jaringan masuk lewat textContent. Jangan pernah memakai innerHTML di aplikasi ini.

export function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'open') el[k] = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  el.append(...kids.flat(Infinity).filter((x) => x != null && x !== false));
  return el;
}

export function s(tag, attrs = {}, ...kids) {
  const el = document.createElementNS('http://www.w3.org/2000/svg', tag);
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, v);
  el.append(...kids);
  return el;
}

export async function api(path, { method = 'GET', body, raw } = {}) {
  let res;
  try {
    res = await fetch(`/api/${path}`, {
      method,
      headers: { 'X-RondaNet': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: raw ?? (body ? JSON.stringify(body) : undefined),
    });
  } catch {
    throw new Error('RondaNet tidak menjawab. Pastikan prosesnya masih berjalan di terminal.');
  }
  if (res.status === 401) { location.href = '/login'; throw new Error('Sesi berakhir.'); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const d = data.detail;
    throw new Error(typeof d === 'string' ? d : d?.[0]?.msg || `Permintaan gagal (${res.status}).`);
  }
  return data;
}

export function toast(text, bad = false) {
  const el = h('div', { class: bad ? 'bad' : '' }, text);
  document.getElementById('toasts').append(el);
  setTimeout(() => el.remove(), bad ? 9000 : 4000);
}

// Jalankan aksi tombol: cegah klik ganda dan tampilkan galat di satu tempat.
export const act = (fn) => async (ev) => {
  ev?.preventDefault();
  const btn = ev?.submitter || ev?.currentTarget;
  if (btn && 'disabled' in btn) btn.disabled = true;
  try { await fn(ev); } catch (e) { toast(e.message, true); } finally {
    if (btn && 'disabled' in btn) btn.disabled = false;
  }
};

export function ask(title, text, action, danger = true) {
  return new Promise((done) => {
    const box = h('dialog', { onclose: () => { done(box.returnValue === 'ya'); box.remove(); } },
      h('form', { method: 'dialog', class: 'grid' }, h('h2', {}, title), h('p', {}, text),
        h('div', { class: 'row' }, h('button', { value: 'ya', class: danger ? 'danger' : 'primary' }, action),
          h('button', { value: '' }, 'Batal'))));
    document.body.append(box);
    box.showModal();
  });
}

const df = new Intl.DateTimeFormat('id-ID', { dateStyle: 'medium', timeStyle: 'short' });
export const when = (iso) => (iso ? df.format(new Date(iso)) : '');
export function ago(iso) {
  const sec = (Date.now() - new Date(iso)) / 1000;
  if (sec < 60) return 'baru saja';
  if (sec < 3600) return `${Math.floor(sec / 60)} menit lalu`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} jam lalu`;
  return when(iso);
}
export function span(from, to) {
  if (!from) return '';
  const sec = Math.max(0, Math.round((new Date(to || Date.now()) - new Date(from)) / 1000));
  return sec < 60 ? `${sec} detik` : sec < 3600 ? `${Math.floor(sec / 60)} menit ${sec % 60} detik`
    : `${Math.floor(sec / 3600)} jam ${Math.floor(sec / 60) % 60} menit`;
}
export const size = (n) => (n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`);

export const SEV = { critical: 'Kritis', high: 'Tinggi', medium: 'Sedang', low: 'Rendah', info: 'Info' };
const SHAPE = {
  critical: 'M5 1h6l4 4v6l-4 4H5l-4-4V5z', high: 'M8 1l7 13H1z', medium: 'M8 1l7 7-7 7-7-7z',
  low: 'M8 2a6 6 0 100 12A6 6 0 008 2z', info: 'M2 6h12v4H2z',
};
export function sev(level) {
  const icon = s('svg', { viewBox: '0 0 16 16', 'aria-hidden': 'true' }, s('path', { d: SHAPE[level] }));
  icon.firstChild.style.fill = 'var(--c)';
  return h('span', { class: `sev ${level}` }, icon, SEV[level]);
}

export const STATE = { queued: 'Antre', running: 'Berjalan', done: 'Selesai', failed: 'Gagal', cancelled: 'Dihentikan', timeout: 'Lewat batas waktu' };
export const state = (v) => h('span', { class: `state ${v}` }, STATE[v] || v);

export function copyButton(text, label = 'Salin') {
  return h('button', { class: 'ghost', type: 'button', onclick: act(async () => {
    await navigator.clipboard.writeText(typeof text === 'function' ? text() : text);
    toast('Tersalin.');
  }) }, label);
}

export const head = (title, text, ...actions) => h('div', { class: 'head' },
  h('div', {}, h('h1', {}, title), text && h('p', {}, text)), actions.length ? h('div', { class: 'row' }, actions) : null);

export const FSTATUS = { open: 'Terbuka', accepted: 'Risiko diterima', fixed: 'Selesai' };

export function finding(f, { onchange, open = false } = {}) {
  const save = (body) => act(async () => {
    await api(`findings/${f.id}`, { method: 'PATCH', body });
    Object.assign(f, body);
    toast('Temuan diperbarui.');
    onchange?.();
  });
  const note = h('textarea', { rows: 2, value: f.note, id: `note-${f.id}` });
  return h('details', { class: `finding ${f.severity}`, open },
    h('summary', {}, sev(f.severity), h('span', {}, f.title),
      h('span', { class: 'soft small' }, f.host + (f.port ? ` port ${f.port}` : ''))),
    h('div', { class: 'body' },
      f.detail && h('pre', {}, f.detail),
      f.fix && h('p', {}, h('b', {}, 'Saran: '), f.fix),
      h('p', { class: 'soft small' }, `Pertama terlihat ${when(f.first_seen)}, terakhir ${when(f.last_seen)}.`),
      h('div', { class: 'field' }, h('label', { for: note.id }, 'Catatan'), note),
      h('div', { class: 'row' },
        h('button', { class: 'ghost', onclick: (e) => save({ note: note.value })(e) }, 'Simpan catatan'),
        Object.entries(FSTATUS).filter(([k]) => k !== f.status).map(([k, label]) => h('button', { class: 'ghost', onclick: save({ status: k }) },
          k === 'open' ? 'Buka lagi' : k === 'fixed' ? 'Tandai selesai' : `Tandai ${label.toLowerCase()}`)))));
}

// Port yang patut dicurigai bila terbuka. Selaras dengan RISKY_PORTS di parsers.py.
const RISK = new Set('21 23 69 161 445 512 513 514 1433 2049 2375 3306 3389 5432 5900 6379 9200 11211 27017'.split(' ').map(Number));

function socket(p) {
  const shut = p.state !== 'open';
  const risk = !shut && RISK.has(p.port);
  const text = `${p.port}/${p.proto} ${p.name || ''} ${p.product || ''}`.trim() + (shut ? ', kini tertutup' : risk ? ', perlu diperiksa' : '');
  const icon = s('svg', { viewBox: '0 0 28 23', 'aria-hidden': 'true' },
    s('path', { class: 'hole', d: 'M2.5 1.5h23v15h-5v4h-13v-4h-5z' }),
    s('path', { class: 'pin', d: 'M8 5v5M12 5v5M16 5v5M20 5v5' }), s('circle', { class: 'led', cx: 14, cy: 15.5, r: 2 }));
  return h('span', { class: `port${shut ? ' shut' : risk ? ' risk' : ''}`, title: text, role: 'img', 'aria-label': text },
    icon, `${p.port}${p.proto === 'udp' ? 'u' : ''}`);
}

export function unit(host, onclick, max = 48) {
  const list = host.services;
  return h('div', { class: 'unit' },
    h('button', { onclick, 'aria-expanded': 'false' }, h('b', {}, host.label || host.hostname || host.ip),
      h('span', {}, [host.label || host.hostname ? host.ip : null, host.vendor || host.mac].filter(Boolean).join(', ') || 'Belum dikenali')),
    h('div', { class: 'ports' }, list.length ? list.slice(0, max).map(socket)
      : h('span', { class: 'none' }, host.scanned_at ? 'Tidak ada port terbuka yang ditemukan.' : 'Port belum dipindai.'),
    list.length > max && h('span', { class: 'none' }, `dan ${list.length - max} lainnya`)));
}

export const rackLegend = () => {
  const key = (color, text) => { const i = h('i'); i.style.background = color; return h('span', {}, i, text); };
  return h('div', { class: 'legend' }, key('#6fd08c', 'Terbuka'), key('var(--medium)', 'Terbuka, perlu diperiksa'),
    key('#5d7580', 'Dulu terbuka, kini tertutup'));
};
