import { act, ago, api, ask, copyButton, finding, h, head, size, span, state, STATE, toast, when } from './util.js';
import { scheduleDialog } from './tools.js';

const LIVE = ['queued', 'running'];

export async function jobs(ctx) {
  const rows = await api('jobs');
  if (rows.some((j) => LIVE.includes(j.status))) {
    const t = setTimeout(() => { if (ctx.alive()) ctx.reload(); }, 3000);
    ctx.onleave(() => clearTimeout(t));
  }
  return h('div', {}, head('Tugas', 'Semua perintah yang pernah dijalankan, beserta hasilnya.'),
    rows.length ? h('div', { class: 'scroll' }, h('table', { class: 'joblist' }, h('thead', {}, h('tr', {}, ['Tool', 'Target', 'Status', 'Temuan', 'Lama', 'Mulai'].map((x) => h('th', {}, x)))),
      h('tbody', {}, rows.map((j) => h('tr', {}, h('td', {}, h('a', { href: `#/jobs/${j.id}` }, j.title), j.schedule_id && h('span', { class: 'soft small' }, ' terjadwal')),
        h('td', {}, j.target || ''), h('td', {}, state(j.status)), h('td', {}, j.findings || ''), h('td', { class: 'nowrap' }, span(j.started, j.finished)), h('td', { class: 'nowrap' }, ago(j.created)))))))
      : h('p', { class: 'empty' }, 'Belum ada tugas. ', h('a', { href: '#/tools' }, 'Pilih tool'), ' untuk memulai.'));
}

// Terminal kecil: mengerti \r sehingga baris kemajuan menimpa dirinya sendiri.
function terminal() {
  const MAX = 3e6;
  const box = h('pre', { class: 'console', tabindex: 0, 'aria-label': 'Keluaran tool' });
  const past = document.createTextNode('');
  const line = document.createTextNode('');
  box.append(past, line);
  let buf = '';
  return { box, write(chunk) {
    const stick = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
    buf += chunk.replace(/\r\n/g, '\n');
    const cut = buf.lastIndexOf('\n') + 1;
    const show = (l) => l.replace(/\r+$/, '').split('\r').pop();
    if (cut) { past.appendData(buf.slice(0, cut).split('\n').map(show).join('\n')); buf = buf.slice(cut); }
    line.data = show(buf);
    if (past.length > MAX) past.deleteData(0, past.length - MAX);
    if (stick) box.scrollTop = box.scrollHeight;
  } };
}

export async function job(ctx) {
  const id = Number(ctx.arg);
  const [first, tools] = await Promise.all([api(`jobs/${id}`), api('tools')]);
  const tool = tools.tools.find((t) => t.id === first.tool);
  const term = terminal();
  const top = h('div', { class: 'stack' });
  const files = h('div');
  const wrap = h('input', { type: 'checkbox', onchange: () => term.box.classList.toggle('wrap', wrap.checked) });

  const paint = (j) => {
    const live = LIVE.includes(j.status);
    const clock = h('span', {}, span(j.started, j.finished));
    if (live) {
      const t = setInterval(() => { if (!clock.isConnected) clearInterval(t); else clock.textContent = span(j.started, null); }, 1000);
      ctx.onleave(() => clearInterval(t));
    }
    const again = Object.fromEntries(Object.entries(j.params).filter(([, v]) => v != null));
    if (tool?.id === 'tshark-read') delete again.capture;
    top.replaceChildren(
      h('div', { class: 'head' }, h('div', {}, h('p', {}, h('a', { href: '#/jobs' }, 'Semua tugas')), h('h1', {}, `${j.title} ${j.target || ''}`),
        h('p', { class: 'row' }, state(j.status), clock, h('span', {}, when(j.created)))),
      h('div', { class: 'row' },
        live && h('button', { class: 'danger', onclick: act(async () => { await api(`jobs/${id}/cancel`, { method: 'POST' }); toast('Tugas dihentikan.'); }) }, 'Hentikan'),
        !live && tool && h('a', { class: 'button primary', href: `#/tools/${tool.id}?p=${encodeURIComponent(JSON.stringify(again))}` }, 'Atur dan jalankan lagi'),
        !live && tool && j.status === 'done' && h('button', { onclick: () => scheduleDialog(tool, again) }, 'Jadwalkan'),
        !live && tool && h('a', { class: 'button', href: `/api/report?job=${id}&status=all`, target: '_blank' }, 'Buka laporan'),
        !live && h('button', { class: 'danger', onclick: act(async () => {
          if (!await ask('Hapus tugas ini?', 'Keluaran dan berkasnya ikut terhapus. Temuan dan inventaris tetap tersimpan.', 'Hapus tugas')) return;
          await api(`jobs/${id}`, { method: 'DELETE' }); toast('Tugas dihapus.'); location.hash = '#/jobs';
        }) }, 'Hapus'))),
      j.message ? h('p', { class: `note${j.status === 'failed' ? ' stop' : ''}` }, j.message) : '',
      h('div', { class: 'tight' }, h('pre', { class: 'cmd' }, j.command_text || ''), h('div', { class: 'row' }, copyButton(j.command_text, 'Salin perintah'))),
      j.findings.length ? h('section', {}, h('h2', {}, `${j.findings.length} temuan`), h('div', { class: 'tight' }, j.findings.map((f) => finding(f)))) : '');
    const shown = live ? [] : j.files.filter((f) => f.name !== 'findings.json');
    files.replaceChildren(shown.length ? h('section', {}, h('h2', {}, 'Berkas'), h('ul', { class: 'plain' }, shown.map((f) => h('li', {},
      h('a', { href: `/api/jobs/${id}/files/${encodeURIComponent(f.name)}` }, f.name), h('span', { class: 'soft small' }, size(f.size))))),
    shown.some((f) => f.name === 'rekaman.pcap' && f.size > 24) && h('p', {}, h('a', { class: 'button', href: `#/tools/tshark-read?p=${encodeURIComponent(JSON.stringify({ capture: `tugas-${id}` }))}` }, 'Baca rekaman ini'))) : '');
  };

  let status = first.status;
  paint(first);
  const es = new EventSource(`/api/jobs/${id}/stream`);
  ctx.onleave(() => es.close());
  const refresh = async () => {
    const j = await api(`jobs/${id}`).catch(() => null);
    if (!j || !ctx.alive()) return;
    if (j.status !== status || !LIVE.includes(j.status)) { status = j.status; paint(j); }
    return j;
  };
  es.onmessage = (e) => term.write(JSON.parse(e.data));
  es.addEventListener('end', async () => {
    es.close();
    if (LIVE.includes(status)) { const j = await refresh(); if (j) toast(`${j.title}: ${STATE[j.status].toLowerCase()}.`, j.status === 'failed'); }
  });
  if (LIVE.includes(status)) { const t = setInterval(() => { if (LIVE.includes(status)) refresh(); else clearInterval(t); }, 1500); ctx.onleave(() => clearInterval(t)); }

  return h('div', { class: 'stack' }, top, h('section', { class: 'tight' }, h('div', { class: 'row' }, h('h2', {}, 'Keluaran'), h('label', { class: 'check' }, wrap, 'Lipat baris panjang')), term.box,
    first.truncated ? h('p', { class: 'soft small' }, 'Keluaran melebihi 8 MB dan dipotong.') : null), files);
}
