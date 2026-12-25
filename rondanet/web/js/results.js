import { act, api, ask, finding, FSTATUS, h, head, rackLegend, SEV, toast, unit, when } from './util.js';

function hostDetail(ctx, x) {
  const label = h('input', { id: `label-${x.ip}`, value: x.label, placeholder: 'Misalnya: Printer lantai 2' });
  const go = (tool, params) => h('a', { class: 'button ghost', href: `#/tools/${tool}?p=${encodeURIComponent(JSON.stringify({ target: x.ip, ...params }))}` },
    tool === 'nmap' ? 'Pindai port' : 'Cari celah');
  return h('div', { class: 'unit-more stack' },
    h('div', { class: 'cols' },
      h('dl', { class: 'facts' }, [['IP', x.ip], ['Nama', x.hostname], ['MAC', x.mac], ['Vendor', x.vendor], ['Sistem operasi', x.os], ['Pertama terlihat', when(x.first_seen)], ['Terakhir terlihat', when(x.last_seen)]]
        .filter(([, v]) => v).map(([k, v]) => [h('dt', {}, k), h('dd', {}, v)])),
      h('div', { class: 'tight' }, h('form', { class: 'field', onsubmit: act(async () => { await api(`hosts/${x.ip}`, { method: 'PATCH', body: { label: label.value } }); toast('Nama disimpan.'); ctx.reload(); }) },
        h('label', { for: label.id }, 'Nama perangkat'), h('div', { class: 'row' }, label, h('button', {}, 'Simpan'))),
      h('div', { class: 'row' }, go('nmap', { ports: '1000', version: true, scripts: 'default' }),
        h('a', { class: 'button ghost', href: `#/findings?host=${encodeURIComponent(x.ip)}` }, `${x.findings} temuan`),
        h('a', { class: 'button ghost', href: `/api/report?host=${encodeURIComponent(x.ip)}`, target: '_blank' }, 'Laporan'),
        h('button', { class: 'ghost danger', onclick: act(async () => {
          if (!await ask(`Hapus ${x.ip}?`, 'Perangkat akan muncul lagi bila ditemukan oleh pemindaian berikutnya.', 'Hapus perangkat')) return;
          await api(`hosts/${x.ip}`, { method: 'DELETE' }); toast('Perangkat dihapus.'); ctx.reload();
        }) }, 'Hapus')))),
    x.services.length > 0 && h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, ['Port', 'Layanan', 'Versi', 'Status', 'Terakhir terlihat'].map((t) => h('th', {}, t)))),
      h('tbody', {}, x.services.map((p) => h('tr', {}, h('td', {}, `${p.port}/${p.proto}`), h('td', {}, p.name || ''), h('td', {}, p.product || ''), h('td', {}, p.state === 'open' ? 'Terbuka' : 'Tertutup'), h('td', {}, when(p.last_seen))))))));
}

const byIp = (a, b) => a.ip.localeCompare(b.ip, 'en', { numeric: true });

export async function hosts(ctx) {
  const rows = (await api('hosts')).sort(byIp);
  const rack = h('div', { class: 'rack' });
  const count = h('p', { class: 'soft small' });
  const q = h('input', { type: 'search', placeholder: 'Cari IP, nama, vendor, layanan, atau port', 'aria-label': 'Cari perangkat', oninput: () => draw() });
  const draw = () => {
    const words = q.value.toLowerCase().split(/\s+/).filter(Boolean);
    const hit = rows.filter((x) => {
      const text = [x.ip, x.label, x.hostname, x.vendor, x.mac, x.os, ...x.services.flatMap((p) => [p.port, p.name, p.product])].join(' ').toLowerCase();
      return words.every((w) => text.includes(w));
    });
    count.textContent = `${hit.length} dari ${rows.length} perangkat`;
    rack.replaceChildren(...hit.map((x) => {
      const more = h('div', { hidden: true });
      const u = unit(x, (e) => {
        if (more.hidden && !more.firstChild) more.append(hostDetail(ctx, x));
        more.hidden = !more.hidden;
        e.currentTarget.setAttribute('aria-expanded', !more.hidden);
      });
      if (ctx.arg === x.ip) queueMicrotask(() => { u.firstChild.click(); setTimeout(() => u.scrollIntoView({ block: 'start' }), 50); });
      return h('div', {}, u, more);
    }));
  };
  draw();
  return h('div', { class: 'stack' }, head('Perangkat', 'Satu panel untuk tiap perangkat, satu soket untuk tiap port. Klik panel untuk rinciannya.'),
    rows.length ? [h('div', { class: 'row' }, q, count), rack, rackLegend()] : h('p', { class: 'empty' }, 'Belum ada perangkat. ', h('a', { href: '#/tools/nmap' }, 'Jalankan Nmap'), ' dengan profil “Cari host” untuk mengisinya.'));
}

export async function findings(ctx) {
  const rows = await api('findings');
  const pick = (label, opts, value) => { const el = h('select', { 'aria-label': label, onchange: () => draw() }, opts.map(([v, t]) => h('option', { value: v }, t))); el.value = value; return el; };
  const host = ctx.query.get('host') || '';
  const status = pick('Status', [['open', 'Terbuka'], ['accepted', FSTATUS.accepted], ['fixed', FSTATUS.fixed], ['', 'Semua status']], 'open');
  const level = pick('Tingkat', [['', 'Semua tingkat'], ...Object.entries(SEV)], '');
  const where = pick('Host', [['', 'Semua host'], ...[...new Set([...rows.map((r) => r.host), ...(host ? [host] : [])])].sort().map((x) => [x, x])], host);
  const list = h('div', { class: 'tight' });
  const links = h('div', { class: 'row' });
  const draw = () => {
    const hit = rows.filter((f) => (!status.value || f.status === status.value) && (!level.value || f.severity === level.value) && (!where.value || f.host === where.value));
    list.replaceChildren(...(hit.length ? hit.slice(0, 500).map((f) => finding(f, { onchange: draw })) : [h('p', { class: 'empty' }, rows.length ? 'Tidak ada temuan yang cocok dengan saringan ini.' : 'Belum ada temuan. Jalankan pemindaian untuk mulai memeriksa.')]));
    const args = new URLSearchParams({ status: status.value || 'all', ...(where.value ? { host: where.value } : {}) });
    links.replaceChildren(h('a', { class: 'button primary', href: `/api/report?${args}`, target: '_blank' }, 'Buka laporan'),
      h('a', { class: 'button', href: `/api/report?format=csv&${args}` }, 'Unduh CSV'), h('a', { class: 'button', href: `/api/report?format=json&${args}` }, 'Unduh JSON'));
  };
  draw();
  return h('div', { class: 'stack' }, head('Temuan', 'Temuan yang sama dari beberapa pemindaian digabung. Yang ditandai selesai akan terbuka lagi bila muncul kembali.', links),
    h('div', { class: 'row' }, status, level, where), list);
}
