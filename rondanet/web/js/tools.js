import { act, ago, api, copyButton, h, state, toast } from './util.js';

const slot = (name) => `rondanet-target-${name}`;
let lastTarget = '';
try { lastTarget = sessionStorage.getItem(slot('x')) || ''; } catch { /* penyimpanan dimatikan */ }

function field(p, value, data, changed) {
  const id = `p-${p.name}`;
  let input;
  if (p.type === 'bool') {
    input = h('input', { type: 'checkbox', id, checked: value === true, onchange: changed });
    return { p, get: () => input.checked, set: (v) => { input.checked = !!v; },
      el: h('div', { class: 'field' }, h('label', { class: 'check' }, input, p.label), p.help && h('small', {}, p.help)) };
  }
  if (p.type === 'choice' || p.type === 'interface' || p.type === 'capture') {
    const opts = p.type === 'choice' ? p.choices : (p.type === 'interface' ? data.interfaces : data.captures).map((v) => ({ value: v, label: v }));
    input = h('select', { id, onchange: changed }, p.type === 'interface' && !p.required && h('option', { value: '' }, 'Otomatis'),
      !opts.length && h('option', { value: '' }, 'Belum ada'), opts.map((o) => h('option', { value: o.value }, o.label)));
    if (value != null) input.value = value;
    if (p.type === 'interface' && p.required && value == null) input.value = opts.find((o) => o.value !== 'lo')?.value ?? opts[0]?.value ?? '';
    if (input.selectedIndex < 0) input.selectedIndex = 0;
  } else {
    input = h('input', { id, type: p.type === 'int' ? 'number' : 'text', min: p.min, max: p.max, value: value ?? '', autocomplete: 'off', spellcheck: 'false', required: p.required, oninput: changed });
  }
  return { p, get: () => (p.type === 'int' && input.value !== '' ? Number(input.value) : input.value), set: (v) => { input.value = v ?? ''; },
    el: h('div', { class: 'field' }, h('label', { for: id }, p.label), input, p.help && h('small', {}, p.help)) };
}

function upload(done) {
  const file = h('input', { type: 'file', accept: '.pcap,.pcapng,.cap', id: 'pcap', onchange: act(async () => {
    if (!file.files[0]) return;
    const res = await api(`captures/${encodeURIComponent(file.files[0].name)}`, { method: 'PUT', raw: file.files[0] });
    toast('Rekaman terunggah.');
    done(res.capture);
  }) });
  return h('div', { class: 'field' }, h('label', { for: 'pcap' }, 'Unggah berkas pcap'), file);
}

export function scheduleDialog(tool, params) {
  const every = h('select', { id: 'every' }, [[60, 'Setiap jam'], [360, 'Setiap 6 jam'], [1440, 'Setiap hari'], [10080, 'Setiap minggu'], [43200, 'Setiap 30 hari']].map(([v, t]) => h('option', { value: v }, t)));
  every.value = 1440;
  const box = h('dialog', { onclose: () => box.remove() }, h('form', { class: 'grid', onsubmit: act(async () => {
    await api('schedules', { method: 'POST', body: { tool: tool.id, params, every_minutes: Number(every.value) } });
    box.close();
    toast('Jadwal dibuat. Tugas pertama segera berjalan.');
  }) }, h('h2', {}, `Jadwalkan ${tool.name}`), h('p', { class: 'soft' }, 'Jadwal hanya berjalan selama RondaNet aktif. Izin target diperiksa ulang tiap kali.'),
  h('div', { class: 'field' }, h('label', { for: 'every' }, 'Frekuensi'), every),
  h('div', { class: 'row' }, h('button', { class: 'primary' }, 'Buat jadwal'), h('button', { type: 'button', onclick: () => box.close() }, 'Batal'))));
  document.body.append(box);
  box.showModal();
}

async function detail(ctx, data, tool) {
  const [scopes, runs] = await Promise.all([tool.scoped ? api('scopes') : { scopes: [] }, api(`jobs?limit=5&tool=${tool.id}`)]);
  let given = {};
  try { given = JSON.parse(ctx.query.get('p') || '{}'); } catch { /* tautan rusak: pakai nilai bawaan */ }
  const start = (p) => given[p.name] ?? (p.type === 'target' && lastTarget ? lastTarget : p.default);
  const fields = tool.params.map((p) => field(p, start(p), data, () => update()));
  const target = fields.find((f) => f.p.type === 'target');
  if (target && scopes.scopes.length) {
    target.el.querySelector('input').setAttribute('list', 'scope-list');
    target.el.append(h('datalist', { id: 'scope-list' }, scopes.scopes.map((x) => h('option', { value: x.value }, x.name))));
  }
  const values = () => Object.fromEntries(fields.map((f) => [f.p.name, f.get()]).filter(([, v]) => v !== ''));

  const out = h('div', { class: 'tight' });
  const run = h('button', { class: 'primary' }, 'Jalankan');
  let timer; let seq = 0; let command = '';
  const profiles = h('div', { class: 'profiles' }, tool.profiles.map((pr) => h('button', { type: 'button', title: pr.help, onclick: () => {
    // Profil selalu mulai dari nilai bawaan supaya hasilnya tidak bergantung pada pilihan sebelumnya.
    fields.forEach((f) => { if (f.p.type !== 'target' && f.p.type !== 'capture') f.set(pr.params[f.p.name] ?? f.p.default); else if (pr.params[f.p.name]) f.set(pr.params[f.p.name]); });
    update(0);
  } }, pr.label)));
  const profileHelp = h('p', { class: 'soft small' });

  function update(wait = 250) {
    const v = values();
    for (const f of fields) f.el.hidden = !!f.p.show_if && Object.entries(f.p.show_if).some(([k, want]) => String(v[k]) !== want);
    profileHelp.textContent = '';
    tool.profiles.forEach((pr, i) => {
      const on = Object.entries(pr.params).every(([k, want]) => String(v[k]) === String(want));
      profiles.children[i].setAttribute('aria-pressed', on);
      if (on) profileHelp.textContent = pr.help;
    });
    clearTimeout(timer);
    timer = setTimeout(async () => {
      const mine = ++seq;
      if (target && !target.get()) {
        out.replaceChildren(h('p', { class: 'empty' }, 'Isi target untuk melihat perintah yang akan dijalankan.'));
        run.disabled = true;
        return;
      }
      try {
        const p = await api(`tools/${tool.id}/preview`, { method: 'POST', body: { params: values() } });
        if (mine !== seq) return;
        command = p.command;
        run.disabled = !!p.blocker;
        out.replaceChildren(
          p.blocker ? h('div', { class: 'note stop' }, h('p', {}, p.blocker),
            /Target/.test(p.blocker) && h('p', {}, h('a', { href: '#/scopes' }, 'Buka halaman Target')),
            /Instaler/.test(p.blocker) && h('p', {}, h('a', { href: '#/installer' }, 'Buka halaman Instaler'))) : '',
          h('pre', { class: 'cmd' }, p.command), h('div', { class: 'row' }, copyButton(() => command, 'Salin perintah')),
          h('table', { class: 'parts' }, h('tbody', {}, p.parts.map((x) => h('tr', {}, h('td', {}, x.text), h('td', {}, x.why))))));
      } catch (e) {
        if (mine !== seq) return;
        run.disabled = true;
        out.replaceChildren(h('p', { class: 'note stop' }, e.message));
      }
    }, wait);
  }

  const form = h('form', { class: 'grid sheet', onsubmit: act(async () => {
    if (target) { lastTarget = target.get(); try { sessionStorage.setItem(slot('x'), lastTarget); } catch { /* abaikan */ } }
    const { job } = await api(`tools/${tool.id}/run`, { method: 'POST', body: { params: values() } });
    location.hash = `#/jobs/${job}`;
  }) },
  tool.profiles.length > 0 && h('div', { class: 'tight' }, h('span', { class: 'label' }, 'Profil'), profiles, profileHelp),
  fields.map((f) => f.el),
  tool.params.some((p) => p.type === 'capture') && upload((name) => { location.hash = `#/tools/${tool.id}?p=${encodeURIComponent(JSON.stringify({ capture: name }))}`; }),
  !tool.params.length && h('p', { class: 'soft' }, 'Tool ini tidak memerlukan pengaturan.'),
  h('div', { class: 'row actions' }, run, h('button', { type: 'button', onclick: () => { if (run.disabled) toast('Lengkapi pengaturannya dulu.', true); else scheduleDialog(tool, values()); } }, 'Jadwalkan')));
  update(0);

  const L = tool.learn;
  return h('div', { class: 'stack' },
    h('div', {}, h('p', { class: 'back' }, h('a', { href: '#/tools' }, 'Semua tool')), h('h1', {}, tool.name), h('p', { class: 'soft' }, tool.summary)),
    h('div', { class: 'work' }, form, h('section', {}, h('h2', {}, 'Bedah perintah'), out)),
    h('div', { class: 'cols' },
      h('section', { class: 'learn' }, h('h2', {}, 'Cara kerjanya'), h('p', {}, L.what), h('h3', {}, 'Membaca hasilnya'), h('ul', {}, L.read.map((x) => h('li', {}, x))),
        L.try && [h('h3', {}, 'Coba sendiri'), h('p', {}, L.try)], h('p', {}, h('a', { href: L.docs, target: '_blank', rel: 'noopener noreferrer' }, 'Dokumentasi resmi'))),
      h('section', {}, h('h2', {}, 'Dijalankan terakhir'), runs.length ? h('ul', { class: 'plain' }, runs.map((j) => h('li', {}, h('a', { href: `#/jobs/${j.id}` }, j.target || `Tugas ${j.id}`), h('span', { class: 'soft small' }, ago(j.created)), state(j.status))))
        : h('p', { class: 'empty' }, 'Belum pernah dijalankan.'))));
}

export async function tools(ctx) {
  const data = await api('tools');
  const tool = data.tools.find((t) => t.id === ctx.arg);
  const list = h('nav', { class: 'toolnav', 'aria-label': 'Daftar tool' }, Object.entries(data.categories).map(([id, label]) => h('div', { class: id },
    h('h3', {}, h('span', { class: 'jack' }), label),
    data.tools.filter((t) => t.category === id).map((t) => h('a', { href: `#/tools/${t.id}`, 'aria-current': t === tool ? 'page' : null, title: t.summary }, t.name, !t.installed && h('small', {}, 'belum ada'))))));
  if (tool) return h('div', { class: 'bench open' }, list, await detail(ctx, data, tool));
  return h('div', { class: 'stack' }, h('div', {}, h('h1', {}, 'Tool'), h('p', { class: 'soft' }, 'Pilih menurut pertanyaan yang ingin dijawab.')),
    Object.entries(data.categories).map(([id, label]) => h('section', { class: id }, h('h2', { class: 'row' }, h('span', { class: 'jack' }), label),
      h('table', { class: 'catalog' }, h('tbody', {}, data.tools.filter((t) => t.category === id).map((t) => h('tr', {}, h('td', {}, h('a', { href: `#/tools/${t.id}` }, t.name)),
        h('td', {}, t.summary, !t.installed && h('span', { class: 'soft' }, ' Belum terpasang.')))))))));
}
