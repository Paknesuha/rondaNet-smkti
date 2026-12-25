import { api, h, toast } from './util.js';
import { overview } from './overview.js';
import { tools } from './tools.js';
import { job, jobs } from './jobs.js';
import { findings, hosts } from './results.js';
import { connections, guides, installer, schedules, scopes, utils } from './pages.js';

const PAGES = [
  [['', 'Ringkasan', overview]],
  [['scopes', 'Target', scopes], ['tools', 'Tool', tools], ['jobs', 'Tugas', jobs], ['schedules', 'Jadwal', schedules]],
  [['hosts', 'Perangkat', hosts], ['findings', 'Temuan', findings]],
  [['connections', 'Koneksi', connections], ['utils', 'Alat bantu', utils], ['guides', 'Panduan', guides], ['installer', 'Instaler', installer]],
];

const main = document.getElementById('main');
const nav = document.getElementById('nav');
const rail = document.querySelector('.rail');
const menu = document.getElementById('menu');
const badge = h('span', { class: 'count' });

nav.append(...PAGES.map((group) => h('div', {}, group.map(([id, label]) => h('a', { href: `#/${id}`, 'data-id': id }, label,
  id === 'findings' ? badge : null)))));

let leave = [];
let turn = 0;

export async function route() {
  const mine = ++turn;
  leave.forEach((fn) => fn());
  leave = [];
  const [path, query = ''] = location.hash.replace(/^#\/?/, '').split('?');
  const [id, arg] = path.split('/').map(decodeURIComponent);
  const page = PAGES.flat().find((p) => p[0] === id) || PAGES[0][0];
  for (const a of nav.querySelectorAll('a')) {
    if (a.dataset.id === page[0]) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  rail.classList.remove('open');
  menu.setAttribute('aria-expanded', 'false');
  const view = id === 'jobs' && arg ? job : page[2];
  // Fungsi ini dipakai halaman untuk menghentikan pewaktu dan aliran data saat ditinggalkan.
  const own = [];
  const ctx = { arg, query: new URLSearchParams(query), onleave: (fn) => { if (mine === turn) own.push(fn); else fn(); }, alive: () => mine === turn, reload: route };
  leave = own;
  try {
    const content = await view(ctx);
    if (mine !== turn) return;
    main.replaceChildren(content);
  } catch (e) {
    if (mine !== turn) return;
    main.replaceChildren(h('div', { class: 'note stop' }, h('h2', {}, 'Halaman ini gagal dimuat'), h('p', {}, e.message),
      h('button', { onclick: route }, 'Muat ulang')));
  }
  document.title = `${main.querySelector('h1')?.textContent || page[1]} | RondaNet`;
  if (mine > 1 && !ctx.query.has('diam')) { main.focus({ preventScroll: true }); scrollTo(0, 0); }
}

menu.onclick = () => menu.setAttribute('aria-expanded', rail.classList.toggle('open'));

const themeButton = document.getElementById('theme');
const paintTheme = () => { themeButton.textContent = document.documentElement.dataset.theme === 'dark' ? 'Tema terang' : 'Tema gelap'; };
themeButton.onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  document.documentElement.dataset.theme = next;
  try { localStorage.setItem('rondanet-theme', next); } catch { /* penyimpanan dimatikan */ }
  paintTheme();
};
paintTheme();

export async function status() {
  try {
    const o = await api('overview');
    const urgent = (o.severity.critical || 0) + (o.severity.high || 0);
    badge.textContent = urgent || '';
    badge.title = urgent ? `${urgent} temuan kritis dan tinggi` : '';
    document.getElementById('host-info').textContent = `${o.system.hostname}, ${o.system.os}`;
  } catch (e) { toast(e.message, true); }
}

addEventListener('hashchange', route);
route();
status();
setInterval(() => { if (!document.hidden) status(); }, 30000);
