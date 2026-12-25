// Dimuat sebelum halaman digambar agar tema tidak berkedip.
(() => {
  let saved = null;
  try { saved = localStorage.getItem('rondanet-theme'); } catch { /* penyimpanan dimatikan */ }
  const dark = saved ? saved === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches;
  document.documentElement.dataset.theme = dark ? 'dark' : 'light';
})();
