// Runs before the stylesheet's first use, so a stored light or dark theme and the
// pane width are there from the first paint. A file of its own because the
// content security policy allows no inline script.
try {
  document.documentElement.dataset.theme = localStorage.getItem('graystone.theme') || 'dark';
  const w = parseInt(localStorage.getItem('graystone.paneWidth') || '', 10);
  if (w >= 320 && w <= 900) document.documentElement.style.setProperty('--pane-w', w + 'px');
} catch (e) { console.error('boot:', e); }
