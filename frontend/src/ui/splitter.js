import { clampInt } from '../clamp.js';
import { $ } from './dom.js';
import { refitTerminal } from './panes.js';
import { setPref } from './prefs.js';

const PANE_KEY = 'graystone.paneWidth';

// Matches min-width and max-width of #filePane in style.css. The columns need 698px.
export const PANE_MIN = 320, PANE_MAX = 900, PANE_DEFAULT = 720;

export function setPaneWidth(px) {
  const w = clampInt(px, PANE_MIN, PANE_MAX, PANE_DEFAULT);
  document.documentElement.style.setProperty('--pane-w', w + 'px');
  setPref(PANE_KEY, String(w));
  return w;
}

export function initSplitter() {
  const sp = $('#splitter'); if (!sp) return;
  // Only apply a stored width if there is one; a first run keeps the CSS default.
  const saved = localStorage.getItem(PANE_KEY);
  if (saved !== null && saved !== '') setPaneWidth(saved);
  let dragging = false;
  sp.addEventListener('pointerdown', (e) => {
    dragging = true;
    sp.classList.add('dragging');
    document.body.classList.add('resizing');
    try { sp.setPointerCapture(e.pointerId); } catch (err) {}
    e.preventDefault();
  });
  sp.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    setPaneWidth(e.clientX - sp.parentElement.getBoundingClientRect().left);
  });
  const stop = (e) => {
    if (!dragging) return;
    dragging = false;
    sp.classList.remove('dragging');
    document.body.classList.remove('resizing');
    try { sp.releasePointerCapture(e.pointerId); } catch (err) {}
    refitTerminal(); // reflow the terminal once, not on every move
  };
  sp.addEventListener('pointerup', stop);
  sp.addEventListener('pointercancel', stop);
  sp.addEventListener('dblclick', () => { setPaneWidth(PANE_DEFAULT); refitTerminal(); });
}
