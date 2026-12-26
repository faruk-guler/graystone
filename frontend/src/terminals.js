// Creates and disposes xterm instances. No Wails calls here; those are in ui/panes.js.

import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import { SearchAddon } from '@xterm/addon-search';

const SCROLLBACK = 8000;
const FONT_FAMILY = 'Consolas, monospace';

// makeEntry creates one xterm + FitAddon + SearchAddon inside hostEl.
// Callers own onData / onResize wiring; this function only creates and opens.
// look is what termLook returns.
export function makeEntry(hostEl, fontSize, look) {
  const term = new Terminal({
    cursorBlink: true,
    fontFamily: FONT_FAMILY,
    fontSize,
    scrollback: SCROLLBACK,
    // The search add-on needs it to mark its matches.
    allowProposedApi: true,
    ...look,
  });
  const fit = new FitAddon();
  const search = new SearchAddon();
  term.loadAddon(fit);
  term.loadAddon(search);
  term.open(hostEl);
  return { term, fit, search, host: hostEl };
}

// createSessionPane appends a new hidden .termPane div inside wrap and returns
// the entry. The caller must call showPane(sid) (which flips display) when the
// session becomes active.
export function createSessionPane(wrap, fontSize, look) {
  const host = document.createElement('div');
  host.className = 'termPane';
  host.style.display = 'none';
  wrap.appendChild(host);
  return makeEntry(host, fontSize, look);
}

// disposeEntry cleanly removes an xterm instance and its DOM node.
// Safe to call with null (no-op).
export function disposeEntry(entry) {
  if (!entry) return;
  try { entry.term.dispose(); } catch (_) { /* already disposed */ }
  try { entry.host.remove(); } catch (_) { /* already detached */ }
}

// addKeyboardScroll scrolls with Shift+PageUp and Shift+PageDown, which xterm leaves to
// the shell. getTerm returns the terminal to scroll, or null.
export function addKeyboardScroll(hostEl, getTerm) {
  hostEl.addEventListener('keydown', (e) => {
    if (!e.shiftKey || e.ctrlKey || e.altKey) return;
    if (e.key !== 'PageUp' && e.key !== 'PageDown') return;
    const term = getTerm();
    if (!term) return;
    e.preventDefault();
    e.stopPropagation();
    const rows = term.rows || 24;
    try { term.scrollLines(e.key === 'PageUp' ? -rows : rows); } catch (_) {}
  }, true);
}

// setLookAll applies a new look to every entry in the entries map.
// Entries whose term has already been disposed are silently skipped.
export function setLookAll(entries, look) {
  for (const e of Object.values(entries)) {
    try { Object.assign(e.term.options, look); } catch (_) {}
  }
}

// setFontSizeAll updates the font size on every entry in the entries map.
export function setFontSizeAll(entries, px) {
  for (const e of Object.values(entries)) {
    try { e.term.options.fontSize = px; } catch (_) {}
  }
}
