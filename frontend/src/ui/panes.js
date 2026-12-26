import * as App from '../../wailsjs/go/main/App';
import { EventsOff, EventsOn } from '../../wailsjs/runtime/runtime';
import { clampInt } from '../clamp.js';
import { orderedSender } from '../inputQueue.js';
import { searchState } from '../searchBar.js';
import { addKeyboardScroll, createSessionPane, disposeEntry, makeEntry, setFontSizeAll } from '../terminals.js';
import { bytesFromBase64, needsPasteConfirm, osc7Path } from '../utils.js';
import { $, fail, msg } from './dom.js';
import { FONT_DEFAULT, FONT_MAX, FONT_MIN, ZOOM_KEY, setPref, termFontSize } from './prefs.js';
import { authMode, cancelLogin, handleAuthKey } from './login.js';
import { closeSearchUI, wireSearch } from './search.js';
import { feedLine, followOn, moveTo } from './follow.js';
import { stopSaving } from './output.js';
import { frontSid, state } from './state.js';

// writeNotice prints a status line into the terminal on screen.
export function writeNotice(text) {
  const term = activeTerm();
  if (!term) return;
  try { term.write('\r\n\x1b[2m' + text + '\x1b[0m\r\n'); } catch (e) {}
}

export function setTermFont(px) {
  const size = clampInt(px, FONT_MIN, FONT_MAX, FONT_DEFAULT);
  // Every live terminal takes the new size, not just the visible one, so a
  // tab switch never lands on a stale font.
  if (state.loginEntry) { try { state.loginEntry.term.options.fontSize = size; } catch (e) {} }
  setFontSizeAll(state.terms, size);
  refitTerminal();
  setPref(ZOOM_KEY, String(size));
  return size;
}

// The palette lives in CSS custom properties, so the terminal and the rest of
// the UI can never disagree about which theme is active.
export function termLook() {
  const css = getComputedStyle(document.documentElement);
  const v = (name, fallback) => (css.getPropertyValue(name) || fallback).trim();
  return {
    theme: { background: v('--bg', '#1e1e1e'), foreground: v('--fg', '#e0e0e0'), cursor: v('--accent', '#7c8cff') },
    // Programs choose their colours for a dark screen. On the light one xterm darkens
    // those that could not be read, such as yellow and white.
    minimumContrastRatio: document.documentElement.dataset.theme === 'light' ? 4.5 : 1,
  };
}

// Every session owns a Terminal in a .termPane of its own. Selecting a tab only changes
// which one is displayed, so scrollback and a running vim survive.
function loginHost() { return $('#term'); }
function termWrap() { return $('#termWrap'); }

// activeEntry is the terminal the user is looking at.
export function activeEntry() {
  if (!frontSid()) return state.loginEntry;
  return state.terms[state.currentSid] || state.loginEntry;
}

export function activeTerm() { const e = activeEntry(); return e ? e.term : null; }
export function focusActive() { const t = activeTerm(); if (t) { try { t.focus(); } catch (e) {} } }

// entryWithFocus is the terminal that owns the keyboard, or null.
function entryWithFocus() {
  const el = document.activeElement;
  if (!el || el === document.body) return null;
  const entries = state.loginEntry ? [state.loginEntry] : [];
  for (const id of Object.keys(state.terms)) entries.push(state.terms[id]);
  for (const e of entries) { if (e.host.contains(el)) return e; }
  return null;
}

// wireSelectionCopy copies a finished selection.
function wireSelectionCopy(e) {
  e.term.onSelectionChange(() => {
    // A search selects what it finds; that must not replace the clipboard.
    const bar = $('#searchBar');
    if (bar && bar.contains(document.activeElement)) return;
    try {
      const sel = e.term.getSelection();
      if (sel) navigator.clipboard.writeText(sel).catch(() => {});
    } catch (err) {}
  });
}

// refitEntry measures one pane and pushes its size. A hidden pane measures zero,
// so a pane is always refitted at the moment it is shown.
function refitEntry(e, sid) {
  if (!e) return;
  try { e.fit.fit(); } catch (err) {}
  // Pushed even if xterm saw no change: the remote may hold another size.
  if (sid) App.ResizeSession(sid, e.term.cols, e.term.rows);
}

// ensureLoginTerminal builds the pane the login prompts print into.
export function ensureLoginTerminal() {
  if (state.loginEntry) return;
  const host = loginHost();
  if (!host) return;
  const e = makeEntry(host, termFontSize(), termLook());
  state.loginEntry = e;
  // Typing here answers the waiting prompt; there is no PTY to forward to yet.
  e.term.onData((d) => {
    if (authMode.active) handleAuthKey(d);
    else if (d === '\x03') cancelLogin();
  });
  wireSelectionCopy(e);
  wireSearch(e);
  addKeyboardScroll(host, () => (state.loginEntry ? state.loginEntry.term : null));
  // The native webview menu is suppressed so right-click keeps one meaning; on
  // the login screen there is simply no session to paste into.
  host.addEventListener('contextmenu', (ev) => {
    ev.preventDefault();
    if (authMode.active) { fail('answer the login prompt first'); return; }
    fail('connect first');
  });
  setTimeout(() => { refitEntry(e, ''); }, 60);
  window.addEventListener('resize', () => { if (state.view === 'terminal') refitTerminal(); });
}

// ensureSessionTerminal builds the terminal of a session and subscribes it to the
// session's output, whether or not its tab is on screen.
export function ensureSessionTerminal(sid) {
  if (!sid) return null;
  const existing = state.terms[sid];
  if (existing) return existing;
  const wrap = termWrap();
  if (!wrap) return null;
  const e = createSessionPane(wrap, termFontSize(), termLook());
  state.terms[sid] = e;
  e.send = orderedSender((d) => App.WriteInput(sid, d), (err) => fail('terminal input: ' + err));
  e.term.onData((d) => { feedLine(d); e.send(d); });
  e.term.onResize((s) => { App.ResizeSession(sid, s.cols, s.rows); });
  wireSelectionCopy(e);
  wireSearch(e);
  addKeyboardScroll(e.host, () => { const x = state.terms[sid]; return x ? x.term : null; });
  e.host.addEventListener('contextmenu', async (ev) => {
    ev.preventDefault();
    try {
      const text = await navigator.clipboard.readText();
      pasteInto(e, text);
    } catch (err) {
      fail('right-click paste unavailable - use Shift+Insert');
    }
  });
  // Pasting with the keyboard goes the same way.
  e.host.addEventListener('paste', (ev) => {
    ev.preventDefault(); ev.stopPropagation();
    pasteInto(e, ev.clipboardData ? ev.clipboardData.getData('text/plain') : '');
  }, true);
  // OSC 7 ("file://host/path") reports the real cwd, so it beats our reading of the
  // typed line. We only listen; nothing is injected into the remote shell.
  try {
    e.term.parser.registerOscHandler(7, (data) => {
      const p = osc7Path(data);
      // Sent with every prompt; only a change may move the pane, or it would jump
      // back each time while the user browses elsewhere.
      if (p && p !== state.shellCwds[sid]) {
        state.shellCwds[sid] = p;
        App.SetShellCwd(sid, p).catch(() => {});
        if (followOn()) moveTo(sid, p);
      }
      return true;
    });
  } catch (err) { /* xterm build without parser access: cd tracking still works */ }
  // The live byte stream. EventsOff first: a reconnect can reuse an id, and a
  // stale listener would print the old session's tail into the new pane.
  EventsOff('pty:' + sid);
  e.unsub = EventsOn('pty:' + sid, (data) => { try { e.term.write(bytesFromBase64(data)); } catch (err) { msg('terminal output: ' + err); } });
  // The backend holds the output back until somebody listens, so not even the
  // login banner is lost. Without this call nothing arrives.
  App.AttachSession(sid).catch((err) => fail('terminal output: ' + err));
  return e;
}

// pasteInto hands text to xterm, which marks it as a paste for shells that support
// that. For the others a text that would start commands is shown first.
function pasteInto(e, text) {
  if (!text) return;
  if (needsPasteConfirm(text, e.term.modes.bracketedPasteMode)) {
    const lines = text.split(/\r\n|\r|\n/);
    const more = lines.length > 8 ? '\n\u2026 ' + (lines.length - 8) + ' more line(s)' : '';
    if (!confirm('This text contains line breaks, so the server may run it at once:\n\n' + lines.slice(0, 8).join('\n') + more + '\n\nPaste it?')) return;
  }
  e.term.paste(text);
}

// showPane shows one terminal, the login pane for '', and hides the others.
export function showPane(sid) {
  const want = sid && state.terms[sid] ? sid : '';
  const shown = want === '' ? state.loginEntry : state.terms[want];
  // Read before the switch: hiding a pane drops its focus.
  const leaving = state.view === 'terminal' ? entryWithFocus() : null;
  if (state.loginEntry) state.loginEntry.host.style.display = want === '' ? '' : 'none';
  Object.keys(state.terms).forEach((id) => {
    state.terms[id].host.style.display = id === want ? '' : 'none';
  });
  // A search belongs to the pane it was started in, so it ends when another one
  // takes over - and only then: this function also runs on every session poll.
  if (state.shownPane !== want) {
    const before = state.shownPane === '' ? state.loginEntry : state.terms[state.shownPane];
    state.shownPane = want;
    if (searchState.isOpen) closeSearchUI(before);
  }
  refitEntry(shown, want);
  // Keep the keyboard in the terminal when the pane changes, e.g. from the login to the
  // new shell. Never taken from a dialog or a form field.
  if (shown && leaving && leaving !== shown) { try { shown.term.focus(); } catch (e) {} }
}

// disposeSessionTerminal releases the terminal of a closed session.
export function disposeSessionTerminal(sid) {
  const e = state.terms[sid];
  if (!e) return;
  if (e.unsub) { try { e.unsub(); } catch (err) {} e.unsub = null; }
  EventsOff('pty:' + sid);
  delete state.terms[sid];
  if (!e.saving) { disposeEntry(e); return; }
  // What the server sent last may not be on the screen yet, and belongs in the file.
  e.host.style.display = 'none';
  e.term.write('', () => { stopSaving(e); disposeEntry(e); });
}

// refitTerminal measures the pane on screen. A hidden one measures zero and is refitted
// when shown.
export function refitTerminal() {
  const sid = frontSid();
  refitEntry(sid === '' ? state.loginEntry : state.terms[sid], sid);
}
