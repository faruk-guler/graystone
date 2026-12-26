import * as App from '../../wailsjs/go/main/App';
import { setLookAll } from '../terminals.js';
import {
  CONFLICT_KEY, FONT_DEFAULT, PREF_KEYS, THEME_KEY, autoReconnect, conflictPolicy, savePrefs, setPref,
  termFontSize,
} from './prefs.js';
import { $, msg } from './dom.js';
import { PANE_DEFAULT, setPaneWidth } from './splitter.js';
import { activeTerm, refitTerminal, setTermFont, termLook } from './panes.js';
import { state } from './state.js';

export function refreshSettings() {
  const r = $('#setTermFont');
  if (r) { const e = activeTerm(); r.value = e ? e.options.fontSize : termFontSize(); }
  const o = $('#setTermFontVal');
  if (o && r) o.textContent = r.value + ' px';
  const ar = $('#setAutoReconnect');
  if (ar) ar.checked = autoReconnect();
  const cp = $('#setConflict');
  if (cp) cp.value = conflictPolicy();
  refreshProxy();
}

// The detail fields have no effect while the type is "None".
function setProxyFieldsEnabled(on) {
  ['#setProxyHost', '#setProxyPort', '#setProxyUser', '#setProxyPass'].forEach((sel) => {
    const el = $(sel); if (el) el.disabled = !on;
  });
}

// refreshProxy fills the form. The password is never shown, only whether one is held.
async function refreshProxy() {
  let ps;
  try { ps = await App.GetProxy(); } catch (e) { return; }
  const k = $('#setProxyKind'); if (k) k.value = ps.kind || '';
  const h = $('#setProxyHost'); if (h) h.value = ps.host || '';
  const p = $('#setProxyPort'); if (p) p.value = ps.port || '';
  const u = $('#setProxyUser'); if (u) u.value = ps.user || '';
  const pw = $('#setProxyPass'); if (pw) { pw.value = ''; pw.placeholder = ps.hasPassword ? 'password (loaded for this run)' : 'password (not saved)'; }
  setProxyFieldsEnabled(!!(ps.kind || ''));
  if (ps.problem) showStatus('#proxyStatus', ps.problem, 'bad');
}

export function wireSettings() {
  const r = $('#setTermFont');
  if (r) r.addEventListener('input', () => {
    const o = $('#setTermFontVal'); if (o) o.textContent = r.value + ' px';
    setTermFont(parseInt(r.value, 10));
  });
  const ar = $('#setAutoReconnect');
  if (ar) ar.addEventListener('change', () => {
    setPref('graystone.autoReconnect', ar.checked ? 'on' : 'off');
    msg(ar.checked ? 'dropped links will reconnect automatically' : 'dropped links will wait for a click on their tab');
  });
  const cp = $('#setConflict');
  if (cp) cp.addEventListener('change', () => {
    setPref(CONFLICT_KEY, cp.value);
    msg('transfer conflicts: ' + cp.value);
  });
  const ra = $('#setResetAll');
  if (ra) ra.addEventListener('click', resetPreferences);
  const pk = $('#setProxyKind');
  if (pk) pk.addEventListener('change', () => setProxyFieldsEnabled(pk.value !== ''));
  const sp = $('#btnSaveProxy');
  if (sp) sp.addEventListener('click', saveProxy);
}

// saveProxy stores the settings. A typed password is only held in memory.
async function saveProxy() {
  const kind = $('#setProxyKind').value;
  const host = $('#setProxyHost').value.trim();
  const port = parseInt($('#setProxyPort').value, 10) || 0;
  const user = $('#setProxyUser').value.trim();
  const pass = $('#setProxyPass').value;
  try {
    await App.SetProxy(kind, host, port, user);
    if (pass) await App.SetProxyPassword(pass);
    $('#setProxyPass').value = '';
    msg(kind ? 'proxy saved' : 'proxy cleared');
    showStatus('#proxyStatus',
      (kind ? 'Proxy saved for new connections.' : 'Proxy cleared; new connections go out directly.')
      + (kind && pass ? ' The password is held for this run only.' : ''), 'ok');
    refreshProxy();
  } catch (e) { msg('proxy: ' + e); showStatus('#proxyStatus', 'Proxy not saved: ' + e, 'bad'); }
}

// showStatus answers inside the card that holds the button. A failure stays up until
// the next action.
const statusTimers = {};

function showStatus(sel, text, kind) {
  const el = $(sel);
  if (!el) return;
  el.textContent = text;
  el.classList.toggle('bad', kind === 'bad');
  el.hidden = false;
  clearTimeout(statusTimers[sel]);
  if (kind !== 'bad') statusTimers[sel] = setTimeout(() => { el.hidden = true; }, 6000);
}

// resetPreferences applies every default at once.
function resetPreferences() {
  if (!confirm('Reset every setting to its default?\n\nSaved servers, tunnels and trusted host keys are not touched.')) return;
  PREF_KEYS.forEach((k) => { try { localStorage.removeItem(k); } catch (e) {} });
  setTermFont(FONT_DEFAULT);
  applyTheme('dark');
  const ft = $('#followTerm'); if (ft) { ft.checked = true; ft.dispatchEvent(new Event('change')); }
  const sh = $('#showHidden'); if (sh) { sh.checked = false; sh.dispatchEvent(new Event('change')); }
  const ar = $('#setAutoReconnect'); if (ar) ar.checked = true;
  const cp = $('#setConflict'); if (cp) cp.value = 'overwrite';
  setPaneWidth(PANE_DEFAULT);
  refitTerminal();
  refreshSettings();
  msg('settings reset to defaults');
  showStatus('#settingsStatus', 'Settings reset to defaults.', 'ok');
  // The old copy would bring the old settings back.
  savePrefs().catch((e) => {
    msg('settings copy not saved: ' + e);
    showStatus('#settingsStatus', 'Defaults applied, but the copy in settings.json could not be updated: ' + e, 'bad');
  });
}

// applyTheme sets the palette in CSS and in every terminal.
function applyTheme(name) {
  document.documentElement.dataset.theme = name;
  setPref(THEME_KEY, name);
  if (state.loginEntry) { try { Object.assign(state.loginEntry.term.options, termLook()); } catch (e) {} }
  setLookAll(state.terms, termLook());
  // The toggle is styled by CSS; this is for screen readers.
  document.querySelectorAll('#themeToggle .tseg').forEach((b) => {
    b.setAttribute('aria-pressed', b.dataset.theme === name ? 'true' : 'false');
  });
}

export function initTheme() {
  // boot.js only guesses ahead of the first paint.
  applyTheme(localStorage.getItem(THEME_KEY) === 'light' ? 'light' : 'dark');
  document.querySelectorAll('#themeToggle .tseg').forEach((b) => {
    b.addEventListener('click', () => applyTheme(b.dataset.theme));
  });
}
