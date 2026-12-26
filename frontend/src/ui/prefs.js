import * as App from '../../wailsjs/go/main/App';
import { clampInt } from '../clamp.js';
import { msg } from './dom.js';

export const FOLLOW_KEY = 'graystone.followTerminalFolder';
export const HIDDEN_KEY = 'graystone.showHidden';
export const THEME_KEY = 'graystone.theme';

// No wheel or keyboard zoom: a resize the remote has not acknowledged garbles its line
// wrapping.
export const ZOOM_KEY = 'graystone.termFontSize';
export const CONFLICT_KEY = 'graystone.conflictPolicy';
export const FONT_MIN = 10, FONT_MAX = 30, FONT_DEFAULT = 14;

export function termFontSize() {
  return clampInt(localStorage.getItem(ZOOM_KEY), FONT_MIN, FONT_MAX, FONT_DEFAULT);
}

export function autoReconnect() {
  try { return localStorage.getItem('graystone.autoReconnect') !== 'off'; } catch (e) { return true; }
}

// conflictPolicy says what happens when the destination exists: overwrite (default),
// rename ("file (1).ext") or skip.
export function conflictPolicy() {
  const v = localStorage.getItem(CONFLICT_KEY);
  return v === 'rename' || v === 'skip' ? v : 'overwrite';
}

// setPref stores one setting. The copy in the config folder follows by itself, once a
// slider or a drag has come to rest.
let saveTimer = 0;
export function setPref(key, value) {
  try {
    if (localStorage.getItem(key) === value) return;
    localStorage.setItem(key, value);
  } catch (e) { return; }
  clearTimeout(saveTimer);
  saveTimer = setTimeout(() => { savePrefs().catch((e) => msg('settings copy not saved: ' + e)); }, 400);
}

// savePrefs copies the settings to the config folder, where they survive the loss of
// the webview profile.
export function savePrefs() {
  clearTimeout(saveTimer);
  return App.SavePreferences(JSON.stringify(collectPrefs()));
}

// collectPrefs gathers the settings kept in localStorage.
function collectPrefs() {
  const out = {};
  PREF_KEYS.forEach((k) => { try { const v = localStorage.getItem(k); if (v !== null) out[k] = v; } catch (e) {} });
  return out;
}

// restorePinnedPrefs fills only the gaps in localStorage: the live value always wins
// over the copy on disk.
export async function restorePinnedPrefs() {
  let pinned = null;
  // The bindings may still be arriving at first paint, and the backend may still be
  // starting, hence the further attempts.
  for (let attempt = 0; attempt < 8 && pinned === null; attempt++) {
    try { pinned = await App.GetPreferences(); }
    catch (e) { await new Promise((done) => setTimeout(done, 250)); }
  }
  if (!pinned) return;
  let restored = 0;
  PREF_KEYS.forEach((k) => {
    const v = pinned[k];
    if (typeof v !== 'string' || v === '') return;
    try { if (localStorage.getItem(k) === null) { localStorage.setItem(k, v); restored++; } } catch (e) {}
  });
  if (restored) msg('settings restored from the saved copy (' + restored + ')');
  // The copy may be behind: the window can close right after a change.
  const live = collectPrefs();
  if (PREF_KEYS.some((k) => live[k] !== pinned[k])) savePrefs().catch((e) => msg('settings copy not saved: ' + e));
}

// What a reset clears. Saved servers, tunnels and trusted hosts are data and stay.
export const PREF_KEYS = ['graystone.termFontSize', 'graystone.theme', 'graystone.followTerminalFolder', 'graystone.showHidden', 'graystone.paneWidth', 'graystone.autoReconnect', 'graystone.conflictPolicy'];
