import * as App from '../../wailsjs/go/main/App';
import { logicalLine, stripEscapes, stripPrompt } from '../utils.js';
import { $, msg } from './dom.js';
import { FOLLOW_KEY, setPref } from './prefs.js';
import { activeTerm } from './panes.js';
import { cwd, state } from './state.js';
import { loadFiles } from './files.js';

// lineBuf collects what is typed at the prompt, so a submitted line can be checked for
// "cd". tab marks a line the typed text does not tell: completion or arrow keys.
const lineBuf = { text: '', tab: false };

export function followOn() { const el = $('#followTerm'); return !!(el && el.checked); }
export function resetLine() { lineBuf.text = ''; lineBuf.tab = false; }

export function feedLine(d) {
  // After an arrow or an editing key the typed text no longer is the line.
  if (/\x1b(?!\[20[01]~)/.test(d)) lineBuf.tab = true;
  d = stripEscapes(d);
  for (const ch of d) {
    const code = ch.charCodeAt(0);
    if (ch === '\r' || ch === '\n') { submitLine(); }
    else if (ch === '\x7f' || code === 8) { lineBuf.text = lineBuf.text.slice(0, -1); }
    else if (code === 3 || code === 21) { resetLine(); } // ^C and ^U abandon the line
    else if (ch === '\t') { lineBuf.tab = true; }
    else if (code >= 32) { lineBuf.text += ch; }
  }
}

// shellLineFromScreen reads the accepted line back from the terminal: history and tab
// completion never pass through our input. A long line spans several rows and only the
// first carries the prompt, so they are joined before the prompt is cut.
function shellLineFromScreen() {
  const term = activeTerm();
  if (!term) return '';
  try {
    const b = term.buffer.active;
    const y = b.baseY + b.cursorY;
    // Rows above the cursor may end in a space that belongs to the command.
    const readRow = (r) => {
      const line = b.getLine(r);
      if (!line) return null;
      return { text: line.translateToString(r === y), isWrapped: line.isWrapped };
    };
    return stripPrompt(logicalLine(readRow, y));
  } catch (e) { return ''; }
}

let followed = Promise.resolve();

function submitLine() {
  const sid = state.currentSid;
  const typed = lineBuf.text;
  const unreliable = lineBuf.tab;
  resetLine();
  if (!sid) return;
  // An empty buffer means the line came from history; the tab flag means it was
  // completed. Both cases have to be read back off the screen.
  const line = (unreliable || !typed.trim()) ? shellLineFromScreen() : typed;
  if (!line.trim()) return;
  // One line after the other, and also while the pane does not follow: the backend
  // has to see every cd to know what the next relative one means.
  followed = followed.then(async () => {
    const next = await App.FollowCwd(sid, line);
    if (next && followOn()) await moveTo(sid, next);
  }).catch(() => {});
}

// moveTo points the file pane at a directory, if its session is still on screen.
export async function moveTo(sid, next) {
  if (!sid || sid !== state.currentSid) return;
  const cur = state.cwds[sid] || '/';
  if (!next || next === cur) return;
  await loadFiles(next);
  msg('following: ' + next);
}

export function initFollowToggle() {
  const el = $('#followTerm'); if (!el) return;
  const saved = localStorage.getItem(FOLLOW_KEY);
  if (saved !== null) el.checked = saved === '1';
  el.addEventListener('change', async () => {
    setPref(FOLLOW_KEY, el.checked ? '1' : '0');
    const sid = state.currentSid;
    if (!el.checked || !sid) return;
    // Go to where the shell is now, which may have moved on meanwhile.
    const at = await App.ShellCwd(sid).catch(() => '');
    if (sid === state.currentSid) await loadFiles(at || cwd());
  });
}
