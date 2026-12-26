import * as App from '../../wailsjs/go/main/App';
import { OnFileDrop } from '../../wailsjs/runtime/runtime';
import { $, fail, msg } from './dom.js';
import { conflictPolicy } from './prefs.js';
import { cwd, state } from './state.js';
import { renderQueue } from './queue.js';

// Files dropped on the pane are uploaded; dropped on the terminal, their paths are
// typed. style.css marks both targets with --wails-drop-target.
export function initFileDrop() {
  try {
    OnFileDrop((x, y, paths) => handleFileDrop(x, y, paths || []), true);
  } catch (e) { fail('drag and drop unavailable: ' + e); }
}

function handleFileDrop(x, y, paths) {
  if (!paths.length) return;
  if (!state.currentSid) { fail('connect first'); return; }
  const pane = $('#filePane');
  if (state.view === 'terminal' && pane && inRect(pane, x, y)) {
    App.UploadPaths(state.currentSid, cwd(), conflictPolicy(), paths)
      .then(() => { msg('dropped ' + paths.length + ' item(s)'); renderQueue(); })
      .catch((e) => fail('drop: ' + e));
    return;
  }
  const wrap = $('#termWrap');
  if (state.view === 'terminal' && wrap && inRect(wrap, x, y)) {
    // Typed, not executed: the user still presses Enter.
    const e = state.terms[state.currentSid];
    if (e) e.send(paths.map(quoteShellPath).join(' '));
    return;
  }
  fail('drop files on the file pane, or on the terminal to type their paths');
}

function inRect(el, x, y) {
  const r = el.getBoundingClientRect();
  return x >= r.left && x <= r.right && y >= r.top && y <= r.bottom;
}

// quoteShellPath wraps a path in single quotes, which every POSIX shell reads
// literally.
function quoteShellPath(p) {
  return "'" + String(p).split("'").join("'\\''") + "'";
}
