import * as App from '../../wailsjs/go/main/App';
import { recordOutput } from '../outputRecorder.js';
import { fail, tell } from './dom.js';
import { state } from './state.js';
import { renderTabs } from './sessions.js';

export function savingTo(sid) { const e = state.terms[sid]; return e && e.saving ? e.saving.path : ''; }

// saveOutput asks for a file and saves the terminal's text to it until the tab closes or
// stopSaving is called.
export async function saveOutput(sid) {
  let path;
  try { path = await App.SaveOutput(sid); } catch (e) { fail('output not saved: ' + e); return; }
  if (!path) return;
  const e = state.terms[sid];
  if (!e) { App.StopOutput(sid).catch(() => {}); return; } // closed while the dialog was open
  // One write at a time keeps the order; what comes meanwhile goes out together.
  let waiting = '', last = Promise.resolve(), broken = false;
  const write = (text) => {
    const idle = !waiting;
    waiting += text;
    if (!idle) return;
    last = last.then(async () => {
      const next = waiting;
      waiting = '';
      if (broken) return;
      try { await App.WriteOutput(sid, next); }
      catch (err) {
        broken = true;
        fail('output is no longer saved to ' + path + ': ' + err);
        stopSaving(e);
      }
    });
  };
  const saving = {
    path,
    end: () => last.then(() => App.StopOutput(sid))
      .then(() => { if (!broken) tell('output saved: ' + path); }, (err) => fail('output file: ' + err)),
  };
  e.saving = saving;
  saving.stop = recordOutput(e.term, write);
  renderTabs();
}

// stopSaving takes the terminal entry, which may have lost its tab already.
export function stopSaving(e) {
  const saving = e && e.saving;
  if (!saving) return;
  e.saving = null;
  if (saving.stop) saving.stop();
  saving.end();
  renderTabs();
}
