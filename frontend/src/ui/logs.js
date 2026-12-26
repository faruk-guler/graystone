import * as App from '../../wailsjs/go/main/App';
import { EventsOn } from '../../wailsjs/runtime/runtime';
import { $, fail, msg, tell } from './dom.js';
import { state } from './state.js';

// The backend keeps the last 500 lines and sends each new one as "log:line".
let logLines = [];

EventsOn('log:line', (line) => {
  logLines.push(line);
  if (logLines.length > 500) logLines.splice(0, logLines.length - 500);
  if (state.view === 'logs') renderLogs();
});

export async function refreshLogs() {
  try { logLines = await App.ListLogs() || []; } catch (e) {}
  renderLogs();
}

function logFollowOn() { const el = $('#logFollow'); return !!(el && el.checked); }

function renderLogs() {
  const box = $('#logBox'); if (!box) return;
  box.textContent = logLines.join('\n');
  if (logFollowOn()) box.scrollTop = box.scrollHeight;
}

export function clearLogView() {
  logLines = [];
  renderLogs();
  msg('log view cleared');
}

// dumpLogs saves the lines of this run to a file the user picks.
export function dumpLogs() {
  App.DumpLogs().then((p) => { if (p) tell('log saved to ' + p); }).catch((e) => fail('dump: ' + e));
}
