import * as App from '../../wailsjs/go/main/App';
import { EventsOn } from '../../wailsjs/runtime/runtime';
import { latestOnly } from '../latestOnly.js';
import { $, fail, msg } from './dom.js';
import { cancelLogin, forgetDropped, prepareLogin, runLogin, startReconnect } from './login.js';
import { addKeyToSession } from './keys.js';
import { cwd, frontSid, state } from './state.js';
import { disposeSessionTerminal, ensureSessionTerminal, focusActive, showPane } from './panes.js';
import { saveOutput, savingTo, stopSaving } from './output.js';
import { endTunnelEdit } from './tunnels.js';
import { loadFiles } from './files.js';
import { resetLine } from './follow.js';
import { switchView } from './view.js';

// The remote shell exited ("exit"/logout) or the link dropped. The backend has
// already torn the session down, so drop the tab and move on.
EventsOn('session:exit', (sid) => {
  const gone = state.sessions.find((s) => s.id === sid);
  msg(gone ? 'session ended: ' + gone.name : 'session ended');
  afterSessionGone(sid).catch(() => {});
});

// afterSessionGone updates the screen after a session ended. A farewell marks a lost
// connection: the user stays on the terminal, where the tab to reconnect with is.
export async function afterSessionGone(sid, farewell) {
  const wasCurrent = !state.currentSid || state.currentSid === sid;
  resetLine();
  // Also disposes the terminal of the session.
  await refreshSessions();
  if (!wasCurrent) return;
  // A forward still being typed needs a session to ride: with the last one gone
  // the row is only a form with nowhere to send it, so close it.
  if (!state.currentSid && state.creatingTunnel) endTunnelEdit();
  if (state.currentSid) { await loadFiles(cwd()); return; }
  prepareLogin(farewell || '[disconnected]');
  if (farewell) return;
  // Only if they were looking at the terminal that vanished.
  if (state.view === 'terminal') switchView('session');
}

// refreshSessions rebuilds the tabs from the backend's list. Calls overlap (poll,
// connect, close); latestOnly keeps stale answers out.
export const refreshSessions = latestOnly(() => App.ListSessions(), applySessions, (e) => fail('sessions: ' + e));

function applySessions(list) {
  state.sessions = list;
  // Drop what belongs to sessions that are gone.
  const live = new Set(state.sessions.map((s) => s.id));
  Object.keys(state.cwds).forEach((id) => {
    if (!live.has(id)) { delete state.cwds[id]; delete state.shellCwds[id]; }
  });
  Object.keys(state.terms).forEach((id) => { if (!live.has(id)) disposeSessionTerminal(id); });
  // A new session starts in the directory the backend reports, the user's home.
  let fresh = false;
  state.sessions.forEach((s) => {
    if (!(s.id in state.cwds)) { state.cwds[s.id] = s.filesPath || '/'; fresh = true; }
  });
  if (!state.currentSid || !state.sessions.find((s) => s.id === state.currentSid)) {
    state.currentSid = state.sessions.length ? state.sessions[state.sessions.length - 1].id : '';
  }
  renderTabs();
  renderSessionList();
  // A background tab has to keep collecting output too.
  state.sessions.forEach((s) => ensureSessionTerminal(s.id));
  showPane(frontSid());
  // Nothing has been rendered for a session that just appeared, so paint it now;
  // otherwise the pane keeps showing the pre-connect listing.
  if (fresh && state.currentSid && state.view === 'terminal') loadFiles(cwd());
}

export function renderTabs() {
  const tb = $('#tabs'); if (!tb) return; tb.textContent = '';
  // While a new session is still authenticating, its placeholder tab owns the
  // active highlight so the old tab does not also look selected.
  const activeId = frontSid();
  state.sessions.forEach((s) => {
    const t = document.createElement('div'); t.className = 'tab' + (s.id === activeId ? ' active' : '');
    const dot = document.createElement('span'); dot.className = 'dot ' + s.state;
    const lbl = document.createElement('span'); lbl.textContent = s.name || s.id;
    const x = document.createElement('button'); x.className = 'close'; x.textContent = '\u00d7';
    x.addEventListener('click', (ev) => { ev.stopPropagation(); confirmCloseSession(s.id); });
    t.appendChild(dot); t.appendChild(lbl);
    if (savingTo(s.id)) {
      const m = document.createElement('span'); m.className = 'saving'; m.textContent = 'saving';
      m.title = 'The output is being saved to ' + savingTo(s.id);
      t.appendChild(m);
    }
    t.appendChild(x);
    t.addEventListener('click', () => selectSession(s.id));
    t.addEventListener('contextmenu', (ev) => { ev.preventDefault(); showTabMenu(ev.clientX, ev.clientY, s.id); });
    tb.appendChild(t);
  });
  const extraTab = (cls, dotState, text, onClose) => {
    const p = document.createElement('div'); p.className = 'tab pending' + cls;
    const dot = document.createElement('span'); dot.className = 'dot ' + dotState;
    const lbl = document.createElement('span'); lbl.textContent = text;
    const x = document.createElement('button'); x.className = 'close'; x.textContent = '\u00d7';
    x.addEventListener('click', (ev) => { ev.stopPropagation(); onClose(); });
    p.appendChild(dot); p.appendChild(lbl); p.appendChild(x);
    tb.appendChild(p);
    return p;
  };
  let owned = false; // the login under way already has a tab of its own
  state.dropped.forEach((d) => {
    const idle = d.phase === 'idle';
    const mine = d.phase === 'dialing' && state.pendingNew;
    const active = mine && state.loginFront;
    owned = owned || mine;
    const t = extraTab(' dropped' + (active ? ' active' : ''), idle ? 'failed' : 'connecting',
      d.label + (idle ? ' (disconnected)' : ' (reconnecting\u2026)'),
      () => { if (!idle) cancelLogin(); App.ForgetTransfers(d.info.sid).catch(() => {}); forgetDropped(d); });
    t.title = idle ? 'Click to reconnect' : 'Click to try again now';
    t.addEventListener('click', () => { if (mine) showLogin(); else if (d.phase !== 'dialing') startReconnect(d); });
  });
  // Placeholder tab for a new connection, shown before the backend has finished
  // dialling and authenticating. Closing it cancels the attempt.
  if (state.pendingNew && !owned) {
    extraTab(state.loginFront ? ' active' : '', 'connecting', 'New session\u2026', cancelLogin).addEventListener('click', showLogin);
  }
}

// newTerminalLike opens a second session to the server an existing tab points
// at, so the duplicate flow reuses the connection target rather than the form.
async function newTerminalLike(sid) {
  const target = sid || state.currentSid;
  if (!target) { switchView('session'); return; }
  await runLogin(() => App.NewSessionLike(target));
}

// showTabMenu is a lightweight custom context menu (the webview has no native
// one), dismissed by the next click anywhere.
function showTabMenu(x, y, sid) {
  hideTabMenu();
  const menu = document.createElement('div'); menu.id = 'tabMenu'; menu.className = 'ctxMenu';
  const item = (label, fn) => {
    const d = document.createElement('div'); d.className = 'ctxItem'; d.textContent = label;
    d.addEventListener('click', () => { hideTabMenu(); fn(); });
    return d;
  };
  menu.appendChild(item('Duplicate terminal', () => newTerminalLike(sid)));
  menu.appendChild(savingTo(sid)
    ? item('Stop saving output', () => stopSaving(state.terms[sid]))
    : item('Save output to file\u2026', () => saveOutput(sid)));
  menu.appendChild(item('Add SSH key to server\u2026', () => addKeyToSession(sid)));
  menu.appendChild(item('Close terminal', () => confirmCloseSession(sid)));
  menu.style.left = '0px'; menu.style.top = '0px';
  document.body.appendChild(menu);
  // Keep it inside the window.
  const box = menu.getBoundingClientRect();
  const left = Math.max(4, Math.min(x, window.innerWidth - box.width - 4));
  const top = Math.max(4, Math.min(y, window.innerHeight - box.height - 4));
  menu.style.left = left + 'px'; menu.style.top = top + 'px';
  // Defer so the opening right-click does not immediately trigger the close.
  setTimeout(() => document.addEventListener('click', hideTabMenu, { once: true }), 0);
}

function hideTabMenu() { const m = document.getElementById('tabMenu'); if (m) m.remove(); }

function renderSessionList() {
  const ul = $('#sessionList'); if (!ul) return; ul.textContent = '';
  if (!state.sessions.length) { const li = document.createElement('li'); li.textContent = 'No active sessions'; ul.appendChild(li); }
  state.sessions.forEach((s) => {
    const li = document.createElement('li'); if (s.id === state.currentSid) li.classList.add('selected');
    const dot = document.createElement('span'); dot.className = 'dot ' + s.state;
    const nm = document.createElement('span'); nm.className = 'nm'; nm.textContent = s.name;
    const sub = document.createElement('span'); sub.className = 'sub'; sub.textContent = s.host;
    li.appendChild(dot); li.appendChild(nm); li.appendChild(sub);
    li.addEventListener('click', () => { selectSession(s.id); switchView('terminal'); });
    ul.appendChild(li);
  });
}

// selectSession shows another tab.
export function selectSession(sid) {
  if (!sid) return;
  if (sid === frontSid()) { focusActive(); return; } // the click took the keyboard away
  state.currentSid = sid;
  state.loginFront = false;
  resetLine();
  renderTabs(); renderSessionList();
  ensureSessionTerminal(sid);
  showPane(sid);
  focusActive();
  if (state.view === 'terminal') loadFiles(cwd());
}

// showLogin returns to a login that is still waiting.
function showLogin() {
  if (!state.pendingNew) return;
  state.loginFront = true;
  renderTabs();
  showPane('');
  focusActive();
}

async function closeSession(sid) {
  await App.CloseSession(sid);
  await afterSessionGone(sid);
  if (state.view === 'terminal') focusActive();
}

// confirmCloseSession guards the x on a tab and the context-menu close: a live
// shell may hold running work, so ask before tearing it down.
function confirmCloseSession(sid) {
  const s = state.sessions.find((x) => x.id === sid);
  const name = s ? (s.name || s.id) : sid;
  if (!confirm('close ' + name + '?')) return;
  closeSession(sid);
}
