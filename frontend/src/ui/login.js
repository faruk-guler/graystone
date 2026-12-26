import * as App from '../../wailsjs/go/main/App';
import { EventsOn } from '../../wailsjs/runtime/runtime';
import { nextDelay, waitWhile } from '../reconnect.js';
import { hostPort, stripEscapes } from '../utils.js';
import { $, msg } from './dom.js';
import { afterSessionGone, refreshSessions, renderTabs } from './sessions.js';
import { autoReconnect } from './prefs.js';
import { ensureLoginTerminal, showPane, writeNotice } from './panes.js';
import { resetLine } from './follow.js';
import { state } from './state.js';
import { switchView } from './view.js';

export const authMode = { active: false, echo: false, buffer: '' };

// A server's text may have several lines, and a terminal needs both characters to start
// one.
const rows = (text) => String(text).replace(/\r?\n/g, '\r\n');

EventsOn('auth:prompt', (p) => {
  switchView('terminal');
  ensureLoginTerminal();
  resetLine();
  authMode.active = true; authMode.echo = !!p.echo; authMode.buffer = '';
  // A reconnect runs in the background until it needs an answer; from here on it
  // owns the login pane like any other new connection.
  if (!state.pendingNew || !state.loginFront) { state.pendingNew = state.loginFront = true; renderTabs(); }
  // No leading newline: the Enter before it already moved down a line. Prompts always
  // belong to the login pane.
  showPane('');
  const term = state.loginEntry ? state.loginEntry.term : null;
  if (!term) return;
  term.write(rows(p.question) + ' ');
  term.focus();
});

// Status lines of a login. One that arrives while a prompt waits starts a new row.
EventsOn('auth:notice', (t) => {
  const term = state.loginEntry ? state.loginEntry.term : null;
  if (!term) return;
  try {
    if (authMode.active) { term.write('\r\n'); authMode.active = false; authMode.buffer = ''; }
    term.write(rows(t) + '\r\n');
  } catch (e) {}
});

// A newer Connect attempt superseded a waiting prompt: the backend answered it
// with a cancellation, so drop the input mode here too.
EventsOn('auth:cancel', () => {
  const term = state.loginEntry ? state.loginEntry.term : null;
  if (term && authMode.active) { try { term.write('\r\n'); } catch (e) {} }
  authMode.active = false; authMode.echo = false; authMode.buffer = '';
});

// A dead link, unlike a logout, leaves a grey tab behind that reconnects on a
// click. With the preference on (the default) the session on screen reconnects by
// itself; the others wait, because every login needs the user's answers.
EventsOn('session:dropped', async (info) => {
  const gone = state.sessions.find((s) => s.id === info.sid);
  const label = gone ? (gone.name || gone.host) : hostPort(info.host, info.port);
  const wasCurrent = !state.currentSid || state.currentSid === info.sid;
  msg('connection lost: ' + label);
  const entry = { info, label, phase: 'idle' };
  state.dropped.push(entry);
  await afterSessionGone(info.sid, '[connection lost: ' + label + ']');
  const busy = authMode.active || state.pendingNew || state.dropped.some((d) => d.phase !== 'idle');
  if (autoReconnect() && wasCurrent && !busy) startReconnect(entry);
  else renderTabs();
});

// prepareLogin shows the login pane, cleared.
export function prepareLogin(farewell) {
  ensureLoginTerminal();
  const e = state.loginEntry;
  if (e) {
    try { e.term.reset(); } catch (err) {}
    if (farewell) { try { e.term.write('\x1b[2m' + farewell + '\x1b[0m\r\n'); } catch (err) {} }
  }
  showPane('');
}

// startReconnect dials a dropped server again. While it is unreachable it keeps trying
// in the background, with growing pauses.
export async function startReconnect(entry) {
  const me = entry.run = state.loginRun = {};
  const mine = () => state.loginRun === me;
  const phase = (p) => { entry.phase = p; renderTabs(); };
  ensureLoginTerminal();
  if (!state.currentSid) prepareLogin('[reconnecting to ' + entry.label + ' - Ctrl+C stops]');
  let res;
  for (let failures = 0; ; failures++) {
    phase('dialing');
    try { res = await connectWith(entry.info); }
    catch (e) { res = { error: String(e), kind: 'connect' }; }
    const delay = mine() ? nextDelay(res, failures) : null;
    if (delay === null) break;
    phase('waiting');
    loginNote('next attempt in ' + delay + ' s, Ctrl+C stops');
    if (!await waitWhile(delay * 1000, mine)) break;
  }
  // A click on the tab starts a newer run for the same entry; its phase is that
  // run's business.
  if (!mine()) { if (entry.run === me) phase('idle'); return; }
  phase('idle');
  await finishLogin(res, async () => {
    const again = await connectWith(entry.info);
    if (again && again.sid) forgetDropped(entry);
    return again;
  }, entry);
}

export function forgetDropped(entry) {
  state.dropped = state.dropped.filter((d) => d !== entry);
  renderTabs();
}

function loginNote(text) {
  if (state.loginEntry) { try { state.loginEntry.term.write('\x1b[2m' + text + '\x1b[0m\r\n'); } catch (e) {} }
}

// cancelLogin stops whatever connection attempt is under way: a dial or a prompt
// ends with a "cancelled" result, a pause between attempts simply ends.
export function cancelLogin() {
  if (state.dropped.some((d) => d.phase === 'waiting')) { state.loginRun = null; loginNote('stopped'); }
  App.CancelConnect().catch((e) => msg('cancel: ' + e));
}

// runLogin is the one path for a connection the user started: a placeholder tab, a
// cleared login pane, and the outcome.
export async function runLogin(dial) {
  const me = state.loginRun = {};
  switchView('terminal');
  state.pendingNew = state.loginFront = true;
  prepareLogin();
  renderTabs();
  let res;
  try { res = await dial(); }
  catch (e) { res = { error: String(e), kind: 'connect' }; }
  if (state.loginRun === me) await finishLogin(res, dial);
}

// finishLogin hands the view back to the session that is still running before it
// reports a failure; the other order would hide the reason behind another tab.
async function finishLogin(res, retry, entry) {
  state.pendingNew = false;
  if (entry && res && res.sid) forgetDropped(entry);
  if (!res || !res.sid) { renderTabs(); showPane(state.currentSid); }
  await handleConnectResult(res, retry);
}

export function handleAuthKey(d) {
  const term = state.loginEntry ? state.loginEntry.term : null;
  if (!term) return;
  // An arrow key must not leave its code in a password nobody can see.
  for (const ch of stripEscapes(d)) {
    const code = ch.charCodeAt(0);
    if (ch === '\r' || ch === '\n') { term.write('\r\n'); const a = authMode.buffer; authMode.active = false; authMode.buffer = ''; App.AuthAnswer(a); return; }
    else if (ch === '\x7f' || code === 8) { if (authMode.buffer.length > 0) { authMode.buffer = authMode.buffer.slice(0, -1); if (authMode.echo) term.write('\b \b'); } }
    else if (code === 3) { authMode.active = false; authMode.buffer = ''; term.write('^C\r\n'); cancelLogin(); return; }
    else if (code >= 32) { authMode.buffer += ch; if (authMode.echo) term.write(ch); }
  }
}

// connectWith starts a session, through a jump server if f names one. The backend asks for
// passwords and key passphrases in the terminal, and for the login name unless f has it.
export function connectWith(f) { return App.Connect(targetOf(f)); }

// targetOf picks what the backend needs from the form or from a dropped session.
export function targetOf(f) {
  return { host: f.host, port: f.port, user: f.user || '', auth: f.auth, keyPath: f.keyPath || '', jump: f.jump || '' };
}

async function handleConnectResult(res, retry) {
  if (!res) return;
  if (CONNECT_QUESTIONS[res.kind]) { showTOFU(res, retry); return; }
  if (res.error) {
    msg(res.error);
    // Said only when no session is on screen, where it would be in the way.
    if (res.kind === 'cancelled') { if (!state.currentSid) writeNotice('Login cancelled.'); }
    else writeNotice(res.error);
    return;
  }
  if (res.sid) { state.currentSid = res.sid; await refreshSessions(); }
}

// CONNECT_QUESTIONS holds the results that need the user's consent before the
// connection may go on.
const CONNECT_QUESTIONS = {
  unknown_host: {
    title: 'First-time SSH host', accept: 'Trust & Connect',
    warn: 'Only trust this host if you can verify the fingerprint out-of-band. A man-in-the-middle on the first connection can present any key.',
  },
  host_key_mismatch: {
    title: 'Host key changed', accept: 'Trust & Connect',
    warn: 'WARNING: this host presented a different key than the one on record. If you did not reimage the server or change its host keys, a man-in-the-middle may be intercepting the connection - verify the new fingerprint out-of-band before accepting.',
  },
  legacy_crypto: {
    title: 'Outdated encryption', accept: 'Allow & Connect',
    warn: 'WARNING: this server only offers old encryption (SHA-1, 3DES or CBC) that can be broken. If the server is not an old one, somebody may be tampering with the connection - reject it. Allowing it applies to this server only, and ends by itself once the server supports modern encryption.',
  },
};

// showTOFU asks for that consent; retry then resumes the login that was stopped.
function showTOFU(info, retry) {
  const q = CONNECT_QUESTIONS[info.kind];
  state.retryConnect = typeof retry === 'function' ? retry : null;
  state.question = info;
  $('#tofuTitle').textContent = q.title;
  $('#tofuWarn').textContent = q.warn;
  $('#tofuAccept').textContent = q.accept;
  $('#tofu_addr').textContent = info.addr;
  $('#tofuKey').hidden = info.kind === 'legacy_crypto';
  $('#tofu_fp').textContent = info.fingerprint || '';
  $('#tofu_kt').textContent = 'key type: ' + (info.keyType || '?');
  $('#tofu').showModal();
}

export async function acceptTOFU() {
  const info = state.question;
  try {
    if (info.kind === 'legacy_crypto') await App.AllowLegacy(info.addr);
    else await App.Trust(info.addr, info.fingerprint);
  } catch (e) {
    msg('trust failed: ' + e);
    $('#tofuWarn').textContent = 'Not saved: ' + e;
    return;
  }
  $('#tofu').close();
  const retry = state.retryConnect;
  state.retryConnect = null;
  if (retry) await runLogin(retry);
}
