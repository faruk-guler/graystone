import * as App from '../../wailsjs/go/main/App';
import { EventsOn } from '../../wailsjs/runtime/runtime';
import { parseForwardLines } from '../forwardSpec.js';
import { draftOf, draftProblem, draftValues } from '../tunnelDraft.js';
import { $, fail, msg, tell } from './dom.js';
import { state } from './state.js';

// One table: a new forward is a blank row at its foot, an existing one changes in its
// own row.
const TUNNEL_KINDS = [['local', 'Local (-L)'], ['remote', 'Remote (-R)'], ['dynamic', 'Dynamic (SOCKS -D)']];
const LOCAL_BINDS = [['local', 'This device'], ['lan', 'LAN']];
const LOCAL_BIND_HELP = 'who may connect to the forwarded port: this device only (127.0.0.1) or the LAN (0.0.0.0)';
const REMOTE_BINDS = [['local', 'Loopback'], ['lan', 'All interfaces']];
const REMOTE_BIND_HELP = 'which address on the SSH server opens the port; every interface needs GatewayPorts in sshd_config';

// The columns every row fills: Name, Type, Status, Auto-start, Forward port,
// Destination, SSH server, Actions. The row shown instead of an empty table spans all of
// them.
const TUNNEL_COLS = 8;
const tunnelCell = (cls, text) => { const td = document.createElement('td'); if (cls) td.className = cls; td.textContent = text; return td; };
const tunnelCellWrap = (el) => { const td = document.createElement('td'); td.appendChild(el); return td; };

// The flex box is a div inside the td: display:flex on the td itself would break the
// column alignment.
const tunnelInputCell = (els) => {
  const td = document.createElement('td');
  const row = document.createElement('div'); row.className = 'cellRow';
  els.forEach((el) => { if (el) row.appendChild(el); });
  td.appendChild(row);
  return td;
};

const tunnelButton = (label, cls, title, onClick, disabled) => {
  const b = document.createElement('button');
  b.textContent = label; if (cls) b.className = cls; if (title) b.title = title;
  if (disabled) b.disabled = true;
  b.addEventListener('click', onClick);
  return b;
};

const autoStartBox = (checked, onChange) => {
  const el = document.createElement('input');
  el.type = 'checkbox'; el.checked = checked;
  el.title = 'start this forward with every new connection to its server';
  el.setAttribute('aria-label', 'Auto-start');
  el.addEventListener('change', () => onChange(el.checked));
  return el;
};

// tunnelActions lays a row's buttons out with one consistent gap.
const tunnelActions = (list) => {
  const td = document.createElement('td'); td.className = 'tacts';
  list.forEach((b, i) => { if (i) b.style.marginLeft = '6px'; td.appendChild(b); });
  return td;
};

// A closed session may hand its forwards to another one after the table was drawn.
EventsOn('tunnels:changed', () => {
  if (state.view === 'tunnels' && !state.editingTunnel && !state.creatingTunnel) refreshTunnels();
});

export async function refreshTunnels() {
  try { state.tunnels = await App.ListTunnels(); }
  catch (e) { fail('tunnels: ' + e); return; }
  const tb = $('#tunnelBody'); if (!tb) return;
  tb.textContent = '';
  if (!state.tunnels.length && !state.creatingTunnel) {
    const tr = document.createElement('tr');
    const td = document.createElement('td'); td.colSpan = TUNNEL_COLS; td.className = 'empty'; td.textContent = 'No tunnels yet';
    tr.appendChild(td); tb.appendChild(tr);
  }
  state.tunnels.forEach((t) => {
    tb.appendChild(state.editingTunnel === t.id ? editorRow(t) : displayRow(t));
  });
  if (state.creatingTunnel) tb.appendChild(editorRow(null));
}

// displayRow is one saved forward as text, with the three actions every row
// offers: start or stop it, change it in place, delete it.
function displayRow(t) {
  const tr = document.createElement('tr');
  const sess = state.sessions.find((s) => s.id === t.sessionId);
  tr.appendChild(tunnelCell('nm', t.name));
  tr.appendChild(tunnelCell('muted', t.type));
  // An orphan lost its session; the next connection to that server picks it up.
  const statusText = t.running ? 'running' : (t.orphaned ? 'no session' : 'stopped');
  tr.appendChild(tunnelCell(t.running ? 'run' : 'stopped', statusText));
  tr.appendChild(tunnelCellWrap(autoStartBox(t.autoStart !== false, (on) => {
    App.SetTunnelAutoStart(t.id, on).catch((e) => fail('tunnel: ' + e)).then(refreshTunnels);
  })));
  if (t.kind === 'remote') {
    // For a reverse forward the port column names the server's port and the destination
    // column the local one.
    tr.appendChild(tunnelCell('', t.remotePort + ' \u00b7 srv' + (t.bind === 'lan' ? ' \u00b7 all' : '')));
    tr.appendChild(tunnelCell('', 'localhost:' + t.localPort));
  } else {
    tr.appendChild(tunnelCell(t.bind === 'lan' ? 'lanb' : '', t.localPort + (t.bind === 'lan' ? ' \u00b7 LAN' : '')));
    tr.appendChild(tunnelCell('', t.remote));
  }
  // An orphan names the server it waits for.
  tr.appendChild(tunnelCell('', sess ? sess.name : (t.orphaned ? (t.profileAddr || '') : t.sessionId)));
  // A row that can only fail says why instead of offering start: an orphan, or a
  // destination that cannot be dialled.
  const blocked = !t.running && !t.orphaned ? draftProblem(draftOf(t)) : null;
  const toggle = tunnelButton(t.running ? 'stop' : 'start', t.running ? 'danger' : '', t.running
    ? 'stop this forward, keep the definition'
    : (t.orphaned ? 'connect to ' + (t.profileAddr || 'its server') + ' to start this forward'
      : (blocked ? blocked.msg : 'start this forward again')),
    () => {
      const job = t.running ? App.StopTunnel(t.id) : App.StartTunnel(t.id);
      job.then(refreshTunnels).catch((e) => { fail('tunnel: ' + e); refreshTunnels(); });
    }, (!t.running && t.orphaned) || !!blocked);
  const edit = tunnelButton('edit', '', 'change this forward in place', () => startTunnelEdit(t));
  const rm = tunnelButton('remove', '', 'delete this tunnel definition', () => {
    // Tunnels are worth a confirm: a running forward may carry live traffic
    // and its settings would have to be retyped from memory after a mis-click.
    if (!confirm('remove ' + t.name + '?')) return;
    if (state.editingTunnel === t.id) endTunnelEdit();
    App.CloseTunnel(t.id).then(() => { msg('tunnel removed'); refreshTunnels(); }).catch((e) => fail('remove: ' + e));
  });
  tr.appendChild(tunnelActions([toggle, edit, rm]));
  return tr;
}

// editorRow is a row with inputs, for a saved forward or, with null, a new one. The
// values live in state.tunnelDraft because a change of type rebuilds the row.
function editorRow(t) {
  const isNew = !t;
  if (!state.tunnelDraft) state.tunnelDraft = draftOf(t);
  const draft = state.tunnelDraft;
  const dynamic = draft.kind === 'dynamic';
  const isRemote = draft.kind === 'remote';
  const tr = document.createElement('tr');
  // The inputs by draft key, so a problem can mark its box once the user has typed in
  // it.
  const fields = {};
  const touched = {};

  const field = (type, value, placeholder, key, cls) => {
    const el = document.createElement('input');
    el.type = type;
    el.value = (value === undefined || value === null) ? '' : String(value);
    if (placeholder) el.placeholder = placeholder;
    el.className = 'cellEdit' + (cls ? ' ' + cls : '');
    el.addEventListener('input', () => { draft[key] = el.value; touched[key] = true; syncCommit(); });
    el.addEventListener('keydown', (ev) => {
      if (ev.repeat) return;
      if (ev.key === 'Enter') commit();
      else if (ev.key === 'Escape') endTunnelEdit();
    });
    fields[key] = el;
    return el;
  };
  const picker = (options, value, onChange, cls, help) => {
    const el = document.createElement('select');
    el.className = 'cellEdit' + (cls ? ' ' + cls : '');
    if (help) el.title = help;
    options.forEach(([v, label]) => {
      const o = document.createElement('option'); o.value = v; o.textContent = label; el.appendChild(o);
    });
    el.value = value;
    el.addEventListener('change', () => onChange(el.value));
    return el;
  };

  tr.appendChild(tunnelCellWrap(field('text', draft.name, 'name (optional)', 'name')));

  // A saved forward keeps its type.
  const typeCell = document.createElement('td');
  if (isNew) {
    typeCell.appendChild(picker(TUNNEL_KINDS, draft.kind, (kind) => {
      draft.kind = kind;
      // The destination cells depend on the type.
      refreshTunnels();
    }, 'kindEdit'));
  } else { typeCell.className = 'muted'; typeCell.textContent = t.type; }
  tr.appendChild(typeCell);

  tr.appendChild(tunnelCell(!isNew && t.running ? 'run' : 'stopped', isNew ? 'new' : (t.running ? 'running' : 'stopped')));

  tr.appendChild(tunnelCellWrap(autoStartBox(draft.autoStart, (on) => { draft.autoStart = on; })));

  // The bind picker sits beside the port that is opened. For a reverse forward that is
  // the server's, as in displayRow.
  const portCell = isRemote
    ? tunnelInputCell([
      field('number', draft.remotePort, 'server port', 'remotePort'),
      picker(REMOTE_BINDS, draft.bind, (v) => { draft.bind = v; }, '', REMOTE_BIND_HELP),
    ])
    : tunnelInputCell([
      field('number', draft.localPort, 'port', 'localPort'),
      picker(LOCAL_BINDS, draft.bind, (v) => { draft.bind = v; }, '', LOCAL_BIND_HELP),
    ]);
  tr.appendChild(portCell);

  if (dynamic) {
    tr.appendChild(tunnelCell('muted', 'any (via SOCKS)'));
  } else if (isRemote) {
    tr.appendChild(tunnelInputCell([field('number', draft.localPort, 'port on this PC', 'localPort')]));
  } else {
    tr.appendChild(tunnelInputCell([
      field('text', draft.remoteHost, 'remote host', 'remoteHost'),
      field('number', draft.remotePort, 'port', 'remotePort', 'port'),
    ]));
  }

  // A new forward rides the session on screen; an existing one keeps naming the
  // session it was built on.
  const owner = isNew ? state.currentSid : t.sessionId;
  const sess = state.sessions.find((s) => s.id === owner);
  tr.appendChild(tunnelCell('', sess ? sess.name : owner));

  const commitBtn = tunnelButton(isNew ? 'Add' : 'Save', 'primary', '', commit);
  tr.appendChild(tunnelActions([
    commitBtn,
    tunnelButton('Cancel', '', 'discard the changes', () => endTunnelEdit()),
  ]));
  syncCommit();

  // The caret starts where the typing does: the port of a new forward (its name
  // is optional), the name of one that is already filled in.
  requestAnimationFrame(() => {
    const el = (isNew ? portCell : tr).querySelector('input');
    if (el) { try { el.focus(); } catch (e) {} }
  });
  return tr;

  // syncCommit allows the commit button only for a forward the backend would accept,
  // and says why otherwise.
  function syncCommit() {
    const p = draftProblem(draft);
    Object.keys(fields).forEach((k) => { fields[k].classList.toggle('bad', !!p && p.field === k && !!touched[k]); });
    commitBtn.disabled = !!p;
    commitBtn.title = p ? p.msg : (isNew ? 'open this forward' : 'apply and restart this forward');
  }

  function commit() {
    // A second Enter would restart the forward again.
    if (state.tunnelDraft !== draft) return;
    // Enter gets here even while the button is disabled.
    const p = draftProblem(draft);
    if (p) { fail(p.msg); syncCommit(); return; }
    const v = draftValues(draft);
    const name = String(draft.name || '').trim();
    const job = isNew
      ? openDraft(name, v, draft)
      : saveDraft(t, name, v, draft);
    // Closed before the answer arrives, so it cannot be sent twice.
    state.editingTunnel = '';
    state.creatingTunnel = false;
    state.tunnelDraft = null;
    job.then(() => { msg(isNew ? 'tunnel open' : 'tunnel updated'); refreshTunnels(); }).catch((e) => {
      // Refresh even on failure: a rejected update leaves the definition
      // stopped with the new values, and the row should say so.
      fail('tunnel: ' + e);
      refreshTunnels();
    });
  }
}

// saveDraft applies an edit. The setting goes first: UpdateTunnel fails when the forward
// cannot be started, although it has saved the rest.
async function saveDraft(t, name, v, draft) {
  if (draft.autoStart !== (t.autoStart !== false)) await App.SetTunnelAutoStart(t.id, draft.autoStart);
  return App.UpdateTunnel(t.id, name, v.localPort, v.remoteHost, v.remotePort, draft.bind);
}

// openDraft opens a new forward, which starts with every connection unless the draft
// says otherwise.
async function openDraft(name, v, draft) {
  const t = await openForward(name, v, draft);
  if (draft.autoStart === false) await App.SetTunnelAutoStart(t.id, false);
}

// For -R the server opens remoteHost:remotePort and delivers to 127.0.0.1:localPort here.
function openForward(name, v, draft) {
  const sid = state.currentSid;
  if (draft.kind === 'dynamic') return App.OpenDynamicTunnel(sid, name, v.localPort, draft.bind);
  if (draft.kind === 'remote') return App.OpenRemoteTunnel(sid, name, v.remoteHost, v.remotePort, v.localPort, draft.bind);
  return App.OpenTunnel(sid, name, v.localPort, v.remoteHost, v.remotePort, draft.bind);
}

// createTunnelRow adds the blank row, and takes it away again if the button is
// pressed while it is already open.
export function createTunnelRow() {
  if (!state.currentSid) { fail('connect first'); return; }
  if (state.creatingTunnel) { endTunnelEdit(); return; }
  state.editingTunnel = '';
  state.creatingTunnel = true;
  state.tunnelDraft = draftOf(null);
  refreshTunnels();
}

// openForwardDialog takes forwards in the ssh line form.
export function openForwardDialog() {
  if (!state.currentSid) { fail('connect first'); return; }
  const ta = $('#forwardText'); if (ta) ta.value = '';
  const dlg = $('#forwardDlg'); if (!dlg) return;
  dlg.showModal();
  if (ta) ta.focus();
}

// runForwardImport opens the pasted forwards one after the other and reports bad lines
// by number.
export async function runForwardImport() {
  const ta = $('#forwardText');
  const parsed = parseForwardLines(ta ? ta.value : '');
  if (!parsed.drafts.length) {
    // Nothing usable: the dialog stays open so the line can be corrected in place.
    parsed.errors.slice(0, 3).forEach((e) => fail('line ' + e.line + ': ' + e.error));
    if (!parsed.errors.length) fail('nothing to add');
    return;
  }
  const dlg = $('#forwardDlg'); if (dlg) dlg.close();
  const refused = parsed.errors.slice();
  let added = 0;
  for (const item of parsed.drafts) {
    // The parser reads the shape; the row's own rules decide whether the forward
    // could work, so a pasted line is held to exactly what the boxes insist on.
    const p = draftProblem(item.draft);
    if (p) { refused.push({ line: item.line, error: p.msg }); continue; }
    try {
      await openDraft('', draftValues(item.draft), item.draft);
      added++;
    } catch (e) {
      refused.push({ line: item.line, error: String(e) });
    }
  }
  tell('forwards added: ' + added + (refused.length ? ', refused: ' + refused.length : ''));
  refused.slice(0, 3).forEach((r) => fail('line ' + r.line + ': ' + r.error));
  refreshTunnels();
}

// startTunnelEdit puts one saved forward into its own edit state, replacing
// whichever row was open before it.
function startTunnelEdit(t) {
  if (state.editingTunnel === t.id) return;
  state.creatingTunnel = false;
  state.editingTunnel = t.id;
  state.tunnelDraft = draftOf(t);
  refreshTunnels();
}

// endTunnelEdit leaves the row editor: the open row, whether an edit or the new
// forward, goes back to being a plain line of the table.
export function endTunnelEdit() {
  state.editingTunnel = '';
  state.creatingTunnel = false;
  state.tunnelDraft = null;
  refreshTunnels();
}
