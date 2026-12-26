import * as App from '../../wailsjs/go/main/App';
import { DEFAULT_PORT, hostPort, parsePort } from '../utils.js';
import { $, fail, msg, tell } from './dom.js';
import { openKeyDialog } from './keys.js';
import { connectWith, runLogin, targetOf } from './login.js';
import { selectSession } from './sessions.js';
import { state } from './state.js';
import { switchView } from './view.js';

function readForm() {
  return {
    name: $('#svName').value.trim(),
    host: $('#svHost').value.trim(),
    // null means not a usable port; blank means 22.
    port: parsePort($('#svPort').value, DEFAULT_PORT),
    user: $('#svUser').value.trim(),
    auth: $('#svAuth').value,
    keyPath: $('#svKey').value.trim(),
    jump: $('#svJump').value,
  };
}

// routeOf is the address of a server with the way to it, as the backend writes it.
function routeOf(f) {
  const addr = hostPort(f.host, f.port), gate = f.jump && state.profiles.find((p) => p.id === f.jump);
  return gate ? addr + ' via ' + gate.route : addr;
}

// fillJumps offers the saved servers as jump servers and keeps the choice. One that is
// gone stays in the list, or a save would quietly turn the server into a direct one.
function fillJumps(chosen) {
  const sel = $('#svJump');
  const add = (value, text) => { const o = document.createElement('option'); o.value = value; o.textContent = text; sel.appendChild(o); };
  sel.textContent = '';
  add('', 'direct connection');
  state.profiles.forEach((p) => add(p.id, p.name));
  if (chosen && !state.profiles.some((p) => p.id === chosen)) add(chosen, '(no longer saved)');
  sel.value = chosen;
}

export async function doConnect() {
  const f = readForm();
  if (!f.host) { fail('host required'); return; }
  if (f.port === null) { fail('port must be 1-65535'); return; }
  // An open server is switched to, unless the form names another user. "Duplicate
  // terminal" opens a second session.
  const addr = routeOf(f);
  const open = state.sessions.find((s) => s.host === addr && (!f.user || s.user === f.user));
  if (open) { selectSession(open.id); switchView('terminal'); tell('already connected: ' + (open.name || addr)); return; }
  await runLogin(() => connectWith(f));
}

// dragPID is the saved server being dragged.
let dragPID = '';

export async function refreshProfiles() {
  try { state.profiles = await App.ListProfiles(); }
  catch (e) { fail('profiles: ' + e); return; }
  fillJumps($('#svJump').value);
  const ul = $('#serverList'); if (!ul) return; ul.textContent = '';
  if (!state.profiles.length) { const li = document.createElement('li'); li.textContent = 'No saved servers'; ul.appendChild(li); return; }
  state.profiles.forEach((p) => {
    const li = document.createElement('li');
    if (state.selectedProfile && state.selectedProfile.id === p.id) li.classList.add('selected');
    const nm = document.createElement('span'); nm.className = 'nm'; nm.textContent = p.name;
    const sub = document.createElement('span'); sub.className = 'sub'; sub.textContent = (p.user ? p.user + '@' : '') + hostPort(p.host, p.port) + (p.jump ? ' via ' + jumpName(p.jump) : '');
    li.appendChild(nm); li.appendChild(sub);
    li.draggable = true;
    li.addEventListener('dragstart', (ev) => {
      dragPID = p.id; li.classList.add('dragging');
      ev.dataTransfer.effectAllowed = 'move';
      try { ev.dataTransfer.setData('text/plain', p.id); } catch (e) {}
    });
    li.addEventListener('dragend', () => {
      // The drop already refreshed the list.
      dragPID = '';
      li.classList.remove('dragging');
    });
    li.addEventListener('dragover', (ev) => {
      if (!dragPID || dragPID === p.id) return;
      ev.preventDefault(); ev.dataTransfer.dropEffect = 'move'; li.classList.add('dropon');
    });
    li.addEventListener('dragleave', () => li.classList.remove('dropon'));
    li.addEventListener('drop', (ev) => {
      ev.preventDefault(); li.classList.remove('dropon');
      if (!dragPID || dragPID === p.id) return;
      // Insert before or after the target depending on which half was hit.
      const ids = state.profiles.map((x) => x.id).filter((id) => id !== dragPID);
      const r = li.getBoundingClientRect();
      let to = ids.indexOf(p.id);
      if (to < 0) to = ids.length;
      if (ev.clientY > r.top + r.height / 2) to++;
      ids.splice(to, 0, dragPID);
      dragPID = '';
      App.ReorderProfiles(ids).then(refreshProfiles).catch((e) => { fail('reorder: ' + e); refreshProfiles(); });
    });
    li.addEventListener('click', () => { state.selectedProfile = p; refreshProfiles(); });
    li.addEventListener('dblclick', () => { state.selectedProfile = p; fillForm(p); doConnect(); });
    ul.appendChild(li);
  });
}

function jumpName(id) { const p = state.profiles.find((x) => x.id === id); return p ? p.name : '?'; }

export function fillForm(p) {
  $('#svName').value = p.name || '';
  $('#svHost').value = p.host || '';
  $('#svPort').value = p.port || 22;
  $('#svUser').value = p.user || '';
  $('#svAuth').value = p.auth || 'password';
  $('#svKey').value = p.keyPath || '';
  fillJumps(p.jump || '');
  $('#svKeyWrap').hidden = p.auth !== 'key';
}

export function newKey() { const f = readForm(); openKeyDialog(routeOf(f), f.user); }

export function saveServer() {
  const f = readForm();
  if (!f.host) { fail('host required'); return; }
  if (f.port === null) { fail('port must be 1-65535'); return; }
  App.SaveProfile(f.name, targetOf(f)).then(() => { tell('server saved'); refreshProfiles(); }).catch((e) => fail('save: ' + e));
}

export function deleteServer() {
  if (!state.selectedProfile) { fail('select a saved server first'); return; }
  const name = state.selectedProfile.name;
  if (!confirm('Delete the saved server ' + name + '?')) return;
  App.DeleteProfile(state.selectedProfile.id).then(() => { state.selectedProfile = null; refreshProfiles(); msg('deleted ' + name); }).catch((e) => fail('delete: ' + e));
}

export function openImportDialog() {
  const ta = $('#importText'); if (ta) ta.value = '';
  $('#importDlg').showModal();
}

// showImport names the first problems and then the outcome. The screen holds four notices,
// so the outcome comes last; the Logs tab has every problem.
function showImport(problems, outcome) {
  problems.slice(0, 2).forEach((p) => fail(p));
  problems.slice(2).forEach((p) => msg('import: ' + p));
  if (problems.length > 2) fail((problems.length - 2) + ' more, see Logs');
  if (outcome) tell(outcome);
}

export function runImport() {
  const text = $('#importText').value;
  $('#importDlg').close();
  if (!text.trim()) { fail('nothing to import'); return; }
  App.ImportHosts(text).then(({ imported, rejected }) => {
    showImport(rejected.map((r) => 'not imported, ' + r), imported ? imported + ' host(s) imported' : '');
    if (!imported && !rejected.length) fail('nothing to import');
    refreshProfiles();
  }).catch((e) => fail('import: ' + e));
}

// importPutty adds the servers saved in PuTTY. The dialog stays open if there are none.
export function importPutty() {
  App.ImportPuTTY().then(({ imported, known, rejected }) => {
    if (!imported && !known && !rejected.length) { fail('no servers are saved in PuTTY on this computer'); return; }
    $('#importDlg').close();
    showImport(rejected, imported + ' server(s) imported from PuTTY' + (known ? ', ' + known + ' saved already' : ''));
    refreshProfiles();
  }).catch((e) => fail('import from PuTTY: ' + e));
}

// pickImportFile loads a hosts file into the preview box, replacing whatever
// was pasted there; nothing is saved until Import is pressed.
export function pickImportFile() {
  App.PickHostFile().then((text) => {
    if (!text) return;
    $('#importText').value = text;
  }).catch((e) => fail('import file: ' + e));
}
