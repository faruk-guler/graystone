import * as App from '../../wailsjs/go/main/App';
import { $, fail, tell } from './dom.js';
import { state } from './state.js';

const who = (s) => (s.user ? s.user + '@' : '') + s.host;

function status(text) { const el = $('#keyStatus'); el.textContent = text; el.hidden = !text; }

// openKeyDialog offers to add the new key to an open session. The one to the server in
// the form is chosen already.
export async function openKeyDialog(route, user) {
  $('#keyPass').value = ''; $('#keyPass2').value = '';
  status('');
  const sel = $('#keyServer');
  const add = (value, text) => { const o = document.createElement('option'); o.value = value; o.textContent = text; sel.appendChild(o); };
  sel.textContent = '';
  add('', 'not now');
  state.sessions.forEach((s) => add(s.id, who(s)));
  const match = state.sessions.find((s) => s.host === route && (!user || s.user === user));
  sel.value = match ? match.id : '';
  $('#keyServerRow').hidden = !state.sessions.length;
  $('#keyNoServer').hidden = !!state.sessions.length;
  try { $('#keyPath').value = await App.NewKeyPath(); } catch (e) { $('#keyPath').value = ''; }
  $('#keyDlg').showModal();
  $('#keyPass').focus();
}

async function createKey() {
  const path = $('#keyPath').value.trim(), pass = $('#keyPass').value, sid = $('#keyServer').value;
  if (pass !== $('#keyPass2').value) { status('The two passphrases are not the same.'); return; }
  const go = $('#keyCreate');
  go.disabled = true;
  try { await App.CreateKey(path, pass); }
  catch (e) { status('Not created: ' + e); return; }
  finally { go.disabled = false; }
  $('#keyDlg').close();
  $('#svKey').value = path;
  tell('key created: ' + path);
  if (sid) await addKey(sid, path);
}

async function addKey(sid, path) {
  const s = state.sessions.find((x) => x.id === sid);
  const name = s ? who(s) : 'the server';
  try {
    const added = await App.AddKeyToServer(sid, path);
    tell(added ? 'key added to ' + name : name + ' already has this key');
  } catch (e) { fail('key not added to ' + name + ': ' + e); }
}

// addKeyToSession is the tab menu's way in, for a key that exists.
export async function addKeyToSession(sid) {
  let path;
  try { path = await App.PickSSHKey(); } catch (e) { fail('key picker: ' + e); return; }
  if (path) await addKey(sid, path);
}

export function initKeys() {
  $('#keyCreate').addEventListener('click', createKey);
  $('#keyCancel').addEventListener('click', () => $('#keyDlg').close());
  $('#keyDlg').addEventListener('close', () => { $('#keyPass').value = ''; $('#keyPass2').value = ''; });
  ['#keyPath', '#keyPass', '#keyPass2'].forEach((q) => $(q).addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !$('#keyCreate').disabled) { e.preventDefault(); createKey(); }
  }));
}
