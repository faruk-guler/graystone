import * as App from '../../wailsjs/go/main/App';
import { PERM_BITS, PERM_ROWS, bitOn, modeFromFlags, octalText, parseOctal } from '../perm.js';
import { $, fail, msg } from './dom.js';
import { cwd } from './state.js';
import { loadFiles } from './files.js';

// The grid and the octal field are kept in sync. The maths lives in perm.js.
const perm = { sid: '', path: '', origOctal: '', origOwner: '', origGroup: '' };

export function openPerm(sid, en) {
  perm.sid = sid; perm.path = en.path;
  perm.origOctal = (en.perm || '').padStart(3, '0');
  perm.origOwner = en.owner || ''; perm.origGroup = en.group || '';
  $('#permPath').textContent = en.path;
  $('#permPath').title = en.path;
  const mode = parseOctal(perm.origOctal);
  buildPermGrid(mode === null ? 0 : mode);
  $('#permOctal').value = perm.origOctal;
  $('#permOwner').value = '';
  $('#permOwner').placeholder = perm.origOwner || 'user';
  $('#permGroup').value = '';
  $('#permGroup').placeholder = perm.origGroup || 'group';
  $('#permStatus').textContent = '';
  $('#perm').showModal();
}

function buildPermGrid(mode) {
  const g = $('#permGrid'); g.textContent = '';
  PERM_ROWS.forEach(([label, shift]) => {
    const tr = document.createElement('tr');
    const th = document.createElement('td'); th.className = 'permWho'; th.textContent = label; tr.appendChild(th);
    PERM_BITS.forEach(([, bit]) => {
      const td = document.createElement('td');
      const cb = document.createElement('input'); cb.type = 'checkbox';
      cb.dataset.shift = shift; cb.dataset.bit = bit;
      cb.checked = bitOn(mode, bit, shift);
      cb.addEventListener('change', () => { $('#permOctal').value = octalText(modeFromGrid()); $('#permStatus').textContent = ''; });
      td.appendChild(cb); tr.appendChild(td);
    });
    g.appendChild(tr);
  });
}

function modeFromGrid() {
  return modeFromFlags(gridChecks().map((cb) => ({ bit: cb.dataset.bit, shift: cb.dataset.shift, on: cb.checked })));
}

function gridChecks() {
  return Array.from($('#permGrid').querySelectorAll('input[type=checkbox]'));
}

// Typing an octal value drives the checkboxes, but only once it is a valid octal
// string - a half-typed "8" or an empty box leaves the grid alone.
function onPermOctalInput() {
  const m = parseOctal($('#permOctal').value);
  if (m === null) return;
  gridChecks().forEach((cb) => {
    cb.checked = bitOn(m, parseInt(cb.dataset.bit, 10), parseInt(cb.dataset.shift, 10));
  });
  $('#permStatus').textContent = '';
}

function savePerm() {
  const octStr = octalText(modeFromGrid());
  const owner = $('#permOwner').value.trim();
  const group = $('#permGroup').value.trim();
  const ownerChanged = owner && owner !== perm.origOwner;
  const groupChanged = group && group !== perm.origGroup;
  const chown = ownerChanged || groupChanged;
  // The server drops setuid and setgid on a change of owner, so the mode is set
  // after it, and set again if it holds such a bit.
  const chmod = octStr !== perm.origOctal || (chown && parseOctal(octStr) > 0o777);
  if (!chown && !chmod) { $('#permStatus').textContent = 'no changes'; return; }
  $('#permStatus').textContent = 'saving\u2026';
  const { sid, path } = perm;
  (async () => {
    if (chown) await App.SetOwner(sid, path, ownerChanged ? owner : '', groupChanged ? group : '');
    if (chmod) await App.SetPermissions(sid, path, octStr);
  })().then(() => {
    perm.origOctal = octStr;
    if (ownerChanged) perm.origOwner = owner;
    if (groupChanged) perm.origGroup = group;
    $('#permStatus').textContent = 'saved';
    msg('permissions updated');
    loadFiles(cwd());
  }).catch((e) => { $('#permStatus').textContent = 'not saved'; fail('permissions: ' + e); loadFiles(cwd()); });
}

export function initPermissions() {
  $('#permOctal').addEventListener('input', onPermOctalInput);
  $('#permSave').addEventListener('click', savePerm);
  $('#permCancel').addEventListener('click', () => $('#perm').close());
}
