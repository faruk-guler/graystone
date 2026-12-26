import * as App from '../../wailsjs/go/main/App';
import { fmtSize, parentPath } from '../utils.js';
import { $, fail } from './dom.js';
import { HIDDEN_KEY, conflictPolicy, setPref } from './prefs.js';
import { cwd, state } from './state.js';
import { openEditor } from './editor.js';
import { openPerm } from './permissions.js';
import { renderQueue } from './queue.js';

function showHiddenOn() { const el = $('#showHidden'); return !!(el && el.checked); }

// listSeq numbers the listing requests, so that an older answer cannot replace a newer
// one.
let listSeq = 0;

export async function loadFiles(p) {
  // The tab may change while the request runs.
  const sid = state.currentSid;
  const seq = ++listSeq;
  if (!sid) { const tb = $('#tbody'); if (tb) tb.textContent = ''; $('#pathbar').textContent = '/ (no session)'; return; }
  try {
    const entries = await App.ListFiles(sid, p);
    if (sid !== state.currentSid || seq !== listSeq) return;
    state.cwds[sid] = p; $('#pathbar').textContent = p;
    const tb = $('#tbody');
    const frag = document.createDocumentFragment();
    (entries || []).forEach((en) => {
      // Dotfiles stay out of the list until "Show hidden" is ticked.
      if (!showHiddenOn() && en.name.charAt(0) === '.' && en.name !== '.' && en.name !== '..') return;
      const tr = document.createElement('tr');
      const nm = document.createElement('td'); nm.className = 'name'; nm.textContent = (en.isDir ? '[dir] ' : '') + en.name + (en.link ? ' \u2192' : '');
      nm.title = en.path + (en.link ? ' (symbolic link)' : ''); // the narrow pane ellipsises long names
      nm.addEventListener('click', () => { if (en.isDir) loadFiles(en.path); });
      const sz = document.createElement('td'); sz.className = 'sz'; sz.textContent = en.isDir ? '-' : fmtSize(en.size);
      const cell = (cls, text) => { const td = document.createElement('td'); td.className = cls; td.textContent = text; return td; };
      const ac = document.createElement('td'); ac.className = 'ops';
      // A folder has nothing to edit, but the button keeps its place so the others stay
      // aligned.
      const ed = document.createElement('button'); ed.textContent = 'edit'; ed.title = 'open ' + en.name + ' in the editor';
      if (en.isDir) ed.classList.add('ghost');
      else ed.addEventListener('click', () => openEditor(sid, en.path, en.name));
      ac.appendChild(ed);
      const dl = document.createElement('button'); dl.textContent = 'download';
      dl.title = en.isDir ? 'download ' + en.name + ' and its contents to a local folder' : 'download ' + en.name + ' to a local file';
      dl.addEventListener('click', () => {
        // A folder is mirrored recursively; a file goes through the save dialog.
        const job = en.isDir ? App.DownloadDir(sid, en.path, conflictPolicy()) : App.Download(sid, en.path, conflictPolicy());
        job.then(renderQueue).catch((e) => fail('download: ' + e));
      });
      ac.appendChild(dl);
      const pm = document.createElement('button'); pm.textContent = 'perms'; pm.title = 'change permissions / owner of ' + en.name;
      pm.addEventListener('click', () => openPerm(sid, en));
      ac.appendChild(pm);
      const del = document.createElement('button'); del.className = 'danger'; del.textContent = 'del'; del.title = 'delete ' + en.name;
      del.addEventListener('click', () => { if (confirm(deleteQuestion(en))) App.Delete(sid, en.path).then(() => loadFiles(cwd())).catch((e) => fail('delete: ' + e)); });
      const ren = document.createElement('button'); ren.textContent = 'rename';
      ren.title = 'rename ' + en.name;
      ren.addEventListener('click', () => {
        const n = prompt('new name', en.name);
        if (!n || !n.trim()) return;
        App.Rename(sid, en.path, n.trim()).then(() => loadFiles(cwd())).catch((e) => fail('rename: ' + e));
      });
      ac.appendChild(del); ac.appendChild(ren);
      tr.appendChild(nm); tr.appendChild(sz);
      tr.appendChild(cell('dt', en.mtime || '-'));
      tr.appendChild(cell('ow', en.owner || '-'));
      tr.appendChild(cell('gr', en.group || '-'));
      tr.appendChild(cell('pm', en.mode || '-'));
      tr.appendChild(ac);
      frag.appendChild(tr);
    });
    // One swap, so a large directory costs one layout pass.
    tb.textContent = ''; tb.appendChild(frag);
  } catch (e) { fail('list: ' + e); }
}

function deleteQuestion(en) {
  if (en.link) return 'Delete the link ' + en.name + '?\n\nWhat it points to stays.';
  if (en.isDir) return 'Delete the folder ' + en.name + ' and everything in it?\n\nThis cannot be undone.';
  return 'Delete ' + en.name + '?\n\nThis cannot be undone.';
}

export function goUp() { loadFiles(parentPath(cwd())); }

export function mkdir() {
  const sid = state.currentSid;
  if (!sid) { fail('connect first'); return; }
  const n = prompt('directory name');
  if (!n || !n.trim()) return;
  App.Mkdir(sid, cwd(), n.trim()).then(() => loadFiles(cwd())).catch((e) => fail('mkdir: ' + e));
}

export function newFile() {
  if (!state.currentSid) { fail('connect first'); return; }
  const n = prompt('new file name');
  if (!n || !n.trim()) return;
  App.NewFile(state.currentSid, cwd(), n.trim()).then(() => loadFiles(cwd())).catch((e) => fail('new file: ' + e));
}

export function upload() { if (!state.currentSid) { fail('connect first'); return; } App.Upload(state.currentSid, cwd(), conflictPolicy()).then(renderQueue).catch((e) => fail('upload: ' + e)); }
export function uploadDir() { if (!state.currentSid) { fail('connect first'); return; } App.UploadDir(state.currentSid, cwd(), conflictPolicy()).then(renderQueue).catch((e) => fail('upload folder: ' + e)); }

export function initShowHidden() {
  const el = $('#showHidden'); if (!el) return;
  el.checked = localStorage.getItem(HIDDEN_KEY) === '1';
  el.addEventListener('change', () => {
    setPref(HIDDEN_KEY, el.checked ? '1' : '0');
    if (state.currentSid) loadFiles(cwd());
  });
}
