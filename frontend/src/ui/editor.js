import * as App from '../../wailsjs/go/main/App';
import { beginLoad, canSave, finishLoad, isDirty, newEditor } from '../editorModel.js';
import { fmtSize } from '../utils.js';
import { $, fail, msg } from './dom.js';

// One editor instance is open at a time. Its rules live in editorModel.js; the
// sequence number drops the answer to a load that a newer open has replaced.
const editor = newEditor();
let editorSeq = 0;

function editorStatus(text, bad) {
  const el = $('#edStatus');
  el.textContent = text;
  el.classList.toggle('bad', !!bad);
}

function renderEditorState() {
  $('#edText').readOnly = !editor.loaded || !!editor.readOnly;
  $('#edReadonly').hidden = !editor.readOnly;
  $('#edReadonly').textContent = editor.readOnly ? 'read only: ' + editor.readOnly : '';
  $('#edSave').disabled = !canSave(editor);
  $('#edDot').hidden = !editorDirty();
}

export function openEditor(sid, path, name) {
  const seq = ++editorSeq;
  beginLoad(editor, sid, path);
  $('#edName').textContent = name;
  $('#edPath').textContent = path;
  $('#edPath').title = path;
  $('#edText').value = '';
  editorStatus('loading\u2026');
  renderEditorState();
  $('#editor').showModal();
  App.ReadRemoteFile(sid, path).then((fc) => {
    if (seq !== editorSeq) return;
    finishLoad(editor, fc);
    $('#edText').value = editor.orig;
    editorStatus(fmtSize(fc.size));
    renderEditorState();
  }).catch((e) => {
    msg('edit: ' + e);
    if (seq === editorSeq) editorStatus('cannot open: ' + e, true);
  });
}

function editorDirty() { return isDirty(editor, $('#edText').value); }

async function saveEditor() {
  if (!canSave(editor) || !$('#editor').open) return;
  const seq = editorSeq;
  const content = $('#edText').value;
  const send = (rev) => App.WriteRemoteFile(editor.sid, editor.path, content, editor.eol, rev);
  editor.saving = true;
  editorStatus('saving\u2026');
  renderEditorState();
  let status = 'saved';
  let bad = false;
  try {
    let res = await send(editor.rev);
    if (seq !== editorSeq) return;
    if (res.conflict) {
      if (confirm('This file was changed or removed on the server after you opened it.\n\nOverwrite it with your version?')) {
        res = await send('');
        if (seq !== editorSeq) return;
      } else {
        status = 'not saved: the file changed on the server';
        bad = true;
      }
    }
    if (!bad) { editor.orig = content; editor.rev = res.rev; }
    msg(status);
  } catch (e) {
    status = 'not saved: ' + e;
    bad = true;
    fail('save: ' + e);
  }
  if (seq !== editorSeq) return;
  editor.saving = false;
  editorStatus(status, bad);
  renderEditorState();
}

function closeEditor() {
  if (editorDirty() && !confirm('discard unsaved changes?')) return;
  editorSeq++;
  $('#editor').close();
}

export function initEditor() {
  $('#edText').addEventListener('input', () => {
    if (!editor.saving) editorStatus(editorDirty() ? 'unsaved' : '');
    renderEditorState();
  });

  // Esc would close a dialog natively, without asking about unsaved changes.
  $('#editor').addEventListener('keydown', (e) => {
    if (e.key === 'Escape') { e.preventDefault(); closeEditor(); }
  });

  $('#editor').addEventListener('cancel', (e) => { e.preventDefault(); closeEditor(); });
  $('#edSave').addEventListener('click', saveEditor);
  $('#edCancel').addEventListener('click', closeEditor);

  // Ctrl/Cmd+S saves while the editor is open.
  document.addEventListener('keydown', (e) => {
    if (!$('#editor').open) return;
    if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 's') {
      e.preventDefault();
      if (!e.repeat) saveEditor();
    }
  }, true);
}
