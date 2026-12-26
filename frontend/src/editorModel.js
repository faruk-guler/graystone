// The rules of the remote file editor, kept out of the DOM:
// a save may only ever send text that was loaded successfully.

export function newEditor() {
  return { sid: '', path: '', orig: '', eol: 'lf', rev: '', readOnly: '', loaded: false, saving: false };
}

// beginLoad points the editor at a file whose contents have not arrived yet.
export function beginLoad(ed, sid, path) {
  Object.assign(ed, newEditor(), { sid, path });
}

// finishLoad takes the backend's answer. The original is kept the way a text box
// reports it, with LF only, or a CRLF file would look modified the moment it opens.
export function finishLoad(ed, fc) {
  ed.orig = String(fc.content || '').replace(/\r\n?/g, '\n');
  ed.eol = fc.eol || 'lf';
  ed.rev = fc.rev || '';
  ed.readOnly = fc.readOnly || '';
  ed.loaded = true;
}

export function isDirty(ed, text) {
  return ed.loaded && !ed.readOnly && text !== ed.orig;
}

export function canSave(ed) {
  return ed.loaded && !ed.readOnly && !ed.saving;
}
