import './style.css';
import '@xterm/xterm/css/xterm.css';

import * as App from '../wailsjs/go/main/App';
import { BrowserOpenURL } from '../wailsjs/runtime/runtime';
import {
  deleteServer, doConnect, fillForm, importPutty, newKey, openImportDialog, pickImportFile, refreshProfiles,
  runImport, saveServer,
} from './ui/servers.js';
import { $, fail, msg } from './ui/dom.js';
import { acceptTOFU } from './ui/login.js';
import { clearLogView, dumpLogs, refreshLogs } from './ui/logs.js';
import { initKeys } from './ui/keys.js';
import { initEditor } from './ui/editor.js';
import { createTunnelRow, openForwardDialog, runForwardImport } from './ui/tunnels.js';
import { cwd, state } from './ui/state.js';
import { goUp, initShowHidden, loadFiles, mkdir, newFile, upload, uploadDir } from './ui/files.js';
import { initFileDrop } from './ui/drop.js';
import { initFollowToggle } from './ui/follow.js';
import { initSearchBar } from './ui/search.js';
import { initSplitter } from './ui/splitter.js';
import { initTheme, wireSettings } from './ui/settings.js';
import { initPermissions } from './ui/permissions.js';
import { refreshSessions } from './ui/sessions.js';
import { renderQueue } from './ui/queue.js';
import { restorePinnedPrefs } from './ui/prefs.js';
import { switchView } from './ui/view.js';

document.querySelectorAll('.navitem').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
$('#btnConnectServer').addEventListener('click', doConnect);

$('#btnLoadServer').addEventListener('click', () => {
  if (!state.selectedProfile) { fail('select a saved session first'); return; }
  fillForm(state.selectedProfile);
});

$('#btnSaveServer').addEventListener('click', saveServer);
$('#btnDeleteServer').addEventListener('click', deleteServer);
$('#btnImportHosts').addEventListener('click', openImportDialog);
$('#importGo').addEventListener('click', runImport);
$('#importPutty').addEventListener('click', importPutty);
$('#importPickFile').addEventListener('click', pickImportFile);
$('#importCancel').addEventListener('click', () => $('#importDlg').close());
$('#svAuth').addEventListener('change', (e) => { $('#svKeyWrap').hidden = e.target.value !== 'key'; });

$('#btnPickKey').addEventListener('click', async () => {
  try { const p = await App.PickSSHKey(); if (p) $('#svKey').value = p; }
  catch (e) { fail('key picker: ' + e); }
});

$('#btnNewKey').addEventListener('click', newKey);
$('#btnUp').addEventListener('click', goUp);
$('#btnMkdir').addEventListener('click', mkdir);
$('#btnNewFile').addEventListener('click', newFile);
$('#btnUpload').addEventListener('click', upload);
$('#btnUploadDir').addEventListener('click', uploadDir);
$('#btnRefresh').addEventListener('click', () => loadFiles(cwd()));
$('#btnNewTunnel').addEventListener('click', createTunnelRow);
$('#btnPasteForwards').addEventListener('click', openForwardDialog);
$('#forwardGo').addEventListener('click', runForwardImport);
$('#forwardCancel').addEventListener('click', () => $('#forwardDlg').close());
wireSettings();
$('#btnLogRefresh').addEventListener('click', refreshLogs);
$('#btnLogClear').addEventListener('click', clearLogView);
$('#btnLogDump').addEventListener('click', dumpLogs);
$('#btnQueueClear').addEventListener('click', () => App.QueueClear(state.currentSid).then(renderQueue).catch((e) => fail('clear queue: ' + e)));
$('#tofuAccept').addEventListener('click', acceptTOFU);
$('#tofuReject').addEventListener('click', () => { $('#tofu').close(); state.retryConnect = null; msg('connection rejected'); });

// Links open in the user's real browser. Letting the webview navigate would
// replace the running app with a web page and lose the terminal session.
document.querySelectorAll('a[data-url]').forEach((a) => a.addEventListener('click', (e) => {
  e.preventDefault();
  try { BrowserOpenURL(a.dataset.url); } catch (err) { fail('could not open ' + a.dataset.url); }
}));

async function boot() {
  // The pinned copy is read first: every init below takes its value from
  // localStorage, and a restored setting has to be in there before it looks.
  await restorePinnedPrefs();
  initTheme();
  initSplitter();
  initFollowToggle();
  initShowHidden();
  initSearchBar();
  initFileDrop();
  initEditor();
  initPermissions();
  initKeys();
  try {
    const v = await App.VersionInfo();
    $('#aboutVer').textContent = v;
    const sv = $('#statusVer'); if (sv) sv.textContent = 'Graystone v' + v;
  } catch (e) { msg('version: ' + e); }
  await refreshProfiles();
  await refreshSessions();
  setInterval(() => { refreshSessions().catch(() => {}); }, 5000);
}

boot();
