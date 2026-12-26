import { cwd, frontSid, state } from './state.js';
import { ensureLoginTerminal, focusActive, showPane } from './panes.js';
import { loadFiles } from './files.js';
import { refreshLogs } from './logs.js';
import { refreshProfiles } from './servers.js';
import { refreshSessions } from './sessions.js';
import { refreshSettings } from './settings.js';
import { refreshTunnels } from './tunnels.js';
import { startQueuePoll, stopQueuePoll } from './queue.js';

export function switchView(name) {
  state.view = name;
  document.querySelectorAll('.navitem').forEach((b) => b.classList.toggle('active', b.dataset.view === name));
  document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + name));
  if (name === 'terminal') {
    ensureLoginTerminal();
    loadFiles(cwd());
    startQueuePoll();
    // Reveal the pane that belongs to the session on screen and re-measure it:
    // a hidden xterm cannot be fitted, so the fit has to wait until it is shown.
    showPane(frontSid());
    requestAnimationFrame(() => { showPane(frontSid()); focusActive(); });
  } else { stopQueuePoll(); }
  if (name === 'tunnels') refreshTunnels();
  if (name === 'settings') refreshSettings();
  if (name === 'logs') refreshLogs();
  if (name === 'session') { refreshProfiles(); refreshSessions(); }
}
