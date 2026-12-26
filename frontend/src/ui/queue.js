import * as App from '../../wailsjs/go/main/App';
import { EventsOn } from '../../wailsjs/runtime/runtime';
import { latestOnly } from '../latestOnly.js';
import { queueList } from '../queueList.js';
import { batchSummaries, batchSummaryText } from '../queueView.js';
import { $, fail, msg } from './dom.js';
import { state } from './state.js';

let queueTimer = null;

function setDockVisible(on) {
  const dock = $('#queueDock'); if (dock) dock.classList.toggle('show', !!on);
}

// Every change is announced by the backend; the poll below only catches one that
// was missed. latestOnly keeps the two from overlapping.
export const renderQueue = latestOnly(async () => {
  // Item ids are per session, so the rows travel with the session they are from.
  const sid = state.currentSid;
  return { sid, items: (sid ? await App.QueueList(sid) : null) || [] };
}, ({ sid, items }) => {
  if (sid !== state.currentSid) return;
  // One line per folder copy that has finished, logged when it first appears.
  // Batch ids restart with every queue, so the key carries the session too.
  const summaries = batchSummaries(items).map((g) => ({ batch: g.batch, text: batchSummaryText(g) }));
  summaries.forEach((g) => {
    const key = sid + ':' + g.batch;
    if (!announcedBatches.has(key)) { announcedBatches.add(key); msg(g.text); }
  });
  drawQueue(sid, items, summaries);
  setDockVisible(items.length > 0);
}, (e) => fail('transfer queue: ' + e));

const drawQueue = queueList($('#queueList'), {
  cancel: (sid, id) => App.QueueCancel(sid, id).then(renderQueue).catch((e) => fail('cancel: ' + e)),
  toggle: (sid, id, action) => (action === 'resume' ? App.QueueResume : App.QueuePause)(sid, id).then(renderQueue).catch((e) => fail(action + ': ' + e)),
});

export function startQueuePoll() { if (queueTimer) return; renderQueue(); queueTimer = setInterval(renderQueue, 3000); }
export function stopQueuePoll() { if (queueTimer) { clearInterval(queueTimer); queueTimer = null; } }

// Batches whose summary is already logged, so each is announced once.
const announcedBatches = new Set();

EventsOn('queue:progress', (sid) => { if (sid === state.currentSid && state.view === 'terminal') renderQueue(); });
