// The DOM half of the transfer queue. Rows are kept and only what changed in them
// is written, so a long queue stays cheap and a button is never replaced while
// somebody is clicking it.
import { queueActions, queueBarIsError, queueBarPct, queueStatusText } from './queueView.js';

const make = (tag, cls, parent) => {
  const el = document.createElement(tag);
  el.className = cls;
  parent.appendChild(el);
  return el;
};

// queueList renders into ul. handlers: cancel(owner, id), toggle(owner, id, 'pause'
// or 'resume'). The owner (a session id) scopes the row ids.
export function queueList(ul, handlers) {
  let owner = null;
  let rows = new Map();

  function newRow(key, id) {
    const li = document.createElement('li');
    if (id === null) { li.className = 'qbatch'; return { li, text: li }; }
    const sid = owner;
    const row = { li, action: '' };
    const top = make('div', 'qtop', li);
    row.kind = make('span', 'qkind', top);
    row.name = make('span', 'qname', top);
    row.status = make('span', 'qstatus', top);
    row.cancel = make('button', 'qcancel', top);
    row.cancel.textContent = 'cancel';
    row.cancel.title = 'discard this transfer';
    row.cancel.addEventListener('click', () => handlers.cancel(sid, id));
    row.toggle = make('button', 'qpause', top);
    row.toggle.addEventListener('click', () => handlers.toggle(sid, id, row.action));
    row.fill = make('div', '', make('div', 'qbar', li));
    return row;
  }

  function fillRow(row, it) {
    const actions = queueActions(it);
    const status = queueStatusText(it);
    const pct = queueBarPct(it);
    const sig = [it.direction, it.name, status, pct, actions.cancel, actions.toggle, it.status].join('\n');
    if (row.sig === sig) return;
    row.sig = sig;
    row.kind.textContent = it.direction;
    row.name.textContent = it.name;
    row.name.title = it.name;
    row.status.textContent = status;
    row.status.title = it.error || '';
    row.cancel.hidden = !actions.cancel;
    row.toggle.hidden = !actions.toggle;
    row.action = actions.toggle;
    row.toggle.textContent = actions.toggle;
    row.toggle.title = actions.toggle === 'resume' ? 'continue from where it stopped' : 'stop here and keep what has already moved';
    row.fill.style.width = pct + '%';
    row.fill.style.background = queueBarIsError(it) ? 'var(--danger)' : '';
  }

  // summaries ({ batch, text }) come first, then the items, both newest first.
  return function render(sid, items, summaries) {
    if (sid !== owner) { ul.textContent = ''; rows = new Map(); owner = sid; }
    const next = new Map();
    let at = ul.firstChild;
    const place = (key, id, fill) => {
      const row = rows.get(key) || newRow(key, id);
      fill(row);
      next.set(key, row);
      if (row.li === at) at = at.nextSibling;
      else ul.insertBefore(row.li, at);
    };
    summaries.slice().reverse().forEach((g) => place('b' + g.batch, null, (row) => {
      if (row.li.textContent !== g.text) row.li.textContent = g.text;
    }));
    items.slice().reverse().forEach((it) => place('i' + it.id, it.id, (row) => fillRow(row, it)));
    rows.forEach((row, key) => { if (!next.has(key)) row.li.remove(); });
    rows = next;
  };
}
