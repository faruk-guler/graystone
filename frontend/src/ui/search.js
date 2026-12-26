import {
  closeSearchBar, openSearchBar, searchResultText, searchState, updateSearchCount, updateSearchTerm,
} from '../searchBar.js';
import { $, fail } from './dom.js';
import { activeEntry, focusActive } from './panes.js';
import { state } from './state.js';

// One search strip serves the pane on screen. Its state lives in searchBar.js.
function searchTarget() {
  const e = activeEntry();
  return e ? { term: e.term, search: e.search } : null;
}

function openSearchUI() {
  openSearchBar();
  const bar = $('#searchBar');
  if (bar) bar.classList.add('open');
  const inp = $('#searchInput');
  if (inp) { inp.value = searchState.term; inp.focus(); inp.select(); }
}

export function closeSearchUI(entry) {
  closeSearchBar();
  const bar = $('#searchBar');
  if (bar) bar.classList.remove('open');
  const t = entry || activeEntry();
  if (t) { try { t.search.clearDecorations(); } catch (e) {} }
  renderSearchCount();
  focusActive();
}

// runSearch finds the next or previous match. The count arrives through wireSearch.
function runSearch(direction) {
  const t = searchTarget();
  if (!t) return;
  const inp = $('#searchInput');
  const term = inp ? inp.value : '';
  updateSearchTerm(term);
  if (!term) { updateSearchCount(0); renderSearchCount(); return; }
  // Without decorations the add-on never reports how many matches there are.
  const light = document.documentElement.dataset.theme === 'light';
  const opts = {
    caseSensitive: false,
    incremental: false,
    decorations: {
      matchBackground: light ? '#f2d675' : '#5c4b12',
      activeMatchBackground: light ? '#e8a317' : '#8f6d00',
      matchOverviewRuler: '#b58900',
      activeMatchColorOverviewRuler: '#e8a317',
    },
  };
  try {
    if (direction < 0) t.search.findPrevious(term, opts);
    else t.search.findNext(term, opts);
  } catch (e) { fail('search: ' + e); }
}

// wireSearch updates the counter, for the pane on screen only.
export function wireSearch(e) {
  if (!e || !e.search || !e.search.onDidChangeResults) return;
  try {
    e.search.onDidChangeResults(({ resultCount }) => {
      if (activeEntry() !== e) return;
      updateSearchCount(resultCount);
      renderSearchCount();
    });
  } catch (err) { /* addon build without the results event: find still works */ }
}

function renderSearchCount() {
  const el = $('#searchCount');
  if (el) el.textContent = searchState.isOpen ? searchResultText(searchState.count) : '';
}

export function initSearchBar() {
  document.addEventListener('keydown', (ev) => {
    // Ctrl+F anywhere in the terminal view opens the strip; Esc closes it from
    // any focus, including inside the input itself.
    if (ev.key === 'f' && (ev.ctrlKey || ev.metaKey) && !ev.shiftKey && !ev.altKey) {
      if (state.view !== 'terminal') return;
      ev.preventDefault(); ev.stopPropagation();
      openSearchUI();
      return;
    }
    if (ev.key === 'Escape' && searchState.isOpen) { ev.preventDefault(); closeSearchUI(); }
  }, true);
  const inp = $('#searchInput');
  if (inp) {
    // Typing searches as you go, forwards; clearing the field clears the hits.
    inp.addEventListener('input', () => { if (inp.value) runSearch(1); else { updateSearchCount(0); renderSearchCount(); } });
    inp.addEventListener('keydown', (ev) => {
      // Stop the keystrokes reaching the terminal: Enter and Esc in the strip are
      // navigation, not a command line.
      ev.stopPropagation();
      if (ev.key === 'Enter') { ev.preventDefault(); runSearch(ev.shiftKey ? -1 : 1); }
      else if (ev.key === 'Escape') { ev.preventDefault(); closeSearchUI(); }
    });
  }
  const nx = $('#searchNext'); if (nx) nx.addEventListener('click', () => runSearch(1));
  const pv = $('#searchPrev'); if (pv) pv.addEventListener('click', () => runSearch(-1));
  const cl = $('#searchClose'); if (cl) cl.addEventListener('click', () => closeSearchUI());
}
