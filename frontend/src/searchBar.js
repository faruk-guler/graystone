// The state of the terminal search, without the DOM. ui/search.js owns the search
// itself.

export const searchState = {
  isOpen: false,
  term: '',
  count: 0,
};

export function openSearchBar() {
  searchState.isOpen = true;
  return true;
}

export function closeSearchBar() {
  searchState.isOpen = false;
  searchState.term = '';
  searchState.count = 0;
  return true;
}

export function updateSearchTerm(t) {
  searchState.term = t || '';
  return searchState.term;
}

export function updateSearchCount(count) {
  searchState.count = typeof count === 'number' && count >= 0 ? count : 0;
  return searchState.count;
}

// searchResultText formats the status string shown beside the search input.
export function searchResultText(count) {
  if (count === 0) return 'no matches';
  if (count === 1) return '1 match';
  return count + ' matches';
}
