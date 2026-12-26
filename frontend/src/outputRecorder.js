// recordOutput hands the text of a terminal to write, first what it holds already and then
// each line as it is finished. It reads the screen, not the raw stream, so colours,
// corrected typing and progress bars leave only what could be read at the end of the line.
// A line that is changed later is written again when a line feed ends it; a change made by
// moving the cursor alone is not seen. Full-screen programs (vim, less) are left out.
// Returns stop, which writes the line the cursor is on.
export function recordOutput(term, write) {
  // Asked for each time: a terminal reset replaces the buffer.
  const buf = () => term.buffer.normal;
  const onScreen = () => term.buffer.active.type === 'normal';
  const cursorLine = () => buf().baseY + buf().cursorY;
  const wrapped = (y) => { const l = buf().getLine(y); return !!l && l.isWrapped; };
  const lineStart = (y) => { while (y > 0 && wrapped(y)) y--; return y; };

  // The first row not written yet. xterm moves a marker along when rows are trimmed or
  // rewrapped, and disposes it when its row is erased. resume is where to go on from then,
  // counted from the top of the screen.
  let mark = null;
  let resume = null;
  let fresh = true;
  // The bottom row of a scroll region that starts below the first row, where scrolled lines
  // vanish without moving the cursor or the marker; otherwise -1.
  let region = -1;
  let caughtUp = false; // nothing but the line of the cursor was left to write
  let early = false; // the scroll of this line feed has written its line already
  let recent = []; // the last lines written, as many as fit the screen

  function next() {
    if (fresh) return 0;
    if (mark) return mark.line;
    return Math.max(0, buf().baseY + (resume || 0));
  }

  function drop() {
    const old = mark;
    mark = null;
    if (old) old.dispose();
  }

  function moveTo(y) {
    drop();
    fresh = false;
    resume = null;
    const m = term.registerMarker(y - cursorLine());
    mark = m;
    m.onDispose(() => {
      if (mark !== m) return;
      mark = null;
      resume = lineStart(cursorLine()) - buf().baseY;
    });
  }

  function textOf(from, end) {
    let text = '';
    for (let y = from; y < end; y++) {
      const l = buf().getLine(y);
      // Trimming keeps the spaces that were printed.
      text += l ? l.translateToString(true) : '';
      if (!wrapped(y + 1)) text += '\r\n';
    }
    return text;
  }

  function put(text) {
    recent = recent.concat(text.split('\r\n').slice(0, -1)).slice(-term.rows);
    write(text);
  }

  function flush(end) {
    const from = next();
    if (from >= end) return;
    put(textOf(from, end));
    if (onScreen()) moveTo(end);
  }

  // Everything above the line the cursor is on.
  function finished() { flush(lineStart(cursorLine())); }

  function lineFeed() {
    if (!onScreen()) return;
    const done = early;
    early = false;
    const y = cursorLine();
    if (next() < lineStart(y)) { finished(); return; }
    // The cursor went up before, or a scroll region took the line away.
    if (done || y === 0 || wrapped(y)) return;
    const text = textOf(lineStart(y - 1), y);
    if (buf().cursorY === region || !recent.includes(text.slice(0, -2))) put(text);
  }

  // What follows on the screen from this row on is new.
  function restart(row) {
    if (fresh) return;
    drop();
    resume = row;
  }

  function setRegion(params) {
    const top = Math.max(1, params[0] || 1), bottom = Math.min(term.rows, params[1] || term.rows);
    if (bottom > top) region = top > 1 ? bottom - 1 : -1;
  }

  // A handler that returns false leaves the work itself to xterm.
  const csi = (id, fn) => term.parser.registerCsiHandler(id, (params) => { fn(params); return false; });
  const subs = [
    term.onLineFeed(lineFeed),
    term.onScroll(() => {
      if (!onScreen()) return;
      if (fresh) moveTo(0);
      // A long line scrolled the screen before it was finished.
      if (!mark && resume !== null) moveTo(Math.max(0, buf().baseY + resume - 1));
      // One line can outgrow what the terminal keeps: write its rows before they go.
      else if (mark && mark.line <= 2 && buf().baseY > 2) {
        early = !wrapped(cursorLine());
        flush(cursorLine());
      }
    }),
    // The handlers below only know the row; hold on to it before anything can move.
    term.onWriteParsed(() => {
      if (!onScreen()) return;
      if (!mark && resume !== null) moveTo(next());
      caughtUp = next() === lineStart(cursorLine());
    }),
    csi({ final: 'J' }, (params) => {
      if (!onScreen()) return;
      if (params[0] === 2) restart(0);
      else if (!params[0]) {
        const y = lineStart(cursorLine());
        if (y < next()) restart(Math.max(0, y - buf().baseY));
      }
    }),
    csi({ final: 'r' }, setRegion),
    csi({ intermediates: '!', final: 'p' }, () => { region = -1; }),
    term.onResize(() => {
      region = -1;
      // A full terminal that gets narrower drops rows, and its markers end up beside theirs.
      if (caughtUp && onScreen()) moveTo(lineStart(cursorLine()));
    }),
    term.parser.registerEscHandler({ final: 'c' }, () => { region = -1; restart(0); return false; }),
  ];
  if (onScreen()) { moveTo(0); finished(); caughtUp = true; }

  return () => {
    subs.forEach((s) => s.dispose());
    const y = cursorLine();
    const last = buf().getLine(y);
    if (last && (wrapped(y) || last.translateToString(true))) flush(y + 1);
    else finished();
    drop();
  };
}
