// orderedSender delivers keystrokes strictly in the order they were typed. Every
// backend call runs on a goroutine of its own, so two calls in flight at once may
// arrive swapped; here a call starts only after the previous one has finished,
// and whatever was typed meanwhile goes out together.
export function orderedSender(write, onError) {
  let waiting = '';
  let busy = false;
  return async (data) => {
    waiting += data;
    if (busy) return;
    busy = true;
    while (waiting) {
      const next = waiting;
      waiting = '';
      try { await write(next); } catch (e) { onError(e); }
    }
    busy = false;
  };
}
