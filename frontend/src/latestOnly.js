// latestOnly wraps "fetch a list, then show it" so that overlapping calls neither
// show an outdated answer nor chase each other. Only one fetch runs at a time. A
// call made meanwhile marks its answer as outdated and causes one more fetch, and
// every caller waits until the newest answer has been applied.
export function latestOnly(fetch, apply, onError) {
  let running = null;
  let stale = false;
  const run = async () => {
    try {
      do {
        stale = false;
        let value;
        try { value = await fetch(); } catch (e) { if (!stale) onError(e); continue; }
        if (!stale) apply(value);
      } while (stale);
    } finally { running = null; }
  };
  return () => {
    stale = true;
    if (!running) running = run();
    return running;
  };
}
