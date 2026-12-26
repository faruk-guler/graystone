// Reconnect timing, kept free of the DOM.

// Seconds to wait after each failed attempt; the list ends after about ten
// minutes, and from there on the user decides.
export const RECONNECT_DELAYS = [2, 5, 10, 20, 30, 60, 60, 60, 60, 60, 60, 60, 60, 60];

// nextDelay returns the pause in seconds before the next attempt, or null when
// trying again is pointless. Only a server that cannot be reached is retried: a
// refused login or a host key question needs the user.
export function nextDelay(result, failures) {
  if (!result || result.kind !== 'unreachable') return null;
  return failures < RECONNECT_DELAYS.length ? RECONNECT_DELAYS[failures] : null;
}

// waitWhile sleeps for ms but gives up early once alive() turns false. It
// resolves to alive().
export async function waitWhile(ms, alive, step = 200) {
  const end = Date.now() + ms;
  while (alive() && Date.now() < end) {
    await new Promise((done) => setTimeout(done, Math.min(step, Math.max(1, end - Date.now()))));
  }
  return alive();
}
