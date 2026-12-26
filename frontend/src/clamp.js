// clampInt keeps a number within bounds. What is not a number becomes the fallback, and
// so does a blank, which Number() would turn into 0.
export function clampInt(value, min, max, fallback) {
  const text = typeof value === 'string' ? value.trim() : value;
  const n = Math.round(Number(text === '' || text === null || text === undefined ? NaN : text));
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, n));
}
