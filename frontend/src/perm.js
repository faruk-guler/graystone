// Permission-mode maths, kept out of the DOM so it can be tested and so the
// octal rule lives in exactly one place.

// The same grid the permissions dialog builds: three owners, three bits each, and
// the special bits, which sit above them in the same pattern.
export const PERM_ROWS = [['Owner', 6], ['Group', 3], ['World', 0], ['Special', 9]];
export const PERM_BITS = [['r', 4], ['w', 2], ['x', 1]];

// parseOctal reads what the octal box holds: 1-4 digits, anything else is not a
// mode yet. A half-typed or out-of-range value returns null so the caller can
// leave the grid alone instead of jumping to a different mode.
export function parseOctal(s) {
  const t = String(s == null ? '' : s).trim().replace(/^0+(?=.)/, '');
  if (!/^[0-7]{1,4}$/.test(t)) return null;
  return parseInt(t, 8);
}

// octalText is how a mode is shown and compared: three digits, or four with a
// special bit, so "644" and "0644" are the same string.
export function octalText(mode) {
  return (mode & 0o7777).toString(8).padStart(3, '0');
}

export function bitOn(mode, bit, shift) {
  return (mode & (bit << shift)) !== 0;
}

// modeFromFlags folds the checkbox state back into a mode. Each entry is
// { bit, shift, on } in whatever order the DOM reported them.
export function modeFromFlags(flags) {
  let m = 0;
  for (const f of flags) {
    if (f.on) m |= (Number(f.bit) << Number(f.shift));
  }
  return m & 0o7777;
}
