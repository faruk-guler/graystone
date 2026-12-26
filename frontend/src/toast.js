// Short notices in the corner of the window. They sit in the browser's top layer
// (popover), so an open dialog cannot cover them.

const OK_MS = 4000;
const BAD_MS = 12000;

// readable drops the package names the backend puts in front of its errors.
export function readable(text) {
  return String(text).replace(/\b(sftpclient|sshclient|proxydial|sessionstore|app): /g, '');
}

// showToast shows text; bad marks a failure, which stays longer. The same text
// again only restarts the clock, so a repeating failure cannot fill the screen.
export function showToast(box, text, bad) {
  const shown = readable(text);
  let el = Array.from(box.children).find((c) => c.textContent === shown);
  if (!el) {
    el = document.createElement('div');
    el.setAttribute('role', bad ? 'alert' : 'status');
    el.textContent = shown;
    el.title = 'Click to dismiss';
    el.addEventListener('click', () => remove(box, el));
    box.appendChild(el);
    while (box.children.length > 4) remove(box, box.firstElementChild);
  }
  el.className = 'toast' + (bad ? ' bad' : '');
  clearTimeout(el.timer);
  el.timer = setTimeout(() => remove(box, el), bad ? BAD_MS : OK_MS);
  // Showing it again lifts it above a dialog that was opened in the meantime.
  if (box.matches(':popover-open')) box.hidePopover();
  box.showPopover();
}

function remove(box, el) {
  clearTimeout(el.timer);
  el.remove();
  if (!box.children.length && box.matches(':popover-open')) box.hidePopover();
}
