import * as App from '../../wailsjs/go/main/App';
import { showToast } from '../toast.js';

export function $(s) { return document.querySelector(s); }

// Every message goes to the backend log, which the Logs tab shows.
export function msg(t) { try { App.LogUI(t); } catch (e) {} }

// tell and fail also show the message on screen: tell for an outcome the user
// would not see otherwise, fail for anything that did not work.
export function tell(t) { msg(t); showToast($('#toasts'), t); }
export function fail(t) { try { App.LogUIError(t); } catch (e) {} showToast($('#toasts'), t, true); }
