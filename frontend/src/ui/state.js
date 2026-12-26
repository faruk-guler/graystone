export const state = {
  view: 'session',
  sessions: [],
  profiles: [],
  tunnels: [],
  currentSid: '',
  selectedProfile: null,
  // loginEntry is the terminal of the login pane; terms maps a session id to its own.
  loginEntry: null,
  terms: {},
  editingTunnel: '',
  // A new forward is a row of its own (creatingTunnel). tunnelDraft holds what is typed
  // into the open row.
  creatingTunnel: false,
  tunnelDraft: null,
  pendingNew: false,
  // loginFront: the login pane is what the user looks at. They may turn to a live
  // session while a login is waiting, and come back through its tab.
  loginFront: false,
  cwds: {},
  // shellCwds: the directory each shell last reported itself (OSC 7).
  shellCwds: {},
  // retryConnect is the attempt a TOFU prompt interrupted: a thunk that dials
  // again (plain Connect or duplicate-terminal) once the key is trusted.
  retryConnect: null,
  // question is the backend result the trust dialog is asking about.
  question: null,
  // loginRun identifies the attempt that owns the login pane. An attempt that
  // finds another one here has been superseded and must not touch the screen.
  loginRun: null,
  // shownPane is the session id of the terminal on screen, or '' for the login pane.
  shownPane: '',
  // dropped lists the sessions whose connection was lost, one grey tab each:
  // { info, label, phase: 'idle' | 'waiting' | 'dialing' }.
  dropped: [],
};

export function cwd() { return state.cwds[state.currentSid] || '/'; }

// frontSid is the session on screen, or '' while the login pane is.
export function frontSid() { return state.pendingNew && state.loginFront ? '' : state.currentSid; }
