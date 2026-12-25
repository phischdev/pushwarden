// What the page knows right now. Shared by the modules, so that nobody keeps a second, older copy.
export const app = {
  view: 'start',        // start, login, list, log, rules, manage
  state: null,          // the last answer of GET /api/requests
  offline: false,
  clockOffset: 0,       // server clock minus ours
  cards: new Map(),     // id of an open request -> its card
  confirmed: new Set(), // ids of requests reported as seen
  busy: null,           // { id, abort, sent, cancelled } while a passkey prompt or decision runs
  prompting: false,     // the system's passkey window is open
};

export const serverNow = () => Date.now() + app.clockOffset;
