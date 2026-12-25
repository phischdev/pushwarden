// Puts the page together: wires the modules, switches tabs and keeps everything up to date.
import { api } from './api.js';
import { createCatalog } from './catalog.js';
import { createCeremony } from './ceremony.js';
import { createClients } from './clients.js';
import { createDecisions } from './decisions.js';
import { $, button, el, scrolling } from './dom.js';
import { measure, nextFrame, startGuard } from './guard.js';
import { createLog } from './log.js';
import { codeFromHash, deviceName, isInstalled, pollEvery, remaining, shouldOpen, timeline } from './logic.js';
import * as pages from './logpages.js';
import { ask, loadWorked, onSignedOut, say, showError, showLoadError } from './messages.js';
import { lockButtons, setBadge, show } from './nav.js';
import { checkScreen, foregroundNow, reportPresence } from './presence.js';
import { pullToRefresh, spinner } from './pull.js';
import { setupPush, tidyNotifications } from './push.js';
import { createRequests } from './requests.js';
import { createRules } from './rules.js';
import { searchField } from './search.js';
import { createSession } from './session.js';
import { createSettings } from './settings.js';
import { app, serverNow } from './state.js';

const installed = isInstalled({ iosStandalone: navigator.standalone, displayMode: matchMedia('(display-mode: standalone)').matches });

startGuard();
onSignedOut(showLogin);

// Passkeys and decisions

const pending = {
  show(what) {
    $('pending-title').textContent = what.title;
    $('pending-facts').replaceChildren(...what.facts.map(([k, v]) => el('div', {}, el('dt', {}, k), el('dd', {}, v))));
    $('pending-cancel').disabled = false;
    $('pending').hidden = false;
  },
  sent(what) {
    if (what.sent) $('pending-title').textContent = what.sent;
    $('pending-cancel').disabled = true;
  },
  hide() { $('pending').hidden = true; },
};
const ceremony = createCeremony({ app, api, credentials: () => navigator.credentials, pending, lock: lockButtons, say, showError, promptClosed: reportPresence });
const { once, withPasskey } = ceremony;

const requests = createRequests({
  approve: (r, level) => decisions.approve(r, level), deny: (r) => decisions.deny(r), resume: () => decisions.resume(),
  login: () => session.login(), signedOut: showLogin, goneElsewhere: () => ceremony.stop(false), loaded: tidyNotifications,
  addBackup: async () => {
    await openManage();
    const d = document.querySelector('.add-passkey')?.closest('details');
    if (d) { d.open = true; d.scrollIntoView({ block: 'center' }); }
  },
});
const { load } = requests;
const decisions = createDecisions({ ...ceremony, load });

// Live updates

let events = null, streamFull = false;

function openEvents() {
  if (!shouldOpen({ state: events ? events.readyState : null, full: streamFull })) return;
  const own = events = new EventSource('/api/events');
  own.onmessage = () => load();
  // “full”: too many open tabs. This one polls more often instead, until it comes to the front again.
  own.addEventListener('full', () => { streamFull = true; own.close(); });
}

function wake() {
  if (app.view === 'login' || app.view === 'start') return;
  streamFull = false;
  openEvents();
  load();
  reportPresence();
}

// Signing in

const session = createSession({
  ...ceremony, api, ask, showError, load, showLogin, device: () => deviceName(navigator.userAgent, navigator.maxTouchPoints, installed),
  opened() { openEvents(); reportPresence(); }, push: () => setupPush(installed),
});

function showLogin(reason = '') {
  events?.close();
  events = null;
  app.state = null;
  app.cards = new Map();
  app.confirmed = new Set();
  $('requests').replaceChildren();
  $('rest').hidden = true;
  $('more').hidden = true;
  setBadge();
  say('');
  $('login-reason').textContent = reason;
  show('login');
}

const firstForm = (code) => session.registerForm({ code, done: async () => { say('Passkey created. Sign in with it now.'); },
  unclear: async () => 'No clear answer from Warden. The passkey may exist already. Try to sign in with it; if that fails, get a new code.' });

// Tabs

const common = { el, button, api, isBusy: () => app.busy !== null, onWorked: loadWorked, onError: showLoadError };
const search = (o) => searchField({ el, ...o });
const showInLog = (q) => { log.search(q); openLog(); };

const log = createLog({ ...common, root: $('log'), searchField: search, spinner, pages, isOpen: () => app.view === 'log' });
const rules = createRules({
  ...common, root: $('rules'), ask, once, withPasskey, say, onFail: showError, isOpen: () => app.view === 'rules',
  left: (expires) => remaining(expires, serverNow()), line: (start, end) => timeline(el, start, end), now: serverNow, openLog: showInLog,
  clientsIn: (root, more) => createClients({ ...common, root, openLog: showInLog, now: serverNow, ask, say, onFail: showError, ...more }),
  catalogIn: (root, more) => createCatalog({ ...common, root, searchField: search, ...more }),
});
const settings = createSettings({ once, withPasskey, registerForm: session.registerForm, logout: session.logout });

const opener = (name, fill) => () => {
  show(name);
  checkScreen();
  scrollTo(0, 0);
  return fill();
};
const openLog = opener('log', log.open), openRules = opener('rules', rules.open), openManage = opener('manage', settings.render);

async function openList() {
  show('list');
  await load();
  nextFrame();
}

const OPEN = { list: openList, log: openLog, rules: openRules, manage: openManage };
for (const b of $('tabs').querySelectorAll('button')) {
  b.addEventListener('click', () => {
    // As in iOS: a tap on the open tab leads to the top.
    if (app.view === b.dataset.tab) return scrollTo({ top: 0, behavior: scrolling() });
    OPEN[b.dataset.tab]();
  });
}

// A link from a signed-in device (#code=…). The code disappears from address and history at once.
async function openCodeLink() {
  const code = codeFromHash(location.hash);
  if (!code) return;
  history.replaceState(null, '', '/');
  if (app.view === 'login') {
    $('login-register').replaceChildren(firstForm(code));
    $('login-register').closest('details').open = true;
  } else if (app.view !== 'start') {
    await openManage();
    settings.offerCode(code);
  }
}

$('login-button').addEventListener('click', session.login);
$('login-register').append(firstForm());
$('halt').addEventListener('click', decisions.halt);
$('message').addEventListener('click', () => say(''));
$('pending-cancel').addEventListener('click', () => ceremony.stop(true));
pullToRefresh({
  main: document.querySelector('main'), hint: $('pull'),
  // Nothing moves while a decision is being made.
  allowed: () => ['list', 'log', 'rules'].includes(app.view) && !app.busy && !$('ask').open,
  refresh: () => ({ log: log.refresh, rules: rules.refresh }[app.view] || load)(),
});

addEventListener('hashchange', openCodeLink);
document.addEventListener('visibilitychange', () => {
  measure(); // at once, because nextFrame does not run in the background
  if (document.hidden) reportPresence(); else wake();
});
addEventListener('focus', wake);
addEventListener('blur', reportPresence);
addEventListener('pagehide', reportPresence);
addEventListener('online', wake);
navigator.serviceWorker?.addEventListener('message', () => {
  if (!OPEN[app.view]) return;
  say('');
  openList();
  scrollTo(0, 0);
});

setInterval(() => { if (app.view === 'log' && foregroundNow() === true) log.tick(); }, 5000);
setInterval(() => { if (app.view === 'rules' && foregroundNow() === true) rules.tick(); }, 5000);
setInterval(() => { if (app.view === 'rules') rules.clock(); }, 1000);
setInterval(requests.tickClock, 1000);
setInterval(reportPresence, 5000);
let polledAt = Date.now();
setInterval(() => {
  if (app.view === 'login' || (app.view === 'start' && !app.offline)) return;
  if (Date.now() - polledAt < pollEvery({ full: streamFull, foreground: foregroundNow() === true })) return;
  polledAt = Date.now();
  openEvents();
  load();
}, 500);

session.enter().then(openCodeLink);
