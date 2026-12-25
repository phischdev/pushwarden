// Notifications: the service worker, this device's subscription, and tidying up.
import { api, Failure } from './api.js';
import { $, button, el } from './dom.js';
import { closeNotifications, fromB64, nothingPending, pushStep, sameBytes } from './logic.js';
import { showError } from './messages.js';
import { app } from './state.js';

let registration = null, tidying = false;

const ready = (async () => {
  if (!globalThis.navigator || !('serviceWorker' in navigator)) return;
  try {
    await navigator.serviceWorker.register('/sw.js');
    registration = await navigator.serviceWorker.ready;
  } catch { /* the page works without notifications, too */ }
})();

export async function tidyNotifications() {
  const n = app.state.requests.length + app.state.more;
  if (app.state.airlock) (n ? navigator.setAppBadge?.(n) : navigator.clearAppBadge?.())?.catch(() => {});
  if (tidying || !registration || !nothingPending(app.state)) return;
  tidying = true;
  try {
    while (nothingPending(app.state) && await closeNotifications(registration)) await new Promise((r) => setTimeout(r, 1000));
  } catch { /* only a convenience */ } finally { tidying = false; }
}

async function subscribe() {
  const key = fromB64(app.state.push_key);
  let sub = await registration.pushManager.getSubscription();
  if (sub && !sameBytes(sub.options.applicationServerKey, key)) { await sub.unsubscribe(); sub = null; }
  sub ||= await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: key });
  await api('POST', '/api/push', sub.toJSON());
}

export async function setupPush(installed) {
  await ready;
  if (!app.state) return;
  const again = () => setupPush(installed);
  const step = pushStep({ installed, supported: Boolean(registration && 'PushManager' in window && 'Notification' in window), permission: window.Notification?.permission });
  const box = $('push'), note = (...c) => box.replaceChildren(el('div', { class: 'notice' }, ...c));
  box.replaceChildren();
  if (step === 'subscribe') {
    try { await subscribe(); } catch (err) {
      if (err.code === 'auth') return showError(err);
      note(el('p', {}, err instanceof Failure ? err.message : 'Notifications could not be turned on for this device.'), button('Try again', '', again));
    }
  } else if (step === 'offer') {
    note(el('p', {}, 'Get notified when an agent asks for something.'), button('Turn on notifications', '', async () => {
      await Notification.requestPermission();
      again();
    }));
  } else if (step === 'blocked') {
    note(el('p', {}, 'Notifications are off for Warden. You can allow them in System Settings under “Notifications”.'));
  } else if (step === 'unsupported') {
    note(el('p', {}, 'This browser can’t show notifications. Install Warden with Safari.'));
  } else {
    box.replaceChildren(el('details', { class: 'notice' }, el('summary', {}, 'Install as an app to get notifications'),
      el('p', {}, 'On iPhone in Safari:'), el('ol', {}, el('li', {}, 'Tap “Share”.'), el('li', {}, 'Choose “Add to Home Screen”.'), el('li', {}, 'Open Warden from there, sign in and turn on notifications.')),
      el('p', {}, 'On Mac in Safari:'), el('ol', {}, el('li', {}, 'In the “File” menu, click “Add to Dock”.'), el('li', {}, 'Open Warden from the Dock, sign in and turn on notifications.'))));
  }
}
