import { $ } from './dom.js';
import { app } from './state.js';

const TITLES = { list: 'Warden', log: 'Log', rules: 'Rules', manage: 'Settings' };

export function show(name) {
  app.view = name;
  for (const id of ['login', 'list', 'log', 'rules', 'manage']) $(id).hidden = id !== name;
  $('halt').hidden = name === 'login';
  $('tabs').hidden = name === 'login' || name === 'start';
  $('title').textContent = TITLES[name] || 'Warden';
  for (const b of $('tabs').querySelectorAll('button')) {
    if (b.dataset.tab === name) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  }
}

// setBadge puts the number of open requests on the “Requests” tab.
export function setBadge() {
  const n = app.state ? app.state.requests.length + app.state.more : 0, b = $('badge');
  b.hidden = n === 0;
  b.textContent = n > 99 ? '99+' : String(n);
  b.parentElement.setAttribute('aria-label', n ? `Requests, ${n} open` : 'Requests');
}

export function lockButtons() {
  for (const b of document.querySelectorAll('main button')) b.disabled = app.busy !== null;
}
