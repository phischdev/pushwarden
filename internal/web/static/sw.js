// For notifications only. No fetch handler and no cache: an approval page must never show old data.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('push', (e) => e.waitUntil((async () => {
  // The text is fixed, so that nothing about a request passes through the push service. Safari demands a notification for
  // every push.
  await self.registration.showNotification('Warden', { body: 'New approval request', icon: '/icon-192.png', tag: 'warden', renotify: true });
  const shown = await self.registration.getNotifications();
  await self.navigator.setAppBadge?.(Math.max(1, shown.length));
})().catch(() => {})));

self.addEventListener('notificationclick', (e) => {
  e.notification.close();
  e.waitUntil((async () => {
    const pages = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    const page = pages.find((c) => c.visibilityState === 'visible') || pages[0];
    if (!page) return self.clients.openWindow('/');
    page.postMessage('open');
    return page.focus();
  })());
});
