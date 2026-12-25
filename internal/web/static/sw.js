// Nur für Mitteilungen. Kein fetch-Handler und kein Cache: Eine Freigabeseite darf nie Altes zeigen.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));

self.addEventListener('push', (e) => e.waitUntil((async () => {
  // Der Text steht fest. Safari verlangt zu jedem Push eine Mitteilung.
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
