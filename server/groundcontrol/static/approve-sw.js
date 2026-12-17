'use strict';
// Service worker for the Groundcontrol approval page: shows push notifications and opens the page.
// Push payloads carry no command text, only the satellite name; the page fetches details itself.

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));

self.addEventListener('push', (event) => {
  let data = {};
  try { data = event.data ? event.data.json() : {}; } catch (e) { data = {}; }
  const title = typeof data.title === 'string' ? data.title.slice(0, 60) : 'Groundcontrol';
  const body = typeof data.body === 'string' ? data.body.slice(0, 120) : 'A request is waiting for your approval';
  const name = typeof data.name === 'string' ? data.name.slice(0, 32) : '';
  event.waitUntil(self.registration.showNotification(title, {   // one notification per satellite
    body, tag: 'groundcontrol-pending:' + name, renotify: true, icon: 'approve-icon.svg', data: { name },
  }));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const name = (event.notification.data && event.notification.data.name) || '';
  const url = new URL('approve', self.registration.scope).href;
  event.waitUntil(self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((list) => {
    for (const c of list) {
      if (c.url.split('#')[0].split('?')[0] === url && 'focus' in c) {   // open the satellite's tab
        if (name) c.postMessage({ type: 'gc-select', name });
        return c.focus();
      }
    }
    return self.clients.openWindow(name ? url + '?satellite=' + encodeURIComponent(name) : url);
  }));
});
