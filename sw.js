const API = new URLSearchParams(self.location.search).get('u') || '';
self.addEventListener('push', e => e.waitUntil((async () => {
  let body = 'Time to take your tablet.';
  try {
    const sub = await self.registration.pushManager.getSubscription();
    const t = await (await fetch(API + '/due?ep=' + encodeURIComponent(sub.endpoint))).text();
    if (t && t.length < 200) body = 'Time for: ' + t;
  } catch (x) {}
  await self.registration.showNotification('Tablet Time', { body, tag: 'tt', renotify: true, requireInteraction: true, vibrate: [400, 150, 400, 150, 400], icon: 'icon-192.png' });
})()));
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(clients.matchAll({ type: 'window', includeUncontrolled: true }).then(l => l.length ? l[0].focus() : clients.openWindow('./')));
});
