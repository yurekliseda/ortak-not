self.addEventListener('push', (event) => {
  let title = 'Ortak Not', body = 'Yeni bir güncelleme var.', kind = 'genel';
  try {
    if (event.data) {
      const d = event.data.json();
      if (d.title) title = String(d.title);
      if (d.body) body = String(d.body);
      if (d.kind) kind = String(d.kind).replace(/[^a-z0-9_-]/gi, '') || 'genel';
    }
  } catch (e) {}
  event.waitUntil(self.registration.showNotification(title, {
    body, icon: './apple-touch-icon.png', badge: './apple-touch-icon.png', tag: 'ortak-not-' + kind, data: { url: './' }
  }));
});
self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = new URL(event.notification.data?.url || './', self.registration.scope).href;
  event.waitUntil((async () => {
    const all = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
    for (const c of all) if (c.url.startsWith(self.registration.scope) && 'focus' in c) return c.focus();
    return self.clients.openWindow(target);
  })());
});
