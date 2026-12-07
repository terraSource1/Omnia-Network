// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Salvatore Lombardo (TerraSource)
// Omnia as an installed web app (session 4l): the service worker, served from the root so its scope
// is the whole app. It caches nothing and has no fetch handler: every page, module and /api/ answer
// comes from the server as without it, so no private data is ever stored by it and an update of
// Omnia is never hidden behind an old copy. The server sends this file with "Cache-Control:
// no-cache", the browser compares it on every visit, and a changed copy takes over at once
// (skipWaiting + clients.claim). Its one job: a click on a system notification brings the Omnia
// window to the front (or opens it).

self.addEventListener('install', () => self.skipWaiting());

self.addEventListener('activate', event => {
    event.waitUntil(self.clients.claim());
});

self.addEventListener('notificationclick', event => {
    event.notification.close();
    const home = new URL('./', self.registration.scope).href;
    event.waitUntil((async () => {
        const windows = await self.clients.matchAll({ type: 'window', includeUncontrolled: true });
        const open = windows.find(client => client.url.startsWith(home));
        if (open) return open.focus();
        return self.clients.openWindow(home);
    })());
});
