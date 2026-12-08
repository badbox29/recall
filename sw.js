// Recall service worker — exists only so Android will install Recall as an
// app (which puts it in the share menu). It caches nothing: the app always
// loads fresh from GitHub Pages.
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
