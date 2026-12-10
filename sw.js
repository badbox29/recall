// Recall service worker.
//
// Makes Recall installable and lets the installed app open without a
// connection. Network first for the app's own files, so a new version on
// GitHub Pages shows up on the next launch; the cache is only a fallback.
// Never touches requests to your Worker, Google or ntfy (other origins).
const CACHE = 'recall-shell-v1.3.1';
const SHELL = [
  './', 'index.html', 'css/styles.css', 'js/appearance.js', 'js/auth.js', 'js/app.js',
  'manifest.webmanifest', 'icon.svg', 'icon-192.png', 'apple-touch-icon.png',
];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).catch(() => {}).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil((async () => {
    for (const k of await caches.keys()) if (k.startsWith('recall-shell-') && k !== CACHE) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin || !url.pathname.startsWith(new URL(self.registration.scope).pathname)) return;
  e.respondWith((async () => {
    try {
      const res = await fetch(req);
      if (res.ok && res.type === 'basic') {
        const c = await caches.open(CACHE);
        // Pages opened from a share (index.html?url=…) are stored as the bare page.
        c.put(req.mode === 'navigate' ? './' : req, res.clone()).catch(() => {});
      }
      return res;
    } catch {
      const hit = await caches.match(req, { ignoreSearch: true })
        || (req.mode === 'navigate' && await caches.match('./'));
      return hit || Response.error();
    }
  })());
});
