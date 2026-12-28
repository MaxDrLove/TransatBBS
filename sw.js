// TransatBBS offline support: the demonstrator is a single self-contained page,
// cached here so that it keeps working without any network (telegram decoder,
// paper keys, simulator). Network first, so a new version replaces the old one.
const CACHE = 'transatbbs-v1.3.3-station-network';
const FILES = ['./', 'index.html', 'manifest.webmanifest', 'assets/favicon.svg',
  'assets/apple-touch-icon.png', 'assets/icon-512.png'];

self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(FILES)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET' || new URL(req.url).origin !== self.location.origin) return;
  e.respondWith(fetch(req).then(res => {
    if (res.ok) {
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put(req, copy));
    }
    return res;
  }).catch(() => caches.match(req, { ignoreSearch: true })
    .then(hit => hit || (req.mode === 'navigate' ? caches.match('index.html') : undefined))
    .then(hit => hit || new Response('Offline', { status: 503, statusText: 'Offline' }))));
});