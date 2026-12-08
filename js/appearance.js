/* Recall — appearance (colour scheme + light/dark).
 *
 * Loaded in <head> so the saved choice is on <html> before anything paints.
 * Saved per browser in localStorage; nothing about it goes to the Worker.
 * Exposes window.Appearance = { SCHEMES, read(), set({ scheme, mode }) } and
 * fires an "appearance-change" event on window after every change.
 */
(function () {
  'use strict';
  var KEY = 'recall_appearance';
  var SCHEMES = [
    { id: 'polestar', name: 'Polestar',          tag: 'Void, Snow & Swedish Gold' },
    { id: 'ferrari',  name: 'Ferrari',           tag: 'Rosso Corsa & Giallo Modena' },
    { id: 'porsche',  name: 'Porsche GT3 RS',    tag: 'Graphite, GT Silver & Python Green' },
    { id: 'bmw',      name: 'BMW M',             tag: 'M navy & M Blue, with the stripe' },
    { id: 'amg',      name: 'Mercedes-AMG',      tag: 'Obsidian, Silver Arrows & teal' },
    { id: 'mclaren',  name: 'McLaren',           tag: 'Anthracite & Papaya' },
    { id: 'audi',     name: 'Audi RS',           tag: 'Nardo Grey & RS Red' },
    { id: 'volvo',    name: 'Volvo Rally',       tag: 'Polestar Cyan & Swedish Yellow' },
  ];
  var IDS = SCHEMES.map(function (s) { return s.id; });

  function read() {
    var v = {};
    try { v = JSON.parse(localStorage.getItem(KEY) || '{}') || {}; } catch (e) {}
    return {
      scheme: IDS.indexOf(v.scheme) >= 0 ? v.scheme : 'polestar',
      mode: v.mode === 'light' || v.mode === 'dark' ? v.mode : '',
    };
  }

  // The phone's status bar / browser chrome follows the band colour.
  function syncThemeColor() {
    var meta = document.querySelector('meta[name="theme-color"]');
    var band = document.querySelector('header.band');
    if (meta && band) meta.setAttribute('content', getComputedStyle(band).backgroundColor);
  }

  function apply(a) {
    var r = document.documentElement;
    r.setAttribute('data-scheme', a.scheme);
    if (a.mode) r.setAttribute('data-mode', a.mode); else r.removeAttribute('data-mode');
    if (document.body) requestAnimationFrame(syncThemeColor);
  }

  function set(patch) {
    var a = read();
    if (patch && IDS.indexOf(patch.scheme) >= 0) a.scheme = patch.scheme;
    if (patch && 'mode' in patch) a.mode = patch.mode === 'light' || patch.mode === 'dark' ? patch.mode : '';
    try { localStorage.setItem(KEY, JSON.stringify(a)); } catch (e) {}
    apply(a);
    try { window.dispatchEvent(new CustomEvent('appearance-change', { detail: a })); } catch (e) {}
    return a;
  }

  apply(read());
  document.addEventListener('DOMContentLoaded', syncThemeColor);
  try { matchMedia('(prefers-color-scheme: dark)').addEventListener('change', syncThemeColor); } catch (e) {}

  window.Appearance = { SCHEMES: SCHEMES, read: read, set: set };
})();
