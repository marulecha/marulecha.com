/* Draws a picture out of matrix characters.
   <canvas data-glyphs="map.png"> points at a small PNG where one pixel is one
   character: red = brightness, green = accent colour, alpha = coverage.
   Falling heads print the picture once, then a few keep running through it.
   Pictures print one at a time, from the top of the page down, and each one
   waits until a quarter of it is on screen.
   With effects off or reduced motion the finished picture is drawn in one go. */
(function () {
  'use strict';

  var CHARS = 'アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワン0123456789';
  var INTERVAL = 60;  // ms per step
  var TAIL = 7;       // cells behind a head that are still brighter than normal

  function pick() { return CHARS.charAt((Math.random() * CHARS.length) | 0); }

  /* every picture on the page, in page order */
  var pics = [];
  function turn() { // the picture that may print now
    return pics.filter(function (p) { return p.ready && !p.done && !p.failed; })[0];
  }
  function syncAll() { pics.forEach(function (p) { if (p.sync) p.sync(); }); }

  function setup(canvas) {
    var me = { visible: true, ready: true, done: false, failed: false, sync: null };
    pics.push(me);
    if ('IntersectionObserver' in window) {
      me.visible = me.ready = false;
      new IntersectionObserver(function (e) {
        e = e[e.length - 1];
        me.visible = e.isIntersecting;
        me.ready = e.isIntersecting && e.intersectionRatio >= 0.25;
        syncAll();
      }, { threshold: [0, 0.25] }).observe(canvas);
    }
    var img = new Image();
    img.onload = function () { run(canvas, img, me); };
    img.onerror = function () { me.failed = true; syncAll(); };
    img.src = canvas.getAttribute('data-glyphs');
  }

  function run(canvas, img, me) {
    var cols = img.naturalWidth, rows = img.naturalHeight;
    var ctx = canvas.getContext('2d');
    var light = new Float32Array(cols * rows), accent = new Uint8Array(cols * rows), glyph = [];
    var css = getComputedStyle(document.documentElement);
    var ink = css.getPropertyValue('--text').trim(), hot = css.getPropertyValue('--cyan').trim();
    var cell = 0, heads = [], printed = [], raf = 0, last = 0;

    var probe = document.createElement('canvas');
    probe.width = cols; probe.height = rows;
    var pctx = probe.getContext('2d', { willReadFrequently: true });
    pctx.drawImage(img, 0, 0);
    var data;
    try { data = pctx.getImageData(0, 0, cols, rows).data; } catch (e) { me.failed = true; syncAll(); return; } // file:// blocks pixel reads
    for (var i = 0; i < cols * rows; i++) {
      light[i] = data[i * 4] / 255 * (data[i * 4 + 3] / 255);
      accent[i] = data[i * 4 + 1] > 110 ? 1 : 0;
      glyph[i] = pick();
    }

    function fx() { return window.SiteFX ? window.SiteFX.enabled() : true; }

    function draw(c, r, boost) {
      if (r < 0 || r >= rows) return;
      var i = r * cols + c, x = c * cell, y = r * cell;
      ctx.clearRect(x, y, cell, cell);
      var a = light[i];
      if (a < 0.05) return;
      ctx.globalAlpha = Math.min(1, a * (accent[i] ? 1.9 : 1.5) + (accent[i] ? 0.2 : 0.08) + boost * (0.25 + a * 0.5));
      ctx.fillStyle = accent[i] ? hot : ink;
      ctx.fillText(glyph[i], x + cell / 2, y + cell / 2);
    }

    function size() {
      var dpr = Math.min(window.devicePixelRatio || 1, 2);
      var w = canvas.clientWidth;
      if (!w) return;
      cell = Math.max(1, Math.round(w * dpr / cols));
      canvas.width = cell * cols; canvas.height = cell * rows;
      ctx.font = '600 ' + Math.round(cell * 1.12) + 'px "IBM Plex Mono", ui-monospace, monospace';
      ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
    }

    function paint() { // every row that is already printed
      for (var c = 0; c < cols; c++) for (var r = 0; r < printed[c]; r++) draw(c, r, 0);
    }

    function step(ts) {
      raf = requestAnimationFrame(step);
      if (ts - last < INTERVAL) return;
      last = ts;
      for (var c = 0; c < cols; c++) {
        var h = heads[c];
        if (h === null) { if (Math.random() < 0.006) heads[c] = 0; continue; }
        var first = printed[c] < rows, speed = first ? 3 : 1;
        for (var s = 0; s < speed; s++) {
          h++;
          if (h >= 0 && h < rows) { glyph[h * cols + c] = pick(); }
          if (h > printed[c]) printed[c] = Math.min(rows, h);
        }
        for (var t = 0; t <= TAIL + speed; t++) {
          if (h - t < printed[c]) draw(c, h - t, Math.max(0, 1 - t / TAIL));
        }
        heads[c] = h - TAIL - speed > rows ? null : h;
      }
      if (!me.done && printed.every(function (n) { return n >= rows; })) { me.done = true; syncAll(); }
    }

    function sync() {
      cancelAnimationFrame(raf); raf = 0;
      if (!fx()) { for (var c = 0; c < cols; c++) { printed[c] = rows; heads[c] = null; } paint(); me.done = true; return; }
      if (me.visible && !document.hidden && (me.done || turn() === me)) raf = requestAnimationFrame(step);
    }

    for (var c = 0; c < cols; c++) { printed[c] = 0; heads[c] = -Math.floor(Math.random() * 26); }
    size(); me.sync = sync; syncAll();

    var t;
    window.addEventListener('resize', function () { clearTimeout(t); t = setTimeout(function () { size(); paint(); }, 120); });
    document.addEventListener('visibilitychange', sync);
    if (window.SiteFX) window.SiteFX.onChange(sync);
  }

  Array.prototype.forEach.call(document.querySelectorAll('canvas[data-glyphs]'), setup);
})();
