/* Small pictures of what each tool produces, used by the tiles on the home and
   tools pages and by the osint start screen. Any element with data-preview="name"
   gets filled in. Everything here is example data on example.com, except the
   checklist, which shows this visitor's own saved progress. */
(function () {
  'use strict';

  // this file sits in static/js, the images next door in static/img
  var IMG = document.currentScript.src.replace(/js\/[^/]*$/, 'img/');

  /* osint: the relationship graph, same groups and colours as the real one.
     Points are placed by hand on a 600 x 270 board so the labels never touch. */
  var GROUPS = [
    ['var(--amber)', [['www', 345, 34], ['mail', 408, 36], ['vpn', 386, 106], ['staging', 486, 56], ['api', 520, 94], ['intranet', 468, 128]]],
    ['var(--green)', [['Microsoft 365', 455, 170], ['Atlassian', 398, 204], ['Stripe', 505, 214], ['Zendesk', 428, 246], ['Salesforce', 316, 238]]],
    ['var(--cyan)', [['Cloudflare', 218, 210], ['Amazon', 135, 182], ['Hetzner', 238, 248]]],
    ['var(--pink)', [['example.net', 178, 134], ['example.org', 118, 96], ['examp1e.com', 246, 34], ['example.shop', 148, 58]]]
  ];
  function osint(el) {
    var big = el.hasAttribute('data-large') && el.clientWidth > 700;
    var W = big ? 1000 : 600, H = big ? 440 : 270, cx = W / 2, cy = H / 2, lines = '', dots = '', n = 0;
    GROUPS.forEach(function (g) {
      g[1].forEach(function (node) {
        var x = node[1] / 600 * W, y = node[2] / 270 * H, right = x > cx;
        lines += '<line x1="' + cx + '" y1="' + cy + '" x2="' + x + '" y2="' + y + '" stroke="' + g[0] + '" pathLength="1" style="--i:' + n++ + '"/>';
        dots += '<circle cx="' + x + '" cy="' + y + '" r="4.5" fill="' + g[0] + '"/>' +
          '<text x="' + (x + (right ? 10 : -10)) + '" y="' + (y + 4) + '" text-anchor="' + (right ? 'start' : 'end') + '">' + node[0] + '</text>';
      });
    });
    el.innerHTML = '<svg class="pv-graph" viewBox="0 0 ' + W + ' ' + H + '">' + lines + dots +
      '<g class="pv-graph__hub"><rect x="' + (cx - 58) + '" y="' + (cy - 16) + '" width="116" height="32" rx="6"/>' +
      '<text x="' + cx + '" y="' + (cy + 4.5) + '" text-anchor="middle">example.com</text></g></svg>';
  }

  /* vulndb: a search for "injection"; these are titles from the database */
  function vulndb(el) {
    var rows = ['Command injection', 'Host header injection', 'LDAP injection', 'NoSQL injection', 'SQL injection'];
    el.innerHTML = '<span class="pv-search">injection<i></i></span>' + rows.map(function (t) {
      return '<span class="pv-row">' + t.replace('injection', '<mark>injection</mark>') + '</span>';
    }).join('');
  }

  /* checklist: one tick per check, coloured once this visitor has ticked it */
  var PHASES = [['Info gathering', 10], ['Configuration', 11], ['Identity', 5], ['Authentication', 10], ['Authorization', 4], ['Sessions', 8],
    ['Input validation', 19], ['Error handling', 2], ['Cryptography', 3], ['Business logic', 9], ['Client side', 12]];
  function checklist(el) {
    var saved = {};
    try { saved = JSON.parse(localStorage.getItem('checkList')) || {}; } catch (e) { /* storage blocked */ }
    var done = {};
    Object.keys(saved).forEach(function (k) {
      if (Array.isArray(saved[k])) done[parseInt(k, 10)] = saved[k].filter(function (c) { return c && c.state === 'checked'; }).length;
    });
    el.innerHTML = PHASES.map(function (p, i) {
      return '<span class="pv-phase"><span>' + p[0] + '</span><i style="--n:' + p[1] + ';--d:' + Math.min(done[i + 1] || 0, p[1]) + '"></i></span>';
    }).join('');
  }

  /* notepluspp: an editor window, with the logo beside it in a tile */
  function notepluspp(el) {
    var logo = el.classList.contains('tile__view') ? '<img src="' + IMG + 'notepluspp-wordmark.svg" alt="" width="520" height="190">' : '';
    el.innerHTML = logo + '<span class="pv-editor"><span class="pv-editor__tabs"><b>hello.py</b><span>notes.md</span></span>' +
      '<code><span><em>def</em> greet(name):</span><span>    <em>return</em> <q>f"Hello {name}."</q></span><span> </span>' +
      '<span><s># prints Hello friend.</s></span><span>print(greet(<q>"friend"</q>))</span></code></span>';
  }

  /* polyword: the first words of leet(athens) + 2024-2026 + "!", in the order the tool makes them */
  function polyword(el) {
    var words = [];
    ['ath', 'a7h'].forEach(function (a) { ['e', '3'].forEach(function (e) { ['s', '$', '5'].forEach(function (s) {
      [2024, 2025, 2026].forEach(function (y) { words.push(a + e + 'n' + s + y + '!'); });
    }); }); });
    el.innerHTML = '<span class="pv-blocks"><b><small>leet</small>athens</b><i>+</i><b><small>range</small>2024 to 2026</b><i>+</i><b><small>text</small>!</b><span>108 words</span></span>' +
      '<span class="pv-words">' + words.map(function (w) { return '<span>' + w + '</span>'; }).join('') + '</span>';
  }

  /* tko: three hosts and the verdicts the scanner gives them */
  function tko(el) {
    el.innerHTML = [
      ['old.example.com', 'old.azurewebsites.net', 'Vulnerable', 'pink'],
      ['docs.example.com', 'example.github.io', 'Review', 'amber'],
      ['www.example.com', 'example.com', 'Safe', 'green']
    ].map(function (r) {
      return '<span class="pv-host"><b>' + r[0] + '</b><span>' + r[1] + '</span><em style="--c:var(--' + r[3] + ')">' + r[2] + '</em></span>';
    }).join('');
  }

  var make = { osint: osint, vulndb: vulndb, checklist: checklist, notepluspp: notepluspp, polyword: polyword, tko: tko };
  Array.prototype.forEach.call(document.querySelectorAll('[data-preview]'), function (el) {
    var fn = make[el.getAttribute('data-preview')];
    if (fn) fn(el);
  });
})();
