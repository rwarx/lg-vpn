/* focus.js — spatial focus for the LG Magic Remote.
 *
 * webOS 3.x gives us raw key codes and a pointer, nothing else. Every
 * interactive element carries .focusable and an optional data-fkey that is
 * stable across re-renders (the server list is rebuilt on every status poll).
 */
(function (global) {
  'use strict';

  var current = null;
  var scopeEl = null;

  function scope() {
    return scopeEl || document;
  }

  function rect(el) {
    return el.getBoundingClientRect();
  }

  function visible(el) {
    var r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  }

  function candidates() {
    var nodes = scope().querySelectorAll('.focusable');
    var out = [];
    for (var i = 0; i < nodes.length; i++) {
      var el = nodes[i];
      if (el.className && String(el.className).indexOf('disabled') >= 0) { continue; }
      if (!visible(el)) { continue; }
      out.push(el);
    }
    return out;
  }

  function ensureVisible(el) {
    var p = el.parentNode;
    while (p && p.nodeType === 1) {
      var oy = '';
      try { oy = global.getComputedStyle(p).overflowY; } catch (e) {}
      if ((oy === 'auto' || oy === 'scroll') && p.scrollHeight > p.clientHeight) {
        var pr = p.getBoundingClientRect();
        var er = rect(el);
        if (er.top < pr.top + 6) {
          p.scrollTop -= (pr.top + 6 - er.top);
        } else if (er.bottom > pr.bottom - 6) {
          p.scrollTop += (er.bottom - pr.bottom + 6);
        }
        break;
      }
      p = p.parentNode;
    }
  }

  function set(el, silent) {
    if (el === current) {
      if (el) { ensureVisible(el); }
      return;
    }
    if (current && current.className) {
      current.className = String(current.className).replace(/\s*focused/g, '');
    }
    current = el || null;
    if (current) {
      current.className = String(current.className) + ' focused';
      ensureVisible(current);
      if (!silent && typeof current.onfocusin === 'function') {
        try { current.onfocusin(); } catch (e) {}
      }
    }
  }

  function fkeyOf(el) {
    return el && el.getAttribute ? (el.getAttribute('data-fkey') || '') : '';
  }

  function byKey(key) {
    if (!key) { return null; }
    var list = candidates();
    for (var i = 0; i < list.length; i++) {
      if (fkeyOf(list[i]) === key) { return list[i]; }
    }
    return null;
  }

  function currentKey() {
    return fkeyOf(current);
  }

  function first() {
    var list = candidates();
    if (!list.length) { set(null); return; }
    for (var i = 0; i < list.length; i++) {
      if (list[i].className && String(list[i].className).indexOf('default-focus') >= 0) {
        set(list[i]);
        return;
      }
    }
    set(list[0]);
  }

  function move(dir) {
    if (!current || !visible(current)) { first(); return; }
    var cr = rect(current);
    var cx = cr.left + cr.width / 2;
    var cy = cr.top + cr.height / 2;
    var list = candidates();
    var best = null;
    var bestScore = null;

    for (var i = 0; i < list.length; i++) {
      var el = list[i];
      if (el === current) { continue; }
      var r = rect(el);
      var ex = r.left + r.width / 2;
      var ey = r.top + r.height / 2;
      var dx = ex - cx;
      var dy = ey - cy;
      var primary, secondary, overlap;

      if (dir === 'left') {
        if (dx > -6) { continue; }
        primary = -dx;
        secondary = Math.abs(dy);
        overlap = !(r.bottom < cr.top || r.top > cr.bottom);
      } else if (dir === 'right') {
        if (dx < 6) { continue; }
        primary = dx;
        secondary = Math.abs(dy);
        overlap = !(r.bottom < cr.top || r.top > cr.bottom);
      } else if (dir === 'up') {
        if (dy > -6) { continue; }
        primary = -dy;
        secondary = Math.abs(dx);
        overlap = !(r.right < cr.left || r.left > cr.right);
      } else {
        if (dy < 6) { continue; }
        primary = dy;
        secondary = Math.abs(dx);
        overlap = !(r.right < cr.left || r.left > cr.right);
      }

      // A candidate far off-axis is almost always the wrong direction; keep
      // it reachable but expensive.
      var score = primary + secondary * 1.9 + (overlap ? 0 : 320);
      if (bestScore === null || score < bestScore) {
        bestScore = score;
        best = el;
      }
    }

    if (best) { set(best); return; }
    // Nothing in that direction: stay put rather than jump somewhere random.
  }

  function activate() {
    if (!current) { first(); return; }
    if (typeof current.onactivate === 'function') {
      try { current.onactivate(); } catch (e) {}
      return;
    }
    try {
      if (current.tagName === 'BUTTON' || current.tagName === 'A') {
        current.click();
      } else {
        var ev = document.createEvent('MouseEvents');
        ev.initMouseEvent('click', true, true, window, 1, 0, 0, 0, 0, false, false, false, false, 0, null);
        current.dispatchEvent(ev);
      }
    } catch (e) {}
  }

  function setScope(el) {
    scopeEl = el || null;
    if (current && scopeEl && !contains(scopeEl, current)) { set(null); }
  }

  function contains(parent, node) {
    var p = node;
    while (p) {
      if (p === parent) { return true; }
      p = p.parentNode;
    }
    return false;
  }

  // Pointer support: hovering moves focus, clicking activates.
  document.addEventListener('mouseover', function (e) {
    var el = e.target;
    while (el && el !== document.body) {
      if (el.className && String(el.className).indexOf('focusable') >= 0) {
        if (visible(el)) { set(el, true); }
        return;
      }
      el = el.parentNode;
    }
  }, false);

  global.Focus = {
    set: set,
    first: first,
    move: move,
    activate: activate,
    current: function () { return current; },
    currentKey: currentKey,
    byKey: byKey,
    setScope: setScope,
    refresh: function () {
      if (current && !visible(current)) { first(); }
    }
  };
})(window);
