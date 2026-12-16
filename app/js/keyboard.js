/* keyboard.js — on-screen keyboard for the subscription URL.
 *
 * The system IME cannot be summoned reliably on webOS 3.x with a Magic
 * Remote, and it offers no control over the allowed characters, so the app
 * ships its own URL keyboard.
 */
(function (global) {
  'use strict';

  var overlay = null;
  var fieldEl = null;
  var errorEl = null;
  var keysEl = null;
  var titleEl = null;
  var value = '';
  var opts = null;
  var isOpen = false;

  var ROWS = [
    ['1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-'],
    ['q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p'],
    ['a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', '.'],
    ['z', 'x', 'c', 'v', 'b', 'n', 'm', '/'],
    [':', '_', '?', '=', '&', '@', '#', '%', '+']
  ];

  function el(id) { return document.getElementById(id); }

  function makeKey(label, data, extraClass) {
    var k = document.createElement('div');
    k.className = 'osk-key focusable' + (extraClass ? ' ' + extraClass : '');
    k.appendChild(document.createTextNode(label));
    for (var prop in data) {
      if (data.hasOwnProperty(prop)) { k.setAttribute(prop, data[prop]); }
    }
    k.setAttribute('data-fkey', 'osk:' + (data['data-act'] || data['data-ch']));
    k.onactivate = function () { press(k); };
    k.onclick = function () { press(k); };
    return k;
  }

  function press(k) {
    var ch = k.getAttribute('data-ch');
    var act = k.getAttribute('data-act');
    if (ch) {
      if (value.length < 1024) {
        value += ch;
        fieldDirty();
      }
      return;
    }
    if (act === 'backspace') {
      value = value.substring(0, value.length - 1);
      fieldDirty();
    } else if (act === 'clear') {
      value = '';
      fieldDirty();
    } else if (act === 'space') {
      value += ' ';
      fieldDirty();
    } else if (act === 'done') {
      done();
    } else if (act === 'cancel') {
      close();
    }
  }

  function fieldDirty() {
    showError('');
    render();
  }

  function render() {
    if (!fieldEl) { return; }
    var text = value;
    while (fieldEl.firstChild) { fieldEl.removeChild(fieldEl.firstChild); }
    if (!text) {
      var ph = document.createElement('span');
      ph.className = 'ph';
      ph.appendChild(document.createTextNode(opts && opts.placeholder ? opts.placeholder : 'https://'));
      fieldEl.appendChild(ph);
    } else {
      var shown = text;
      if (shown.length > 96) {
        shown = '…' + shown.substring(shown.length - 95);
      }
      fieldEl.appendChild(document.createTextNode(shown));
    }
    var caret = document.createElement('span');
    caret.className = 'caret';
    fieldEl.appendChild(caret);
  }

  function showError(msg) {
    if (!errorEl) { return; }
    errorEl.textContent = msg || '';
  }

  function done() {
    if (!opts || !opts.onDone) { close(); return; }
    var err = opts.onDone(value);
    if (err) {
      showError(err);
      return;
    }
    close();
  }

  function buildKeys() {
    while (keysEl.firstChild) { keysEl.removeChild(keysEl.firstChild); }
    for (var r = 0; r < ROWS.length; r++) {
      var row = document.createElement('div');
      row.className = 'osk-row';
      for (var c = 0; c < ROWS[r].length; c++) {
        var ch = ROWS[r][c];
        row.appendChild(makeKey(ch, { 'data-ch': ch }, ''));
      }
      keysEl.appendChild(row);
    }
    var last = document.createElement('div');
    last.className = 'osk-row';
    last.appendChild(makeKey('Пробел', { 'data-act': 'space' }, 'wider'));
    last.appendChild(makeKey('Стереть', { 'data-act': 'backspace' }, 'wide'));
    last.appendChild(makeKey('Очистить', { 'data-act': 'clear' }, 'wide'));
    keysEl.appendChild(last);

    // Extra bindings for the three buttons under the keyboard.
    bindAction(el('osk-done'), 'done');
    bindAction(el('osk-clear'), 'clear');
    bindAction(el('osk-cancel'), 'cancel');
  }

  function bindAction(node, act) {
    if (!node) { return; }
    node.setAttribute('data-act', act);
    node.onactivate = function () { press(node); };
    node.onclick = function () { press(node); };
  }

  function open(options) {
    opts = options || {};
    overlay = el('osk');
    fieldEl = el('osk-field');
    errorEl = el('osk-error');
    keysEl = el('osk-keys');
    titleEl = el('osk-title');

    if (!overlay || !fieldEl || !keysEl) { return; }
    value = opts.initial || '';
    if (titleEl) { titleEl.textContent = opts.title || 'Ссылка на подписку'; }
    if (!keysEl.firstChild) { buildKeys(); }
    showError('');
    render();
    overlay.className = 'overlay';
    isOpen = true;
    global.Focus.setScope(overlay);
    global.Focus.first();
    if (opts.initial) {
      // Start on the confirm button for edits of an existing value.
      var btn = global.Focus.byKey('osk:done');
      if (btn) { global.Focus.set(btn); }
    }
  }

  function close() {
    var root = el('osk');
    if (root) { root.className = 'overlay hidden'; }
    isOpen = false;
    opts = null;
    global.Focus.setScope(null);
    if (typeof global.onKeyboardClosed === 'function') { global.onKeyboardClosed(); }
  }

  global.Keyboard = {
    open: open,
    close: close,
    showError: showError,
    isOpen: function () { return isOpen; },
    value: function () { return value; }
  };
})(window);
