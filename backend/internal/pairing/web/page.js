/* LG VPN mobile import page. ES5 only, no external resources. */
(function () {
  'use strict';

  function trim(s) {
    return String(s || '').replace(/^\s+|\s+$/g, '');
  }

  function parseFragment(hash) {
    var out = {}, parts, i, kv;
    parts = String(hash || '').replace(/^#/, '').split('&');
    for (i = 0; i < parts.length; i++) {
      kv = parts[i].split('=');
      if (kv.length >= 2 && kv[0]) {
        out[kv[0]] = decodeURIComponent(kv.slice(1).join('='));
      }
    }
    return out;
  }

  var path = location.pathname.replace(/\/+$/, '');
  var segs = path.split('/');
  var sid = (segs.length >= 3 && segs[1] === 'p') ? segs[2] : '';
  var frag = parseFragment(location.hash);
  var token = frag.t || '';
  var keyB64 = frag.k || '';

  var form = document.getElementById('form');
  var input = document.getElementById('url');
  var btn = document.getElementById('send');
  var statusEl = document.getElementById('status');
  var doneEl = document.getElementById('done');

  function setStatus(text, kind) {
    statusEl.textContent = text || '';
    statusEl.className = 'status' + (kind ? ' status-' + kind : '');
  }

  function lockForm() {
    input.disabled = true;
    btn.disabled = true;
  }

  function unlockForm() {
    input.disabled = false;
    btn.disabled = false;
  }

  function terminal(message) {
    lockForm();
    if (form) {
      form.className = 'card card-closed';
    }
    setStatus(message, 'error');
  }

  function showDone() {
    lockForm();
    if (form) {
      form.className = 'card card-closed';
    }
    form.style.display = 'none';
    doneEl.style.display = 'block';
    setStatus('', '');
  }

  if (!sid || !token || !keyB64) {
    terminal('Ссылка неполная. Откройте экран импорта на телевизоре и отсканируйте код заново.');
    return;
  }

  var keyBytes;
  try {
    keyBytes = window.LGVPairCrypto.b64urlDecode(keyB64);
  } catch (e) {
    keyBytes = null;
  }
  if (!keyBytes || keyBytes.length !== 32) {
    terminal('Ссылка повреждена. Откройте экран импорта на телевизоре и отсканируйте код заново.');
    return;
  }

  function checkURL(raw) {
    if (!raw) {
      return 'Вставьте ссылку на подписку.';
    }
    if (raw.length > 2048) {
      return 'Ссылка слишком длинная (максимум 2048 символов).';
    }
    if (raw.indexOf('https://') !== 0) {
      return 'Поддерживаются только HTTPS-ссылки.';
    }
    if (/\s/.test(raw)) {
      return 'Ссылка не должна содержать пробелы и переносы строк.';
    }
    return '';
  }

  function send() {
    var raw = trim(input.value);
    var problem = checkURL(raw);
    if (problem) {
      setStatus(problem, 'error');
      if (!input.disabled) {
        input.focus();
      }
      return;
    }
    var iv, sealed, payload, body;
    try {
      iv = window.LGVPairCrypto.randomBytes(12);
      sealed = window.LGVPairCrypto.aesGcmEncrypt(keyBytes, iv, raw, sid);
      payload = {
        iv: window.LGVPairCrypto.b64urlEncode(iv),
        data: window.LGVPairCrypto.b64urlEncode(sealed)
      };
      body = JSON.stringify(payload);
    } catch (e) {
      terminal('Не удалось зашифровать ссылку в браузере. Создайте новый код на телевизоре.');
      return;
    }

    lockForm();
    setStatus('Телевизор проверяет подписку… Это может занять до нескольких минут. Не закрывайте страницу.', 'busy');
    var xhr = new XMLHttpRequest();
    xhr.open('POST', path + '/submit', true);
    xhr.setRequestHeader('Content-Type', 'application/json');
    xhr.setRequestHeader('X-Pair-Token', token);
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4) {
        return;
      }
      if (xhr.status === 0) {
        terminal('Нет связи с телевизором. Проверьте, что телефон в той же сети, и создайте новый код на телевизоре.');
        return;
      }
      var res = null;
      try {
        res = JSON.parse(xhr.responseText);
      } catch (e2) {
        res = null;
      }
      if (xhr.status === 200 && res && res.ok) {
        showDone();
        return;
      }
      var msg = (res && res.error) ? res.error : 'Не удалось отправить ссылку на телевизор.';
      if (xhr.status === 400 && !(res && res.error && res.error.indexOf('расшифровать') >= 0) &&
          !(res && res.error && res.error.indexOf('попыток') >= 0)) {
        // Invalid URL: the session is still alive, let the user fix the input.
        unlockForm();
        setStatus(msg, 'error');
        input.focus();
        return;
      }
      terminal(msg + ' Создайте новый код на телевизоре, чтобы попробовать снова.');
    };
    xhr.send(body);
  }

  form.addEventListener('submit', function (ev) {
    if (ev && ev.preventDefault) {
      ev.preventDefault();
    }
    send();
  });
  setStatus('', '');
}());
