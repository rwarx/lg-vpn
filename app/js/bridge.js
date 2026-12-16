/* bridge.js — access to the LG VPN daemon from the webOS web app.
 *
 * Two things are needed that a web app can do only through the Homebrew
 * Channel service:
 *   1. read /var/lib/lgvpn/ipc.token (0600, root)
 *   2. start the service if it is not running
 *
 * Both go through org.webosbrew.hbchannel.service on the luna bus. The token
 * is cached in memory only: it must not survive the app process.
 */
(function (global) {
  'use strict';

  var TOKEN_RE = /^[0-9a-f]{16,128}$/i;
  var cachedToken = null;
  var busy = false;

  function svcBridge() {
    try {
      if (global.WebOSServiceBridge) {
        return new global.WebOSServiceBridge();
      }
    } catch (e) {}
    return null;
  }

  /* Calls a luna service method. cb(err, response) */
  function luna(uri, method, params, cb) {
    var done = false;
    function finish(err, res) {
      if (done) { return; }
      done = true;
      cb(err, res);
    }

    var bridge = svcBridge();
    if (bridge && typeof bridge.call === 'function') {
      try {
        bridge.onservicecallback = function (msg) {
          var res = null;
          try { res = JSON.parse(msg); } catch (e) { res = null; }
          if (!res) { finish('bad-response'); return; }
          if (res.returnValue === false) { finish(res.errorText || 'service-error', res); return; }
          finish(null, res);
        };
        bridge.call(uri, JSON.stringify(params || {}));
        return;
      } catch (e) {
        /* fall through to the SDK style below */
      }
    }

    if (global.webOS && global.webOS.service && global.webOS.service.request) {
      try {
        global.webOS.service.request(uri, {
          method: method,
          parameters: params || {},
          onSuccess: function (res) {
            if (res && res.returnValue === false) { finish(res.errorText || 'service-error', res); return; }
            finish(null, res);
          },
          onFailure: function (err) {
            finish((err && (err.errorText || err.errorCode)) || 'service-failure', err);
          }
        });
        return;
      } catch (e) {
        finish('sdk-call-failed');
        return;
      }
    }
    finish('no-luna-bridge');
  }

  function exec(command, cb) {
    luna('luna://org.webosbrew.hbchannel.service/exec', 'exec', { command: command }, function (err, res) {
      if (err) { cb(err, ''); return; }
      var out = '';
      if (typeof res.stdout === 'string') { out = res.stdout; }
      else if (typeof res.stdoutString === 'string') { out = res.stdoutString; }
      cb(null, out);
    });
  }

  /* Returns the IPC token: first from the daemon itself (loopback, origin
   * checked), then through Homebrew Channel as a fallback. */
  function token(cb) {
    if (cachedToken) { cb(null, cachedToken); return; }
    if (global.LGVPN_TOKEN && TOKEN_RE.test(global.LGVPN_TOKEN)) {
      cachedToken = global.LGVPN_TOKEN;
      cb(null, cachedToken);
      return;
    }
    if (busy) {
      var tries = 0;
      var timer = global.setInterval(function () {
        tries++;
        if (cachedToken) {
          global.clearInterval(timer);
          cb(null, cachedToken);
        } else if (tries > 40) {
          global.clearInterval(timer);
          cb('token-timeout');
        }
      }, 50);
      return;
    }
    busy = true;

    function finish(err, t) {
      busy = false;
      if (err) { cb(err); return; }
      cachedToken = t;
      cb(null, t);
    }
    function viaDaemon(next) {
      var xhr = new XMLHttpRequest();
      xhr.open('GET', 'http://127.0.0.1:8787/api/token', true);
      xhr.timeout = 4000;
      xhr.onreadystatechange = function () {
        if (xhr.readyState !== 4) { return; }
        var res = null;
        try { res = JSON.parse(xhr.responseText); } catch (e) { res = null; }
        if (xhr.status === 200 && res && TOKEN_RE.test(res.token || '')) {
          finish(null, res.token);
          return;
        }
        next();
      };
      xhr.ontimeout = next;
      xhr.onerror = next;
      xhr.send(null);
    }
    // Homebrew Channel starts on demand, so the first call after boot can fail
    // while the service is still coming up: retry briefly.
    function viaChannel() {
      var attempt = 0;
      function tryOnce() {
        exec('cat /var/lib/lgvpn/ipc.token', function (err, out) {
          var t = (out || '').replace(/\s+/g, '');
          if (!err && TOKEN_RE.test(t)) { finish(null, t); return; }
          attempt++;
          if (attempt >= 6) { finish('token-unavailable'); return; }
          global.setTimeout(tryOnce, 900);
        });
      }
      tryOnce();
    }
    viaDaemon(viaChannel);
  }

  function resetToken() {
    cachedToken = null;
  }

  global.Bridge = {
    token: token,
    resetToken: resetToken,
    exec: exec,
    luna: luna
  };
})(window);
