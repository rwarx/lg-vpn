/* app.js — LG VPN UI controller.
 *
 * The UI is a thin client of lgvpnd: it polls /api/status, sends fixed
 * actions and never derives VPN state on its own. No mock data: every value
 * on screen comes from the daemon or is explicitly shown as unknown.
 */
(function (global) {
  'use strict';

  var API_BASE = 'http://127.0.0.1:8787';
  var POLL_MS = 2500;
  var OFFLINE_MS = 3000;
  var UI_SCALE_KEY = 'lgvpn.ui_scale';

  /* Interface scale: 0 = automatic, otherwise a percentage kept on the TV.
   * Some webOS builds hand the app a surface that does not match the layout
   * size, so the user can override the guess. */
  function loadScale() {
    try {
      var n = parseInt(global.localStorage.getItem(UI_SCALE_KEY), 10);
      if (n >= 100 && n <= 300) { return n; }
    } catch (e) {}
    return 0;
  }

  function saveScale(v) {
    try { global.localStorage.setItem(UI_SCALE_KEY, String(v)); } catch (e) {}
  }

  var uiScale = loadScale();

  var state = {
    status: null,
    online: false,
    offlineReason: '',
    screen: 'home',
    pollTimer: null,
    pollInFlight: false,
    toastTimer: null,
    servedNotice: '',
    nodesSig: '',
    settingsBuilt: false,
    settingsSig: '',
    logsWhich: 'service',
    lastFocus: {},
    startPending: false,
    keyboardReturnKey: '',
    lastError: '',
    restartUntil: 0,
    pairingOpen: false,
    pairingLoading: false,
    pairingData: null,
    pairingURL: '',
    pairingError: '',
    pairingTimer: null,
    pairingInFlight: false,
    pairingCancelInFlight: false,
    pairingNotified: '',
    pairingQRSig: ''
  };

  var SCREEN_META = {
    home: { title: 'Главная', sub: 'Состояние защиты телевизора', focus: 'home:toggle' },
    servers: { title: 'Серверы', sub: 'Список серверов из подписки', focus: 'srv:auto' },
    subscription: { title: 'Подписка', sub: 'Источник серверов и расписание обновлений', focus: 'sub:edit' },
    settings: { title: 'Настройки', sub: 'Поведение службы и туннеля', focus: 'set:auto_connect' },
    diagnostics: { title: 'Диагностика', sub: 'Служба, сеть и журналы', focus: 'diag:internet' }
  };

  var SETTINGS_GROUPS = {
    conn: 'Подключение',
    tunnel: 'Туннель',
    maint: 'Обслуживание'
  };

  var SETTINGS_SPEC = [
    { key: 'auto_connect', group: 'conn', type: 'toggle', label: 'Автоподключение', note: 'Подключаться при запуске телевизора и после обновления подписки' },
    { key: 'auto_select', group: 'conn', type: 'toggle', label: 'Автоматический выбор сервера', note: 'Выбирать самый быстрый доступный сервер' },
    { key: 'refresh_interval_min', group: 'conn', type: 'cycle', label: 'Обновление подписки', note: 'Расписание работает без открытого приложения', values: [15, 30, 60, 120, 240], suffix: ' мин' },
    { key: 'dns_mode', group: 'tunnel', type: 'cycle', label: 'DNS', note: 'Через VPN — запросы идут в туннель, Системный — настройки телевизора', values: ['tunnel', 'system'], labels: { tunnel: 'Через VPN', system: 'Системный' } },
    { key: 'kill_switch', group: 'tunnel', type: 'toggle', label: 'Kill switch', note: 'Блокировать интернет при обрыве туннеля. Выключен по умолчанию', danger: true },
    { key: 'block_ipv6', group: 'tunnel', type: 'toggle', label: 'Блокировать IPv6', note: 'Исключает утечки трафика мимо туннеля' },
    { key: 'mtu', group: 'tunnel', type: 'cycle', label: 'MTU', note: 'Размер пакета в туннеле; 1400 подходит большинству провайдеров', values: [1280, 1400, 1500] },
    { key: 'tun_stack', group: 'tunnel', type: 'cycle', label: 'Стек TUN', note: 'system — быстрее, gvisor — совместимее', values: ['system', 'gvisor', 'mixed'] },
    { key: 'log_level', group: 'maint', type: 'cycle', label: 'Уровень журнала', note: 'Подробность записей службы', values: ['warn', 'info', 'debug'] },
    { key: 'diagnostics', group: 'maint', type: 'toggle', label: 'Расширенная диагностика', note: 'Дополнительные проверки в разделе «Диагностика»' },
    // Local preference (kept on the TV, never sent to the daemon).
    { key: 'ui_scale', group: 'maint', type: 'cycle', label: 'Масштаб интерфейса', note: 'Если интерфейс занимает часть экрана — увеличивайте, пока не заполнит', values: [0, 100, 150, 200, 300], labels: { 0: 'Авто' }, suffix: '%' }
  ];

  function $(id) { return document.getElementById(id); }

  function setText(id, value) {
    var el = $(id);
    if (el) { el.textContent = value; }
  }

  function setClass(id, cls) {
    var el = $(id);
    if (el) { el.className = cls; }
  }

  function show(id, on) {
    var el = $(id);
    if (!el) { return; }
    el.style.display = on ? '' : 'none';
  }

  /* ------------------------------------------------------------- networking */

  function api(method, path, body, cb, retried) {
    Bridge.token(function (err, tok) {
      if (err) {
        cb({ kind: 'token', message: 'Нет доступа к службе LG VPN' });
        return;
      }
      var xhr = new XMLHttpRequest();
      var url = API_BASE + path + (path.indexOf('?') >= 0 ? '&' : '?') + 'token=' + encodeURIComponent(tok);
      xhr.open(method, url, true);
      xhr.timeout = 180000;
      xhr.setRequestHeader('Content-Type', 'text/plain;charset=UTF-8');
      xhr.onreadystatechange = function () {
        if (xhr.readyState !== 4) { return; }
        var data = null;
        try { data = xhr.responseText ? JSON.parse(xhr.responseText) : null; } catch (e) { data = null; }
        if (xhr.status === 401 && !retried) {
          Bridge.resetToken();
          api(method, path, body, cb, true);
          return;
        }
        if (xhr.status === 0) {
          cb({ kind: 'offline', message: 'Служба LG VPN не отвечает' });
          return;
        }
        if (xhr.status >= 400) {
          cb({ kind: 'http', status: xhr.status, message: (data && data.error) || ('Ошибка ' + xhr.status) });
          return;
        }
        cb(null, data);
      };
      try {
        xhr.send(body ? JSON.stringify(body) : null);
      } catch (e) {
        cb({ kind: 'offline', message: 'Не удалось отправить запрос' });
      }
    });
  }

  function checkHealth(cb) {
    var xhr = new XMLHttpRequest();
    xhr.open('GET', API_BASE + '/api/healthz', true);
    xhr.timeout = 4000;
    xhr.onreadystatechange = function () {
      if (xhr.readyState !== 4) { return; }
      cb(xhr.status === 200);
    };
    try { xhr.send(null); } catch (e) { cb(false); }
  }

  /* ----------------------------------------------------------------- format */

  var MONTHS = ['янв', 'фев', 'мар', 'апр', 'мая', 'июн', 'июл', 'авг', 'сен', 'окт', 'ноя', 'дек'];

  function parseDate(iso) {
    if (!iso) { return null; }
    var d = new Date(iso);
    if (isNaN(d.getTime())) { return null; }
    return d;
  }

  function pad2(n) { return n < 10 ? '0' + n : '' + n; }

  function fmtDate(iso) {
    var d = parseDate(iso);
    if (!d) { return '—'; }
    return d.getDate() + ' ' + MONTHS[d.getMonth()] + ' ' + d.getFullYear();
  }

  function fmtDateTime(iso) {
    var d = parseDate(iso);
    if (!d) { return '—'; }
    return d.getDate() + ' ' + MONTHS[d.getMonth()] + ', ' + pad2(d.getHours()) + ':' + pad2(d.getMinutes());
  }

  function fmtAgo(iso) {
    var d = parseDate(iso);
    if (!d) { return '—'; }
    var s = Math.floor((Date.now() - d.getTime()) / 1000);
    if (s < 0) { return fmtDateTime(iso); }
    if (s < 60) { return 'только что'; }
    if (s < 3600) { return Math.floor(s / 60) + ' мин назад'; }
    if (s < 86400) { return Math.floor(s / 3600) + ' ч назад'; }
    return fmtDate(iso);
  }

  function fmtIn(iso) {
    var d = parseDate(iso);
    if (!d) { return '—'; }
    var s = Math.floor((d.getTime() - Date.now()) / 1000);
    if (s <= 0) { return 'сейчас'; }
    if (s < 3600) { return 'через ' + Math.max(1, Math.floor(s / 60)) + ' мин'; }
    if (s < 86400) { return 'через ' + Math.floor(s / 3600) + ' ч'; }
    return fmtDate(iso);
  }

  function fmtDuration(sec) {
    if (!sec || sec < 0) { return '—'; }
    var d = Math.floor(sec / 86400);
    var h = Math.floor((sec % 86400) / 3600);
    var m = Math.floor((sec % 3600) / 60);
    if (d > 0) { return d + ' д ' + h + ' ч'; }
    if (h > 0) { return h + ' ч ' + m + ' мин'; }
    if (m > 0) { return m + ' мин'; }
    return sec + ' с';
  }

  function fmtBytes(bytes) {
    if (!bytes || bytes <= 0) { return '0'; }
    var gb = bytes / 1073741824;
    if (gb >= 100) { return Math.round(gb) + ' ГБ'; }
    if (gb >= 1) { return gb.toFixed(1) + ' ГБ'; }
    var mb = bytes / 1048576;
    if (mb >= 1) { return Math.round(mb) + ' МБ'; }
    return Math.round(bytes / 1024) + ' КБ';
  }

  function fmtEndpoint(host, port) {
    if (!host) { return '—'; }
    if (host.indexOf(':') >= 0) { return '[' + host + ']:' + port; }
    return host + ':' + port;
  }

  function escapeHtml(s) {
    return String(s === undefined || s === null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function latencyText(node) {
    if (node.active && node.latency_ms > 0) { return node.latency_ms + ' мс'; }
    if (node.latency_ms > 0) { return node.latency_ms + ' мс'; }
    if (node.checked) { return 'нет ответа'; }
    return 'не проверен';
  }

  function latencyClass(node) {
    if (node.latency_ms > 0) { return node.latency_ms < 250 ? 'ok' : ''; }
    if (node.checked) { return 'bad'; }
    return 'muted';
  }

  /* ------------------------------------------------------------------ toast */

  function toast(msg, kind, ms) {
    var el = $('toast');
    if (!el) { return; }
    el.textContent = msg;
    el.className = 'toast show' + (kind ? ' ' + kind : '');
    if (state.toastTimer) { global.clearTimeout(state.toastTimer); }
    if (ms !== 0) {
      state.toastTimer = global.setTimeout(function () {
        el.className = 'toast';
        state.toastTimer = null;
      }, ms || 3200);
    }
  }

  /* ---------------------------------------------------------------- screens */

  function setScreen(name) {
    if (!SCREEN_META[name]) { return; }
    if (state.screen && state.screen !== name) {
      state.lastFocus[state.screen] = Focus.currentKey();
    }
    state.screen = name;
    var meta = SCREEN_META[name];
    setText('screen-title', meta.title);
    setText('screen-sub', meta.sub);

    var navs = $('nav').getElementsByTagName('div');
    for (var i = 0; i < navs.length; i++) {
      var n = navs[i];
      if (!n.getAttribute) { continue; }
      var target = n.getAttribute('data-screen');
      if (!target) { continue; }
      n.className = 'nav-item focusable' + (target === name ? ' active' : '');
    }

    var screens = document.getElementsByClassName('screen');
    for (var j = 0; j < screens.length; j++) {
      screens[j].className = 'screen' + (screens[j].id === 'screen-' + name ? ' active' : '');
    }

    var want = state.lastFocus[name] || meta.focus;
    var el = Focus.byKey(want);
    if (!el) { el = Focus.byKey(meta.focus); }
    if (el) { Focus.set(el); } else { Focus.first(); }
    if (name === 'diagnostics' && state.online) { loadLogs(state.logsWhich); }
  }

  /* ------------------------------------------------------------------- luck */

  function vpnConnected() {
    var v = state.status && state.status.vpn;
    return !!v && (v.state === 'connected' || v.state === 'reconnecting');
  }

  function stateClass() {
    var v = state.status && state.status.vpn;
    if (!v) { return ''; }
    if (v.state === 'connected') { return 'state-on'; }
    if (v.state === 'connecting' || v.state === 'reconnecting' || v.state === 'updating') { return 'state-warn'; }
    if (v.state === 'error' || v.state === 'no_internet') { return 'state-err'; }
    return '';
  }

  /* ----------------------------------------------------------------- render */

  function render() {
    var st = state.status;
    if (!st) { return; }
    var v = st.vpn || {};
    var sub = st.subscription || {};
    var settings = st.settings || {};
    var svc = st.service || {};

    state.lastError = v.error || '';

    setClass('hero', 'hero ' + stateClass());

    var title = 'VPN выключен';
    var subText = 'Трафик телевизора идёт напрямую, без шифрования.';
    var toggleText = 'Подключить';
    var togglePrimary = true;

    if (v.state === 'connected') {
      title = 'VPN включён';
      subText = (v.node_name || 'Сервер выбран') + ' · весь трафик телевизора защищён';
      toggleText = 'Отключить';
      togglePrimary = false;
    } else if (v.state === 'connecting') {
      title = 'Подключение…';
      subText = 'Устанавливаю защищённое соединение.';
      toggleText = 'Отмена';
      togglePrimary = false;
    } else if (v.state === 'reconnecting') {
      title = 'Переподключение…';
      subText = 'Соединение восстанавливается автоматически.';
      toggleText = 'Отключить';
      togglePrimary = false;
    } else if (v.state === 'error') {
      title = 'Ошибка подключения';
      subText = 'VPN не запущен. Сеть телевизора работает напрямую.';
      toggleText = 'Повторить';
    } else if (v.state === 'no_internet') {
      title = 'Нет интернета';
      subText = 'Проверьте подключение телевизора к сети.';
      toggleText = 'Повторить';
    }

    setText('state-title', title);
    setText('state-sub', subText);
    var errEl = $('state-error');
    if (errEl) {
      if (v.error) {
        errEl.textContent = v.error;
        errEl.style.display = '';
      } else {
        errEl.style.display = 'none';
      }
    }

    var btn = $('btn-toggle');
    if (btn) {
      while (btn.firstChild) { btn.removeChild(btn.firstChild); }
      if (st.busy || state.startPending) {
        var sp = document.createElement('span');
        sp.className = 'spinner';
        btn.appendChild(sp);
      }
      btn.appendChild(document.createTextNode(st.busy ? 'Выполняется…' : toggleText));
      btn.className = 'btn focusable ' + (togglePrimary ? 'primary' : '') + (st.busy ? ' disabled' : '');
    }

    // Sidebar service line.
    setClass('svc-dot', 'dot ok');
    setText('svc-text', 'Служба работает · ' + (svc.uptime_sec ? fmtDuration(svc.uptime_sec) : 'только что'));
    setText('ver-line', 'LG VPN ' + (st.version || '') + ' · API ' + (st.api_version || ''));

    // Top chips.
    var chipVpn = $('chip-vpn');
    var chipSub = $('chip-sub');
    if (chipVpn) {
      var cls = 'chip';
      if (v.state === 'connected') { cls += ' on'; }
      else if (v.state === 'error' || v.state === 'no_internet') { cls += ' err'; }
      else if (v.state === 'connecting' || v.state === 'reconnecting') { cls += ' warn'; }
      else { cls += ' off'; }
      chipVpn.className = cls;
      setText('chip-vpn-text', v.state === 'connected' ? 'Защищено' : (v.state === 'connecting' ? 'Подключение' : (v.state === 'reconnecting' ? 'Восстановление' : (v.state === 'error' ? 'Ошибка' : 'Выключено'))));
    }
    if (chipSub) {
      var sc = 'chip';
      if (sub.status === 'ok' && !sub.error) { sc += ' on'; }
      else if (sub.error) { sc += ' err'; }
      else if (sub.configured) { sc += ' warn'; }
      chipSub.className = sc;
      setText('chip-sub-text', !sub.configured ? 'Подписка не настроена' : (sub.error ? 'Ошибка обновления' : (sub.node_count + ' серверов')));
    }

    // Navigation badge.
    var badge = $('nav-count');
    if (badge) {
      if (sub.node_count > 0) {
        badge.className = 'badge';
        badge.textContent = String(sub.node_count);
      } else {
        badge.className = 'badge hidden';
      }
    }

    renderHome(st, v, sub, settings);
    renderServers(st, v, settings);
    renderSubscription(st, sub);
    renderSettings(st, settings);
    renderDiagnostics(st, v, settings);
    renderUpdate(st.update || {});

    if (st.notice && st.notice !== state.servedNotice) {
      state.servedNotice = st.notice;
      toast(st.notice, '', 6000);
    }

    // Re-evaluate focus: elements may have disappeared.
    Focus.refresh();
  }

  function activeNode(st) {
    var nodes = st.nodes || [];
    for (var i = 0; i < nodes.length; i++) {
      if (nodes[i].active) { return nodes[i]; }
    }
    // Fall back to the configured node when the tunnel is down.
    for (var j = 0; j < nodes.length; j++) {
      if (st.settings && st.settings.selected_node_id && nodes[j].id === st.settings.selected_node_id) { return nodes[j]; }
    }
    return null;
  }

  function renderHome(st, v, sub, settings) {
    var node = activeNode(st);
    if (node) {
      setText('home-flag', node.country_code || '——');
      setText('home-server', node.name || 'Сервер');
      var proto = node.protocol || '—';
      var transport = node.transport ? String(node.transport).toUpperCase() : '—';
      var security = node.security && node.security !== '—' ? (' · ' + node.security) : '';
      setText('home-server-meta', proto + ' · ' + transport + security + ' · ' + fmtEndpoint(node.host, node.port));
      var latEl = $('home-lat');
      if (latEl) {
        latEl.textContent = node.latency_ms > 0 ? (node.latency_ms + ' мс') : (node.checked ? 'нет ответа' : '—');
        latEl.className = 'lat ' + (node.latency_ms > 0 ? (node.latency_ms < 250 ? '' : 'bad') : (node.checked ? 'bad' : 'unknown'));
      }
    } else {
      setText('home-flag', '—');
      setText('home-server', 'Сервер не выбран');
      setText('home-server-meta', sub.configured ? 'Откройте список серверов и выберите вручную' : 'Добавьте подписку, чтобы получить список серверов');
      setText('home-lat', '—');
      var l = $('home-lat');
      if (l) { l.className = 'lat unknown'; }
    }

    setText('home-ip', v.external_ip || (v.state === 'connected' ? 'определяется…' : '—'));

    var subState = 'Не настроена';
    if (sub.configured) {
      if (sub.error) { subState = 'Ошибка обновления'; }
      else if (sub.refreshing) { subState = 'Обновляется…'; }
      else if (sub.status === 'ok') { subState = 'Активна'; }
      else if (sub.status === 'never') { subState = 'Ещё не обновлялась'; }
      else { subState = 'Настроена'; }
    }
    setText('home-sub-state', subState);
    setText('home-nodes', String(sub.node_count || 0));
    setText('home-updated', sub.last_success ? fmtAgo(sub.last_success) : '—');
    setText('home-next', sub.next_refresh ? fmtIn(sub.next_refresh) : '—');
  }

  function renderServers(st, v, settings) {
    var nodes = st.nodes || [];
    var auto = !!settings.auto_select;
    var activeID = v.node_id || '';

    var segAuto = $('seg-auto');
    var segManual = $('seg-manual');
    if (segAuto) { segAuto.className = 'seg-item focusable' + (auto ? ' on' : ''); }
    if (segManual) { segManual.className = 'seg-item focusable' + (auto ? '' : ' on'); }
    setText('servers-hint', auto ? 'Автоматический режим выбирает самый быстрый сервер' : 'Сервер выбран вручную');

    var sig = auto + '|' + activeID + '|' + (st.busy ? 'b' : '') + '|';
    for (var i = 0; i < nodes.length; i++) {
      var n = nodes[i];
      sig += n.id + ':' + n.latency_ms + ':' + (n.alive ? 1 : 0) + ':' + (n.checked ? 1 : 0) + ':' + (n.valid ? 1 : 0) + ';';
    }
    if (sig === state.nodesSig) { return; }
    state.nodesSig = sig;

    var list = $('servers-list');
    if (!list) { return; }
    var prevKey = Focus.currentKey();
    while (list.firstChild) { list.removeChild(list.firstChild); }

    if (!nodes.length) {
      var empty = document.createElement('div');
      empty.className = 'empty';
      empty.innerHTML = '<b>Список серверов пуст.</b><br>Откройте раздел «Подписка» и добавьте ссылку HTTPS — серверы появятся автоматически.';
      list.appendChild(empty);
      return;
    }

    var autoRow = document.createElement('div');
    autoRow.className = 'node auto-row focusable' + (auto ? ' active' : '');
    autoRow.setAttribute('data-fkey', 'srv:auto-row');
    autoRow.innerHTML =
      '<div class="flag">A</div>' +
      '<div class="node-main"><div class="node-name">Автоматический выбор</div>' +
      '<div class="node-sub">самый быстрый сервер из списка</div></div>' +
      '<div class="node-right"><div class="node-lat ' + (auto ? 'ok' : 'muted') + '">' + (auto ? 'включён' : 'не выбран') + '</div></div>';
    autoRow.onactivate = function () { selectMode('auto', ''); };
    list.appendChild(autoRow);

    for (var j = 0; j < nodes.length; j++) {
      var node = nodes[j];
      var row = document.createElement('div');
      var cls = 'node focusable';
      if (node.id === activeID) { cls += ' active'; }
      if (!node.valid) { cls += ' disabled'; }
      row.className = cls;
      row.setAttribute('data-fkey', 'node:' + node.id);
      row.setAttribute('data-node-id', node.id);

      var lat = latencyText(node);
      var latCls = latencyClass(node);
      var mark = node.id === activeID ? 'Активен' : (node.valid ? '' : 'Не поддерживается');
      var title = escapeHtml(node.name || 'Сервер');
      var metaBits = [node.protocol || '—', fmtEndpoint(node.host, node.port), node.security || '—', String(node.transport || 'TCP').toUpperCase()];
      if (node.last_error && !node.valid) { metaBits.push(node.last_error); }

      row.innerHTML =
        '<div class="flag">' + escapeHtml(node.country_code || '——') + '</div>' +
        '<div class="node-main"><div class="node-name">' + title + '</div>' +
        '<div class="node-sub">' + escapeHtml(metaBits.join(' · ')) + '</div></div>' +
        '<div class="node-right"><div class="node-lat ' + latCls + '">' + escapeHtml(lat) + '</div>' +
        '<div class="node-mark ' + (node.id === activeID ? 'active' : '') + '">' + escapeHtml(mark) + '</div></div>';

      (function (id, valid) {
        if (!valid) { return; }
        row.onactivate = function () { selectMode('manual', id); };
      })(node.id, node.valid);

      list.appendChild(row);
    }

    if (prevKey) {
      var restore = Focus.byKey(prevKey);
      if (restore) { Focus.set(restore, true); }
    }
  }

  function renderSubscription(st, sub) {
    var box = $('sub-url');
    if (box) {
      if (sub.configured) {
        box.className = 'url-box';
        box.textContent = sub.masked_url || 'ссылка скрыта';
      } else {
        box.className = 'url-box empty-url';
        box.textContent = 'Подписка не настроена';
      }
    }

    var statusText = '—';
    if (!sub.configured) { statusText = 'Не настроена'; }
    else if (sub.error) { statusText = 'Ошибка обновления'; }
    else if (sub.refreshing) { statusText = 'Обновляется…'; }
    else if (sub.status === 'ok') { statusText = 'Активна'; }
    else if (sub.status === 'never') { statusText = 'Ещё не обновлялась'; }

    setText('sub-status', statusText);
    setText('sub-last', sub.last_success ? fmtDateTime(sub.last_success) : '—');
    setText('sub-next', sub.next_refresh ? fmtIn(sub.next_refresh) : '—');
    setText('sub-attempt', sub.last_attempt ? fmtDateTime(sub.last_attempt) : '—');
    var resultText = '—';
    if (sub.refreshing) { resultText = 'Выполняется…'; }
    else if (sub.error) { resultText = 'Ошибка'; }
    else if (sub.status === 'ok') { resultText = 'Успешно'; }
    else if (sub.status === 'never') { resultText = 'Ещё не было'; }
    setText('sub-result', resultText);
    setText('sub-result-note', sub.error || (sub.status === 'never' ? 'Подписка ещё ни разу не обновлялась.' : 'Ошибок нет.'));
    setText('sub-nodes', String(sub.node_count || 0));
    setText('sub-rejected', String(sub.rejected || 0));
    setText('sub-format', sub.base64 ? 'Base64 / Base64URL' : 'Открытый текст или JSON');

    var errBox = $('sub-error');
    if (errBox) {
      if (sub.error) {
        errBox.className = 'err-box show';
        errBox.textContent = sub.error;
      } else {
        errBox.className = 'err-box';
        errBox.textContent = '';
      }
    }

    var used = sub.traffic_used || 0;
    var total = sub.traffic_total || 0;
    setText('sub-used', fmtBytes(used) + ' использовано');
    setText('sub-total', total > 0 ? ('из ' + fmtBytes(total)) : 'лимит не указан');
    var pct = total > 0 ? Math.min(100, Math.round(used / total * 100)) : 0;
    var meter = $('sub-meter');
    if (meter) {
      meter.className = 'meter' + (pct > 90 ? ' warn' : '');
      meter.firstChild.style.width = pct + '%';
    }
    setText('sub-left', total > 0 ? fmtBytes(Math.max(0, total - used)) : 'не ограничено');
    setText('sub-expire', sub.expire ? (fmtDate(sub.expire) + (sub.expired ? ' · истекла' : '')) : 'без срока');
  }

  function settingRow(spec) {
    var row = document.createElement('div');
    row.className = 'setting focusable';
    row.setAttribute('data-fkey', 'set:' + spec.key);
    row.setAttribute('data-key', spec.key);
    row.innerHTML =
      '<div><div class="setting-label">' + escapeHtml(spec.label) + '</div>' +
      '<div class="setting-note">' + escapeHtml(spec.note || '') + '</div></div>' +
      '<div class="setting-right">' +
      '<div class="setting-value" id="setv-' + spec.key + '"></div>' +
      (spec.type === 'toggle' ? '<div class="switch' + (spec.danger ? ' danger' : '') + '" id="sets-' + spec.key + '"><i></i></div>' : '') +
      '</div>';
    row.onactivate = function () { activateSetting(spec); };
    return row;
  }

  function settingsColumn(groups) {
    var col = document.createElement('div');
    col.className = 'settings-col';
    for (var g = 0; g < groups.length; g++) {
      var head = document.createElement('div');
      head.className = 'settings-sep' + (g === 0 ? ' first' : '');
      head.textContent = SETTINGS_GROUPS[groups[g]];
      col.appendChild(head);
      for (var i = 0; i < SETTINGS_SPEC.length; i++) {
        if (SETTINGS_SPEC[i].group !== groups[g]) { continue; }
        col.appendChild(settingRow(SETTINGS_SPEC[i]));
      }
    }
    return col;
  }

  function buildSettings() {
    var root = $('settings-list');
    if (!root || state.settingsBuilt) { return; }
    while (root.firstChild) { root.removeChild(root.firstChild); }
    root.className = 'settings-cols';
    // Left: connection and maintenance. Right: tunnel and app update. Both fit
    // 1080p without scrolling, which keeps remote navigation predictable.
    root.appendChild(settingsColumn(['conn', 'maint']));
    var right = settingsColumn(['tunnel']);
    var sep = document.createElement('div');
    sep.className = 'settings-sep';
    sep.textContent = 'Обновление приложения';
    right.appendChild(sep);
    var upd = document.createElement('div');
    upd.className = 'update-card';
    upd.innerHTML =
      '<div class="update-head">' +
      '<div class="update-title" id="upd-title">Проверка обновлений…</div>' +
      '<span class="update-badge hidden" id="upd-badge"></span>' +
      '</div>' +
      '<div class="update-note" id="upd-note">Текущая версия —</div>' +
      '<div class="update-actions">' +
      '<button class="btn small focusable" id="upd-check" data-fkey="set:upd-check" type="button">Проверить</button>' +
      '<button class="btn small primary focusable" id="upd-install" data-fkey="set:upd-install" type="button" style="display:none">Установить</button>' +
      '</div>';
    right.appendChild(upd);
    root.appendChild(right);
    state.settingsBuilt = true;
  }

  function renderSettings(st, settings) {
    buildSettings();
    var sig = JSON.stringify(settings) + '|' + uiScale;
    if (sig === state.settingsSig) { return; }
    state.settingsSig = sig;
    for (var i = 0; i < SETTINGS_SPEC.length; i++) {
      var spec = SETTINGS_SPEC[i];
      if (spec.sep) { continue; }
      var val = spec.key === 'ui_scale' ? uiScale : settings[spec.key];
      if (spec.type === 'toggle') {
        var sw = $('sets-' + spec.key);
        if (sw) { sw.className = 'switch' + (spec.danger ? ' danger' : '') + (val ? ' on' : ''); }
        var vEl = $('setv-' + spec.key);
        if (vEl) {
          vEl.textContent = val ? 'Включено' : 'Выключено';
          vEl.className = 'setting-value' + (val ? ' accent' : '');
        }
      } else {
        var text = String(val);
        if (spec.labels && spec.labels[val]) { text = spec.labels[val]; }
        else if (spec.suffix) { text = text + spec.suffix; }
        var e = $('setv-' + spec.key);
        if (e) { e.textContent = text; }
      }
    }
  }

  function activateSetting(spec) {
    if (!state.status) { return; }
    if (spec.key === 'ui_scale') {
      var vals = spec.values;
      var idx0 = 0;
      for (var q = 0; q < vals.length; q++) {
        if (Number(vals[q]) === Number(uiScale)) { idx0 = q; break; }
      }
      uiScale = Number(vals[(idx0 + 1) % vals.length]);
      saveScale(uiScale);
      fitStage();
      state.settingsSig = '';
      renderSettings(state.status, state.status.settings || {});
      toast('Масштаб интерфейса: ' + (uiScale ? uiScale + '%' : 'Авто'), '', 1800);
      return;
    }
    var cur = state.status.settings || {};
    var patch = {};
    if (spec.type === 'toggle') {
      patch[spec.key] = !cur[spec.key];
    } else {
      var vals = spec.values;
      var idx = 0;
      for (var i = 0; i < vals.length; i++) {
        if (String(vals[i]) === String(cur[spec.key])) { idx = i; break; }
      }
      patch[spec.key] = vals[(idx + 1) % vals.length];
    }
    var label = patch[spec.key];
    if (spec.labels && spec.labels[label]) { label = spec.labels[label]; }
    else if (spec.suffix && typeof label === 'number') { label = label + spec.suffix; }
    toast(spec.label + ': ' + label, '', 1800);
    api('POST', '/api/settings', patch, function (err, data) {
      if (err) { toast(err.message || 'Не удалось сохранить настройку', 'err', 5000); }
      poll();
    });
  }

  function renderDiagnostics(st, v, settings) {
    var svc = st.service || {};
    var net = st.network || {};

    setText('diag-service', svc.running ? 'Работает' : 'Остановлена');
    setText('diag-backend', svc.version || '—');
    setText('diag-engine', svc.engine_version || 'не определён');
    setText('diag-engine-pid', svc.engine_running ? (String(svc.engine_pid) + ' · ' + fmtDuration(svc.engine_uptime_sec)) : 'не запущен');
    setText('diag-uptime', fmtDuration(svc.uptime_sec));
    setText('diag-reconnects', String(v.reconnects || 0));
    setText('diag-screen', (global.innerWidth || 0) + '×' + (global.innerHeight || 0) +
      ' @' + (global.devicePixelRatio || 1));

    setText('diag-iface', net.iface || '—');
    setText('diag-gateway', net.gateway || '—');
    setText('diag-policy', net.policy_ok ? 'поддерживается' : 'не поддерживается');
    setText('diag-tun', net.tun_present ? 'существует' : 'нет');
    setText('diag-dns', net.dns_managed ? 'да' : 'нет');
    setText('diag-rollback', net.has_rollback ? 'есть, готов к откату' : 'не требуется');

    var ids = ['diag-policy', 'diag-tun', 'diag-rollback'];
    for (var i = 0; i < ids.length; i++) {
      var el = $(ids[i]);
      if (!el) { continue; }
      el.className = 'v';
    }
  }

  function updateShortStatus(u) {
    if (u.installing) {
      if (u.status === 'downloading') { return 'загрузка'; }
      if (u.status === 'verifying') { return 'проверка файлов'; }
      if (u.status === 'installing') { return 'установка'; }
      return 'установка…';
    }
    if (u.checking) { return 'проверка…'; }
    if (u.available) { return 'доступно ' + (u.latest_version || ''); }
    switch (u.status) {
      case 'up_to_date': return 'актуально';
      case 'installed': return 'установлено ' + (u.installed_version || u.latest_version || '');
      case 'error': return 'ошибка';
      default: return 'не проверялось';
    }
  }

  function setUpdateButton(el, visible, disabled, label, primary) {
    if (!el) { return; }
    el.style.display = visible ? '' : 'none';
    el.textContent = label;
    el.className = 'btn small ' + (primary ? 'primary ' : '') + 'focusable' + (disabled ? ' disabled' : '');
  }

  function renderUpdate(u) {
    var st = state.status || {};
    var cur = u.current_version || st.version || '—';
    var latest = u.latest_version || '';
    var busy = !!u.checking || !!u.installing;
    var canInstall = !!u.available && !busy;

    // Settings card.
    var title = 'Проверка ещё не выполнялась';
    var note = 'Текущая версия ' + cur + ' · проверка выполняется автоматически раз в сутки';
    var badge = '';
    var badgeCls = 'update-badge';
    if (u.installing) {
      title = 'Установка обновления ' + (latest ? ('v' + latest) : '');
      note = (u.progress || 'Подготовка…') + ' · текущая версия ' + cur;
      badge = '…';
      badgeCls += ' busy';
    } else if (canInstall) {
      title = 'Доступно обновление ' + latest;
      note = 'Установлено ' + cur + '. Обновятся приложение и служба, соединение восстановится автоматически.';
      badge = 'v' + latest;
      badgeCls += ' avail';
    } else if (u.checking) {
      title = 'Проверка обновлений…';
      note = 'Запрос к GitHub · текущая версия ' + cur;
      badge = '…';
      badgeCls += ' busy';
    } else if (u.status === 'up_to_date') {
      title = 'Версия ' + cur + ' актуальна';
      note = u.checked_at ? ('Проверено ' + fmtAgo(u.checked_at) + (u.next_check ? ' · следующая проверка ' + fmtIn(u.next_check) : '')) : ('Текущая версия ' + cur);
      badge = 'Актуально';
      badgeCls += ' ok';
    } else if (u.status === 'installed') {
      title = 'Обновление ' + (u.installed_version || latest) + ' установлено';
      note = 'Служба перезапускается, чтобы применить изменения.';
      badge = 'Готово';
      badgeCls += ' ok';
    } else if (u.status === 'error') {
      title = 'Ошибка обновления';
      note = u.last_error || 'Не удалось выполнить операцию';
      badge = 'Ошибка';
      badgeCls += ' err';
    }
    setText('upd-title', title);
    setText('upd-note', note);
    var badgeEl = $('upd-badge');
    if (badgeEl) {
      badgeEl.textContent = badge;
      badgeEl.className = badgeCls + (badge ? '' : ' hidden');
    }
    setUpdateButton($('upd-check'), true, busy, u.checking ? 'Проверка…' : 'Проверить', false);
    setUpdateButton($('upd-install'), canInstall || !!u.installing, busy, u.installing ? 'Установка…' : 'Установить', true);

    // Diagnostics card.
    var versions = latest && latest !== cur ? (cur + ' → ' + latest) : cur;
    if (u.installed_version && u.status === 'installed') {
      versions = u.installed_version + ' (установлено)';
    }
    setText('diag-upd-versions', versions);
    setText('diag-upd-status', updateShortStatus(u));
    var dnote = 'Проверка обновлений на GitHub (' + (u.repo || 'rwarx/lg-vpn') + ').';
    if (u.installing) { dnote = u.progress || 'Установка обновления…'; }
    else if (canInstall) { dnote = 'Доступна версия ' + latest + '. Установленное приложение и служба будут обновлены.'; }
    else if (u.checking) { dnote = 'Запрос к GitHub…'; }
    else if (u.status === 'error') { dnote = u.last_error || 'Ошибка обновления'; }
    else if (u.status === 'installed') { dnote = 'Служба перезапускается, чтобы применить изменения.'; }
    else if (u.status === 'up_to_date' && u.checked_at) { dnote = 'Проверено ' + fmtAgo(u.checked_at) + (u.next_check ? ' · следующая проверка ' + fmtIn(u.next_check) : ''); }
    var dn = $('diag-upd-note');
    if (dn) {
      dn.textContent = dnote;
      dn.className = 'card-note' + (u.status === 'error' && !u.installing ? ' bad' : '');
    }
    setUpdateButton($('diag-upd-check'), true, busy, u.checking ? 'Проверка…' : 'Проверить обновление', false);
    setUpdateButton($('diag-upd-install'), canInstall || !!u.installing, busy, u.installing ? 'Установка…' : 'Установить обновление', true);
  }

  /* --------------------------------------------------------------- actions */

  function checkUpdate() {
    var u = (state.status && state.status.update) || {};
    if (u.checking || u.installing) { return; }
    toast('Проверяю обновления на GitHub…', '', 0);
    api('POST', '/api/update/check?wait=1', {}, function (err, data) {
      if (err) {
        toast(err.message || 'Не удалось проверить обновления', 'err', 7000);
      } else {
        var upd = (data && data.update) || {};
        if (upd.available) { toast('Доступно обновление ' + upd.latest_version, '', 4000); }
        else { toast('Установлена последняя версия', 'ok', 3000); }
      }
      poll();
    });
  }

  function installUpdate() {
    var u = (state.status && state.status.update) || {};
    if (!u.available || u.checking || u.installing) { return; }
    toast('Начинаю установку обновления ' + u.latest_version + '…', '', 0);
    api('POST', '/api/update/install', {}, function (err) {
      if (err) {
        toast(err.message || 'Не удалось установить обновление', 'err', 7000);
        poll();
        return;
      }
      state.restartUntil = Date.now() + 45000;
      toast('Обновление устанавливается…', '', 0);
      poll();
    });
  }

  function poll() {
    if (state.pollInFlight) { return; }
    state.pollInFlight = true;
    api('GET', '/api/status', null, function (err, data) {
      state.pollInFlight = false;
      if (err) {
        handleOffline(err);
        schedulePoll(OFFLINE_MS);
        return;
      }
      state.status = data;
      state.online = true;
      state.restartUntil = 0;
      state.keyboardReturnKey = '';
      hideBanner();
      render();
      schedulePoll(POLL_MS);
    });
  }

  function schedulePoll(ms) {
    if (state.pollTimer) { global.clearTimeout(state.pollTimer); }
    state.pollTimer = global.setTimeout(poll, ms);
  }

  function handleOffline(err) {
    state.status = null;
    state.online = false;
    state.offlineReason = err && err.kind === 'token' ? 'token' : (err && err.kind === 'offline' ? 'service' : 'unknown');
    setClass('svc-dot', 'dot bad');
    setText('svc-text', 'Служба недоступна');
    setClass('chip-vpn', 'chip err');
    setText('chip-vpn-text', 'Служба не отвечает');
    setText('state-title', 'Служба VPN не запущена');
    setText('state-sub', 'Фоновой службе LG VPN не удалось ответить. Запустите её — соединение и настройки сохранятся.');
    setClass('hero', 'hero state-err');

    if (state.restartUntil && Date.now() < state.restartUntil) {
      setClass('svc-dot', 'dot warn');
      setText('svc-text', 'Служба перезапускается…');
      showBanner('Служба перезапускается после обновления. Это займёт несколько секунд.', 'Подождите', function () {});
      schedulePoll(3000);
      return;
    }

    checkHealth(function (alive) {
      if (alive) {
        showBanner('Служба работает, но приложение не получило ключ доступа. Перезапустите приложение или проверьте журнал службы.', 'Повторить', function () {
          Bridge.resetToken();
          poll();
        });
        return;
      }
      showBanner('Служба LG VPN не запущена. Она должна стартовать автоматически при включении телевизора.', 'Запустить', startService);
    });
  }

  function showBanner(text, actionText, action) {
    var b = $('banner');
    if (!b) { return; }
    setText('banner-text', text);
    var btn = $('banner-action');
    if (btn) {
      btn.textContent = actionText || 'Повторить';
      btn.onactivate = action;
      btn.onclick = action;
      btn.className = 'btn small primary focusable';
    }
    b.className = 'banner show';
  }

  function hideBanner() {
    var b = $('banner');
    if (b) { b.className = 'banner'; }
  }

  /* Starts the service through Homebrew Channel. The command is fixed: no
   * string from the UI ever reaches the shell. When the service is not
   * installed the daemon prints a marker and the app explains what to do. */
  function startService() {
    if (state.startPending) { return; }
    state.startPending = true;
    showBanner('Проверяю службу LG VPN…', 'Подождите', function () {});
    var cmd = 'if [ -x /var/lib/lgvpn/bin/lgvpnctl ]; then ' +
      'if /var/lib/lgvpn/bin/lgvpnd -version >/dev/null 2>&1; then ' +
      '/var/lib/lgvpn/bin/lgvpnctl start; else echo LGVPN-BROKEN; fi; ' +
      'else echo LGVPN-MISSING; fi';
    Bridge.exec(cmd, function (err, out) {
      state.startPending = false;
      var text = out || '';
      if (err) {
        showBanner('Homebrew Channel не ответил. Запустите службу в SSH: /var/lib/lgvpn/bin/lgvpnctl start', 'Повторить', startService);
        return;
      }
      if (text.indexOf('LGVPN-MISSING') >= 0) {
        showBanner('Служба LG VPN не установлена на телевизоре. Подключитесь по SSH и выполните install.sh — точные команды есть в разделе «Диагностика».', 'Диагностика', function () {
          setScreen('diagnostics');
        });
        return;
      }
      if (text.indexOf('LGVPN-BROKEN') >= 0) {
        showBanner('Файлы службы повреждены или несовместимы с этим телевизором. Переустановите службу через install.sh в SSH.', 'Диагностика', function () {
          setScreen('diagnostics');
        });
        return;
      }
      toast('Служба запускается…', '', 3000);
      global.setTimeout(function () {
        Bridge.resetToken();
        poll();
      }, 4000);
    });
  }

  function toggleConnection() {
    if (!state.status) { poll(); return; }
    var v = state.status.vpn || {};
    var connected = v.state === 'connected' || v.state === 'reconnecting' || v.state === 'connecting';
    if (connected) {
      toast('Отключаю VPN…', '', 0);
      api('POST', '/api/disconnect', {}, function (err) {
        if (err) { toast(err.message || 'Не удалось отключить VPN', 'err', 5000); }
        else { toast('VPN отключён, сеть восстановлена', 'ok', 2500); }
        poll();
      });
    } else {
      toast('Подключаюсь…', '', 0);
      api('POST', '/api/connect', {}, function (err) {
        if (err) { toast(err.message || 'Не удалось подключиться', 'err', 6000); }
        else { toast('VPN подключён', 'ok', 2500); }
        poll();
      });
    }
  }

  function refreshSubscription() {
    toast('Обновляю подписку…', '', 0);
    api('POST', '/api/refresh', {}, function (err) {
      if (err) { toast(err.message || 'Не удалось обновить подписку', 'err', 6000); }
      else { toast('Подписка обновлена', 'ok', 2500); }
      poll();
    });
  }

  function selectMode(mode, nodeID) {
    if (!state.status) { poll(); return; }
    if (state.status.busy) { toast('Дождитесь завершения текущей операции', '', 2200); return; }
    var body = { mode: mode };
    if (mode === 'manual') {
      if (!nodeID) {
        var n = activeNode(state.status);
        if (!n) { toast('Сначала выберите сервер в списке', '', 2500); return; }
        nodeID = n.id;
      }
      body.node_id = nodeID;
    }
    api('POST', '/api/select', body, function (err) {
      if (err) { toast(err.message || 'Не удалось изменить выбор', 'err', 5000); return; }
      toast(mode === 'auto' ? 'Включён автоматический выбор' : 'Сервер выбран вручную', 'ok', 2200);
      state.nodesSig = '';
      poll();
    });
  }

  function probeNodes() {
    toast('Проверяю задержки серверов…', '', 0);
    api('POST', '/api/probe', {}, function (err) {
      if (err) { toast(err.message || 'Проверка не удалась', 'err', 5000); return; }
      global.setTimeout(function () { toast('Проверка завершена', 'ok', 2000); poll(); }, 5000);
    });
  }

  function editSubscription() {
    state.keyboardReturnKey = Focus.currentKey();
    Keyboard.open({
      title: 'Ссылка на подписку',
      placeholder: 'https://…',
      initial: '',
      onDone: function (value) {
        var url = String(value || '').replace(/^\s+|\s+$/g, '');
        if (!url) { return 'Ссылка не может быть пустой'; }
        if (!/^https:\/\/[^\s]+$/i.test(url)) { return 'Ссылка должна начинаться с https:// и не содержать пробелов'; }
        if (url.length > 1000) { return 'Ссылка слишком длинная'; }
        saveSubscription(url);
        return null;
      }
    });
  }

  function saveSubscription(url) {
    toast('Проверяю и загружаю подписку…', '', 0);
    api('POST', '/api/subscription?wait=1', { url: url }, function (err) {
      if (err) {
        toast(err.message || 'Подписка отклонена', 'err', 8000);
      } else {
        toast('Подписка сохранена', 'ok', 3000);
      }
      state.settingsSig = '';
      state.nodesSig = '';
      poll();
    });
  }

  function clearSubscription() {
    toast('Удаляю подписку…', '', 0);
    api('DELETE', '/api/subscription', null, function (err) {
      if (err) { toast(err.message || 'Не удалось удалить подписку', 'err', 5000); return; }
      toast('Подписка удалена, VPN отключён', 'ok', 3000);
      state.settingsSig = '';
      state.nodesSig = '';
      poll();
    });
  }

  function diagAction(action, okMessage) {
    toast('Выполняю…', '', 0);
    api('POST', '/api/diagnostics', { action: action }, function (err, data) {
      if (err) { toast(err.message || 'Действие не выполнено', 'err', 6000); return; }
      var msg = okMessage;
      if (action === 'external_ip' && data && data.ip) { msg = 'Внешний IP: ' + data.ip; }
      if (action === 'internet') { msg = data && data.internet ? 'Интернет доступен' : 'Интернет недоступен'; }
      if (action === 'restore_network') { msg = 'Сетевая конфигурация восстановлена'; }
      if (action === 'restart_engine') { msg = 'Движок перезапускается'; }
      toast(msg, action === 'internet' && data && !data.internet ? 'err' : 'ok', 4000);
      poll();
    });
  }

  function loadLogs(which) {
    state.logsWhich = which;
    var panel = $('log-panel');
    if (panel) { panel.textContent = 'Загрузка журнала…'; }
    api('GET', '/api/logs?which=' + encodeURIComponent(which) + '&lines=140', null, function (err, data) {
      if (!panel) { return; }
      if (err) {
        panel.textContent = err.message || 'Журнал недоступен';
        return;
      }
      var lines = (data && data.lines) || [];
      if (!lines.length) {
        panel.textContent = 'Журнал пуст.';
        return;
      }
      var html = [];
      for (var i = 0; i < lines.length; i++) {
        var line = escapeHtml(lines[i]);
        var cls = '';
        if (/ERROR|FATAL|ERR /.test(lines[i])) { cls = ' class="le"'; }
        else if (/WARN|WRN/.test(lines[i])) { cls = ' class="lw"'; }
        html.push('<span' + cls + '>' + line + '</span>');
      }
      panel.innerHTML = html.join('\n');
      panel.scrollTop = panel.scrollHeight;
    });
  }

  /* ---------------------------------------------------------- phone pairing */

  function stopPairingTimer() {
    if (state.pairingTimer) {
      global.clearTimeout(state.pairingTimer);
      state.pairingTimer = null;
    }
  }

  function schedulePairingPoll(ms) {
    stopPairingTimer();
    if (!state.pairingOpen) { return; }
    state.pairingTimer = global.setTimeout(pollPairing, ms);
  }

  function clearPairingQR() {
    var cv = $('pairing-qr');
    if (cv && cv.getContext) {
      cv.width = 1;
      cv.height = 1;
    }
    state.pairingQRSig = '';
  }

  function setPairingButton(id, visible, label) {
    var b = $(id);
    if (!b) { return; }
    b.style.display = visible ? '' : 'none';
    if (label) { b.textContent = label; }
  }

  function formatCountdown(sec) {
    sec = Math.max(0, sec);
    var m = Math.floor(sec / 60);
    var s = sec % 60;
    return m + ':' + (s < 10 ? '0' + s : '' + s);
  }

  function renderPairing() {
    if (!state.pairingOpen) { return; }
    var data = state.pairingData;
    var status = data ? data.status : '';
    var error = state.pairingError || (data && data.error) || '';
    var wrap = $('pairing-qr-wrap');
    var cv = $('pairing-qr');
    var ph = $('pairing-qr-placeholder');
    var statusEl = $('pairing-status');
    var timerEl = $('pairing-timer');
    var urlEl = $('pairing-url');
    var errEl = $('pairing-error');
    var hintEl = $('pairing-hint');
    var showQR = false;
    var placeholder = '—';
    var statusText = '';
    var timerText = '';
    var urlText = '';
    var errorText = '';
    var hintText = 'Отсканируйте код камерой телефона или откройте ссылку в той же Wi-Fi сети.';
    var newVisible = false, cancelVisible = false, closeVisible = false;
    var newLabel = 'Новый код';
    var closeLabel = 'Закрыть';

    if (state.pairingLoading) {
      placeholder = 'Создаю код…';
      statusText = 'Создаю одноразовый код…';
      statusEl.className = 'pairing-status';
    } else if (!data) {
      placeholder = '—';
      statusText = 'Не удалось открыть импорт';
      statusEl.className = 'pairing-status bad';
      errorText = state.pairingError || 'Служба LG VPN не ответила.';
      newVisible = true;
      newLabel = 'Повторить';
      closeVisible = true;
      hintText = 'Проверьте, что телевизор подключён к локальной сети.';
    } else if (status === 'pending') {
      if (state.pairingCancelInFlight) {
        placeholder = '—';
        statusText = 'Отменяю код…';
        statusEl.className = 'pairing-status';
      } else if (state.pairingURL) {
        showQR = true;
        statusText = 'Ожидаю ссылку с телефона…';
        statusEl.className = 'pairing-status';
        urlText = state.pairingURL;
        var rem = 0;
        if (data.deadline) {
          rem = Math.ceil((data.deadline - Date.now()) / 1000);
        } else if (data.expires_in_sec > 0) {
          rem = data.expires_in_sec;
        }
        timerText = 'Код действует ещё ' + formatCountdown(rem);
        if (state.pairingError) { errorText = state.pairingError; }
        newVisible = true;
        cancelVisible = true;
      } else {
        placeholder = '—';
        statusText = 'Код не получен';
        statusEl.className = 'pairing-status bad';
        errorText = 'Создайте новый код, чтобы продолжить импорт.';
        newVisible = true;
        closeVisible = true;
      }
    } else if (status === 'importing') {
      placeholder = 'Код принят';
      statusText = 'Телевизор проверяет подписку…';
      statusEl.className = 'pairing-status';
      hintText = 'Это может занять до нескольких минут. Дождитесь завершения проверки.';
    } else if (status === 'success') {
      placeholder = 'ГОТОВО';
      statusText = 'Подписка импортирована';
      statusEl.className = 'pairing-status ok';
      hintText = 'Серверы и состояние обновлены. Страницу на телефоне можно закрыть.';
      closeVisible = true;
      closeLabel = 'Готово';
    } else if (status === 'error') {
      placeholder = '—';
      statusText = 'Не удалось импортировать подписку';
      statusEl.className = 'pairing-status bad';
      errorText = data.error || 'Ошибка импорта.';
      hintText = 'Прежняя подписка и настройки на телевизоре не изменены.';
      newVisible = true;
      closeVisible = true;
    } else if (status === 'expired') {
      placeholder = '—';
      statusText = 'Срок действия кода истёк';
      statusEl.className = 'pairing-status bad';
      errorText = 'Создайте новый код, чтобы продолжить импорт с телефона.';
      newVisible = true;
      closeVisible = true;
    } else if (status === 'cancelled') {
      placeholder = '—';
      statusText = 'Импорт с телефона отменён';
      statusEl.className = 'pairing-status';
      newVisible = true;
      closeVisible = true;
    } else {
      placeholder = '—';
      statusText = status ? ('Состояние сессии: ' + status) : 'Нет данных о сессии';
      statusEl.className = 'pairing-status';
      newVisible = true;
      closeVisible = true;
    }

    if (statusEl) { statusEl.textContent = statusText; }
    if (timerEl) { timerEl.textContent = timerText; }
    if (urlEl) {
      urlEl.textContent = urlText;
      urlEl.style.display = urlText ? '' : 'none';
    }
    if (errEl) {
      errEl.textContent = errorText;
      errEl.style.display = errorText ? '' : 'none';
    }
    if (hintEl) { hintEl.textContent = hintText; }
    if (ph) {
      ph.textContent = placeholder;
      ph.style.display = showQR ? 'none' : '';
    }
    if (wrap) { wrap.className = 'pairing-qr-wrap' + (showQR ? '' : ' no-qr'); }
    if (cv) {
      if (showQR) {
        cv.style.display = '';
        var drawError = '';
        if (state.pairingQRSig !== state.pairingURL) {
          clearPairingQR();
          try {
            if (global.LGQR && global.LGQR.draw(cv, state.pairingURL, 340)) {
              state.pairingQRSig = state.pairingURL;
            } else {
              drawError = 'QR-код недоступен — откройте ссылку вручную.';
            }
          } catch (e) {
            drawError = 'QR-код недоступен — откройте ссылку вручную.';
          }
        }
        if (drawError && errEl) {
          errEl.textContent = drawError;
          errEl.style.display = '';
        }
      } else {
        cv.style.display = 'none';
        if (state.pairingQRSig) { clearPairingQR(); }
      }
    }
    setPairingButton('pairing-new', newVisible, newLabel);
    setPairingButton('pairing-cancel', cancelVisible, 'Отмена');
    setPairingButton('pairing-close', closeVisible, closeLabel);
    setText('pairing-title', status === 'importing' ? 'Проверка подписки' : (status === 'success' ? 'Импорт завершён' : 'Импорт с телефона'));

    Focus.refresh();
    if (!Focus.current()) { Focus.first(); }
  }

  function openPairing() {
    if (state.pairingOpen) { return; }
    state.pairingOpen = true;
    state.pairingLoading = true;
    state.pairingData = null;
    state.pairingURL = '';
    state.pairingError = '';
    state.pairingCancelInFlight = false;
    state.pairingInFlight = false;
    stopPairingTimer();
    clearPairingQR();
    var ov = $('pairing-overlay');
    if (ov) { ov.className = 'overlay'; }
    Focus.setScope(ov);
    renderPairing();
    startPairing(false);
  }

  function closePairing() {
    if (!state.pairingOpen) { return; }
    stopPairingTimer();
    state.pairingOpen = false;
    state.pairingLoading = false;
    state.pairingData = null;
    state.pairingURL = '';
    state.pairingError = '';
    state.pairingCancelInFlight = false;
    state.pairingInFlight = false;
    clearPairingQR();
    var cv = $('pairing-qr');
    if (cv) { cv.style.display = 'none'; }
    var ov = $('pairing-overlay');
    if (ov) { ov.className = 'overlay hidden'; }
    Focus.setScope(null);
    var back = Focus.byKey('sub:pair');
    if (back) { Focus.set(back); } else { Focus.first(); }
  }

  function onPairingSuccess() {
    state.nodesSig = '';
    state.settingsSig = '';
    schedulePoll(50);
    poll();
  }

  function startPairing(force) {
    stopPairingTimer();
    state.pairingLoading = true;
    state.pairingData = null;
    state.pairingURL = '';
    state.pairingError = '';
    state.pairingCancelInFlight = false;
    state.pairingInFlight = false;
    clearPairingQR();
    renderPairing();
    api('POST', '/api/pairing/start', force ? { restart: true } : {}, function (err, data) {
      if (!state.pairingOpen) { return; }
      state.pairingLoading = false;
      if (err) {
        state.pairingData = null;
        state.pairingURL = '';
        state.pairingError = err.message || 'Не удалось создать код импорта';
        stopPairingTimer();
        renderPairing();
        return;
      }
      if (!data || data.active === false || !data.url) {
        state.pairingData = null;
        state.pairingURL = '';
        state.pairingError = 'Служба не вернула ссылку для импорта';
        stopPairingTimer();
        renderPairing();
        return;
      }
      state.pairingData = data;
      state.pairingURL = data.url;
      state.pairingData.deadline = Date.now() + (data.expires_in_sec || 0) * 1000;
      if (state.pairingNotified !== data.id) { state.pairingNotified = ''; }
      renderPairing();
      schedulePairingPoll(1000);
    });
  }

  function pollPairing() {
    if (!state.pairingOpen || state.pairingInFlight) { return; }
    stopPairingTimer();
    state.pairingInFlight = true;
    api('GET', '/api/pairing/status', null, function (err, data) {
      state.pairingInFlight = false;
      if (!state.pairingOpen) { return; }
      if (err) {
        state.pairingError = err.message || 'Служба LG VPN не отвечает';
        renderPairing();
        schedulePairingPoll(2500);
        return;
      }
      state.pairingError = '';
      var prev = state.pairingData || {};
      var next = data || {};
      var id = next.id || prev.id || '';
      if (next.status === 'pending' && next.active && id === prev.id && state.pairingURL) {
        /* Keep the one-time URL only in memory while the session is pending. */
      } else {
        state.pairingURL = '';
      }
      if (next.expires_in_sec > 0) {
        next.deadline = Date.now() + next.expires_in_sec * 1000;
      } else if (id === prev.id && prev.deadline) {
        next.deadline = prev.deadline;
      }
      state.pairingData = next;
      state.pairingLoading = false;
      if (next.status === 'success' && id && state.pairingNotified !== id) {
        state.pairingNotified = id;
        onPairingSuccess();
      }
      renderPairing();
      if (next.status === 'pending') {
        schedulePairingPoll(1000);
      } else if (next.status === 'importing') {
        schedulePairingPoll(1500);
      } else {
        stopPairingTimer();
      }
    });
  }

  function cancelPairing(closeAfter) {
    if (!state.pairingOpen || state.pairingLoading || state.pairingCancelInFlight) { return; }
    stopPairingTimer();
    state.pairingCancelInFlight = true;
    renderPairing();
    api('POST', '/api/pairing/cancel', {}, function (err) {
      state.pairingCancelInFlight = false;
      if (err && err.status !== 409) {
        toast(err.message || 'Не удалось отменить сессию импорта', 'err', 4500);
      } else if (!err) {
        toast('Импорт с телефона отменён', '', 2500);
      }
      if (closeAfter !== false) { closePairing(); }
    });
  }

  function pairingBack() {
    if (state.pairingLoading || state.pairingCancelInFlight) { return; }
    var status = state.pairingData ? state.pairingData.status : '';
    if (status === 'importing') {
      toast('Дождитесь завершения проверки подписки', '', 2800);
      return;
    }
    if (status === 'pending') {
      cancelPairing(true);
      return;
    }
    closePairing();
  }

  /* ------------------------------------------------------------- navigation */

  function handleBack() {
    if (Keyboard.isOpen()) { Keyboard.close(); return; }
    if (state.pairingOpen) { pairingBack(); return; }
    if (state.screen !== 'home') { setScreen('home'); return; }
    // On the home screen Back is left to the platform.
  }

  function bind() {
    var ids = ['home', 'servers', 'subscription', 'settings', 'diagnostics'];
    for (var i = 0; i < ids.length; i++) {
      (function (name) {
        var nav = document.querySelector('[data-screen="' + name + '"]');
        if (!nav) { return; }
        nav.onclick = function () { setScreen(name); };
      })(ids[i]);
    }

    var toggle = $('btn-toggle');
    if (toggle) { toggle.onclick = toggleConnection; }

    var goServers = $('btn-go-servers');
    if (goServers) { goServers.onclick = function () { setScreen('servers'); }; }
    var btnRefresh = $('btn-refresh');
    if (btnRefresh) { btnRefresh.onclick = refreshSubscription; }

    var segAuto = $('seg-auto');
    if (segAuto) { segAuto.onclick = function () { selectMode('auto', ''); }; }
    var segManual = $('seg-manual');
    if (segManual) { segManual.onclick = function () { selectMode('manual', ''); }; }
    var probe = $('btn-probe');
    if (probe) { probe.onclick = probeNodes; }

    var subEdit = $('btn-sub-edit');
    if (subEdit) { subEdit.onclick = editSubscription; }
    var subPair = $('btn-sub-pair');
    if (subPair) { subPair.onclick = openPairing; }
    var subRefresh = $('btn-sub-refresh');
    if (subRefresh) { subRefresh.onclick = refreshSubscription; }
    var subClear = $('btn-sub-clear');
    if (subClear) { subClear.onclick = clearSubscription; }

    var pairNew = $('pairing-new');
    if (pairNew) { pairNew.onclick = function () { startPairing(true); }; }
    var pairCancel = $('pairing-cancel');
    if (pairCancel) { pairCancel.onclick = function () { cancelPairing(true); }; }
    var pairClose = $('pairing-close');
    if (pairClose) { pairClose.onclick = closePairing; }

    var diagInternet = $('diag-internet');
    if (diagInternet) { diagInternet.onclick = function () { diagAction('internet', ''); }; }
    var diagIp = $('diag-ip');
    if (diagIp) { diagIp.onclick = function () { diagAction('external_ip', ''); }; }
    var diagRestart = $('diag-restart');
    if (diagRestart) { diagRestart.onclick = function () { diagAction('restart_engine', ''); }; }
    var diagRestore = $('diag-restore');
    if (diagRestore) { diagRestore.onclick = function () { diagAction('restore_network', ''); }; }
    var logService = $('diag-log-service');
    if (logService) { logService.onclick = function () { loadLogs('service'); }; }
    var logEngine = $('diag-log-engine');
    if (logEngine) { logEngine.onclick = function () { loadLogs('engine'); }; }

    var updCheck = $('upd-check');
    if (updCheck) { updCheck.onclick = checkUpdate; }
    var updInstall = $('upd-install');
    if (updInstall) { updInstall.onclick = installUpdate; }
    var diagUpdCheck = $('diag-upd-check');
    if (diagUpdCheck) { diagUpdCheck.onclick = checkUpdate; }
    var diagUpdInstall = $('diag-upd-install');
    if (diagUpdInstall) { diagUpdInstall.onclick = installUpdate; }

    global.onKeyboardClosed = function () {
      var key = state.keyboardReturnKey || SCREEN_META[state.screen].focus;
      var el = Focus.byKey(key);
      if (el) { Focus.set(el); } else { Focus.first(); }
      state.keyboardReturnKey = '';
    };

    document.addEventListener('keydown', function (e) {
      var k = e.keyCode;
      if (k === 37 || k === 38 || k === 39 || k === 40) {
        var dir = k === 37 ? 'left' : (k === 38 ? 'up' : (k === 39 ? 'right' : 'down'));
        Focus.move(dir);
        e.preventDefault();
        return;
      }
      if (k === 13) {
        Focus.activate();
        e.preventDefault();
        return;
      }
      if (k === 461 || k === 27) {
        handleBack();
        e.preventDefault();
        return;
      }
    }, false);

    document.addEventListener('mouseover', function (e) {
      var el = e.target;
      while (el && el.nodeType === 1) {
        if (el.getAttribute && el.getAttribute('data-screen')) { return; }
        el = el.parentNode;
      }
    }, false);
  }

  /* ------------------------------------------------------------------- boot */

  /* Some webOS builds hand a web app a viewport that is larger than the
   * 1920x1080 layout (for example a 4K framebuffer with devicePixelRatio 2),
   * which leaves the UI drawn in a corner of the screen. Scale the fixed
   * layout to whatever the engine actually reports. */
  /* Tells the daemon what the engine reports about the screen. Stored as
   * runtime/ui.txt, so an unknown TV model can be diagnosed later. */
  function reportViewport() {
    try {
      var q = '?w=' + (global.innerWidth || 0) + '&h=' + (global.innerHeight || 0) +
        '&dpr=' + (global.devicePixelRatio || 1) +
        '&sw=' + (global.screen ? global.screen.width : 0) +
        '&sh=' + (global.screen ? global.screen.height : 0) +
        '&o=' + encodeURIComponent(global.location ? (global.location.origin || global.location.href) : '') +
        '&ua=' + encodeURIComponent((global.navigator && global.navigator.userAgent) || '');
      var xhr = new XMLHttpRequest();
      xhr.open('GET', API_BASE + '/api/healthz' + q, true);
      xhr.timeout = 4000;
      xhr.send(null);
    } catch (e) {}
  }

  function fitStage() {
    var k = 1;
    if (uiScale > 0) {
      k = uiScale / 100;
    } else {
      var w = global.innerWidth || 0;
      var h = global.innerHeight || 0;
      if (!w || !h) { return; }
      k = Math.min(w / 1920, h / 1080);
      if (!(k > 0)) { return; }
    }
    applyScale(k);
  }

  function applyScale(k) {    var body = document.body;
    var root = $('root');
    if (!body || !root) { return; }
    body.style.zoom = '';
    body.style.width = '1920px';
    body.style.height = '1080px';
    root.style.transform = '';
    root.style.webkitTransform = '';
    if (k > 0.99 && k < 1.01) { return; }

    body.style.zoom = String(k);
    var w = root.getBoundingClientRect().width;
    if (Math.abs(w - 1920 * k) <= 8) { return; }

    // zoom was ignored by this engine: scale the stage with a transform.
    body.style.zoom = '';
    root.style.transformOrigin = '0 0';
    root.style.webkitTransformOrigin = '0 0';
    root.style.transform = 'scale(' + k + ')';
    root.style.webkitTransform = 'scale(' + k + ')';
    body.style.width = Math.round(1920 * k) + 'px';
    body.style.height = Math.round(1080 * k) + 'px';
  }

  function boot() {
    fitStage();
    global.addEventListener('resize', fitStage, false);
    reportViewport();
    bind();
    setScreen('home');
    Focus.first();

    global.setTimeout(function () {
      var splash = $('splash');
      if (splash) { splash.className = 'splash gone'; }
    }, 900);

    poll();
  }

  if (document.readyState === 'complete' || document.readyState === 'interactive') {
    global.setTimeout(boot, 0);
  } else {
    document.addEventListener('DOMContentLoaded', boot, false);
  }
})(window);
