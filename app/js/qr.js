/* qr.js — small local QR Code generator (byte mode, EC level M, versions 1–10).
 *
 * ES5 only, no dependencies. Used on the TV to show the temporary phone-import
 * link without sending the link or any secret to an external service.
 */
(function (root, factory) {
  'use strict';
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.LGQR = factory();
  }
}(this, function () {
  'use strict';

  /* Index 0 is unused; each entry describes one QR version at EC level M. */
  var SPECS = [
    null,
    { data: 16, ec: 10, groups: [[1, 16]], align: [] },
    { data: 28, ec: 16, groups: [[1, 28]], align: [6, 18] },
    { data: 44, ec: 26, groups: [[1, 44]], align: [6, 22] },
    { data: 64, ec: 18, groups: [[2, 32]], align: [6, 26] },
    { data: 86, ec: 24, groups: [[2, 43]], align: [6, 30] },
    { data: 108, ec: 16, groups: [[4, 27]], align: [6, 34] },
    { data: 124, ec: 18, groups: [[4, 31]], align: [6, 22, 38] },
    { data: 154, ec: 22, groups: [[2, 38], [2, 39]], align: [6, 24, 42] },
    { data: 182, ec: 22, groups: [[3, 36], [2, 37]], align: [6, 26, 46] },
    { data: 216, ec: 26, groups: [[4, 43], [1, 44]], align: [6, 28, 50] }
  ];

  var MAX_VERSION = 10;

  function utf8Bytes(str) {
    var out = [], i, c, c2;
    str = String(str);
    for (i = 0; i < str.length; i++) {
      c = str.charCodeAt(i);
      if (c < 0x80) {
        out.push(c);
      } else if (c < 0x800) {
        out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f));
      } else if (c >= 0xd800 && c <= 0xdbff && i + 1 < str.length) {
        c2 = str.charCodeAt(i + 1);
        if (c2 >= 0xdc00 && c2 <= 0xdfff) {
          c = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
          i++;
          out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f),
            0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
          continue;
        }
        out.push(0xef, 0xbf, 0xbd);
      } else if (c >= 0xd800 && c <= 0xdfff) {
        out.push(0xef, 0xbf, 0xbd);
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return out;
  }

  function countBits(version) {
    return version <= 9 ? 8 : 16;
  }

  function capacityBytes(version) {
    var spec = SPECS[version];
    return Math.floor((spec.data * 8 - 4 - countBits(version)) / 8);
  }

  function pickVersion(byteLen) {
    for (var v = 1; v <= MAX_VERSION; v++) {
      if (byteLen <= capacityBytes(v)) { return v; }
    }
    return 0;
  }

  function pushBits(bits, value, len) {
    for (var i = len - 1; i >= 0; i--) {
      bits.push((value >>> i) & 1);
    }
  }

  function makeDataCodewords(bytes, version) {
    var spec = SPECS[version];
    var capacityBits = spec.data * 8;
    var bits = [];
    pushBits(bits, 0x4, 4); /* byte mode */
    pushBits(bits, bytes.length, countBits(version));
    for (var i = 0; i < bytes.length; i++) {
      pushBits(bits, bytes[i], 8);
    }
    var term = Math.min(4, capacityBits - bits.length);
    for (var t = 0; t < term; t++) { bits.push(0); }
    while (bits.length % 8 !== 0) { bits.push(0); }
    var words = [];
    for (var b = 0; b < bits.length; b += 8) {
      var w = 0;
      for (var k = 0; k < 8; k++) { w = (w << 1) | bits[b + k]; }
      words.push(w);
    }
    var pad = [0xec, 0x11];
    var pi = 0;
    while (words.length < spec.data) {
      words.push(pad[pi]);
      pi = (pi + 1) % 2;
    }
    return words;
  }

  /* GF(256) with the QR primitive polynomial x^8 + x^4 + x^3 + x^2 + 1. */
  var GF_EXP = new Array(512);
  var GF_LOG = new Array(256);
  (function initGF() {
    var x = 1;
    for (var i = 0; i < 255; i++) {
      GF_EXP[i] = x;
      GF_LOG[x] = i;
      x <<= 1;
      if (x & 0x100) { x ^= 0x11d; }
    }
    for (var j = 255; j < 512; j++) { GF_EXP[j] = GF_EXP[j - 255]; }
    GF_LOG[0] = 0;
  }());

  function gfMul(a, b) {
    if (a === 0 || b === 0) { return 0; }
    return GF_EXP[GF_LOG[a] + GF_LOG[b]];
  }

  function rsDivisor(degree) {
    var result = [], i, j;
    for (i = 0; i < degree; i++) { result.push(0); }
    result[degree - 1] = 1;
    var root = 1;
    for (i = 0; i < degree; i++) {
      for (j = 0; j < degree; j++) {
        result[j] = gfMul(result[j], root);
        if (j + 1 < degree) { result[j] ^= result[j + 1]; }
      }
      root = gfMul(root, 2);
    }
    return result;
  }

  function rsRemainder(data, divisor) {
    var degree = divisor.length;
    var rem = [], i, j;
    for (i = 0; i < degree; i++) { rem.push(0); }
    for (i = 0; i < data.length; i++) {
      var factor = data[i] ^ rem[0];
      for (j = 0; j < degree - 1; j++) { rem[j] = rem[j + 1]; }
      rem[degree - 1] = 0;
      if (factor !== 0) {
        for (j = 0; j < degree; j++) { rem[j] ^= gfMul(divisor[j], factor); }
      }
    }
    return rem;
  }

  function makeBlocks(dataWords, spec) {
    var dataBlocks = [], ecBlocks = [], i, g, n, d;
    var pos = 0;
    for (g = 0; g < spec.groups.length; g++) {
      n = spec.groups[g][0];
      d = spec.groups[g][1];
      for (i = 0; i < n; i++) {
        dataBlocks.push(dataWords.slice(pos, pos + d));
        pos += d;
      }
    }
    var divisor = rsDivisor(spec.ec);
    for (i = 0; i < dataBlocks.length; i++) {
      ecBlocks.push(rsRemainder(dataBlocks[i], divisor));
    }
    var out = [], maxD = 0, maxE = spec.ec, b;
    for (b = 0; b < dataBlocks.length; b++) {
      if (dataBlocks[b].length > maxD) { maxD = dataBlocks[b].length; }
    }
    for (i = 0; i < maxD; i++) {
      for (b = 0; b < dataBlocks.length; b++) {
        if (i < dataBlocks[b].length) { out.push(dataBlocks[b][i]); }
      }
    }
    for (i = 0; i < maxE; i++) {
      for (b = 0; b < ecBlocks.length; b++) { out.push(ecBlocks[b][i]); }
    }
    return out;
  }

  function makeMatrix(version) {
    var size = version * 4 + 17;
    var modules = [], reserved = [], i, j;
    for (i = 0; i < size; i++) {
      modules.push([]);
      reserved.push([]);
      for (j = 0; j < size; j++) {
        modules[i].push(false);
        reserved[i].push(false);
      }
    }
    return {
      version: version,
      size: size,
      modules: modules, /* [row][col], true = dark */
      reserved: reserved
    };
  }

  function setReserved(m, row, col, dark) {
    if (row < 0 || col < 0 || row >= m.size || col >= m.size) { return; }
    m.reserved[row][col] = true;
    m.modules[row][col] = !!dark;
  }

  function drawFinder(m, cx, cy) {
    for (var dy = -4; dy <= 4; dy++) {
      for (var dx = -4; dx <= 4; dx++) {
        var dist = Math.max(Math.abs(dx), Math.abs(dy));
        setReserved(m, cy + dy, cx + dx, dist !== 2 && dist !== 4);
      }
    }
  }

  function drawAlignment(m, cx, cy) {
    for (var dy = -2; dy <= 2; dy++) {
      for (var dx = -2; dx <= 2; dx++) {
        var dist = Math.max(Math.abs(dx), Math.abs(dy));
        setReserved(m, cy + dy, cx + dx, dist !== 1);
      }
    }
  }

  function drawFunctionPatterns(m, spec) {
    var size = m.size, i, j;
    var cy, cx;
    var centers = spec.align;
    drawFinder(m, 3, 3);
    drawFinder(m, size - 4, 3);
    drawFinder(m, 3, size - 4);

    /* Timing patterns (only in cells not already reserved by finders). */
    for (i = 0; i < size; i++) {
      if (!m.reserved[6][i]) { setReserved(m, 6, i, i % 2 === 0); }
      if (!m.reserved[i][6]) { setReserved(m, i, 6, i % 2 === 0); }
    }

    /* Alignment patterns, skipping the three corners occupied by finders. */
    for (i = 0; i < centers.length; i++) {
      for (j = 0; j < centers.length; j++) {
        cx = centers[i];
        cy = centers[j];
        if ((cx === 6 && cy === 6) ||
            (cx === 6 && cy === size - 7) ||
            (cx === size - 7 && cy === 6)) {
          continue;
        }
        drawAlignment(m, cx, cy);
      }
    }

    /* Reserve the format information areas and the fixed dark module. */
    for (i = 0; i <= 8; i++) {
      if (!m.reserved[8][i] && i !== 6) { setReserved(m, 8, i, false); }
      if (!m.reserved[i][8] && i !== 6) { setReserved(m, i, 8, false); }
    }
    for (i = 0; i < 8; i++) {
      setReserved(m, 8, size - 1 - i, false);
      setReserved(m, size - 1 - i, 8, false);
    }
    setReserved(m, size - 8, 8, true);

    /* Version information areas for versions 7 and above. */
    if (m.version >= 7) {
      for (i = 0; i < 18; i++) {
        var a = size - 11 + (i % 3);
        var b = Math.floor(i / 3);
        setReserved(m, b, a, false);
        setReserved(m, a, b, false);
      }
    }
  }

  function formatBits(mask) {
    var data = (0 << 3) | mask; /* M = 00 */
    var rem = data;
    for (var i = 0; i < 10; i++) {
      rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    }
    return ((data << 10) | rem) ^ 0x5412;
  }

  function drawFormatBits(m, mask) {
    var bits = formatBits(mask);
    var size = m.size, i;
    function bit(n) { return ((bits >>> n) & 1) !== 0; }
    for (i = 0; i <= 5; i++) { m.modules[i][8] = bit(i); }
    m.modules[7][8] = bit(6);
    m.modules[8][8] = bit(7);
    m.modules[8][7] = bit(8);
    for (i = 9; i < 15; i++) { m.modules[8][14 - i] = bit(i); }
    for (i = 0; i < 8; i++) { m.modules[8][size - 1 - i] = bit(i); }
    for (i = 8; i < 15; i++) { m.modules[size - 15 + i][8] = bit(i); }
    m.modules[size - 8][8] = true;
  }

  function versionBits(version) {
    var rem = version;
    for (var i = 0; i < 12; i++) {
      rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    }
    return (version << 12) | rem;
  }

  function drawVersionBits(m) {
    if (m.version < 7) { return; }
    var bits = versionBits(m.version);
    var size = m.size, i, bit, a, b;
    for (i = 0; i < 18; i++) {
      bit = ((bits >>> i) & 1) !== 0;
      a = size - 11 + (i % 3);
      b = Math.floor(i / 3);
      m.modules[b][a] = bit;
      m.modules[a][b] = bit;
    }
  }

  function drawCodewords(m, codewords) {
    var size = m.size;
    var bitIndex = 0;
    var totalBits = codewords.length * 8;
    var upward = true;
    for (var right = size - 1; right >= 1; right -= 2) {
      if (right === 6) { right = 5; }
      for (var vert = 0; vert < size; vert++) {
        var row = upward ? size - 1 - vert : vert;
        for (var j = 0; j < 2; j++) {
          var col = right - j;
          if (m.reserved[row][col]) { continue; }
          var dark = false;
          if (bitIndex < totalBits) {
            dark = ((codewords[bitIndex >>> 3] >>> (7 - (bitIndex & 7))) & 1) !== 0;
          }
          m.modules[row][col] = dark;
          bitIndex++;
        }
      }
      upward = !upward;
    }
  }

  function maskBit(mask, row, col) {
    switch (mask) {
      case 0: return (row + col) % 2 === 0;
      case 1: return row % 2 === 0;
      case 2: return col % 3 === 0;
      case 3: return (row + col) % 3 === 0;
      case 4: return (Math.floor(row / 2) + Math.floor(col / 3)) % 2 === 0;
      case 5: return ((row * col) % 2) + ((row * col) % 3) === 0;
      case 6: return (((row * col) % 2) + ((row * col) % 3)) % 2 === 0;
      default: return (((row + col) % 2) + ((row * col) % 3)) % 2 === 0;
    }
  }

  function applyMask(m, mask) {
    var size = m.size, r, c;
    for (r = 0; r < size; r++) {
      for (c = 0; c < size; c++) {
        if (!m.reserved[r][c] && maskBit(mask, r, c)) {
          m.modules[r][c] = !m.modules[r][c];
        }
      }
    }
  }

  function cloneMatrix(m) {
    return {
      version: m.version,
      size: m.size,
      modules: m.modules.map(function (row) { return row.slice(); }),
      reserved: m.reserved.map(function (row) { return row.slice(); })
    };
  }

  function penalty(m) {
    var size = m.size, mods = m.modules;
    var score = 0, r, c, runColor, runLen, i;
    /* Rule 1: runs of five or more same-colour modules. */
    for (r = 0; r < size; r++) {
      runColor = mods[r][0];
      runLen = 1;
      for (c = 1; c < size; c++) {
        if (mods[r][c] === runColor) {
          runLen++;
        } else {
          if (runLen >= 5) { score += 3 + (runLen - 5); }
          runColor = mods[r][c];
          runLen = 1;
        }
      }
      if (runLen >= 5) { score += 3 + (runLen - 5); }
    }
    for (c = 0; c < size; c++) {
      runColor = mods[0][c];
      runLen = 1;
      for (r = 1; r < size; r++) {
        if (mods[r][c] === runColor) {
          runLen++;
        } else {
          if (runLen >= 5) { score += 3 + (runLen - 5); }
          runColor = mods[r][c];
          runLen = 1;
        }
      }
      if (runLen >= 5) { score += 3 + (runLen - 5); }
    }
    /* Rule 2: 2x2 blocks of one colour. */
    for (r = 0; r < size - 1; r++) {
      for (c = 0; c < size - 1; c++) {
        var v = mods[r][c];
        if (v === mods[r][c + 1] && v === mods[r + 1][c] && v === mods[r + 1][c + 1]) {
          score += 3;
        }
      }
    }
    /* Rule 3: finder-like pattern with four light modules on either side. */
    function finderLike(get) {
      var a = [];
      for (i = 0; i < 11; i++) { a.push(get(i)); }
      var s = a.join('');
      return s.indexOf('10111010000') >= 0 || s.indexOf('00001011101') >= 0;
    }
    for (r = 0; r < size; r++) {
      for (c = 0; c <= size - 11; c++) {
        (function (row, col) {
          if (finderLike(function (k) { return mods[row][col + k] ? 1 : 0; })) {
            score += 40;
          }
        }(r, c));
      }
    }
    for (c = 0; c < size; c++) {
      for (r = 0; r <= size - 11; r++) {
        (function (row, col) {
          if (finderLike(function (k) { return mods[row + k][col] ? 1 : 0; })) {
            score += 40;
          }
        }(r, c));
      }
    }
    /* Rule 4: balance of dark and light modules. */
    var dark = 0;
    for (r = 0; r < size; r++) {
      for (c = 0; c < size; c++) {
        if (mods[r][c]) { dark++; }
      }
    }
    var total = size * size;
    var k2 = Math.floor(Math.abs(dark * 20 - total * 10) / total);
    score += k2 * 10;
    return score;
  }

  function encode(text) {
    var bytes = utf8Bytes(text);
    var version = pickVersion(bytes.length);
    if (!version) {
      throw new Error('qr: text too long');
    }
    var spec = SPECS[version];
    var dataWords = makeDataCodewords(bytes, version);
    var codewords = makeBlocks(dataWords, spec);
    var m = makeMatrix(version);
    drawFunctionPatterns(m, spec);
    drawCodewords(m, codewords);

    var bestMask = 0, bestScore = null, bestMatrix = null;
    for (var mask = 0; mask < 8; mask++) {
      var cand = cloneMatrix(m);
      applyMask(cand, mask);
      drawFormatBits(cand, mask);
      drawVersionBits(cand);
      var sc = penalty(cand);
      if (bestScore === null || sc < bestScore) {
        bestScore = sc;
        bestMask = mask;
        bestMatrix = cand;
      }
    }
    return {
      version: version,
      size: bestMatrix.size,
      mask: bestMask,
      modules: bestMatrix.modules
    };
  }

  /* Draws the QR code centred on a canvas. Returns true on success. */
  function draw(canvas, text, maxPx) {
    if (!canvas || !canvas.getContext) { return false; }
    var qr = encode(text);
    var units = qr.size + 8; /* 4-module quiet zone on every side */
    var limit = maxPx || 320;
    var scale = Math.floor(limit / units);
    if (scale < 1) { scale = 1; }
    var px = units * scale;
    canvas.width = px;
    canvas.height = px;
    canvas.style.width = px + 'px';
    canvas.style.height = px + 'px';
    var ctx = canvas.getContext('2d');
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, px, px);
    ctx.fillStyle = '#000000';
    for (var r = 0; r < qr.size; r++) {
      for (var c = 0; c < qr.size; c++) {
        if (qr.modules[r][c]) {
          ctx.fillRect((c + 4) * scale, (r + 4) * scale, scale, scale);
        }
      }
    }
    return true;
  }

  return {
    encode: encode,
    draw: draw,
    capacityBytes: capacityBytes
  };
}));
