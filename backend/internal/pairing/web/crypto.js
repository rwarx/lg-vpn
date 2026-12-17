/* LG VPN pairing page crypto: AES-256-GCM in pure ES5 JavaScript.
 * Works over plain HTTP on LAN where WebCrypto is unavailable. No external
 * dependencies, no network access. Exposes LGVPairCrypto (and module.exports
 * for host-side interoperability tests).
 */
(function (root) {
  'use strict';

  function xtime(a) {
    return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xff;
  }

  function gfMul(a, b) {
    var r = 0, i;
    a &= 0xff;
    b &= 0xff;
    for (i = 0; i < 8; i++) {
      if (b & 1) {
        r ^= a;
      }
      b >>= 1;
      a = xtime(a);
    }
    return r & 0xff;
  }

  var SBOX = (function () {
    var s = [], x, e, res, base, inv;
    function rot(v, n) {
      return ((v << n) | (v >> (8 - n))) & 0xff;
    }
    for (x = 0; x < 256; x++) {
      if (x === 0) {
        inv = 0;
      } else {
        res = 1;
        base = x;
        e = 254;
        while (e > 0) {
          if (e & 1) {
            res = gfMul(res, base);
          }
          base = gfMul(base, base);
          e >>= 1;
        }
        inv = res;
      }
      s[x] = (inv ^ rot(inv, 1) ^ rot(inv, 2) ^ rot(inv, 3) ^ rot(inv, 4) ^ 0x63) & 0xff;
    }
    return s;
  }());

  function expandKey(key) {
    var Nk = 8, Nr = 14, w = [], i, t, rcon = 1;
    for (i = 0; i < Nk; i++) {
      w[i] = ((key[4 * i] << 24) | (key[4 * i + 1] << 16) | (key[4 * i + 2] << 8) | key[4 * i + 3]) >>> 0;
    }
    for (i = Nk; i < 4 * (Nr + 1); i++) {
      t = w[i - 1];
      if (i % Nk === 0) {
        t = (((SBOX[(t >>> 16) & 0xff] << 24) | (SBOX[(t >>> 8) & 0xff] << 16) |
          (SBOX[t & 0xff] << 8) | SBOX[(t >>> 24) & 0xff]) ^ (rcon << 24)) >>> 0;
        rcon = xtime(rcon);
      } else if (i % Nk === 4) {
        t = ((SBOX[(t >>> 24) & 0xff] << 24) | (SBOX[(t >>> 16) & 0xff] << 16) |
          (SBOX[(t >>> 8) & 0xff] << 8) | SBOX[t & 0xff]) >>> 0;
      }
      w[i] = (w[i - Nk] ^ t) >>> 0;
    }
    return w;
  }

  function subWord(w) {
    return ((SBOX[(w >>> 24) & 255] << 24) | (SBOX[(w >>> 16) & 255] << 16) |
      (SBOX[(w >>> 8) & 255] << 8) | SBOX[w & 255]) >>> 0;
  }

  function shiftRows(w) {
    return [
      ((w[0] & 0xff000000) | (w[1] & 0x00ff0000) | (w[2] & 0x0000ff00) | (w[3] & 0x000000ff)) >>> 0,
      ((w[1] & 0xff000000) | (w[2] & 0x00ff0000) | (w[3] & 0x0000ff00) | (w[0] & 0x000000ff)) >>> 0,
      ((w[2] & 0xff000000) | (w[3] & 0x00ff0000) | (w[0] & 0x0000ff00) | (w[1] & 0x000000ff)) >>> 0,
      ((w[3] & 0xff000000) | (w[0] & 0x00ff0000) | (w[1] & 0x0000ff00) | (w[2] & 0x000000ff)) >>> 0
    ];
  }

  function xtWord(x) {
    var s = ((x << 1) & 0xfefefefe) >>> 0;
    var hi = (x >>> 7) & 0x01010101;
    return (s ^ ((hi * 0x1b) >>> 0)) >>> 0;
  }

  function rotlWord(w, n) {
    return ((w << n) | (w >>> (32 - n))) >>> 0;
  }

  function mixColumns(w) {
    var out = [], c, t, u;
    for (c = 0; c < 4; c++) {
      t = (w[c] ^ rotlWord(w[c], 8) ^ rotlWord(w[c], 16) ^ rotlWord(w[c], 24)) >>> 0;
      u = (w[c] ^ rotlWord(w[c], 8)) >>> 0;
      out[c] = (w[c] ^ t ^ xtWord(u)) >>> 0;
    }
    return out;
  }

  function encryptBlock(rk, input) {
    var s = [
      ((input[0] << 24) | (input[1] << 16) | (input[2] << 8) | input[3]) >>> 0,
      ((input[4] << 24) | (input[5] << 16) | (input[6] << 8) | input[7]) >>> 0,
      ((input[8] << 24) | (input[9] << 16) | (input[10] << 8) | input[11]) >>> 0,
      ((input[12] << 24) | (input[13] << 16) | (input[14] << 8) | input[15]) >>> 0
    ];
    var r, i;
    for (i = 0; i < 4; i++) {
      s[i] = (s[i] ^ rk[i]) >>> 0;
    }
    for (r = 1; r <= 14; r++) {
      for (i = 0; i < 4; i++) {
        s[i] = subWord(s[i]);
      }
      s = shiftRows(s);
      if (r !== 14) {
        s = mixColumns(s);
      }
      for (i = 0; i < 4; i++) {
        s[i] = (s[i] ^ rk[r * 4 + i]) >>> 0;
      }
    }
    var out = [];
    for (i = 0; i < 4; i++) {
      out[4 * i] = (s[i] >>> 24) & 255;
      out[4 * i + 1] = (s[i] >>> 16) & 255;
      out[4 * i + 2] = (s[i] >>> 8) & 255;
      out[4 * i + 3] = s[i] & 255;
    }
    return out;
  }

  function xorBlock(a, b) {
    var o = [], i;
    for (i = 0; i < 16; i++) {
      o[i] = a[i] ^ b[i];
    }
    return o;
  }

  function gfMul128(x, y) {
    var z = [], v = y.slice(), i, j, bit, lsb, carry, b;
    for (i = 0; i < 16; i++) {
      z[i] = 0;
    }
    for (i = 0; i < 128; i++) {
      bit = (x[i >> 3] >> (7 - (i & 7))) & 1;
      if (bit) {
        z = xorBlock(z, v);
      }
      lsb = v[15] & 1;
      carry = 0;
      for (j = 0; j < 16; j++) {
        b = v[j];
        v[j] = ((b >>> 1) | (carry << 7)) & 255;
        carry = b & 1;
      }
      if (lsb) {
        v[0] ^= 0xe1;
      }
    }
    return z;
  }

  function putLen(arr, pos, bits) {
    var hi = Math.floor(bits / 4294967296), lo = bits >>> 0;
    arr[pos] = (hi >>> 24) & 255;
    arr[pos + 1] = (hi >>> 16) & 255;
    arr[pos + 2] = (hi >>> 8) & 255;
    arr[pos + 3] = hi & 255;
    arr[pos + 4] = (lo >>> 24) & 255;
    arr[pos + 5] = (lo >>> 16) & 255;
    arr[pos + 6] = (lo >>> 8) & 255;
    arr[pos + 7] = lo & 255;
  }

  function ghash(h, aad, ct) {
    var y = [], i, off, block, j;
    for (i = 0; i < 16; i++) {
      y[i] = 0;
    }
    function absorb(data) {
      var o, k, blk;
      for (o = 0; o < data.length; o += 16) {
        blk = [];
        for (k = 0; k < 16; k++) {
          blk[k] = (o + k) < data.length ? data[o + k] : 0;
        }
        y = gfMul128(xorBlock(y, blk), h);
      }
    }
    absorb(aad);
    absorb(ct);
    var lenBlock = [], zero = [];
    for (i = 0; i < 16; i++) {
      lenBlock[i] = 0;
      zero[i] = 0;
    }
    putLen(lenBlock, 0, aad.length * 8);
    putLen(lenBlock, 8, ct.length * 8);
    y = gfMul128(xorBlock(y, lenBlock), h);
    return y;
  }

  function utf8Bytes(str) {
    var out = [], i, c, c2;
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
          out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 0x3f), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
        } else {
          out.push(0xef, 0xbf, 0xbd);
        }
      } else {
        out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
      }
    }
    return out;
  }

  /* aesGcmEncrypt(key[32], iv[12], plaintextString, aadString)
   * Returns ciphertext || 16-byte tag as an array of bytes. */
  function aesGcmEncrypt(key, iv, plain, aad) {
    if (!key || key.length !== 32) {
      throw new Error('bad key length');
    }
    if (!iv || iv.length !== 12) {
      throw new Error('bad iv length');
    }
    var rk = expandKey(key);
    var zero = [], i;
    for (i = 0; i < 16; i++) {
      zero[i] = 0;
    }
    var h = encryptBlock(rk, zero);
    var j0 = [];
    for (i = 0; i < 16; i++) {
      j0[i] = i < 12 ? iv[i] : 0;
    }
    j0[15] = 1;
    var pt = utf8Bytes(String(plain));
    var ct = [], off, k, ctr, ks, j;
    ctr = j0.slice();
    for (off = 0; off < pt.length; off += 16) {
      for (k = 15; k >= 12; k--) {
        ctr[k] = (ctr[k] + 1) & 255;
        if (ctr[k] !== 0) {
          break;
        }
      }
      ks = encryptBlock(rk, ctr);
      for (j = 0; j < 16 && (off + j) < pt.length; j++) {
        ct[off + j] = pt[off + j] ^ ks[j];
      }
    }
    var ad = utf8Bytes(aad === undefined || aad === null ? '' : String(aad));
    var gh = ghash(h, ad, ct);
    var e0 = encryptBlock(rk, j0);
    var out = ct.slice();
    for (i = 0; i < 16; i++) {
      out.push(gh[i] ^ e0[i]);
    }
    return out;
  }

  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

  function b64urlEncode(bytes) {
    var out = '', i, n, b0, b1, b2;
    for (i = 0; i < bytes.length; i += 3) {
      n = bytes.length - i;
      b0 = bytes[i] & 255;
      b1 = n > 1 ? (bytes[i + 1] & 255) : 0;
      b2 = n > 2 ? (bytes[i + 2] & 255) : 0;
      out += B64.charAt(b0 >> 2);
      out += B64.charAt(((b0 & 3) << 4) | (b1 >> 4));
      if (n > 1) {
        out += B64.charAt(((b1 & 15) << 2) | (b2 >> 6));
      }
      if (n > 2) {
        out += B64.charAt(b2 & 63);
      }
    }
    return out;
  }

  function b64urlDecode(str) {
    var s = String(str || '').replace(/=+$/, '');
    var out = [], i, c, acc = 0, bits = 0, idx;
    for (i = 0; i < s.length; i++) {
      c = s.charAt(i);
      if (c === '+' || c === '/') {
        throw new Error('not base64url');
      }
      idx = B64.indexOf(c);
      if (idx < 0) {
        throw new Error('not base64url');
      }
      acc = (acc << 6) | idx;
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        out.push((acc >> bits) & 255);
      }
    }
    if (bits === 6) {
      throw new Error('invalid base64url length');
    }
    return out;
  }

  function randomBytes(n) {
    var out = [], i;
    var g = (typeof root !== 'undefined' && root.crypto) ||
      (typeof crypto !== 'undefined' ? crypto : null);
    if (g && typeof g.getRandomValues === 'function') {
      var buf = new Uint8Array(n);
      g.getRandomValues(buf);
      for (i = 0; i < n; i++) {
        out.push(buf[i]);
      }
      return out;
    }
    for (i = 0; i < n; i++) {
      out.push(Math.floor(Math.random() * 256) & 255);
    }
    return out;
  }

  var api = {
    aesGcmEncrypt: aesGcmEncrypt,
    b64urlEncode: b64urlEncode,
    b64urlDecode: b64urlDecode,
    randomBytes: randomBytes
  };
  if (root) {
    root.LGVPairCrypto = api;
  }
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
}(typeof window !== 'undefined' ? window : (typeof globalThis !== 'undefined' ? globalThis : this)));
