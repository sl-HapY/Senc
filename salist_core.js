#!/usr/bin/env node
/**
 * SALIST ENCRYPT — UNIVERSAL CRYPTOGRAPHIC CORE (salist_core.js)
 * ---------------------------------------------------------------------------
 * Self-contained, zero-dependency cryptographic & steganographic engine for all
 * Salist Encrypt modules:
 *   - Text Encryption     : Compact ('S:...'), V4 AES-256-GCM ('SALISTv4:...'),
 *                           JS Fallback ('SALISTjs'), Legacy ('SALIST:...')
 *   - File & Zip Archive  : SalistZip (CRC32 + ZIP Store/Unzip), metadata container,
 *                           single-file & multi-file V4 cascaded encryption
 *   - Image Scrambling    : Raw RGBA & PNG cipher + SALIST2025 watermark
 *   - Steganography       : Block-contrast ('SLST' + CRC16) & LSB ('SL...ED')
 *                           on raw RGBA and PNG buffers
 *   - Security Tools      : Key generator, password generator, entropy meter,
 *                           MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256, PBKDF2
 *
 * Universal Execution & Cross-Language Interoperability:
 *   1. Browser / WebWorker / WebView (Android/Flutter): window.SalistCore / globalThis.SalistCore
 *   2. Node.js / Bun / Deno / QuickJS / GraalJS      : require('./salist_core.js') / SalistCore.rpc(...)
 *   3. Any OS CLI                                    : node salist_core.js <command> [options]
 *   4. Any Language (Python, Go, Rust, Java, C#, PHP, Dart, Ruby, Swift, C++):
 *        - Single-shot JSON RPC : node salist_core.js --rpc '<json>'
 *        - Stdin/Stdout stream  : node salist_core.js --stdio
 *        - Local HTTP JSON API  : node salist_core.js --serve [port]
 *
 * Pure-JS fallbacks are built in for AES-256-GCM, PBKDF2-HMAC-SHA256,
 * SHA-1/256/512, MD5, Base64, UTF-8, CRC32, ZIP, and PNG so every operation
 * works identically even without WebCrypto, Node crypto, DOM Canvas, or HTTPS.
 */

(function (root, factory) {
    'use strict';
    const api = factory(root);
    if (typeof module === 'object' && typeof module.exports === 'object') {
        module.exports = api;
    }
    if (typeof define === 'function' && define.amd) {
        define([], function () { return api; });
    }
    if (root) {
        root.SalistCore = api;
        if (!root.SalistZip) root.SalistZip = api.SalistZip;
    }
    if (typeof require === 'function' && typeof module === 'object' && require.main === module) {
        api._runCli(process.argv.slice(2)).then(function (code) {
            if (typeof code === 'number' && code !== 0) process.exitCode = code;
        }).catch(function (err) {
            process.stderr.write((err && err.stack ? err.stack : String(err)) + '\n');
            process.exitCode = 1;
        });
    }
})(typeof globalThis !== 'undefined' ? globalThis : (typeof self !== 'undefined' ? self : this), function (root) {
    'use strict';

    const VERSION = '4.12.4-core.1';
    const MARKER = 'SALIST';
    const MARKER_V4 = 'SALISTv4';
    const MARKER_JS = 'SALISTjs';
    const PBKDF2_ITERATIONS = 250000;
    const WATERMARK_BYTES = new Uint8Array([83, 65, 76, 73, 83, 84, 50, 48, 50, 53]); // "SALIST2025"

    // =========================================================================
    // 1. ENVIRONMENT DETECTION & BYTE / ENCODING UTILITIES
    // =========================================================================

    function getNodeCrypto() {
        try {
            if (typeof process !== 'undefined' && process.versions && process.versions.node && typeof require === 'function') {
                return require('crypto');
            }
        } catch (e) { }
        return null;
    }

    function getSubtleCrypto() {
        try {
            const c = (typeof crypto !== 'undefined' && crypto) || (root && root.crypto);
            if (c && c.subtle && typeof c.subtle.importKey === 'function' && typeof c.subtle.encrypt === 'function') {
                return c.subtle;
            }
        } catch (e) { }
        return null;
    }

    function hasSubtle() {
        return !!getSubtleCrypto();
    }

    let _customRandomProvider = null;
    let _drbgKey = null;
    let _drbgCounter = 0;

    function setRandomProvider(fn) {
        if (fn !== null && typeof fn !== 'function') {
            throw new TypeError('setRandomProvider expects a function or null');
        }
        _customRandomProvider = fn;
    }

    function seedEntropy(input) {
        let bytes;
        if (typeof input === 'string') {
            const clean = input.trim();
            if (/^(0x)?[0-9a-fA-F]+$/.test(clean) && clean.replace(/^0x/i, '').length % 2 === 0) {
                bytes = hexToBytes(clean);
            } else {
                bytes = b64u8(clean);
            }
        } else {
            bytes = toUint8Array(input);
        }
        if (bytes.length < 16) {
            throw new Error('seedEntropy requires at least 16 bytes of entropy');
        }
        const nowTag = typeof Date !== 'undefined' ? Date.now() : 0;
        // Mix with existing DRBG key (if any) + monotonic counter so reseeding never weakens state
        const mix = _drbgKey
            ? concatBytes(_drbgKey, bytes, utf8Encode(String(++_drbgCounter) + ':' + nowTag))
            : concatBytes(bytes, utf8Encode(String(++_drbgCounter) + ':' + nowTag));
        _drbgKey = sha256Sync(mix);
    }

    function drbgFill(arr) {
        let offset = 0;
        while (offset < arr.length) {
            _drbgCounter++;
            const blkInput = new Uint8Array(_drbgKey.length + 8);
            blkInput.set(_drbgKey, 0);
            const dv = new DataView(blkInput.buffer);
            dv.setUint32(_drbgKey.length, Math.floor(_drbgCounter / 4294967296), false);
            dv.setUint32(_drbgKey.length + 4, _drbgCounter >>> 0, false);
            const block = sha256Sync(blkInput);
            const take = Math.min(32, arr.length - offset);
            arr.set(block.subarray(0, take), offset);
            offset += take;
        }
        // Forward secrecy rekey
        _drbgKey = sha256Sync(concatBytes(_drbgKey, utf8Encode('rekey:' + (++_drbgCounter))));
        return arr;
    }

    function hasNativeCsprng() {
        const c = (typeof crypto !== 'undefined' && crypto) || (root && root.crypto);
        if (c && typeof c.getRandomValues === 'function') return true;
        const nc = getNodeCrypto();
        return !!(nc && typeof nc.randomFillSync === 'function');
    }

    function getRandomValues(arr) {
        if (_customRandomProvider) {
            const supplied = toUint8Array(_customRandomProvider(arr.length));
            if (supplied.length !== arr.length) throw new Error('Custom random provider returned wrong byte length');
            arr.set(supplied);
            return arr;
        }
        const c = (typeof crypto !== 'undefined' && crypto) || (root && root.crypto);
        if (c && typeof c.getRandomValues === 'function') {
            return c.getRandomValues(arr);
        }
        const nc = getNodeCrypto();
        if (nc && typeof nc.randomFillSync === 'function') {
            nc.randomFillSync(arr);
            return arr;
        }
        if (_drbgKey) {
            return drbgFill(arr);
        }
        throw new Error('No CSPRNG available. In embedded engines (e.g. Flutter QuickJS), call SalistCore.seedEntropy(bytes) or pass entropyBase64.');
    }

    function randomBytes(length) {
        const out = new Uint8Array(length);
        if (length > 0) getRandomValues(out);
        return out;
    }

    function toUint8Array(input) {
        if (input instanceof Uint8Array) return input;
        if (typeof ArrayBuffer !== 'undefined' && input instanceof ArrayBuffer) return new Uint8Array(input);
        if (typeof ArrayBuffer !== 'undefined' && ArrayBuffer.isView && ArrayBuffer.isView(input)) {
            return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
        }
        if (typeof input === 'string') return utf8Encode(input);
        if (Array.isArray(input)) return new Uint8Array(input);
        throw new TypeError('Expected Uint8Array, ArrayBuffer, string, or byte array');
    }

    function concatBytes() {
        let total = 0;
        for (let i = 0; i < arguments.length; i++) {
            total += arguments[i].length;
        }
        const out = new Uint8Array(total);
        let offset = 0;
        for (let i = 0; i < arguments.length; i++) {
            out.set(arguments[i], offset);
            offset += arguments[i].length;
        }
        return out;
    }

    function constantTimeEqual(a, b) {
        if (a.length !== b.length) return false;
        let diff = 0;
        for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
        return diff === 0;
    }

    function utf8Encode(str) {
        if (typeof str !== 'string') throw new TypeError('utf8Encode expects a string');
        if (typeof TextEncoder !== 'undefined') {
            return new TextEncoder().encode(str);
        }
        const bytes = [];
        for (let i = 0; i < str.length; i++) {
            let cp = str.charCodeAt(i);
            if (cp < 0x80) {
                bytes.push(cp);
            } else if (cp < 0x800) {
                bytes.push(0xC0 | (cp >> 6), 0x80 | (cp & 0x3F));
            } else if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < str.length) {
                const low = str.charCodeAt(i + 1);
                if (low >= 0xDC00 && low <= 0xDFFF) {
                    cp = 0x10000 + (((cp - 0xD800) << 10) | (low - 0xDC00));
                    i++;
                    bytes.push(
                        0xF0 | (cp >> 18),
                        0x80 | ((cp >> 12) & 0x3F),
                        0x80 | ((cp >> 6) & 0x3F),
                        0x80 | (cp & 0x3F)
                    );
                } else {
                    bytes.push(0xEF, 0xBF, 0xBD);
                }
            } else if (cp >= 0xD800 && cp <= 0xDFFF) {
                bytes.push(0xEF, 0xBF, 0xBD);
            } else {
                bytes.push(0xE0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3F), 0x80 | (cp & 0x3F));
            }
        }
        return new Uint8Array(bytes);
    }

    function utf8Decode(bytes) {
        const u8 = toUint8Array(bytes);
        if (typeof TextDecoder !== 'undefined') {
            return new TextDecoder().decode(u8);
        }
        let out = '';
        let i = 0;
        while (i < u8.length) {
            const b0 = u8[i++];
            if (b0 < 0x80) {
                out += String.fromCharCode(b0);
            } else if ((b0 & 0xE0) === 0xC0) {
                const b1 = u8[i++] & 0x3F;
                out += String.fromCharCode(((b0 & 0x1F) << 6) | b1);
            } else if ((b0 & 0xF0) === 0xE0) {
                const b1 = u8[i++] & 0x3F;
                const b2 = u8[i++] & 0x3F;
                out += String.fromCharCode(((b0 & 0x0F) << 12) | (b1 << 6) | b2);
            } else {
                const b1 = u8[i++] & 0x3F;
                const b2 = u8[i++] & 0x3F;
                const b3 = u8[i++] & 0x3F;
                const cp = (((b0 & 0x07) << 18) | (b1 << 12) | (b2 << 6) | b3) - 0x10000;
                out += String.fromCharCode(0xD800 + (cp >> 10), 0xDC00 + (cp & 0x3FF));
            }
        }
        return out;
    }

    const B64_ALPHA = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const B64_REV = (function () {
        const t = new Int16Array(256);
        t.fill(-1);
        for (let i = 0; i < B64_ALPHA.length; i++) t[B64_ALPHA.charCodeAt(i)] = i;
        t[45] = 62; // '-' URL-safe tolerance
        t[95] = 63; // '_' URL-safe tolerance
        return t;
    })();

    function u8b64(bytes) {
        const a = toUint8Array(bytes);
        if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
            return Buffer.from(a.buffer, a.byteOffset, a.byteLength).toString('base64');
        }
        let out = '';
        const len = a.length;
        for (let i = 0; i < len; i += 3) {
            const b0 = a[i];
            const has1 = i + 1 < len;
            const has2 = i + 2 < len;
            const b1 = has1 ? a[i + 1] : 0;
            const b2 = has2 ? a[i + 2] : 0;
            const n = (b0 << 16) | (b1 << 8) | b2;
            out += B64_ALPHA[(n >>> 18) & 63] +
                B64_ALPHA[(n >>> 12) & 63] +
                (has1 ? B64_ALPHA[(n >>> 6) & 63] : '=') +
                (has2 ? B64_ALPHA[n & 63] : '=');
        }
        return out;
    }

    function b64u8(str) {
        if (typeof str !== 'string') throw new TypeError('b64u8 expects a string');
        const clean = str.replace(/\s+/g, '');
        if (clean.length === 0) return new Uint8Array(0);
        if (clean.length % 4 === 1) throw new Error('Invalid Base64 string length');
        const pad = clean.endsWith('==') ? 2 : (clean.endsWith('=') ? 1 : 0);
        const bodyLen = clean.replace(/=+$/, '').length;
        const outLen = Math.floor((bodyLen * 3) / 4);
        const out = new Uint8Array(outLen);
        let j = 0;
        for (let i = 0; i < clean.length; i += 4) {
            const c0 = clean.charCodeAt(i);
            const c1 = clean.charCodeAt(i + 1);
            const c2 = i + 2 < clean.length ? clean.charCodeAt(i + 2) : 61;
            const c3 = i + 3 < clean.length ? clean.charCodeAt(i + 3) : 61;
            const v0 = c0 < 256 ? B64_REV[c0] : -1;
            const v1 = c1 < 256 ? B64_REV[c1] : -1;
            const v2 = c2 === 61 ? 0 : (c2 < 256 ? B64_REV[c2] : -1);
            const v3 = c3 === 61 ? 0 : (c3 < 256 ? B64_REV[c3] : -1);
            if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
                throw new Error('Invalid Base64 character');
            }
            const n = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
            if (j < outLen) out[j++] = (n >>> 16) & 0xFF;
            if (j < outLen && c2 !== 61) out[j++] = (n >>> 8) & 0xFF;
            if (j < outLen && c3 !== 61) out[j++] = n & 0xFF;
        }
        return pad >= 0 ? out : out;
    }

    function bytesToHex(bytes, upper) {
        const u8 = toUint8Array(bytes);
        let s = '';
        for (let i = 0; i < u8.length; i++) {
            s += u8[i].toString(16).padStart(2, '0');
        }
        return upper ? s.toUpperCase() : s;
    }

    function hexToBytes(hex) {
        const clean = String(hex).replace(/^0x/i, '').replace(/\s+/g, '');
        if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
            throw new Error('Invalid hex string');
        }
        const out = new Uint8Array(clean.length / 2);
        for (let i = 0; i < out.length; i++) {
            out[i] = parseInt(clean.substr(i * 2, 2), 16);
        }
        return out;
    }

    function normalizeKeys(keys) {
        if (typeof keys === 'string') {
            const k = keys.trim();
            if (!k) throw new Error('At least one non-empty key is required');
            return [k];
        }
        if (!Array.isArray(keys)) throw new Error('Keys must be a string or an array of strings');
        const list = [];
        for (let i = 0; i < keys.length; i++) {
            const k = String(keys[i] == null ? '' : keys[i]).trim();
            if (k) list.push(k);
        }
        if (list.length === 0) throw new Error('At least one non-empty key is required');
        return list;
    }

    // =========================================================================
    // 2. CRC32 & ZIP ARCHIVE ENGINE (SalistZip)
    // =========================================================================

    const CRC_TABLE = new Int32Array(256);
    for (let i = 0; i < 256; i++) {
        let c = i;
        for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
        CRC_TABLE[i] = c;
    }

    function crc32(buf) {
        const u8 = toUint8Array(buf);
        let crc = -1;
        for (let i = 0; i < u8.length; i++) {
            crc = (crc >>> 8) ^ CRC_TABLE[(crc ^ u8[i]) & 0xFF];
        }
        return (crc ^ (-1)) >>> 0;
    }

    function zipSync(files) {
        if (!files || typeof files !== 'object') throw new TypeError('zipSync expects a map of { name: Uint8Array }');
        const fileEntries = Object.keys(files).map(function (name) {
            const data = toUint8Array(files[name]);
            const nameBytes = utf8Encode(name);
            const crc = crc32(data);
            return { name: name, nameBytes: nameBytes, data: data, crc: crc, size: data.length };
        });

        let offset = 0;
        const localHeaders = [];
        const cdHeaders = [];

        for (let idx = 0; idx < fileEntries.length; idx++) {
            const f = fileEntries[idx];
            const lfh = new Uint8Array(30 + f.nameBytes.length);
            const view = new DataView(lfh.buffer);
            view.setUint32(0, 0x04034b50, true);
            view.setUint16(4, 20, true);
            view.setUint16(6, 0x0800, true);
            view.setUint16(8, 0, true);
            view.setUint16(10, 0, true);
            view.setUint16(12, 0, true);
            view.setUint32(14, f.crc, true);
            view.setUint32(18, f.size, true);
            view.setUint32(22, f.size, true);
            view.setUint16(26, f.nameBytes.length, true);
            view.setUint16(28, 0, true);
            lfh.set(f.nameBytes, 30);

            localHeaders.push({ lfh: lfh, data: f.data, offset: offset });

            const cdh = new Uint8Array(46 + f.nameBytes.length);
            const cview = new DataView(cdh.buffer);
            cview.setUint32(0, 0x02014b50, true);
            cview.setUint16(4, 20, true);
            cview.setUint16(6, 20, true);
            cview.setUint16(8, 0x0800, true);
            cview.setUint16(10, 0, true);
            cview.setUint16(12, 0, true);
            cview.setUint16(14, 0, true);
            cview.setUint32(16, f.crc, true);
            cview.setUint32(20, f.size, true);
            cview.setUint32(24, f.size, true);
            cview.setUint16(28, f.nameBytes.length, true);
            cview.setUint16(30, 0, true);
            cview.setUint16(32, 0, true);
            cview.setUint16(34, 0, true);
            cview.setUint16(36, 0, true);
            cview.setUint32(38, 0, true);
            cview.setUint32(42, offset, true);
            cdh.set(f.nameBytes, 46);

            cdHeaders.push(cdh);
            offset += lfh.length + f.data.length;
        }

        const cdOffset = offset;
        let cdSize = 0;
        for (let i = 0; i < cdHeaders.length; i++) cdSize += cdHeaders[i].length;

        const eocd = new Uint8Array(22);
        const eview = new DataView(eocd.buffer);
        eview.setUint32(0, 0x06054b50, true);
        eview.setUint16(4, 0, true);
        eview.setUint16(6, 0, true);
        eview.setUint16(8, fileEntries.length, true);
        eview.setUint16(10, fileEntries.length, true);
        eview.setUint32(12, cdSize, true);
        eview.setUint32(16, cdOffset, true);
        eview.setUint16(20, 0, true);

        const totalSize = cdOffset + cdSize + 22;
        const zipBuffer = new Uint8Array(totalSize);
        let p = 0;
        for (let i = 0; i < localHeaders.length; i++) {
            const item = localHeaders[i];
            zipBuffer.set(item.lfh, p); p += item.lfh.length;
            zipBuffer.set(item.data, p); p += item.data.length;
        }
        for (let i = 0; i < cdHeaders.length; i++) {
            zipBuffer.set(cdHeaders[i], p); p += cdHeaders[i].length;
        }
        zipBuffer.set(eocd, p);
        return zipBuffer;
    }

    function unzipSync(buf) {
        const u8 = toUint8Array(buf);
        const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
        const files = {};
        let p = 0;
        while (p <= u8.length - 30) {
            if (view.getUint32(p, true) !== 0x04034b50) break;
            const compMethod = view.getUint16(p + 8, true);
            const compSize = view.getUint32(p + 18, true);
            const nameLen = view.getUint16(p + 26, true);
            const extraLen = view.getUint16(p + 28, true);
            const nameBytes = u8.subarray(p + 30, p + 30 + nameLen);
            const name = utf8Decode(nameBytes);
            const dataStart = p + 30 + nameLen + extraLen;
            if (dataStart + compSize > u8.length) throw new Error('Truncated ZIP entry: ' + name);
            const rawSlice = u8.subarray(dataStart, dataStart + compSize);
            if (compMethod === 0) {
                files[name] = new Uint8Array(rawSlice);
            } else if (compMethod === 8) {
                files[name] = inflateRaw(rawSlice);
            } else {
                throw new Error('Unsupported ZIP compression method: ' + compMethod);
            }
            p = dataStart + compSize;
        }
        return files;
    }

    const SalistZip = { zipSync: zipSync, unzipSync: unzipSync, crc32: crc32 };

    // =========================================================================
    // 3. PURE-JS CRYPTOGRAPHIC HASHES, HMAC & PBKDF2
    // =========================================================================

    function md5(input) {
        function add32(a, b) { return (a + b) & 0xFFFFFFFF; }
        function cmn(q, a, b, x, s, t) {
            a = add32(add32(a, q), add32(x, t));
            return add32((a << s) | (a >>> (32 - s)), b);
        }
        function ff(a, b, c, d, x, s, t) { return cmn((b & c) | ((~b) & d), a, b, x, s, t); }
        function gg(a, b, c, d, x, s, t) { return cmn((b & d) | (c & (~d)), a, b, x, s, t); }
        function hh(a, b, c, d, x, s, t) { return cmn(b ^ c ^ d, a, b, x, s, t); }
        function ii(a, b, c, d, x, s, t) { return cmn(c ^ (b | (~d)), a, b, x, s, t); }
        function md5cycle(x, k) {
            let a = x[0], b = x[1], c = x[2], d = x[3];
            a = ff(a, b, c, d, k[0], 7, -680876936); d = ff(d, a, b, c, k[1], 12, -389564586); c = ff(c, d, a, b, k[2], 17, 606105819); b = ff(b, c, d, a, k[3], 22, -1044525330);
            a = ff(a, b, c, d, k[4], 7, -176418897); d = ff(d, a, b, c, k[5], 12, 1200080426); c = ff(c, d, a, b, k[6], 17, -1473231341); b = ff(b, c, d, a, k[7], 22, -45705983);
            a = ff(a, b, c, d, k[8], 7, 1770035416); d = ff(d, a, b, c, k[9], 12, -1958414417); c = ff(c, d, a, b, k[10], 17, -42063); b = ff(b, c, d, a, k[11], 22, -1990404162);
            a = ff(a, b, c, d, k[12], 7, 1804603682); d = ff(d, a, b, c, k[13], 12, -40341101); c = ff(c, d, a, b, k[14], 17, -1502002290); b = ff(b, c, d, a, k[15], 22, 1236535329);
            a = gg(a, b, c, d, k[1], 5, -165796510); d = gg(d, a, b, c, k[6], 9, -1069501632); c = gg(c, d, a, b, k[11], 14, 643717713); b = gg(b, c, d, a, k[0], 20, -373897302);
            a = gg(a, b, c, d, k[5], 5, -701558691); d = gg(d, a, b, c, k[10], 9, 38016083); c = gg(c, d, a, b, k[15], 14, -660478335); b = gg(b, c, d, a, k[4], 20, -405537848);
            a = gg(a, b, c, d, k[9], 5, 568446438); d = gg(d, a, b, c, k[14], 9, -1019803690); c = gg(c, d, a, b, k[3], 14, -187363961); b = gg(b, c, d, a, k[8], 20, 1163531501);
            a = gg(a, b, c, d, k[13], 5, -1444681467); d = gg(d, a, b, c, k[2], 9, -51403784); c = gg(c, d, a, b, k[7], 14, 1735328473); b = gg(b, c, d, a, k[12], 20, -1926607734);
            a = hh(a, b, c, d, k[5], 4, -378558); d = hh(d, a, b, c, k[8], 11, -2022574463); c = hh(c, d, a, b, k[11], 16, 1839030562); b = hh(b, c, d, a, k[14], 23, -35309556);
            a = hh(a, b, c, d, k[1], 4, -1530992060); d = hh(d, a, b, c, k[4], 11, 1272893353); c = hh(c, d, a, b, k[7], 16, -155497632); b = hh(b, c, d, a, k[10], 23, -1094730640);
            a = hh(a, b, c, d, k[13], 4, 681279174); d = hh(d, a, b, c, k[0], 11, -358537222); c = hh(c, d, a, b, k[3], 16, -722521979); b = hh(b, c, d, a, k[6], 23, 76029189);
            a = hh(a, b, c, d, k[9], 4, -640364487); d = hh(d, a, b, c, k[12], 11, -421815835); c = hh(c, d, a, b, k[15], 16, 530742520); b = hh(b, c, d, a, k[2], 23, -995338651);
            a = ii(a, b, c, d, k[0], 6, -198630844); d = ii(d, a, b, c, k[7], 10, 1126891415); c = ii(c, d, a, b, k[14], 15, -1416354905); b = ii(b, c, d, a, k[5], 21, -57434055);
            a = ii(a, b, c, d, k[12], 6, 1700485571); d = ii(d, a, b, c, k[3], 10, -1894986606); c = ii(c, d, a, b, k[10], 15, -1051523); b = ii(b, c, d, a, k[1], 21, -2054922799);
            a = ii(a, b, c, d, k[8], 6, 1873313359); d = ii(d, a, b, c, k[15], 10, -30611744); c = ii(c, d, a, b, k[6], 15, -1560198380); b = ii(b, c, d, a, k[13], 21, 1309151649);
            a = ii(a, b, c, d, k[4], 6, -145523070); d = ii(d, a, b, c, k[11], 10, -1120210379); c = ii(c, d, a, b, k[2], 15, 718787259); b = ii(b, c, d, a, k[9], 21, -343485551);
            x[0] = add32(a, x[0]); x[1] = add32(b, x[1]); x[2] = add32(c, x[2]); x[3] = add32(d, x[3]);
        }

        const bytes = toUint8Array(input);
        const n = bytes.length;
        const state = [1732584193, -271733879, -1732584194, 271733878];
        const blk = new Int32Array(16);
        let i = 0;
        for (; i + 64 <= n; i += 64) {
            for (let j = 0; j < 16; j++) {
                const o = i + (j << 2);
                blk[j] = bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24);
            }
            md5cycle(state, blk);
        }
        const tail = new Int32Array(16);
        let r = 0;
        for (; i < n; i++, r++) {
            tail[r >> 2] |= bytes[i] << ((r % 4) << 3);
        }
        tail[r >> 2] |= 0x80 << ((r % 4) << 3);
        if (r > 55) {
            md5cycle(state, tail);
            tail.fill(0);
        }
        const bitLenLo = (n * 8) >>> 0;
        const bitLenHi = Math.floor((n * 8) / 4294967296) >>> 0;
        tail[14] = bitLenLo | 0;
        tail[15] = bitLenHi | 0;
        md5cycle(state, tail);

        const hexChr = '0123456789abcdef';
        let out = '';
        for (let k = 0; k < 4; k++) {
            const v = state[k];
            for (let j = 0; j < 4; j++) {
                out += hexChr[(v >> (j * 8 + 4)) & 0x0F] + hexChr[(v >> (j * 8)) & 0x0F];
            }
        }
        return out;
    }

    // --- Pure-JS SHA-1 (FIPS 180-4) ---
    function sha1Sync(input) {
        const data = toUint8Array(input);
        const len = data.length;
        const totalLen = Math.ceil((len + 9) / 64) * 64;
        const padded = new Uint8Array(totalLen);
        padded.set(data, 0);
        padded[len] = 0x80;
        const bitLenHi = Math.floor((len * 8) / 4294967296);
        const bitLenLo = (len * 8) >>> 0;
        const dv = new DataView(padded.buffer);
        dv.setUint32(totalLen - 8, bitLenHi, false);
        dv.setUint32(totalLen - 4, bitLenLo, false);

        let h0 = 0x67452301 | 0;
        let h1 = 0xEFCDAB89 | 0;
        let h2 = 0x98BADCFE | 0;
        let h3 = 0x10325476 | 0;
        let h4 = 0xC3D2E1F0 | 0;
        const w = new Int32Array(80);

        for (let off = 0; off < totalLen; off += 64) {
            for (let i = 0; i < 16; i++) w[i] = dv.getInt32(off + i * 4, false);
            for (let i = 16; i < 80; i++) {
                const t = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
                w[i] = (t << 1) | (t >>> 31);
            }
            let a = h0, b = h1, c = h2, d = h3, e = h4;
            for (let i = 0; i < 80; i++) {
                let f, k;
                if (i < 20) {
                    f = (b & c) | ((~b) & d);
                    k = 0x5A827999 | 0;
                } else if (i < 40) {
                    f = b ^ c ^ d;
                    k = 0x6ED9EBA1 | 0;
                } else if (i < 60) {
                    f = (b & c) | (b & d) | (c & d);
                    k = 0x8F1BBCDC | 0;
                } else {
                    f = b ^ c ^ d;
                    k = 0xCA62C1D6 | 0;
                }
                const temp = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0;
                e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = temp;
            }
            h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
        }
        const out = new Uint8Array(20);
        const odv = new DataView(out.buffer);
        odv.setInt32(0, h0, false); odv.setInt32(4, h1, false); odv.setInt32(8, h2, false);
        odv.setInt32(12, h3, false); odv.setInt32(16, h4, false);
        return out;
    }

    // --- Pure-JS SHA-256 (FIPS 180-4) with reusable compression state for fast PBKDF2 ---
    const SHA256_K = new Uint32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);
    const SHA256_IV = new Uint32Array([
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]);
    const _sha256W = new Uint32Array(64);

    function sha256Compress(state, block, off) {
        const w = _sha256W;
        for (let i = 0; i < 16; i++) {
            const p = off + (i << 2);
            w[i] = ((block[p] << 24) | (block[p + 1] << 16) | (block[p + 2] << 8) | block[p + 3]) >>> 0;
        }
        for (let i = 16; i < 64; i++) {
            const s0w = w[i - 15];
            const s0 = ((s0w >>> 7) | (s0w << 25)) ^ ((s0w >>> 18) | (s0w << 14)) ^ (s0w >>> 3);
            const s1w = w[i - 2];
            const s1 = ((s1w >>> 17) | (s1w << 15)) ^ ((s1w >>> 19) | (s1w << 13)) ^ (s1w >>> 10);
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
        }
        let a = state[0], b = state[1], c = state[2], d = state[3];
        let e = state[4], f = state[5], g = state[6], h = state[7];
        for (let i = 0; i < 64; i++) {
            const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
            const ch = (e & f) ^ ((~e) & g);
            const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
            const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
            const maj = (a & b) ^ (a & c) ^ (b & c);
            const temp2 = (S0 + maj) >>> 0;
            h = g; g = f; f = e; e = (d + temp1) >>> 0;
            d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
        }
        state[0] = (state[0] + a) >>> 0; state[1] = (state[1] + b) >>> 0;
        state[2] = (state[2] + c) >>> 0; state[3] = (state[3] + d) >>> 0;
        state[4] = (state[4] + e) >>> 0; state[5] = (state[5] + f) >>> 0;
        state[6] = (state[6] + g) >>> 0; state[7] = (state[7] + h) >>> 0;
    }

    function sha256Sync(input) {
        const data = toUint8Array(input);
        const len = data.length;
        const state = new Uint32Array(SHA256_IV);
        let off = 0;
        while (off + 64 <= len) {
            sha256Compress(state, data, off);
            off += 64;
        }
        const rem = len - off;
        const tail = new Uint8Array(rem >= 56 ? 128 : 64);
        tail.set(data.subarray(off), 0);
        tail[rem] = 0x80;
        const dv = new DataView(tail.buffer);
        const bitLenHi = Math.floor((len * 8) / 4294967296);
        const bitLenLo = (len * 8) >>> 0;
        dv.setUint32(tail.length - 8, bitLenHi, false);
        dv.setUint32(tail.length - 4, bitLenLo, false);
        sha256Compress(state, tail, 0);
        if (tail.length === 128) sha256Compress(state, tail, 64);

        const out = new Uint8Array(32);
        const odv = new DataView(out.buffer);
        for (let i = 0; i < 8; i++) odv.setUint32(i * 4, state[i], false);
        return out;
    }

    // --- Pure-JS SHA-512 (FIPS 180-4) ---
    const SHA512_K = [
        0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
        0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
        0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
        0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
        0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
        0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
        0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
        0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
        0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
        0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
        0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
        0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
        0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
        0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
        0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
        0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
        0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
        0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
        0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
        0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n
    ];
    const M64 = 0xFFFFFFFFFFFFFFFFn;
    function rotr64(x, n) { return ((x >> BigInt(n)) | (x << BigInt(64 - n))) & M64; }

    function sha512Sync(input) {
        const data = toUint8Array(input);
        const len = data.length;
        const totalLen = Math.ceil((len + 17) / 128) * 128;
        const padded = new Uint8Array(totalLen);
        padded.set(data, 0);
        padded[len] = 0x80;
        const bitLen = BigInt(len) * 8n;
        const dv = new DataView(padded.buffer);
        dv.setUint32(totalLen - 8, Number((bitLen >> 32n) & 0xFFFFFFFFn), false);
        dv.setUint32(totalLen - 4, Number(bitLen & 0xFFFFFFFFn), false);

        const H = [
            0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
            0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n
        ];
        const w = new Array(80);

        for (let off = 0; off < totalLen; off += 128) {
            for (let i = 0; i < 16; i++) {
                const hi = BigInt(dv.getUint32(off + i * 8, false));
                const lo = BigInt(dv.getUint32(off + i * 8 + 4, false));
                w[i] = (hi << 32n) | lo;
            }
            for (let i = 16; i < 80; i++) {
                const x15 = w[i - 15];
                const s0 = rotr64(x15, 1) ^ rotr64(x15, 8) ^ (x15 >> 7n);
                const x2 = w[i - 2];
                const s1 = rotr64(x2, 19) ^ rotr64(x2, 61) ^ (x2 >> 6n);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & M64;
            }
            let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
            for (let i = 0; i < 80; i++) {
                const S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
                const ch = (e & f) ^ ((~e & M64) & g);
                const temp1 = (h + S1 + ch + SHA512_K[i] + w[i]) & M64;
                const S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const temp2 = (S0 + maj) & M64;
                h = g; g = f; f = e; e = (d + temp1) & M64;
                d = c; c = b; b = a; a = (temp1 + temp2) & M64;
            }
            H[0] = (H[0] + a) & M64; H[1] = (H[1] + b) & M64; H[2] = (H[2] + c) & M64; H[3] = (H[3] + d) & M64;
            H[4] = (H[4] + e) & M64; H[5] = (H[5] + f) & M64; H[6] = (H[6] + g) & M64; H[7] = (H[7] + h) & M64;
        }
        const out = new Uint8Array(64);
        const odv = new DataView(out.buffer);
        for (let i = 0; i < 8; i++) {
            odv.setUint32(i * 8, Number((H[i] >> 32n) & 0xFFFFFFFFn), false);
            odv.setUint32(i * 8 + 4, Number(H[i] & 0xFFFFFFFFn), false);
        }
        return out;
    }

    // --- Pure-JS HMAC-SHA256 & Optimized PBKDF2-HMAC-SHA256 ---
    function hmacSha256Context(keyBytes) {
        const key = keyBytes.length > 64 ? sha256Sync(keyBytes) : keyBytes;
        const ipadBlock = new Uint8Array(64);
        const opadBlock = new Uint8Array(64);
        ipadBlock.fill(0x36);
        opadBlock.fill(0x5c);
        for (let i = 0; i < key.length; i++) {
            ipadBlock[i] ^= key[i];
            opadBlock[i] ^= key[i];
        }
        const innerInit = new Uint32Array(SHA256_IV);
        sha256Compress(innerInit, ipadBlock, 0);
        const outerInit = new Uint32Array(SHA256_IV);
        sha256Compress(outerInit, opadBlock, 0);
        return { innerInit: innerInit, outerInit: outerInit };
    }

    function hmacSha256Fast32(ctx, data32, outWords) {
        const innerState = new Uint32Array(ctx.innerInit);
        const innerBlk = new Uint8Array(64);
        innerBlk.set(data32, 0);
        innerBlk[32] = 0x80;
        innerBlk[62] = 0x03; // (64 + 32) * 8 = 768 = 0x0300
        innerBlk[63] = 0x00;
        sha256Compress(innerState, innerBlk, 0);

        const outerBlk = new Uint8Array(64);
        for (let i = 0; i < 8; i++) {
            const v = innerState[i];
            outerBlk[i * 4] = (v >>> 24) & 0xFF;
            outerBlk[i * 4 + 1] = (v >>> 16) & 0xFF;
            outerBlk[i * 4 + 2] = (v >>> 8) & 0xFF;
            outerBlk[i * 4 + 3] = v & 0xFF;
        }
        outerBlk[32] = 0x80;
        outerBlk[62] = 0x03;
        outerBlk[63] = 0x00;
        const outerState = new Uint32Array(ctx.outerInit);
        sha256Compress(outerState, outerBlk, 0);
        for (let i = 0; i < 8; i++) outWords[i] = outerState[i];
    }

    function hmacSha256Sync(key, data) {
        const keyBytes = toUint8Array(key);
        const dataBytes = toUint8Array(data);
        const ctx = hmacSha256Context(keyBytes);

        // Inner hash
        const innerState = new Uint32Array(ctx.innerInit);
        let off = 0;
        while (off + 64 <= dataBytes.length) {
            sha256Compress(innerState, dataBytes, off);
            off += 64;
        }
        const rem = dataBytes.length - off;
        const tail = new Uint8Array(rem >= 56 ? 128 : 64);
        tail.set(dataBytes.subarray(off), 0);
        tail[rem] = 0x80;
        const totalBits = (64 + dataBytes.length) * 8;
        const dv = new DataView(tail.buffer);
        dv.setUint32(tail.length - 8, Math.floor(totalBits / 4294967296), false);
        dv.setUint32(tail.length - 4, totalBits >>> 0, false);
        sha256Compress(innerState, tail, 0);
        if (tail.length === 128) sha256Compress(innerState, tail, 64);

        // Outer hash
        const outerBlk = new Uint8Array(64);
        for (let i = 0; i < 8; i++) {
            const v = innerState[i];
            outerBlk[i * 4] = (v >>> 24) & 0xFF;
            outerBlk[i * 4 + 1] = (v >>> 16) & 0xFF;
            outerBlk[i * 4 + 2] = (v >>> 8) & 0xFF;
            outerBlk[i * 4 + 3] = v & 0xFF;
        }
        outerBlk[32] = 0x80;
        outerBlk[62] = 0x03;
        outerBlk[63] = 0x00;
        const outerState = new Uint32Array(ctx.outerInit);
        sha256Compress(outerState, outerBlk, 0);

        const out = new Uint8Array(32);
        const odv = new DataView(out.buffer);
        for (let i = 0; i < 8; i++) odv.setUint32(i * 4, outerState[i], false);
        return out;
    }

    function pbkdf2Sha256Sync(password, salt, iterations, dkLen) {
        const nc = getNodeCrypto();
        if (nc && typeof nc.pbkdf2Sync === 'function') {
            return new Uint8Array(nc.pbkdf2Sync(toUint8Array(password), toUint8Array(salt), iterations, dkLen, 'sha256'));
        }
        const passBytes = toUint8Array(password);
        const saltBytes = toUint8Array(salt);
        const ctx = hmacSha256Context(passBytes);
        const numBlocks = Math.ceil(dkLen / 32);
        const out = new Uint8Array(numBlocks * 32);
        const uBytes = new Uint8Array(32);
        const uWords = new Uint32Array(8);
        const accWords = new Uint32Array(8);

        for (let blockIdx = 1; blockIdx <= numBlocks; blockIdx++) {
            const initInput = new Uint8Array(saltBytes.length + 4);
            initInput.set(saltBytes, 0);
            initInput[saltBytes.length] = (blockIdx >>> 24) & 0xFF;
            initInput[saltBytes.length + 1] = (blockIdx >>> 16) & 0xFF;
            initInput[saltBytes.length + 2] = (blockIdx >>> 8) & 0xFF;
            initInput[saltBytes.length + 3] = blockIdx & 0xFF;

            const u1 = hmacSha256Sync(passBytes, initInput);
            uBytes.set(u1, 0);
            for (let k = 0; k < 8; k++) {
                accWords[k] = ((uBytes[k * 4] << 24) | (uBytes[k * 4 + 1] << 16) | (uBytes[k * 4 + 2] << 8) | uBytes[k * 4 + 3]) >>> 0;
            }
            for (let iter = 1; iter < iterations; iter++) {
                hmacSha256Fast32(ctx, uBytes, uWords);
                for (let k = 0; k < 8; k++) {
                    const w = uWords[k];
                    accWords[k] = (accWords[k] ^ w) >>> 0;
                    uBytes[k * 4] = (w >>> 24) & 0xFF;
                    uBytes[k * 4 + 1] = (w >>> 16) & 0xFF;
                    uBytes[k * 4 + 2] = (w >>> 8) & 0xFF;
                    uBytes[k * 4 + 3] = w & 0xFF;
                }
            }
            const base = (blockIdx - 1) * 32;
            for (let k = 0; k < 8; k++) {
                const v = accWords[k];
                out[base + k * 4] = (v >>> 24) & 0xFF;
                out[base + k * 4 + 1] = (v >>> 16) & 0xFF;
                out[base + k * 4 + 2] = (v >>> 8) & 0xFF;
                out[base + k * 4 + 3] = v & 0xFF;
            }
        }
        return out.subarray(0, dkLen);
    }

    // Async digest helpers (WebCrypto -> Node crypto -> pure-JS)
    async function digestBytes(algo, input) {
        const data = toUint8Array(input);
        const subtle = getSubtleCrypto();
        if (subtle) {
            const buf = await subtle.digest(algo, data);
            return new Uint8Array(buf);
        }
        const nc = getNodeCrypto();
        if (nc) {
            const name = algo.toLowerCase().replace('-', '');
            return new Uint8Array(nc.createHash(name).update(data).digest());
        }
        if (algo === 'SHA-1') return sha1Sync(data);
        if (algo === 'SHA-256') return sha256Sync(data);
        if (algo === 'SHA-512') return sha512Sync(data);
        throw new Error('Unsupported digest algorithm: ' + algo);
    }

    async function sha1(input) { return bytesToHex(await digestBytes('SHA-1', input)); }
    async function sha256(input) { return bytesToHex(await digestBytes('SHA-256', input)); }
    async function sha512(input) { return bytesToHex(await digestBytes('SHA-512', input)); }

    async function digestAll(input) {
        const bytes = toUint8Array(input);
        const results = await Promise.all([
            sha1(bytes),
            sha256(bytes),
            sha512(bytes)
        ]);
        return {
            md5: md5(bytes),
            sha1: results[0],
            sha256: results[1],
            sha512: results[2]
        };
    }

    function digestAllSync(input) {
        const bytes = toUint8Array(input);
        const nc = getNodeCrypto();
        if (nc) {
            return {
                md5: md5(bytes),
                sha1: nc.createHash('sha1').update(bytes).digest('hex'),
                sha256: nc.createHash('sha256').update(bytes).digest('hex'),
                sha512: nc.createHash('sha512').update(bytes).digest('hex')
            };
        }
        return {
            md5: md5(bytes),
            sha1: bytesToHex(sha1Sync(bytes)),
            sha256: bytesToHex(sha256Sync(bytes)),
            sha512: bytesToHex(sha512Sync(bytes))
        };
    }

    // =========================================================================
    // 4. PURE-JS AES-256-GCM (FIPS 197 + NIST SP 800-38D)
    // =========================================================================

    const AES_SBOX = new Uint8Array([
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
        0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
        0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
        0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
        0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
        0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
        0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
        0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
        0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
        0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
        0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
        0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
        0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
        0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
        0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
    ]);
    const AES_RCON = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

    function aes256ExpandKey(key32) {
        if (key32.length !== 32) throw new Error('AES-256 requires a 32-byte key');
        const rk = new Uint8Array(240); // 15 round keys * 16 bytes
        rk.set(key32, 0);
        let bytesGenerated = 32;
        let rconIter = 1;
        const temp = new Uint8Array(4);
        while (bytesGenerated < 240) {
            for (let i = 0; i < 4; i++) temp[i] = rk[bytesGenerated - 4 + i];
            if (bytesGenerated % 32 === 0) {
                const t = temp[0];
                temp[0] = AES_SBOX[temp[1]] ^ AES_RCON[rconIter++];
                temp[1] = AES_SBOX[temp[2]];
                temp[2] = AES_SBOX[temp[3]];
                temp[3] = AES_SBOX[t];
            } else if (bytesGenerated % 32 === 16) {
                temp[0] = AES_SBOX[temp[0]];
                temp[1] = AES_SBOX[temp[1]];
                temp[2] = AES_SBOX[temp[2]];
                temp[3] = AES_SBOX[temp[3]];
            }
            for (let i = 0; i < 4; i++) {
                rk[bytesGenerated] = rk[bytesGenerated - 32] ^ temp[i];
                bytesGenerated++;
            }
        }
        return rk;
    }

    function aesXtime(a) {
        return ((a << 1) ^ ((a & 0x80) ? 0x1b : 0)) & 0xFF;
    }

    function aes256EncryptBlock(input16, rk, out16) {
        const s = new Uint8Array(16);
        for (let i = 0; i < 16; i++) s[i] = input16[i] ^ rk[i];

        for (let round = 1; round <= 14; round++) {
            // SubBytes
            for (let i = 0; i < 16; i++) s[i] = AES_SBOX[s[i]];

            // ShiftRows (column-major state: idx = col*4 + row)
            let t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
            t = s[2]; s[2] = s[10]; s[10] = t;
            t = s[6]; s[6] = s[14]; s[14] = t;
            t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;

            // MixColumns (skip on round 14)
            if (round < 14) {
                for (let c = 0; c < 16; c += 4) {
                    const a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
                    const xorAll = a0 ^ a1 ^ a2 ^ a3;
                    s[c] = a0 ^ xorAll ^ aesXtime(a0 ^ a1);
                    s[c + 1] = a1 ^ xorAll ^ aesXtime(a1 ^ a2);
                    s[c + 2] = a2 ^ xorAll ^ aesXtime(a2 ^ a3);
                    s[c + 3] = a3 ^ xorAll ^ aesXtime(a3 ^ a0);
                }
            }

            // AddRoundKey
            const rkOff = round * 16;
            for (let i = 0; i < 16; i++) s[i] ^= rk[rkOff + i];
        }
        if (out16) {
            out16.set(s, 0);
            return out16;
        }
        return s;
    }

    function gf128Mul(x, y) {
        const z = new Uint8Array(16);
        const v = new Uint8Array(x);
        for (let i = 0; i < 128; i++) {
            if ((y[i >> 3] >> (7 - (i & 7))) & 1) {
                for (let k = 0; k < 16; k++) z[k] ^= v[k];
            }
            const lsb = v[15] & 1;
            for (let k = 15; k > 0; k--) {
                v[k] = (v[k] >>> 1) | ((v[k - 1] & 1) << 7);
            }
            v[0] = v[0] >>> 1;
            if (lsb) v[0] ^= 0xE1;
        }
        return z;
    }

    function ghash(h, aad, cipher) {
        let y = new Uint8Array(16);
        function feedPadded(buf) {
            for (let off = 0; off < buf.length; off += 16) {
                const end = Math.min(off + 16, buf.length);
                for (let i = 0; i < end - off; i++) y[i] ^= buf[off + i];
                y = gf128Mul(y, h);
            }
        }
        if (aad && aad.length) feedPadded(aad);
        if (cipher && cipher.length) feedPadded(cipher);

        const lenBlock = new Uint8Array(16);
        const dv = new DataView(lenBlock.buffer);
        const aadBits = (aad ? aad.length : 0) * 8;
        const cBits = (cipher ? cipher.length : 0) * 8;
        dv.setUint32(0, Math.floor(aadBits / 4294967296), false);
        dv.setUint32(4, aadBits >>> 0, false);
        dv.setUint32(8, Math.floor(cBits / 4294967296), false);
        dv.setUint32(12, cBits >>> 0, false);
        for (let i = 0; i < 16; i++) y[i] ^= lenBlock[i];
        return gf128Mul(y, h);
    }

    function gcmInc32(cb) {
        for (let i = 15; i >= 12; i--) {
            cb[i] = (cb[i] + 1) & 0xFF;
            if (cb[i] !== 0) break;
        }
    }

    function gcmComputeJ0(h, iv) {
        if (iv.length === 12) {
            const j0 = new Uint8Array(16);
            j0.set(iv, 0);
            j0[15] = 1;
            return j0;
        }
        return ghash(h, null, iv);
    }

    function gcmGctr(rk, icb, input) {
        const out = new Uint8Array(input.length);
        const cb = new Uint8Array(icb);
        const keystream = new Uint8Array(16);
        for (let off = 0; off < input.length; off += 16) {
            aes256EncryptBlock(cb, rk, keystream);
            const n = Math.min(16, input.length - off);
            for (let i = 0; i < n; i++) out[off + i] = input[off + i] ^ keystream[i];
            gcmInc32(cb);
        }
        return out;
    }

    function aes256GcmEncryptPure(plainBytes, key32, iv, aad) {
        const rk = aes256ExpandKey(key32);
        const h = aes256EncryptBlock(new Uint8Array(16), rk);
        const j0 = gcmComputeJ0(h, iv);
        const icb = new Uint8Array(j0);
        gcmInc32(icb);
        const ciphertext = gcmGctr(rk, icb, plainBytes);
        const s = ghash(h, aad || null, ciphertext);
        const tag = gcmGctr(rk, j0, s);
        return concatBytes(ciphertext, tag);
    }

    function aes256GcmDecryptPure(cipherAndTag, key32, iv, aad) {
        if (cipherAndTag.length < 16) throw new Error('Invalid AES-GCM ciphertext: too short');
        const cipherBytes = cipherAndTag.subarray(0, cipherAndTag.length - 16);
        const expectedTag = cipherAndTag.subarray(cipherAndTag.length - 16);
        const rk = aes256ExpandKey(key32);
        const h = aes256EncryptBlock(new Uint8Array(16), rk);
        const j0 = gcmComputeJ0(h, iv);
        const s = ghash(h, aad || null, cipherBytes);
        const computedTag = gcmGctr(rk, j0, s);
        if (!constantTimeEqual(computedTag, expectedTag)) {
            throw new Error('AES-GCM authentication failed');
        }
        const icb = new Uint8Array(j0);
        gcmInc32(icb);
        return gcmGctr(rk, icb, cipherBytes);
    }

    // =========================================================================
    // 5. STREAM CIPHER (SC), COMPACT CIPHER, LEGACY CIPHER & V4 AEAD
    // =========================================================================

    class SC {
        constructor(k) {
            this.k = BigInt(k);
            this.s = this.init();
        }
        init() {
            const s = new Array(256);
            for (let i = 0; i < 256; i++) s[i] = i;
            let j = 0;
            let k = this.k;
            for (let i = 0; i < 256; i++) {
                j = (j + s[i] + Number(k & 0xFFn)) % 256;
                k = k >> 8n;
                const tmp = s[i]; s[i] = s[j]; s[j] = tmp;
            }
            return s;
        }
        prga(n) {
            const s = this.s.slice();
            let i = 0, j = 0;
            const o = new Uint8Array(n);
            for (let c = 0; c < n; c++) {
                i = (i + 1) % 256;
                j = (j + s[i]) % 256;
                const tmp = s[i]; s[i] = s[j]; s[j] = tmp;
                o[c] = s[(s[i] + s[j]) % 256];
            }
            return o;
        }
        enc(d) {
            const b = typeof d === 'string' ? utf8Encode(d) : toUint8Array(d);
            const k = this.prga(b.length);
            const r = new Uint8Array(b.length);
            for (let i = 0; i < b.length; i++) r[i] = b[i] ^ k[i];
            return r;
        }
        dec(d) { return this.enc(d); }
    }

    function deriveCompactKeyBig(keyStr) {
        let keyBig = 0n;
        for (let i = 0; i < keyStr.length; i++) {
            keyBig = (keyBig << 5n) - keyBig + BigInt(keyStr.charCodeAt(i));
        }
        return keyBig || 123456789n;
    }

    function compactEncrypt(plainBytes, keys) {
        const input = toUint8Array(plainBytes);
        const keyList = normalizeKeys(keys);
        let data = input;
        for (let idx = 0; idx < keyList.length; idx++) {
            const sc = new SC(deriveCompactKeyBig(keyList[idx]));
            data = sc.enc(data);
        }
        const crc = crc32(input) & 0xFFFF;
        const res = new Uint8Array(data.length + 2);
        res.set(data, 0);
        res[data.length] = (crc >> 8) & 0xFF;
        res[data.length + 1] = crc & 0xFF;
        return res;
    }

    function compactDecrypt(cipherWithCrc, keys) {
        const input = toUint8Array(cipherWithCrc);
        if (input.length < 2) throw new Error('Compact ciphertext too short');
        const keyList = normalizeKeys(keys);
        const dataLen = input.length - 2;
        const cipherBytes = input.subarray(0, dataLen);
        const expectedCrc = (input[dataLen] << 8) | input[dataLen + 1];

        let data = cipherBytes;
        for (let i = keyList.length - 1; i >= 0; i--) {
            const sc = new SC(deriveCompactKeyBig(keyList[i]));
            data = sc.dec(data);
        }
        const calcCrc = crc32(data) & 0xFFFF;
        return { data: data, verified: calcCrc === expectedCrc };
    }

    function mEncLegacy(data, keys) {
        const keyList = normalizeKeys(keys);
        let r = typeof data === 'string' ? utf8Encode(data) : toUint8Array(data);
        for (let i = 0; i < keyList.length; i++) {
            const c = new SC(BigInt(keyList[i]));
            r = c.enc(r);
        }
        return r;
    }

    function mDecLegacy(data, keys) {
        const keyList = normalizeKeys(keys);
        let r = toUint8Array(data);
        for (let i = keyList.length - 1; i >= 0; i--) {
            const c = new SC(BigInt(keyList[i]));
            r = c.dec(r);
        }
        return r;
    }

    // --- V4 AES-256-GCM + PBKDF2 (250,000 iterations) ---
    async function deriveKeyWebCrypto(password, salt) {
        const subtle = getSubtleCrypto();
        const keyMaterial = await subtle.importKey(
            'raw', utf8Encode(password), { name: 'PBKDF2' }, false, ['deriveKey']
        );
        return subtle.deriveKey(
            { name: 'PBKDF2', salt: salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
            keyMaterial, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
        );
    }

    async function aesGcmEncrypt(plainBytes, password, options) {
        const plain = toUint8Array(plainBytes);
        const iterations = (options && options.iterations) || PBKDF2_ITERATIONS;
        const salt = randomBytes(16);
        const iv = randomBytes(12);
        let cipherBytes;

        const subtle = getSubtleCrypto();
        if (subtle && iterations === PBKDF2_ITERATIONS) {
            const key = await deriveKeyWebCrypto(password, salt);
            const buf = await subtle.encrypt({ name: 'AES-GCM', iv: iv }, key, plain);
            cipherBytes = new Uint8Array(buf);
        } else {
            cipherBytes = aesGcmEncryptRawCipher(plain, password, salt, iv, iterations);
        }

        const magic = utf8Encode(MARKER_V4);
        const result = new Uint8Array(8 + 16 + 12 + cipherBytes.length);
        result.set(magic, 0);
        result.set(salt, 8);
        result.set(iv, 24);
        result.set(cipherBytes, 36);
        return result;
    }

    function aesGcmEncryptRawCipher(plain, password, salt, iv, iterations) {
        const key32 = pbkdf2Sha256Sync(utf8Encode(password), salt, iterations || PBKDF2_ITERATIONS, 32);
        const nc = getNodeCrypto();
        if (nc && typeof nc.createCipheriv === 'function') {
            const cipher = nc.createCipheriv('aes-256-gcm', key32, iv);
            const enc = cipher.update(plain);
            const fin = cipher.final();
            const tag = cipher.getAuthTag();
            return concatBytes(new Uint8Array(enc), new Uint8Array(fin), new Uint8Array(tag));
        }
        return aes256GcmEncryptPure(plain, key32, iv, null);
    }

    function aesGcmDecryptRawCipher(cipherAndTag, password, salt, iv, iterations) {
        if (cipherAndTag.length < 16) throw new Error('Invalid V4 ciphertext');
        const key32 = pbkdf2Sha256Sync(utf8Encode(password), salt, iterations || PBKDF2_ITERATIONS, 32);
        const nc = getNodeCrypto();
        if (nc && typeof nc.createDecipheriv === 'function') {
            const ct = cipherAndTag.subarray(0, cipherAndTag.length - 16);
            const tag = cipherAndTag.subarray(cipherAndTag.length - 16);
            const decipher = nc.createDecipheriv('aes-256-gcm', key32, iv);
            decipher.setAuthTag(tag);
            const dec = decipher.update(ct);
            const fin = decipher.final();
            return concatBytes(new Uint8Array(dec), new Uint8Array(fin));
        }
        return aes256GcmDecryptPure(cipherAndTag, key32, iv, null);
    }

    async function aesGcmDecrypt(containerBytes, password, options) {
        const container = toUint8Array(containerBytes);
        if (container.length < 36 + 16) throw new Error('Invalid V4 Container: too short');
        const magicStr = utf8Decode(container.subarray(0, 8));
        if (magicStr !== MARKER_V4) throw new Error('Invalid V4 Container');
        const salt = container.subarray(8, 24);
        const iv = container.subarray(24, 36);
        const cipherBytes = container.subarray(36);
        const iterations = (options && options.iterations) || PBKDF2_ITERATIONS;

        const subtle = getSubtleCrypto();
        if (subtle && iterations === PBKDF2_ITERATIONS) {
            const key = await deriveKeyWebCrypto(password, salt);
            const plainBuffer = await subtle.decrypt({ name: 'AES-GCM', iv: iv }, key, cipherBytes);
            return new Uint8Array(plainBuffer);
        }
        return aesGcmDecryptRawCipher(cipherBytes, password, salt, iv, iterations);
    }

    function aesGcmEncryptSync(plainBytes, password, options) {
        const plain = toUint8Array(plainBytes);
        const iterations = (options && options.iterations) || PBKDF2_ITERATIONS;
        const salt = randomBytes(16);
        const iv = randomBytes(12);
        const cipherBytes = aesGcmEncryptRawCipher(plain, password, salt, iv, iterations);
        const result = new Uint8Array(36 + cipherBytes.length);
        result.set(utf8Encode(MARKER_V4), 0);
        result.set(salt, 8);
        result.set(iv, 24);
        result.set(cipherBytes, 36);
        return result;
    }

    function aesGcmDecryptSync(containerBytes, password, options) {
        const container = toUint8Array(containerBytes);
        if (container.length < 52) throw new Error('Invalid V4 Container: too short');
        if (utf8Decode(container.subarray(0, 8)) !== MARKER_V4) throw new Error('Invalid V4 Container');
        const salt = container.subarray(8, 24);
        const iv = container.subarray(24, 36);
        const cipherBytes = container.subarray(36);
        return aesGcmDecryptRawCipher(cipherBytes, password, salt, iv, (options && options.iterations) || PBKDF2_ITERATIONS);
    }

    function multiLayerJsEncrypt(plainBytes, keys) {
        const enc = compactEncrypt(plainBytes, keys);
        return concatBytes(utf8Encode(MARKER_JS), enc);
    }

    async function multiLayerV4Encrypt(plainBytes, keys, options) {
        const keyList = normalizeKeys(keys);
        let data = toUint8Array(plainBytes);
        if (options && options.mode === 'js') {
            return multiLayerJsEncrypt(data, keyList);
        }
        for (let i = 0; i < keyList.length; i++) {
            data = await aesGcmEncrypt(data, keyList[i], options);
        }
        return data;
    }

    function multiLayerV4EncryptSync(plainBytes, keys, options) {
        const keyList = normalizeKeys(keys);
        let data = toUint8Array(plainBytes);
        if (options && options.mode === 'js') {
            return multiLayerJsEncrypt(data, keyList);
        }
        for (let i = 0; i < keyList.length; i++) {
            data = aesGcmEncryptSync(data, keyList[i], options);
        }
        return data;
    }

    async function multiLayerV4Decrypt(cipherBytes, keys, options) {
        const container = toUint8Array(cipherBytes);
        if (container.length < 8) throw new Error('Invalid container format');
        const keyList = normalizeKeys(keys);
        const magicStr = utf8Decode(container.subarray(0, 8));
        if (magicStr === MARKER_JS) {
            const res = compactDecrypt(container.subarray(8), keyList);
            if (!res.verified) throw new Error('Authentication failed or incorrect key');
            return res.data;
        }
        if (magicStr !== MARKER_V4) throw new Error('Invalid container format');
        let data = container;
        for (let i = keyList.length - 1; i >= 0; i--) {
            data = await aesGcmDecrypt(data, keyList[i], options);
        }
        return data;
    }

    function multiLayerV4DecryptSync(cipherBytes, keys, options) {
        const container = toUint8Array(cipherBytes);
        if (container.length < 8) throw new Error('Invalid container format');
        const keyList = normalizeKeys(keys);
        const magicStr = utf8Decode(container.subarray(0, 8));
        if (magicStr === MARKER_JS) {
            const res = compactDecrypt(container.subarray(8), keyList);
            if (!res.verified) throw new Error('Authentication failed or incorrect key');
            return res.data;
        }
        if (magicStr !== MARKER_V4) throw new Error('Invalid container format');
        let data = container;
        for (let i = keyList.length - 1; i >= 0; i--) {
            data = aesGcmDecryptSync(data, keyList[i], options);
        }
        return data;
    }

    // =========================================================================
    // 6. HIGH-LEVEL TEXT ENCRYPTION / DECRYPTION / AUTO-DETECTION
    // =========================================================================

    function detectFormat(str) {
        if (!str || typeof str !== 'string') return { type: 'unknown', label: 'UNKNOWN' };
        const trimmed = str.trim();
        if (trimmed.length < 2) return { type: 'unknown', label: 'UNKNOWN' };
        if (trimmed.startsWith('S:')) {
            return { type: 'compact', label: 'COMPACT CIPHER', description: 'Encrypted Stream Payload' };
        }
        if (trimmed.startsWith(MARKER_V4 + ':')) {
            return { type: 'v4', label: 'AES-256-GCM', description: 'Cascaded Authenticated Payload' };
        }
        if (trimmed.startsWith(MARKER + ':')) {
            return { type: 'legacy', label: 'LEGACY CIPHER', description: 'Encrypted Stream Payload' };
        }
        if (trimmed.length >= 8 && /^[a-fA-F0-9]{32,128}$/.test(trimmed)) {
            return { type: 'hash', label: 'HASH CHECKSUM', bits: trimmed.length * 4 };
        }
        return { type: 'unknown', label: 'UNKNOWN' };
    }

    async function encryptText(text, keys, options) {
        if (typeof text !== 'string') throw new TypeError('encryptText expects a string');
        const format = (options && options.format) || 'compact';
        const plainBytes = utf8Encode(text);
        if (format === 'compact') {
            return 'S:' + u8b64(compactEncrypt(plainBytes, keys));
        }
        if (format === 'v4') {
            return MARKER_V4 + ':' + u8b64(await multiLayerV4Encrypt(plainBytes, keys, options));
        }
        if (format === 'legacy') {
            return MARKER + ':' + u8b64(mEncLegacy(plainBytes, keys));
        }
        throw new Error('Unknown text encryption format: ' + format);
    }

    function encryptTextSync(text, keys, options) {
        if (typeof text !== 'string') throw new TypeError('encryptTextSync expects a string');
        const format = (options && options.format) || 'compact';
        const plainBytes = utf8Encode(text);
        if (format === 'compact') {
            return 'S:' + u8b64(compactEncrypt(plainBytes, keys));
        }
        if (format === 'v4') {
            return MARKER_V4 + ':' + u8b64(multiLayerV4EncryptSync(plainBytes, keys, options));
        }
        if (format === 'legacy') {
            return MARKER + ':' + u8b64(mEncLegacy(plainBytes, keys));
        }
        throw new Error('Unknown text encryption format: ' + format);
    }

    async function decryptText(payload, keys, options) {
        if (typeof payload !== 'string') throw new TypeError('decryptText expects a string');
        const enc = payload.trim();
        if (!enc) return { text: '', verified: false, format: 'empty', warning: false };

        if (enc.startsWith('S:')) {
            const raw = b64u8(enc.substring(2));
            const res = compactDecrypt(raw, keys);
            return { text: utf8Decode(res.data), verified: res.verified, format: 'compact', warning: !res.verified };
        }
        if (enc.startsWith(MARKER_V4 + ':')) {
            const data = b64u8(enc.substring(MARKER_V4.length + 1));
            const dec = await multiLayerV4Decrypt(data, keys, options);
            return { text: utf8Decode(dec), verified: true, format: 'v4', warning: false };
        }
        if (enc.startsWith(MARKER + ':')) {
            const data = b64u8(enc.substring(MARKER.length + 1));
            const dec = mDecLegacy(data, keys);
            return { text: utf8Decode(dec), verified: true, format: 'legacy', warning: false };
        }

        // Prefixless auto-trial: compact -> v4 -> legacy
        const raw = b64u8(enc);
        try {
            const res = compactDecrypt(raw, keys);
            if (res.verified) {
                return { text: utf8Decode(res.data), verified: true, format: 'compact', warning: false };
            }
            // If CRC did not match, try V4 before returning unverified compact/legacy
            try {
                const decV4 = await multiLayerV4Decrypt(raw, keys, options);
                return { text: utf8Decode(decV4), verified: true, format: 'v4', warning: false };
            } catch (eV4) {
                return { text: utf8Decode(res.data), verified: false, format: 'compact', warning: true };
            }
        } catch (e1) {
            try {
                const decV4 = await multiLayerV4Decrypt(raw, keys, options);
                return { text: utf8Decode(decV4), verified: true, format: 'v4', warning: false };
            } catch (e2) {
                const decLeg = mDecLegacy(raw, keys);
                return { text: utf8Decode(decLeg), verified: false, format: 'legacy', warning: true };
            }
        }
    }

    function decryptTextSync(payload, keys, options) {
        if (typeof payload !== 'string') throw new TypeError('decryptTextSync expects a string');
        const enc = payload.trim();
        if (!enc) return { text: '', verified: false, format: 'empty', warning: false };

        if (enc.startsWith('S:')) {
            const raw = b64u8(enc.substring(2));
            const res = compactDecrypt(raw, keys);
            return { text: utf8Decode(res.data), verified: res.verified, format: 'compact', warning: !res.verified };
        }
        if (enc.startsWith(MARKER_V4 + ':')) {
            const data = b64u8(enc.substring(MARKER_V4.length + 1));
            const dec = multiLayerV4DecryptSync(data, keys, options);
            return { text: utf8Decode(dec), verified: true, format: 'v4', warning: false };
        }
        if (enc.startsWith(MARKER + ':')) {
            const data = b64u8(enc.substring(MARKER.length + 1));
            const dec = mDecLegacy(data, keys);
            return { text: utf8Decode(dec), verified: true, format: 'legacy', warning: false };
        }

        const raw = b64u8(enc);
        try {
            const res = compactDecrypt(raw, keys);
            if (res.verified) {
                return { text: utf8Decode(res.data), verified: true, format: 'compact', warning: false };
            }
            try {
                const decV4 = multiLayerV4DecryptSync(raw, keys, options);
                return { text: utf8Decode(decV4), verified: true, format: 'v4', warning: false };
            } catch (eV4) {
                return { text: utf8Decode(res.data), verified: false, format: 'compact', warning: true };
            }
        } catch (e1) {
            try {
                const decV4 = multiLayerV4DecryptSync(raw, keys, options);
                return { text: utf8Decode(decV4), verified: true, format: 'v4', warning: false };
            } catch (e2) {
                const decLeg = mDecLegacy(raw, keys);
                return { text: utf8Decode(decLeg), verified: false, format: 'legacy', warning: true };
            }
        }
    }

    // =========================================================================
    // 7. FILE & ARCHIVE CONTAINER ENCRYPTION / DECRYPTION
    // =========================================================================

    function packFilesPayload(files) {
        if (!Array.isArray(files) || files.length === 0) {
            throw new Error('At least one file entry is required');
        }
        let payloadData, meta, outName;
        if (files.length === 1 && !String(files[0].name || '').endsWith('.salist')) {
            const f = files[0];
            const fileBytes = toUint8Array(f.data);
            meta = {
                name: f.name || 'file.bin',
                type: f.type || 'application/octet-stream',
                size: typeof f.size === 'number' ? f.size : fileBytes.length
            };
            payloadData = fileBytes;
            outName = meta.name + '.salist';
        } else {
            const zipEntries = {};
            for (let i = 0; i < files.length; i++) {
                const f = files[i];
                zipEntries[f.name || ('file_' + i)] = toUint8Array(f.data);
            }
            payloadData = zipSync(zipEntries);
            meta = { name: 'archive.zip', type: 'application/zip', isZip: true };
            outName = 'encrypted_archive.salist';
        }
        const metaBytes = utf8Encode(JSON.stringify(meta));
        const combined = new Uint8Array(4 + metaBytes.length + payloadData.length);
        new DataView(combined.buffer).setUint32(0, metaBytes.length, true);
        combined.set(metaBytes, 4);
        combined.set(payloadData, 4 + metaBytes.length);
        return { payload: combined, outName: outName, meta: meta };
    }

    function unpackFilesPayload(decBytes) {
        const buf = toUint8Array(decBytes);
        if (buf.length < 4) throw new Error('Invalid decrypted file payload');
        const metaLen = new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(0, true);
        if (4 + metaLen > buf.length) throw new Error('Corrupted file metadata length');
        const meta = JSON.parse(utf8Decode(buf.subarray(4, 4 + metaLen)));
        const rawData = buf.subarray(4 + metaLen);
        const result = {
            name: meta.name || 'decrypted_file',
            type: meta.type || 'application/octet-stream',
            isZip: !!meta.isZip,
            meta: meta,
            data: rawData
        };
        if (result.isZip) {
            result.entries = unzipSync(rawData);
        }
        return result;
    }

    async function encryptFiles(files, keys, options) {
        const packed = packFilesPayload(files);
        const container = await multiLayerV4Encrypt(packed.payload, keys, options);
        return { container: container, outName: packed.outName, meta: packed.meta };
    }

    function encryptFilesSync(files, keys, options) {
        const packed = packFilesPayload(files);
        const container = multiLayerV4EncryptSync(packed.payload, keys, options);
        return { container: container, outName: packed.outName, meta: packed.meta };
    }

    async function decryptFiles(cipherBytes, keys, options) {
        const decBytes = await multiLayerV4Decrypt(cipherBytes, keys, options);
        return unpackFilesPayload(decBytes);
    }

    function decryptFilesSync(cipherBytes, keys, options) {
        const decBytes = multiLayerV4DecryptSync(cipherBytes, keys, options);
        return unpackFilesPayload(decBytes);
    }

    // =========================================================================
    // 8. PURE-JS ZLIB INFLATE & PNG CODEC (For Cross-Platform Image & Stego)
    // =========================================================================

    function adler32(data) {
        let a = 1, b = 0;
        for (let i = 0; i < data.length; i++) {
            a = (a + data[i]) % 65521;
            b = (b + a) % 65521;
        }
        return ((b << 16) | a) >>> 0;
    }

    function buildHuffmanTable(lengths) {
        const maxBits = Math.max.apply(null, lengths.concat([0]));
        const blCount = new Int32Array(maxBits + 1);
        for (let i = 0; i < lengths.length; i++) {
            if (lengths[i] > 0) blCount[lengths[i]]++;
        }
        const nextCode = new Int32Array(maxBits + 1);
        let code = 0;
        for (let bits = 1; bits <= maxBits; bits++) {
            code = (code + blCount[bits - 1]) << 1;
            nextCode[bits] = code;
        }
        const map = new Map();
        for (let sym = 0; sym < lengths.length; sym++) {
            const len = lengths[sym];
            if (len !== 0) {
                const c = nextCode[len]++;
                map.set((len << 16) | c, sym);
            }
        }
        return { map: map, maxBits: maxBits };
    }

    const FIXED_LIT_TABLE = (function () {
        const lens = new Array(288);
        for (let i = 0; i <= 143; i++) lens[i] = 8;
        for (let i = 144; i <= 255; i++) lens[i] = 9;
        for (let i = 256; i <= 279; i++) lens[i] = 7;
        for (let i = 280; i <= 287; i++) lens[i] = 8;
        return buildHuffmanTable(lens);
    })();

    const FIXED_DIST_TABLE = (function () {
        const lens = new Array(32).fill(5);
        return buildHuffmanTable(lens);
    })();

    const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    const CL_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

    function inflateRaw(src) {
        let bytePos = 0, bitBuf = 0, bitCount = 0;
        function readBits(n) {
            while (bitCount < n) {
                if (bytePos >= src.length) throw new Error('Unexpected end of deflate stream');
                bitBuf |= src[bytePos++] << bitCount;
                bitCount += 8;
            }
            const val = bitBuf & ((1 << n) - 1);
            bitBuf >>>= n;
            bitCount -= n;
            return val;
        }
        function readHuff(table) {
            let code = 0;
            for (let len = 1; len <= table.maxBits; len++) {
                code = (code << 1) | readBits(1);
                const sym = table.map.get((len << 16) | code);
                if (sym !== undefined) return sym;
            }
            throw new Error('Invalid Huffman symbol in deflate stream');
        }

        const out = [];
        let bfinal = 0;
        do {
            bfinal = readBits(1);
            const btype = readBits(2);
            if (btype === 0) {
                bitBuf = 0; bitCount = 0;
                if (bytePos + 4 > src.length) throw new Error('Truncated stored deflate block');
                const len = src[bytePos] | (src[bytePos + 1] << 8);
                const nlen = src[bytePos + 2] | (src[bytePos + 3] << 8);
                bytePos += 4;
                if ((len ^ 0xFFFF) !== nlen) throw new Error('Invalid stored deflate block length');
                for (let i = 0; i < len; i++) out.push(src[bytePos++]);
            } else if (btype === 1 || btype === 2) {
                let litTable, distTable;
                if (btype === 1) {
                    litTable = FIXED_LIT_TABLE;
                    distTable = FIXED_DIST_TABLE;
                } else {
                    const hlit = readBits(5) + 257;
                    const hdist = readBits(5) + 1;
                    const hclen = readBits(4) + 4;
                    const clLens = new Array(19).fill(0);
                    for (let i = 0; i < hclen; i++) clLens[CL_ORDER[i]] = readBits(3);
                    const clTable = buildHuffmanTable(clLens);
                    const total = hlit + hdist;
                    const allLens = new Array(total).fill(0);
                    let idx = 0;
                    while (idx < total) {
                        const sym = readHuff(clTable);
                        if (sym < 16) {
                            allLens[idx++] = sym;
                        } else if (sym === 16) {
                            const rep = readBits(2) + 3;
                            const prev = allLens[idx - 1];
                            for (let r = 0; r < rep; r++) allLens[idx++] = prev;
                        } else if (sym === 17) {
                            const rep = readBits(3) + 3;
                            for (let r = 0; r < rep; r++) allLens[idx++] = 0;
                        } else {
                            const rep = readBits(7) + 11;
                            for (let r = 0; r < rep; r++) allLens[idx++] = 0;
                        }
                    }
                    litTable = buildHuffmanTable(allLens.slice(0, hlit));
                    distTable = buildHuffmanTable(allLens.slice(hlit));
                }

                while (true) {
                    const sym = readHuff(litTable);
                    if (sym < 256) {
                        out.push(sym);
                    } else if (sym === 256) {
                        break;
                    } else {
                        const lIdx = sym - 257;
                        const length = LEN_BASE[lIdx] + readBits(LEN_EXTRA[lIdx]);
                        const dIdx = readHuff(distTable);
                        const dist = DIST_BASE[dIdx] + readBits(DIST_EXTRA[dIdx]);
                        for (let i = 0; i < length; i++) {
                            out.push(out[out.length - dist]);
                        }
                    }
                }
            } else {
                throw new Error('Invalid deflate block type: ' + btype);
            }
        } while (!bfinal);
        return new Uint8Array(out);
    }

    function zlibCompressStored(raw) {
        const blocks = [];
        const maxBlock = 65535;
        let offset = 0;
        while (offset < raw.length || offset === 0) {
            const len = Math.min(maxBlock, raw.length - offset);
            const isFinal = (offset + len >= raw.length) ? 1 : 0;
            const hdr = new Uint8Array(5);
            hdr[0] = isFinal;
            hdr[1] = len & 0xFF;
            hdr[2] = (len >> 8) & 0xFF;
            const nlen = (~len) & 0xFFFF;
            hdr[3] = nlen & 0xFF;
            hdr[4] = (nlen >> 8) & 0xFF;
            blocks.push(hdr);
            if (len > 0) blocks.push(raw.subarray(offset, offset + len));
            offset += len;
            if (len === 0) break;
        }
        let bodyLen = 2;
        for (let i = 0; i < blocks.length; i++) bodyLen += blocks[i].length;
        const out = new Uint8Array(bodyLen + 4);
        out[0] = 0x78;
        out[1] = 0x01;
        let p = 2;
        for (let i = 0; i < blocks.length; i++) {
            out.set(blocks[i], p);
            p += blocks[i].length;
        }
        const adl = adler32(raw);
        new DataView(out.buffer).setUint32(p, adl, false);
        return out;
    }

    function zlibDecompress(zbuf) {
        if (zbuf.length < 6) throw new Error('Invalid zlib stream');
        const cmf = zbuf[0], flg = zbuf[1];
        if ((cmf & 0x0F) !== 8 || ((cmf * 256 + flg) % 31) !== 0) {
            throw new Error('Invalid zlib header');
        }
        const hasDict = (flg & 0x20) !== 0;
        const start = hasDict ? 6 : 2;
        const raw = inflateRaw(zbuf.subarray(start, zbuf.length - 4));
        const expectedAdler = new DataView(zbuf.buffer, zbuf.byteOffset + zbuf.length - 4, 4).getUint32(0, false);
        if (adler32(raw) !== expectedAdler) {
            throw new Error('Zlib Adler-32 checksum mismatch');
        }
        return raw;
    }

    function makePngChunk(typeStr, data) {
        const chunk = new Uint8Array(12 + data.length);
        const dv = new DataView(chunk.buffer);
        dv.setUint32(0, data.length, false);
        for (let i = 0; i < 4; i++) chunk[4 + i] = typeStr.charCodeAt(i);
        chunk.set(data, 8);
        const crc = crc32(chunk.subarray(4, 8 + data.length));
        dv.setUint32(8 + data.length, crc, false);
        return chunk;
    }

    function encodePNG(rgba, width, height) {
        const pixels = toUint8Array(rgba);
        if (pixels.length !== width * height * 4) {
            throw new Error('RGBA buffer size mismatch: expected ' + (width * height * 4) + ', got ' + pixels.length);
        }
        const sig = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
        const ihdr = new Uint8Array(13);
        const idv = new DataView(ihdr.buffer);
        idv.setUint32(0, width, false);
        idv.setUint32(4, height, false);
        ihdr[8] = 8; // bit depth
        ihdr[9] = 6; // RGBA
        ihdr[10] = 0; ihdr[11] = 0; ihdr[12] = 0;

        const stride = width * 4;
        const raw = new Uint8Array(height * (1 + stride));
        for (let y = 0; y < height; y++) {
            const rowOut = y * (1 + stride);
            raw[rowOut] = 0; // Filter None
            raw.set(pixels.subarray(y * stride, (y + 1) * stride), rowOut + 1);
        }
        const compressed = zlibCompressStored(raw);
        return concatBytes(
            sig,
            makePngChunk('IHDR', ihdr),
            makePngChunk('IDAT', compressed),
            makePngChunk('IEND', new Uint8Array(0))
        );
    }

    function paethPredictor(a, b, c) {
        const p = a + b - c;
        const pa = Math.abs(p - a);
        const pb = Math.abs(p - b);
        const pc = Math.abs(p - c);
        if (pa <= pb && pa <= pc) return a;
        if (pb <= pc) return b;
        return c;
    }

    function decodePNG(pngBytes) {
        const buf = toUint8Array(pngBytes);
        const sig = [137, 80, 78, 71, 13, 10, 26, 10];
        for (let i = 0; i < 8; i++) {
            if (buf[i] !== sig[i]) throw new Error('Invalid PNG signature');
        }
        const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
        let pos = 8;
        let width = 0, height = 0, bitDepth = 0, colorType = 0, interlace = 0;
        const idatChunks = [];
        let palette = null, trns = null;

        while (pos + 12 <= buf.length) {
            const length = dv.getUint32(pos, false);
            const type = String.fromCharCode(buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]);
            const dataStart = pos + 8;
            if (dataStart + length + 4 > buf.length) throw new Error('Truncated PNG chunk: ' + type);
            const data = buf.subarray(dataStart, dataStart + length);

            if (type === 'IHDR') {
                width = dv.getUint32(dataStart, false);
                height = dv.getUint32(dataStart + 4, false);
                bitDepth = data[8];
                colorType = data[9];
                if (data[10] !== 0 || data[11] !== 0) throw new Error('Unsupported PNG compression/filter method');
                interlace = data[12];
                if (interlace !== 0) throw new Error('Interlaced PNG is not supported in pure-JS decoder');
            } else if (type === 'PLTE') {
                palette = data;
            } else if (type === 'tRNS') {
                trns = data;
            } else if (type === 'IDAT') {
                idatChunks.push(data);
            } else if (type === 'IEND') {
                break;
            }
            pos = dataStart + length + 4;
        }

        if (!width || !height || idatChunks.length === 0) throw new Error('Invalid or empty PNG');
        const compressed = concatBytes.apply(null, idatChunks);
        const raw = zlibDecompress(compressed);

        const channelsMap = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
        const channels = channelsMap[colorType];
        if (!channels) throw new Error('Unsupported PNG colorType: ' + colorType);
        const bpp = Math.max(1, Math.ceil((channels * bitDepth) / 8));
        const scanlineBytes = Math.ceil((width * channels * bitDepth) / 8);
        const unfiltered = new Uint8Array(height * scanlineBytes);

        for (let y = 0; y < height; y++) {
            const srcRow = y * (1 + scanlineBytes);
            const dstRow = y * scanlineBytes;
            const filter = raw[srcRow];
            for (let x = 0; x < scanlineBytes; x++) {
                const val = raw[srcRow + 1 + x];
                const a = x >= bpp ? unfiltered[dstRow + x - bpp] : 0;
                const b = y > 0 ? unfiltered[dstRow - scanlineBytes + x] : 0;
                const c = (x >= bpp && y > 0) ? unfiltered[dstRow - scanlineBytes + x - bpp] : 0;
                let recon;
                if (filter === 0) recon = val;
                else if (filter === 1) recon = (val + a) & 0xFF;
                else if (filter === 2) recon = (val + b) & 0xFF;
                else if (filter === 3) recon = (val + ((a + b) >> 1)) & 0xFF;
                else if (filter === 4) recon = (val + paethPredictor(a, b, c)) & 0xFF;
                else throw new Error('Unknown PNG filter type: ' + filter);
                unfiltered[dstRow + x] = recon;
            }
        }

        const rgba = new Uint8Array(width * height * 4);
        if (colorType === 6 && bitDepth === 8) {
            rgba.set(unfiltered);
            return { width: width, height: height, rgba: rgba };
        }
        if (colorType === 2 && bitDepth === 8) {
            for (let i = 0, p = 0; i < width * height; i++, p += 3) {
                rgba[i * 4] = unfiltered[p];
                rgba[i * 4 + 1] = unfiltered[p + 1];
                rgba[i * 4 + 2] = unfiltered[p + 2];
                rgba[i * 4 + 3] = 255;
            }
            return { width: width, height: height, rgba: rgba };
        }
        if (colorType === 0 && bitDepth === 8) {
            for (let i = 0; i < width * height; i++) {
                const g = unfiltered[i];
                rgba[i * 4] = g; rgba[i * 4 + 1] = g; rgba[i * 4 + 2] = g; rgba[i * 4 + 3] = 255;
            }
            return { width: width, height: height, rgba: rgba };
        }
        if (colorType === 4 && bitDepth === 8) {
            for (let i = 0; i < width * height; i++) {
                const g = unfiltered[i * 2];
                rgba[i * 4] = g; rgba[i * 4 + 1] = g; rgba[i * 4 + 2] = g; rgba[i * 4 + 3] = unfiltered[i * 2 + 1];
            }
            return { width: width, height: height, rgba: rgba };
        }
        if (colorType === 3) {
            if (!palette) throw new Error('Indexed PNG missing PLTE chunk');
            for (let y = 0; y < height; y++) {
                const rowOff = y * scanlineBytes;
                for (let x = 0; x < width; x++) {
                    let idx;
                    if (bitDepth === 8) {
                        idx = unfiltered[rowOff + x];
                    } else {
                        const perByte = 8 / bitDepth;
                        const byteVal = unfiltered[rowOff + Math.floor(x / perByte)];
                        const shift = 8 - bitDepth * (1 + (x % perByte));
                        idx = (byteVal >> shift) & ((1 << bitDepth) - 1);
                    }
                    const outIdx = (y * width + x) * 4;
                    rgba[outIdx] = palette[idx * 3] || 0;
                    rgba[outIdx + 1] = palette[idx * 3 + 1] || 0;
                    rgba[outIdx + 2] = palette[idx * 3 + 2] || 0;
                    rgba[outIdx + 3] = (trns && idx < trns.length) ? trns[idx] : 255;
                }
            }
            return { width: width, height: height, rgba: rgba };
        }
        throw new Error('Unsupported PNG colorType/bitDepth: ' + colorType + '/' + bitDepth);
    }

    // =========================================================================
    // 9. IMAGE PIXEL SCRAMBLING & WATERMARK (RGBA + PNG)
    // =========================================================================

    function addWatermarkRGBA(rgba) {
        const d = toUint8Array(rgba);
        for (let i = 0; i < WATERMARK_BYTES.length; i++) {
            for (let b = 0; b < 8; b++) {
                const p = i * 8 + b;
                if (p * 4 < d.length) {
                    d[p * 4] = (d[p * 4] & 0xFE) | ((WATERMARK_BYTES[i] >> b) & 1);
                }
            }
        }
        return d;
    }

    function hasWatermarkRGBA(rgba) {
        const d = toUint8Array(rgba);
        let m = 0;
        for (let i = 0; i < Math.min(WATERMARK_BYTES.length, 10); i++) {
            let e = 0;
            for (let b = 0; b < 8; b++) {
                const p = i * 8 + b;
                if (p * 4 < d.length) e |= (d[p * 4] & 1) << b;
            }
            if (e === WATERMARK_BYTES[i]) m++;
        }
        return m >= 5;
    }

    function deriveImageKeyBig(keys) {
        const keyList = normalizeKeys(keys);
        let ck = 0n;
        for (let i = 0; i < keyList.length; i++) {
            try { ck ^= BigInt(keyList[i]); } catch (e) { }
        }
        return ck || 123456789n;
    }

    function processImageRGBA(rgba, keys, encrypt, inPlace) {
        const src = toUint8Array(rgba);
        const d = inPlace ? src : new Uint8Array(src);
        const c = new SC(deriveImageKeyBig(keys));
        const ks = c.prga(d.length);
        for (let i = 0; i < d.length; i += 4) {
            d[i] ^= ks[i];
            d[i + 1] ^= ks[i + 1];
            d[i + 2] ^= ks[i + 2];
        }
        if (encrypt) addWatermarkRGBA(d);
        return d;
    }

    function encryptImageRGBA(rgba, keys, inPlace) {
        return processImageRGBA(rgba, keys, true, inPlace);
    }

    function decryptImageRGBA(rgba, keys, inPlace) {
        const src = toUint8Array(rgba);
        const watermarked = hasWatermarkRGBA(src);
        const data = processImageRGBA(src, keys, false, inPlace);
        return { data: data, watermarked: watermarked, verified: watermarked };
    }

    function encryptImagePNG(pngBytes, keys) {
        const decoded = decodePNG(pngBytes);
        const scrambled = encryptImageRGBA(decoded.rgba, keys, true);
        return {
            png: encodePNG(scrambled, decoded.width, decoded.height),
            width: decoded.width,
            height: decoded.height
        };
    }

    function decryptImagePNG(pngBytes, keys) {
        const decoded = decodePNG(pngBytes);
        const res = decryptImageRGBA(decoded.rgba, keys, true);
        return {
            png: encodePNG(res.data, decoded.width, decoded.height),
            width: decoded.width,
            height: decoded.height,
            watermarked: res.watermarked,
            verified: res.verified
        };
    }

    // =========================================================================
    // 10. STEGANOGRAPHY (Block-Contrast 'SLST' + LSB Fallback 'SL...ED')
    // =========================================================================

    function stegoCapacity(width, height) {
        const w = width | 0, h = height | 0;
        const maxChars = Math.floor((w * h * 3) / 12);
        const cols = Math.floor(w / 8);
        const rows = Math.floor(h / 4);
        const maxBlockBits = cols * rows;
        const maxBlockBytes = Math.max(0, Math.floor(maxBlockBits / 8) - 8);
        const maxLsbBytes = Math.floor((w * h) / 8);
        return { maxChars: maxChars, maxBlockBits: maxBlockBits, maxBlockBytes: maxBlockBytes, maxLsbBytes: maxLsbBytes };
    }

    function stegoEmbedRGBA(rgba, width, height, text, keys, inPlace) {
        const src = toUint8Array(rgba);
        const d = inPlace ? src : new Uint8Array(src);
        const w = width | 0, h = height | 0;
        if (d.length !== w * h * 4) throw new Error('RGBA buffer size does not match width * height * 4');
        const keyList = normalizeKeys(keys);
        const enc = compactEncrypt(utf8Encode(text), keyList);

        const crc = crc32(enc) & 0xFFFF;
        const payload = new Uint8Array(8 + enc.length);
        payload[0] = 83; payload[1] = 76; payload[2] = 83; payload[3] = 84; // 'SLST'
        payload[4] = (enc.length >> 8) & 0xFF;
        payload[5] = enc.length & 0xFF;
        payload.set(enc, 6);
        payload[6 + enc.length] = (crc >> 8) & 0xFF;
        payload[7 + enc.length] = crc & 0xFF;

        const bits = [];
        for (let i = 0; i < payload.length; i++) {
            const b = payload[i];
            for (let j = 7; j >= 0; j--) bits.push((b >> j) & 1);
        }

        const cellW = 4, cellH = 4;
        const bitBlockW = cellW * 2, bitBlockH = cellH;
        const cols = Math.floor(w / bitBlockW);
        const rows = Math.floor(h / bitBlockH);
        const maxBits = cols * rows;

        if (bits.length > maxBits || enc.length > 65535) {
            const full = 'SL' + u8b64(enc) + 'ED';
            if (full.length * 8 * 4 > d.length) {
                throw new Error('Carrier image is too small for this message');
            }
            const bin = [];
            for (let i = 0; i < full.length; i++) {
                const b = full.charCodeAt(i);
                for (let j = 7; j >= 0; j--) bin.push((b >> j) & 1);
            }
            for (let i = 0; i < bin.length && i * 4 < d.length; i++) {
                d[i * 4] = (d[i * 4] & 0xFE) | bin[i];
            }
            return { data: d, method: 'lsb' };
        }

        const delta = 28;
        for (let bi = 0; bi < bits.length; bi++) {
            const bit = bits[bi];
            const col = bi % cols;
            const row = Math.floor(bi / cols);
            const bx = col * bitBlockW;
            const by = row * bitBlockH;

            for (let y = by; y < by + cellH; y++) {
                for (let x = bx; x < bx + cellW; x++) {
                    const pi = (y * w + x) * 4;
                    if (bit === 1) {
                        d[pi] = Math.min(255, d[pi] + delta);
                        d[pi + 1] = Math.min(255, d[pi + 1] + delta);
                        d[pi + 2] = Math.min(255, d[pi + 2] + delta);
                    } else {
                        d[pi] = Math.max(0, d[pi] - delta);
                        d[pi + 1] = Math.max(0, d[pi + 1] - delta);
                        d[pi + 2] = Math.max(0, d[pi + 2] - delta);
                    }
                }
                for (let x = bx + cellW; x < bx + bitBlockW; x++) {
                    const pi = (y * w + x) * 4;
                    if (bit === 1) {
                        d[pi] = Math.max(0, d[pi] - delta);
                        d[pi + 1] = Math.max(0, d[pi + 1] - delta);
                        d[pi + 2] = Math.max(0, d[pi + 2] - delta);
                    } else {
                        d[pi] = Math.min(255, d[pi] + delta);
                        d[pi + 1] = Math.min(255, d[pi + 1] + delta);
                        d[pi + 2] = Math.min(255, d[pi + 2] + delta);
                    }
                }
            }
        }
        return { data: d, method: 'block' };
    }

    function stegoExtractRGBA(rgba, width, height, keys) {
        const d = toUint8Array(rgba);
        const w = width | 0, h = height | 0;
        const keyList = normalizeKeys(keys);

        const cellW = 4, cellH = 4;
        const bitBlockW = cellW * 2, bitBlockH = cellH;
        const cols = Math.floor(w / bitBlockW);
        const rows = Math.floor(h / bitBlockH);
        const totalBits = cols * rows;

        if (totalBits >= 64) {
            const bits = [];
            for (let bi = 0; bi < totalBits; bi++) {
                const col = bi % cols;
                const row = Math.floor(bi / cols);
                const bx = col * bitBlockW;
                const by = row * bitBlockH;
                let sum1 = 0, sum2 = 0;
                for (let y = by; y < by + cellH; y++) {
                    for (let x = bx; x < bx + cellW; x++) {
                        const pi = (y * w + x) * 4;
                        sum1 += d[pi] + d[pi + 1] + d[pi + 2];
                    }
                    for (let x = bx + cellW; x < bx + bitBlockW; x++) {
                        const pi = (y * w + x) * 4;
                        sum2 += d[pi] + d[pi + 1] + d[pi + 2];
                    }
                }
                bits.push(sum1 > sum2 ? 1 : 0);
            }

            const bytes = [];
            for (let i = 0; i + 8 <= bits.length; i += 8) {
                let b = 0;
                for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
                bytes.push(b);
            }

            if (bytes.length >= 8 && bytes[0] === 83 && bytes[1] === 76 && bytes[2] === 83 && bytes[3] === 84) {
                const encLen = (bytes[4] << 8) | bytes[5];
                if (encLen > 0 && bytes.length >= 8 + encLen) {
                    const encBytes = new Uint8Array(bytes.slice(6, 6 + encLen));
                    const storedCrc = (bytes[6 + encLen] << 8) | bytes[7 + encLen];
                    const calcCrc = crc32(encBytes) & 0xFFFF;
                    if (storedCrc === calcCrc) {
                        try {
                            const res = compactDecrypt(encBytes, keyList);
                            return { found: true, text: utf8Decode(res.data), verified: res.verified, method: 'block' };
                        } catch (e) { }
                    }
                }
            }
        }

        // LSB Fallback ('SL...ED')
        const maxPixels = Math.min(Math.floor(d.length / 4), 100000);
        const bin = new Array(maxPixels);
        for (let i = 0; i < maxPixels; i++) {
            bin[i] = d[i * 4] & 1;
        }
        let txt = '';
        for (let i = 0; i + 8 <= bin.length; i += 8) {
            let b = 0;
            for (let j = 0; j < 8; j++) b = (b << 1) | bin[i + j];
            txt += String.fromCharCode(b);
            if (txt.endsWith('ED') && txt.includes('SL')) break;
        }
        const hi = txt.indexOf('SL');
        if (hi !== -1) {
            const ei = txt.indexOf('ED', hi);
            if (ei !== -1) {
                const b64Str = txt.substring(hi + 2, ei);
                try {
                    const enc = b64u8(b64Str);
                    const res = compactDecrypt(enc, keyList);
                    return { found: true, text: utf8Decode(res.data), verified: res.verified, method: 'lsb' };
                } catch (e) {
                    try {
                        const enc = b64u8(b64Str);
                        return { found: true, text: utf8Decode(mDecLegacy(enc, keyList)), verified: false, method: 'lsb-legacy' };
                    } catch (e2) {
                        return { found: false, text: null, verified: false, method: null };
                    }
                }
            }
        }
        return { found: false, text: null, verified: false, method: null };
    }

    function stegoEmbedPNG(pngBytes, text, keys) {
        const decoded = decodePNG(pngBytes);
        const res = stegoEmbedRGBA(decoded.rgba, decoded.width, decoded.height, text, keys, true);
        return {
            png: encodePNG(res.data, decoded.width, decoded.height),
            width: decoded.width,
            height: decoded.height,
            method: res.method
        };
    }

    function stegoExtractPNG(pngBytes, keys) {
        const decoded = decodePNG(pngBytes);
        return stegoExtractRGBA(decoded.rgba, decoded.width, decoded.height, keys);
    }

    // =========================================================================
    // 11. SECURITY TOOLS (KeyGen, PasswordGen, Entropy)
    // =========================================================================

    function generateKey() {
        return '0x' + bytesToHex(randomBytes(16), true);
    }

    function calculateEntropy(pass) {
        if (!pass) return { bits: 0, pct: 0 };
        let pool = 0;
        if (/[a-z]/.test(pass)) pool += 26;
        if (/[A-Z]/.test(pass)) pool += 26;
        if (/[0-9]/.test(pass)) pool += 10;
        if (/[^a-zA-Z0-9]/.test(pass)) pool += 33;
        if (pool === 0) pool = 1;
        const bits = Math.floor(pass.length * (Math.log(pool) / Math.log(2)));
        const pct = Math.min(Math.floor((bits / 128) * 100), 100);
        return { bits: bits, pct: pct };
    }

    function generatePassword(options) {
        const opts = options || {};
        const length = Math.max(1, Math.min(256, parseInt(opts.length != null ? opts.length : 24, 10) || 24));
        const useUpper = opts.upper !== undefined ? !!opts.upper : true;
        const useLower = opts.lower !== undefined ? !!opts.lower : true;
        const useNumbers = opts.numbers !== undefined ? !!opts.numbers : true;
        const useSymbols = opts.symbols !== undefined ? !!opts.symbols : true;

        let charset = '';
        if (useUpper) charset += 'ABCDEFGHJKLMNPQRSTUVWXYZ';
        if (useLower) charset += 'abcdefghjkmnpqrstuvwxyz';
        if (useNumbers) charset += '23456789';
        if (useSymbols) charset += '!@#$%^&*()_+-=[]{}|;:,.<>?';
        if (!charset) charset = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789!@#$%^&*';

        // Rejection sampling to eliminate modulo bias
        const charsLen = charset.length;
        const limit = Math.floor(0x100000000 / charsLen) * charsLen;
        let pass = '';
        while (pass.length < length) {
            const buf = randomBytes(4);
            const val = ((buf[0] << 24) | (buf[1] << 16) | (buf[2] << 8) | buf[3]) >>> 0;
            if (val < limit) pass += charset[val % charsLen];
        }
        return { password: pass, entropy: calculateEntropy(pass) };
    }

    // =========================================================================
    // 12. UNIVERSAL CROSS-LANGUAGE JSON-RPC DISPATCHER
    // =========================================================================

    function rpcParseBytes(val, encoding) {
        if (val instanceof Uint8Array) return val;
        if (typeof val !== 'string') throw new Error('Expected string data');
        if (encoding === 'utf8') return utf8Encode(val);
        if (encoding === 'hex') return hexToBytes(val);
        return b64u8(val); // default base64
    }

    async function rpc(reqOrJson) {
        const req = typeof reqOrJson === 'string' ? JSON.parse(reqOrJson) : (reqOrJson || {});
        const id = req.id !== undefined ? req.id : null;
        const op = req.op;
        const p = req.params || req;
        try {
            if (p.entropyBase64) seedEntropy(b64u8(p.entropyBase64));
            else if (p.entropyHex) seedEntropy(hexToBytes(p.entropyHex));
            let result;
            switch (op) {
                case 'info':
                    result = {
                        version: VERSION,
                        hasSubtle: hasSubtle(),
                        hasNodeCrypto: !!getNodeCrypto(),
                        hasNativeCsprng: hasNativeCsprng(),
                        hasDrbgSeed: !!_drbgKey
                    };
                    break;
                case 'seed':
                    seedEntropy(p.entropyBase64 ? b64u8(p.entropyBase64) : (p.entropyHex || p.entropy));
                    result = { seeded: true };
                    break;
                case 'keygen':
                    result = { key: generateKey() };
                    break;
                case 'passgen':
                    result = generatePassword(p);
                    break;
                case 'entropy':
                    result = calculateEntropy(p.password || p.text || '');
                    break;
                case 'detect':
                    result = detectFormat(p.text || p.input || '');
                    break;
                case 'hash': {
                    const data = p.encoding === 'base64' ? b64u8(p.data || p.input || '')
                        : (p.encoding === 'hex' ? hexToBytes(p.data || p.input || '') : utf8Encode(p.data != null ? p.data : (p.input || '')));
                    result = await digestAll(data);
                    break;
                }
                case 'text.encrypt':
                    result = {
                        payload: await encryptText(p.text != null ? p.text : '', p.keys, { format: p.format || 'compact', iterations: p.iterations, mode: p.mode }),
                        format: p.format || 'compact'
                    };
                    break;
                case 'text.decrypt':
                    result = await decryptText(p.payload != null ? p.payload : (p.text || ''), p.keys, { iterations: p.iterations });
                    break;
                case 'file.encrypt': {
                    const fileList = (p.files || []).map(function (f) {
                        return { name: f.name, type: f.type, size: f.size, data: rpcParseBytes(f.dataBase64 || f.data, f.encoding || 'base64') };
                    });
                    const enc = await encryptFiles(fileList, p.keys, { iterations: p.iterations, mode: p.mode });
                    result = { containerBase64: u8b64(enc.container), outName: enc.outName, meta: enc.meta, byteLength: enc.container.length };
                    break;
                }
                case 'file.decrypt': {
                    const dec = await decryptFiles(rpcParseBytes(p.containerBase64 || p.data, p.encoding || 'base64'), p.keys, { iterations: p.iterations });
                    const out = { name: dec.name, type: dec.type, isZip: dec.isZip, meta: dec.meta, dataBase64: u8b64(dec.data), byteLength: dec.data.length };
                    if (dec.entries) {
                        out.entries = {};
                        Object.keys(dec.entries).forEach(function (k) { out.entries[k] = u8b64(dec.entries[k]); });
                    }
                    result = out;
                    break;
                }
                case 'image.encrypt': {
                    if (p.pngBase64) {
                        const r = encryptImagePNG(b64u8(p.pngBase64), p.keys);
                        result = { pngBase64: u8b64(r.png), width: r.width, height: r.height };
                    } else {
                        const rgba = encryptImageRGBA(b64u8(p.rgbaBase64), p.keys, false);
                        result = { rgbaBase64: u8b64(rgba), width: p.width, height: p.height };
                    }
                    break;
                }
                case 'image.decrypt': {
                    if (p.pngBase64) {
                        const r = decryptImagePNG(b64u8(p.pngBase64), p.keys);
                        result = { pngBase64: u8b64(r.png), width: r.width, height: r.height, watermarked: r.watermarked, verified: r.verified };
                    } else {
                        const r = decryptImageRGBA(b64u8(p.rgbaBase64), p.keys, false);
                        result = { rgbaBase64: u8b64(r.data), watermarked: r.watermarked, verified: r.verified };
                    }
                    break;
                }
                case 'stego.capacity':
                    result = stegoCapacity(p.width, p.height);
                    break;
                case 'stego.embed': {
                    if (p.pngBase64) {
                        const r = stegoEmbedPNG(b64u8(p.pngBase64), p.text, p.keys);
                        result = { pngBase64: u8b64(r.png), width: r.width, height: r.height, method: r.method };
                    } else {
                        const r = stegoEmbedRGBA(b64u8(p.rgbaBase64), p.width, p.height, p.text, p.keys, false);
                        result = { rgbaBase64: u8b64(r.data), method: r.method };
                    }
                    break;
                }
                case 'stego.extract': {
                    if (p.pngBase64) {
                        result = stegoExtractPNG(b64u8(p.pngBase64), p.keys);
                    } else {
                        result = stegoExtractRGBA(b64u8(p.rgbaBase64), p.width, p.height, p.keys);
                    }
                    break;
                }
                default:
                    return { id: id, ok: false, error: 'Unknown RPC op: ' + op };
            }
            return { id: id, ok: true, result: result };
        } catch (err) {
            return { id: id, ok: false, error: err && err.message ? err.message : String(err) };
        }
    }

    async function rpcJson(jsonString) {
        return JSON.stringify(await rpc(jsonString));
    }

    function rpcSync(reqOrJson) {
        const req = typeof reqOrJson === 'string' ? JSON.parse(reqOrJson) : (reqOrJson || {});
        const id = req.id !== undefined ? req.id : null;
        const op = req.op;
        const p = req.params || req;
        try {
            if (p.entropyBase64) seedEntropy(b64u8(p.entropyBase64));
            else if (p.entropyHex) seedEntropy(hexToBytes(p.entropyHex));
            let result;
            switch (op) {
                case 'info':
                    result = {
                        version: VERSION,
                        hasSubtle: hasSubtle(),
                        hasNodeCrypto: !!getNodeCrypto(),
                        hasNativeCsprng: hasNativeCsprng(),
                        hasDrbgSeed: !!_drbgKey
                    };
                    break;
                case 'seed':
                    seedEntropy(p.entropyBase64 ? b64u8(p.entropyBase64) : (p.entropyHex || p.entropy));
                    result = { seeded: true };
                    break;
                case 'keygen':
                    result = { key: generateKey() };
                    break;
                case 'passgen':
                    result = generatePassword(p);
                    break;
                case 'entropy':
                    result = calculateEntropy(p.password || p.text || '');
                    break;
                case 'detect':
                    result = detectFormat(p.text || p.input || '');
                    break;
                case 'hash': {
                    const data = p.encoding === 'base64' ? b64u8(p.data || p.input || '')
                        : (p.encoding === 'hex' ? hexToBytes(p.data || p.input || '') : utf8Encode(p.data != null ? p.data : (p.input || '')));
                    result = digestAllSync(data);
                    break;
                }
                case 'text.encrypt':
                    result = {
                        payload: encryptTextSync(p.text != null ? p.text : '', p.keys, { format: p.format || 'compact', iterations: p.iterations, mode: p.mode }),
                        format: p.format || 'compact'
                    };
                    break;
                case 'text.decrypt':
                    result = decryptTextSync(p.payload != null ? p.payload : (p.text || ''), p.keys, { iterations: p.iterations });
                    break;
                case 'file.encrypt': {
                    const fileList = (p.files || []).map(function (f) {
                        return { name: f.name, type: f.type, size: f.size, data: rpcParseBytes(f.dataBase64 || f.data, f.encoding || 'base64') };
                    });
                    const enc = encryptFilesSync(fileList, p.keys, { iterations: p.iterations, mode: p.mode });
                    result = { containerBase64: u8b64(enc.container), outName: enc.outName, meta: enc.meta, byteLength: enc.container.length };
                    break;
                }
                case 'file.decrypt': {
                    const dec = decryptFilesSync(rpcParseBytes(p.containerBase64 || p.data, p.encoding || 'base64'), p.keys, { iterations: p.iterations });
                    const out = { name: dec.name, type: dec.type, isZip: dec.isZip, meta: dec.meta, dataBase64: u8b64(dec.data), byteLength: dec.data.length };
                    if (dec.entries) {
                        out.entries = {};
                        Object.keys(dec.entries).forEach(function (k) { out.entries[k] = u8b64(dec.entries[k]); });
                    }
                    result = out;
                    break;
                }
                case 'image.encrypt': {
                    if (p.pngBase64) {
                        const r = encryptImagePNG(b64u8(p.pngBase64), p.keys);
                        result = { pngBase64: u8b64(r.png), width: r.width, height: r.height };
                    } else {
                        result = { rgbaBase64: u8b64(encryptImageRGBA(b64u8(p.rgbaBase64), p.keys, false)), width: p.width, height: p.height };
                    }
                    break;
                }
                case 'image.decrypt': {
                    if (p.pngBase64) {
                        const r = decryptImagePNG(b64u8(p.pngBase64), p.keys);
                        result = { pngBase64: u8b64(r.png), width: r.width, height: r.height, watermarked: r.watermarked, verified: r.verified };
                    } else {
                        const r = decryptImageRGBA(b64u8(p.rgbaBase64), p.keys, false);
                        result = { rgbaBase64: u8b64(r.data), watermarked: r.watermarked, verified: r.verified };
                    }
                    break;
                }
                case 'stego.capacity':
                    result = stegoCapacity(p.width, p.height);
                    break;
                case 'stego.embed': {
                    if (p.pngBase64) {
                        const r = stegoEmbedPNG(b64u8(p.pngBase64), p.text, p.keys);
                        result = { pngBase64: u8b64(r.png), width: r.width, height: r.height, method: r.method };
                    } else {
                        const r = stegoEmbedRGBA(b64u8(p.rgbaBase64), p.width, p.height, p.text, p.keys, false);
                        result = { rgbaBase64: u8b64(r.data), method: r.method };
                    }
                    break;
                }
                case 'stego.extract': {
                    result = p.pngBase64 ? stegoExtractPNG(b64u8(p.pngBase64), p.keys)
                        : stegoExtractRGBA(b64u8(p.rgbaBase64), p.width, p.height, p.keys);
                    break;
                }
                default:
                    return { id: id, ok: false, error: 'Unknown RPC op: ' + op };
            }
            return { id: id, ok: true, result: result };
        } catch (err) {
            return { id: id, ok: false, error: err && err.message ? err.message : String(err) };
        }
    }

    function rpcJsonSync(jsonString) {
        return JSON.stringify(rpcSync(jsonString));
    }

    // =========================================================================
    // 13. CROSS-OS CLI, --stdio JSON-LINES SERVER & --serve HTTP MICRO-SERVER
    // =========================================================================

    function parseCliArgs(argv) {
        const opts = { _: [], keys: [], ins: [] };
        for (let i = 0; i < argv.length; i++) {
            const a = argv[i];
            if (a === '--key' || a === '-k') opts.keys.push(argv[++i]);
            else if (a === '--in' || a === '-i') opts.ins.push(argv[++i]);
            else if (a === '--out' || a === '-o') opts.out = argv[++i];
            else if (a === '--input' || a === '--text' || a === '-t') opts.text = argv[++i];
            else if (a === '--format' || a === '-f') opts.format = argv[++i];
            else if (a === '--length' || a === '-l') opts.length = parseInt(argv[++i], 10);
            else if (a === '--port' || a === '-p') opts.port = parseInt(argv[++i], 10);
            else if (a === '--rpc') opts.rpc = argv[++i];
            else if (a === '--stdio') opts.stdio = true;
            else if (a === '--serve') opts.serve = true;
            else if (a === '--json') opts.json = true;
            else if (a === '--mode') opts.mode = argv[++i];
            else if (a.startsWith('--')) opts[a.slice(2)] = true;
            else opts._.push(a);
        }
        return opts;
    }

    async function _runCli(argv) {
        const fs = require('fs');
        const path = require('path');
        const opts = parseCliArgs(argv);

        if (opts.rpc !== undefined) {
            const res = await rpc(opts.rpc);
            process.stdout.write(JSON.stringify(res) + '\n');
            return res.ok ? 0 : 1;
        }

        if (opts.stdio) {
            const readline = require('readline');
            const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
            for await (const line of rl) {
                const trimmed = line.trim();
                if (!trimmed) continue;
                let res;
                try {
                    res = await rpc(trimmed);
                } catch (e) {
                    res = { id: null, ok: false, error: e.message || String(e) };
                }
                process.stdout.write(JSON.stringify(res) + '\n');
            }
            return 0;
        }

        if (opts.serve) {
            const http = require('http');
            const port = opts.port || parseInt(opts._[0], 10) || 6779;
            const server = http.createServer(function (req, res) {
                if (req.method === 'GET' && req.url === '/health') {
                    res.writeHead(200, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: true, version: VERSION }));
                    return;
                }
                if (req.method === 'POST' && req.url === '/rpc') {
                    const chunks = [];
                    req.on('data', function (c) { chunks.push(c); });
                    req.on('end', async function () {
                        try {
                            const body = Buffer.concat(chunks).toString('utf8');
                            const out = await rpc(body);
                            res.writeHead(out.ok ? 200 : 400, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify(out));
                        } catch (e) {
                            res.writeHead(400, { 'Content-Type': 'application/json' });
                            res.end(JSON.stringify({ ok: false, error: e.message || String(e) }));
                        }
                    });
                    return;
                }
                res.writeHead(404, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'Not found' }));
            });
            await new Promise(function (resolve) { server.listen(port, '127.0.0.1', resolve); });
            process.stdout.write('SalistCore HTTP RPC listening on http://127.0.0.1:' + port + '\n');
            await new Promise(function () { }); // Keep alive until SIGINT/SIGTERM
            return 0;
        }

        const cmd = opts._[0];
        const sub = opts._[1];

        if (!cmd || cmd === 'help' || opts.help) {
            process.stdout.write([
                'SalistCore v' + VERSION + ' — Universal Cross-Platform & Cross-Language Crypto Engine',
                'Usage:',
                '  node salist_core.js text encrypt -k <key> [-k <key2>] -t <text> [-f compact|v4|legacy]',
                '  node salist_core.js text decrypt -k <key> -t <payload>',
                '  node salist_core.js file encrypt -k <key> -i <file1> [-i <file2>] -o <out.salist>',
                '  node salist_core.js file decrypt -k <key> -i <in.salist> -o <out_file_or_dir>',
                '  node salist_core.js image encrypt -k <key> -i <in.png> -o <out.png>',
                '  node salist_core.js image decrypt -k <key> -i <in.png> -o <out.png>',
                '  node salist_core.js stego embed -k <key> -i <carrier.png> -t <secret> -o <out.png>',
                '  node salist_core.js stego extract -k <key> -i <stego.png>',
                '  node salist_core.js hash [-t <text> | -i <file>]',
                '  node salist_core.js keygen | passgen [-l <len>] | entropy -t <pass> | detect -t <payload>',
                '  node salist_core.js --rpc \'<json>\' | --stdio | --serve [-p 6779]'
            ].join('\n') + '\n');
            return 0;
        }

        if (cmd === 'keygen') {
            const k = generateKey();
            process.stdout.write((opts.json ? JSON.stringify({ key: k }) : k) + '\n');
            return 0;
        }
        if (cmd === 'passgen') {
            const r = generatePassword({ length: opts.length });
            process.stdout.write((opts.json ? JSON.stringify(r) : r.password) + '\n');
            return 0;
        }
        if (cmd === 'entropy') {
            const r = calculateEntropy(opts.text || '');
            process.stdout.write(JSON.stringify(r) + '\n');
            return 0;
        }
        if (cmd === 'detect') {
            const r = detectFormat(opts.text || '');
            process.stdout.write(JSON.stringify(r) + '\n');
            return 0;
        }
        if (cmd === 'hash') {
            const inputBytes = opts.ins.length ? new Uint8Array(fs.readFileSync(opts.ins[0])) : utf8Encode(opts.text || '');
            const r = await digestAll(inputBytes);
            process.stdout.write(JSON.stringify(r, null, 2) + '\n');
            return 0;
        }
        if (cmd === 'text') {
            if (sub === 'encrypt') {
                const res = await encryptText(opts.text || '', opts.keys, { format: opts.format || 'compact', mode: opts.mode });
                process.stdout.write((opts.json ? JSON.stringify({ payload: res }) : res) + '\n');
                return 0;
            }
            if (sub === 'decrypt') {
                const res = await decryptText(opts.text || '', opts.keys);
                process.stdout.write((opts.json ? JSON.stringify(res) : res.text) + '\n');
                return 0;
            }
        }
        if (cmd === 'file') {
            if (sub === 'encrypt') {
                const files = opts.ins.map(function (fp) {
                    return { name: path.basename(fp), data: new Uint8Array(fs.readFileSync(fp)) };
                });
                const res = await encryptFiles(files, opts.keys, { mode: opts.mode });
                const outPath = opts.out || res.outName;
                fs.writeFileSync(outPath, res.container);
                process.stdout.write(JSON.stringify({ outPath: outPath, bytes: res.container.length, meta: res.meta }) + '\n');
                return 0;
            }
            if (sub === 'decrypt') {
                const raw = new Uint8Array(fs.readFileSync(opts.ins[0]));
                const res = await decryptFiles(raw, opts.keys);
                if (res.isZip && res.entries && opts.out) {
                    fs.mkdirSync(opts.out, { recursive: true });
                    Object.keys(res.entries).forEach(function (name) {
                        const safeName = path.basename(name);
                        fs.writeFileSync(path.join(opts.out, safeName), res.entries[name]);
                    });
                    process.stdout.write(JSON.stringify({ outDir: opts.out, files: Object.keys(res.entries) }) + '\n');
                } else {
                    const outPath = opts.out || path.basename(res.name);
                    fs.writeFileSync(outPath, res.data);
                    process.stdout.write(JSON.stringify({ outPath: outPath, name: res.name, bytes: res.data.length }) + '\n');
                }
                return 0;
            }
        }
        if (cmd === 'image') {
            const raw = new Uint8Array(fs.readFileSync(opts.ins[0]));
            if (sub === 'encrypt') {
                const res = encryptImagePNG(raw, opts.keys);
                const outPath = opts.out || 'salist_encrypted.png';
                fs.writeFileSync(outPath, res.png);
                process.stdout.write(JSON.stringify({ outPath: outPath, width: res.width, height: res.height }) + '\n');
                return 0;
            }
            if (sub === 'decrypt') {
                const res = decryptImagePNG(raw, opts.keys);
                const outPath = opts.out || 'salist_decrypted.png';
                fs.writeFileSync(outPath, res.png);
                process.stdout.write(JSON.stringify({ outPath: outPath, width: res.width, height: res.height, watermarked: res.watermarked }) + '\n');
                return 0;
            }
        }
        if (cmd === 'stego') {
            const raw = new Uint8Array(fs.readFileSync(opts.ins[0]));
            if (sub === 'embed') {
                const res = stegoEmbedPNG(raw, opts.text || '', opts.keys);
                const outPath = opts.out || 'salist_hidden.png';
                fs.writeFileSync(outPath, res.png);
                process.stdout.write(JSON.stringify({ outPath: outPath, width: res.width, height: res.height, method: res.method }) + '\n');
                return 0;
            }
            if (sub === 'extract') {
                const res = stegoExtractPNG(raw, opts.keys);
                process.stdout.write((opts.json ? JSON.stringify(res) : (res.found ? res.text : '')) + '\n');
                return res.found ? 0 : 1;
            }
        }

        throw new Error('Invalid CLI command. Run with "help" for usage.');
    }

    // =========================================================================
    // 14. PUBLIC EXPORTED API
    // =========================================================================

    return {
        VERSION: VERSION,
        MARKER: MARKER,
        MARKER_V4: MARKER_V4,
        MARKER_JS: MARKER_JS,
        PBKDF2_ITERATIONS: PBKDF2_ITERATIONS,
        WATERMARK_BYTES: WATERMARK_BYTES,

        // Environment & Byte/Encoding helpers
        hasSubtle: hasSubtle,
        hasNativeCsprng: hasNativeCsprng,
        setRandomProvider: setRandomProvider,
        seedEntropy: seedEntropy,
        randomBytes: randomBytes,
        utf8Encode: utf8Encode,
        utf8Decode: utf8Decode,
        u8b64: u8b64,
        b64u8: b64u8,
        bytesToHex: bytesToHex,
        hexToBytes: hexToBytes,
        constantTimeEqual: constantTimeEqual,

        // Hashes, HMAC & KDF
        crc32: crc32,
        md5: md5,
        sha1Sync: sha1Sync,
        sha256Sync: sha256Sync,
        sha512Sync: sha512Sync,
        sha1: sha1,
        sha256: sha256,
        sha512: sha512,
        digestAll: digestAll,
        digestAllSync: digestAllSync,
        hmacSha256Sync: hmacSha256Sync,
        pbkdf2Sha256Sync: pbkdf2Sha256Sync,

        // Low-level Pure-JS AES-256-GCM
        aes256GcmEncryptPure: aes256GcmEncryptPure,
        aes256GcmDecryptPure: aes256GcmDecryptPure,

        // Salist Ciphers & Containers
        SC: SC,
        compactEncrypt: compactEncrypt,
        compactDecrypt: compactDecrypt,
        mEncLegacy: mEncLegacy,
        mDecLegacy: mDecLegacy,
        aesGcmEncrypt: aesGcmEncrypt,
        aesGcmDecrypt: aesGcmDecrypt,
        aesGcmEncryptSync: aesGcmEncryptSync,
        aesGcmDecryptSync: aesGcmDecryptSync,
        multiLayerJsEncrypt: multiLayerJsEncrypt,
        multiLayerV4Encrypt: multiLayerV4Encrypt,
        multiLayerV4Decrypt: multiLayerV4Decrypt,
        multiLayerV4EncryptSync: multiLayerV4EncryptSync,
        multiLayerV4DecryptSync: multiLayerV4DecryptSync,

        // High-level Text & Format Detection
        detectFormat: detectFormat,
        encryptText: encryptText,
        decryptText: decryptText,
        encryptTextSync: encryptTextSync,
        decryptTextSync: decryptTextSync,

        // Zip & File Containers
        SalistZip: SalistZip,
        packFilesPayload: packFilesPayload,
        unpackFilesPayload: unpackFilesPayload,
        encryptFiles: encryptFiles,
        decryptFiles: decryptFiles,
        encryptFilesSync: encryptFilesSync,
        decryptFilesSync: decryptFilesSync,

        // PNG Codec
        encodePNG: encodePNG,
        decodePNG: decodePNG,

        // Image Encryption & Watermark
        addWatermarkRGBA: addWatermarkRGBA,
        hasWatermarkRGBA: hasWatermarkRGBA,
        processImageRGBA: processImageRGBA,
        encryptImageRGBA: encryptImageRGBA,
        decryptImageRGBA: decryptImageRGBA,
        encryptImagePNG: encryptImagePNG,
        decryptImagePNG: decryptImagePNG,

        // Steganography
        stegoCapacity: stegoCapacity,
        stegoEmbedRGBA: stegoEmbedRGBA,
        stegoExtractRGBA: stegoExtractRGBA,
        stegoEmbedPNG: stegoEmbedPNG,
        stegoExtractPNG: stegoExtractPNG,

        // Security Tools
        generateKey: generateKey,
        generatePassword: generatePassword,
        calculateEntropy: calculateEntropy,

        // Universal Cross-Language JSON-RPC & CLI
        rpc: rpc,
        rpcJson: rpcJson,
        rpcSync: rpcSync,
        rpcJsonSync: rpcJsonSync,
        _runCli: _runCli
    };
});
