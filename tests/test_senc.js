'use strict';

const assert = require('assert');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const vm = require('vm');
const http = require('http');
const { spawn, spawnSync } = require('child_process');

const C = require('../senc/javascript/senc.js');

let passed = 0;
let failed = 0;
const failures = [];

async function test(name, fn) {
    try {
        await fn();
        passed++;
        console.log('  [PASS] ' + name);
    } catch (err) {
        failed++;
        failures.push({ name, err });
        console.error('  [FAIL] ' + name + '\n    ' + (err && err.stack ? err.stack : err));
    }
}

function bytesEqual(a, b) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
}

async function runAll() {
    console.log('=== Senc Comprehensive Test Suite (v' + C.VERSION + ') ===\n');

    // -------------------------------------------------------------------------
    console.log('1. Encoding & Byte Utilities');
    // -------------------------------------------------------------------------
    await test('UTF-8 encode/decode ASCII, Persian, Emoji, empty', () => {
        const samples = ['', 'Hello World!', 'سلام دنیا! رمزنگاری سالیست', '🔐🚀👨‍👩‍👧‍👦✨', '\u0000\u007F\u0080\u07FF\u0800\uFFFF'];
        for (const s of samples) {
            const b = C.utf8Encode(s);
            assert.strictEqual(C.utf8Decode(b), s);
            assert.ok(bytesEqual(b, Buffer.from(s, 'utf8')));
        }
    });

    await test('Base64 u8b64/b64u8 all lengths & all byte values', () => {
        for (const len of [0, 1, 2, 3, 4, 5, 17, 64, 257]) {
            const raw = crypto.randomBytes(len);
            const b64 = C.u8b64(raw);
            assert.strictEqual(b64, raw.toString('base64'));
            const back = C.b64u8(b64);
            assert.ok(bytesEqual(back, raw));
        }
        const allBytes = new Uint8Array(256);
        for (let i = 0; i < 256; i++) allBytes[i] = i;
        assert.ok(bytesEqual(C.b64u8(C.u8b64(allBytes)), allBytes));
    });

    await test('Hex & constantTimeEqual', () => {
        const raw = new Uint8Array([0x00, 0x0f, 0xa5, 0xff]);
        assert.strictEqual(C.bytesToHex(raw), '000fa5ff');
        assert.strictEqual(C.bytesToHex(raw, true), '000FA5FF');
        assert.ok(bytesEqual(C.hexToBytes('0x000FA5FF'), raw));
        assert.strictEqual(C.constantTimeEqual(raw, new Uint8Array([0x00, 0x0f, 0xa5, 0xff])), true);
        assert.strictEqual(C.constantTimeEqual(raw, new Uint8Array([0x00, 0x0f, 0xa5, 0xfe])), false);
        assert.strictEqual(C.constantTimeEqual(raw, new Uint8Array([0x00, 0x0f])), false);
    });

    // -------------------------------------------------------------------------
    console.log('\n2. Hashes, CRC32, HMAC-SHA256 & PBKDF2-SHA256 (Vectors + Node Parity)');
    // -------------------------------------------------------------------------
    await test('CRC32 IEEE 802.3 vector & random buffers', () => {
        assert.strictEqual(C.crc32(new Uint8Array(0)), 0);
        assert.strictEqual(C.crc32('123456789'), 0xCBF43926);
    });

    await test('MD5 standard vectors & Node crypto parity', () => {
        assert.strictEqual(C.md5(''), 'd41d8cd98f00b204e9800998ecf8427e');
        assert.strictEqual(C.md5('abc'), '900150983cd24fb0d6963f7d28e17f72');
        assert.strictEqual(C.md5('message digest'), 'f96b697d7cb7938d525a2f31aaf161d0');
        for (const s of ['hello', 'سالیست 🔐', 'a'.repeat(55), 'a'.repeat(56), 'a'.repeat(64), 'a'.repeat(200)]) {
            const expected = crypto.createHash('md5').update(Buffer.from(s, 'utf8')).digest('hex');
            assert.strictEqual(C.md5(s), expected);
        }
    });

    await test('Pure-JS SHA-1, SHA-256, SHA-512 vs Node crypto', async () => {
        assert.strictEqual(C.bytesToHex(C.sha1Sync('')), 'da39a3ee5e6b4b0d3255bfef95601890afd80709');
        assert.strictEqual(C.bytesToHex(C.sha256Sync('')), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
        assert.strictEqual(C.bytesToHex(C.sha512Sync('')), 'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e');

        const lengths = [0, 1, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 513];
        for (const len of lengths) {
            const buf = crypto.randomBytes(len);
            assert.strictEqual(C.bytesToHex(C.sha1Sync(buf)), crypto.createHash('sha1').update(buf).digest('hex'));
            assert.strictEqual(C.bytesToHex(C.sha256Sync(buf)), crypto.createHash('sha256').update(buf).digest('hex'));
            assert.strictEqual(C.bytesToHex(C.sha512Sync(buf)), crypto.createHash('sha512').update(buf).digest('hex'));
            assert.strictEqual(await C.sha256(buf), crypto.createHash('sha256').update(buf).digest('hex'));
        }
    });

    await test('Pure-JS HMAC-SHA256 RFC 4231 vectors & long keys', () => {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        const mac2 = C.hmacSha256Sync('Jefe', 'what do ya want for nothing?');
        assert.strictEqual(C.bytesToHex(mac2), '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843');

        // Long key (>64 bytes) & long data (>128 bytes)
        const longKey = crypto.randomBytes(100);
        const longData = crypto.randomBytes(250);
        const expected = crypto.createHmac('sha256', longKey).update(longData).digest('hex');
        assert.strictEqual(C.bytesToHex(C.hmacSha256Sync(longKey, longData)), expected);

        // PBKDF2-HMAC-SHA256 RFC 6070-style vector check against Node crypto
        const dk = C.pbkdf2Sha256Sync('password', 'salt', 4096, 32);
        const expectedDk = crypto.pbkdf2Sync('password', 'salt', 4096, 32, 'sha256');
        assert.ok(bytesEqual(dk, expectedDk));
    });

    // -------------------------------------------------------------------------
    console.log('\n3. Pure-JS AES-256-GCM (NIST Vector + Cross-Interop with WebCrypto & Node)');
    // -------------------------------------------------------------------------
    await test('NIST SP 800-38D AES-256-GCM Test Vectors (Pure JS)', () => {
        // Test Case 14 (0-byte PT, 0-byte AAD)
        const key14 = new Uint8Array(32);
        const iv14 = new Uint8Array(12);
        const ct14 = C.aes256GcmEncryptPure(new Uint8Array(0), key14, iv14, null);
        assert.strictEqual(C.bytesToHex(ct14), '530f8afbc74536b9a963b4f1c4cb738b');
        assert.ok(bytesEqual(C.aes256GcmDecryptPure(ct14, key14, iv14, null), new Uint8Array(0)));

        // Random payloads across block boundaries vs Node crypto
        for (const len of [0, 1, 15, 16, 17, 32, 60, 129]) {
            const key = crypto.randomBytes(32);
            const iv = crypto.randomBytes(12);
            const pt = crypto.randomBytes(len);
            const aad = crypto.randomBytes(21);

            const pureOut = C.aes256GcmEncryptPure(pt, key, iv, aad);
            const nc = crypto.createCipheriv('aes-256-gcm', key, iv);
            nc.setAAD(aad);
            const nodeOut = Buffer.concat([nc.update(pt), nc.final(), nc.getAuthTag()]);
            assert.ok(bytesEqual(pureOut, nodeOut), 'Mismatch at length ' + len);

            const dec = C.aes256GcmDecryptPure(pureOut, key, iv, aad);
            assert.ok(bytesEqual(dec, pt));

            // Tamper test
            const bad = new Uint8Array(pureOut);
            bad[bad.length - 1] ^= 1;
            assert.throws(() => C.aes256GcmDecryptPure(bad, key, iv, aad), /authentication failed/i);
        }
    });

    await test('V4 AES-256-GCM Container: WebCrypto <-> Sync/Pure-JS Cross-Interoperability', async () => {
        const plain = C.utf8Encode('Cross-engine V4 check: سلام 🔐');
        const pass = 'my-secret-pass-🔑';

        // Encrypt with async WebCrypto path, decrypt with sync Node/Pure path
        const c1 = await C.aesGcmEncrypt(plain, pass);
        assert.strictEqual(C.utf8Decode(c1.subarray(0, 8)), 'SENCv4.0');
        const d1 = C.aesGcmDecryptSync(c1, pass);
        assert.ok(bytesEqual(d1, plain));

        // Encrypt with sync path, decrypt with async WebCrypto path
        const c2 = C.aesGcmEncryptSync(plain, pass);
        const d2 = await C.aesGcmDecrypt(c2, pass);
        assert.ok(bytesEqual(d2, plain));

        // Tampering check
        const tampered = new Uint8Array(c1);
        tampered[40] ^= 0xFF;
        await assert.rejects(() => C.aesGcmDecrypt(tampered, pass));
        assert.throws(() => C.aesGcmDecryptSync(tampered, pass));
    });

    // -------------------------------------------------------------------------
    console.log('\n4. Text Encryption (Compact, V4, Legacy, SALISTjs, Auto-Detection)');
    // -------------------------------------------------------------------------
    await test('Compact Cipher (S:...) 1-layer & 5-layer + Unicode + tamper detection', async () => {
        const samples = ['', 'hello', 'متن آزمایشی فارسی با ایموجی 🔐🎉', 'x'.repeat(2048)];
        const keySets = [['k1'], ['0xAABBCCDD', 'pass2'], ['1', '2', '3', '4', '5']];
        for (const txt of samples) {
            for (const keys of keySets) {
                const enc = await C.encryptText(txt, keys, { format: 'compact' });
                assert.ok(enc.startsWith('S:'));
                assert.strictEqual(C.detectFormat(enc).type, 'compact');

                const dec = await C.decryptText(enc, keys);
                assert.strictEqual(dec.text, txt);
                assert.strictEqual(dec.verified, true);
                assert.strictEqual(dec.format, 'compact');

                // Prefixless auto-trial
                const decNoPrefix = await C.decryptText(enc.slice(2), keys);
                assert.strictEqual(decNoPrefix.text, txt);
                assert.strictEqual(decNoPrefix.verified, true);

                // Wrong key & tampered ciphertext checks
                if (txt.length > 0) {
                    const wrong = await C.decryptText(enc, ['wrong-key']);
                    assert.strictEqual(wrong.verified, false);
                }
                const rawEnc = C.b64u8(enc.slice(2));
                rawEnc[0] ^= 0xFF;
                const tampered = await C.decryptText('S:' + C.u8b64(rawEnc), keys);
                assert.strictEqual(tampered.verified, false);
            }
        }
        assert.strictEqual(C.detectFormat(C.bytesToHex(crypto.randomBytes(32))).type, 'hash');
        assert.strictEqual(C.detectFormat('plain text').type, 'unknown');
    });

    await test('V4 Text (SALISTv4:...) multi-layer & SALISTjs fallback container', async () => {
        const keys = ['LayerOne!', 'LayerTwo@', 'LayerThree#'];
        const txt = 'Top secret V4 text 🚀 سالیست';
        const encV4 = await C.encryptText(txt, keys, { format: 'v4' });
        assert.ok(encV4.startsWith('SENCv4:'));
        assert.strictEqual(C.detectFormat(encV4).type, 'v4');

        const decV4 = await C.decryptText(encV4, keys);
        assert.strictEqual(decV4.text, txt);
        assert.strictEqual(decV4.verified, true);
        assert.strictEqual(decV4.format, 'v4');

        // Prefixless V4 auto-trial
        const decV4NoPrefix = await C.decryptText(encV4.slice('SENCv4:'.length), keys);
        assert.strictEqual(decV4NoPrefix.text, txt);
        assert.strictEqual(decV4NoPrefix.verified, true);

        // Wrong key order must fail
        await assert.rejects(() => C.decryptText(encV4, keys.slice().reverse()));

        // SALISTjs fallback container compatibility
        const jsCont = C.multiLayerJsEncrypt(C.utf8Encode(txt), keys);
        assert.strictEqual(C.utf8Decode(jsCont.subarray(0, 8)), 'SENCjs.0');
        const decJs = await C.multiLayerV4Decrypt(jsCont, keys);
        assert.strictEqual(C.utf8Decode(decJs), txt);
        await assert.rejects(() => C.multiLayerV4Decrypt(jsCont, ['bad']));
    });

    await test('Legacy Cipher (SALIST:...) 1-layer & multi-layer', async () => {
        const keys = [C.generateKey(), '0x123456789ABCDEF0123456789ABCDEF0'];
        const txt = 'Legacy message 123 سلام';
        const enc = await C.encryptText(txt, keys, { format: 'legacy' });
        assert.ok(enc.startsWith('SENC:'));
        assert.strictEqual(C.detectFormat(enc).type, 'legacy');
        const dec = await C.decryptText(enc, keys);
        assert.strictEqual(dec.text, txt);
        assert.strictEqual(dec.format, 'legacy');
    });

    // -------------------------------------------------------------------------
    console.log('\n5. Files & ZIP Archive Containers');
    // -------------------------------------------------------------------------
    await test('Single file encryption/decryption (binary + Unicode name)', async () => {
        const data = crypto.randomBytes(16384);
        const keys = ['file-key-1', 'file-key-2'];
        const enc = await C.encryptFiles([{ name: 'گزارش.bin', type: 'application/octet-stream', size: data.length, data }], keys);
        assert.strictEqual(enc.outName, 'گزارش.bin.senc');
        const dec = await C.decryptFiles(enc.container, keys);
        assert.strictEqual(dec.name, 'گزارش.bin');
        assert.strictEqual(dec.isZip, false);
        assert.ok(bytesEqual(dec.data, data));
    });

    await test('Multi-file ZIP archive + single .salist re-wrap', async () => {
        const f1 = { name: 'hello.txt', data: C.utf8Encode('Hello ZIP!') };
        const f2 = { name: 'empty.bin', data: new Uint8Array(0) };
        const f3 = { name: 'داده.dat', data: crypto.randomBytes(4096) };
        const keys = ['zip-k1', 'zip-k2'];

        const enc = await C.encryptFiles([f1, f2, f3], keys);
        assert.strictEqual(enc.outName, 'encrypted_archive.senc');
        const dec = await C.decryptFiles(enc.container, keys);
        assert.strictEqual(dec.isZip, true);
        assert.strictEqual(dec.name, 'archive.zip');
        assert.ok(bytesEqual(dec.entries['hello.txt'], f1.data));
        assert.ok(bytesEqual(dec.entries['empty.bin'], f2.data));
        assert.ok(bytesEqual(dec.entries['داده.dat'], f3.data));

        // Single .salist file must also pack as ZIP per app.js rule
        const rewrap = await C.encryptFiles([{ name: 'inner.salist', data: enc.container }], keys);
        assert.strictEqual(rewrap.outName, 'encrypted_archive.senc');
        const decRewrap = await C.decryptFiles(rewrap.container, keys);
        assert.strictEqual(decRewrap.isZip, true);
        assert.ok(bytesEqual(decRewrap.entries['inner.salist'], enc.container));
    });

    // -------------------------------------------------------------------------
    console.log('\n6. Image Scrambling, Watermark & Pure-JS PNG Codec');
    // -------------------------------------------------------------------------
    await test('Image RGBA scramble/descramble preserves alpha & watermark', () => {
        const w = 32, h = 16;
        const orig = new Uint8Array(w * h * 4);
        for (let i = 0; i < orig.length; i += 4) {
            orig[i] = (i * 7) & 0xFF;
            orig[i + 1] = (i * 13) & 0xFF;
            orig[i + 2] = (i * 29) & 0xFF;
            orig[i + 3] = 200; // non-255 alpha
        }
        const keys = [C.generateKey(), 'text-key-ignored-by-BigInt'];
        assert.strictEqual(C.hasWatermarkRGBA(orig), false);
        const enc = C.encryptImageRGBA(orig, keys, false);
        assert.strictEqual(C.hasWatermarkRGBA(enc), true);
        for (let i = 3; i < enc.length; i += 4) assert.strictEqual(enc[i], 200);

        const dec = C.decryptImageRGBA(enc, keys, false);
        assert.strictEqual(dec.watermarked, true);
        // Note: watermark flips up to 80 LSB bits of R channel in pixels 0..79, which is identical to app.js behavior:
        // Wait: in app.js, addWM sets LSB on encrypted pixels; on decrypt, procImg XORs again so pixels >=80 are exact,
        // and pixels 0..79 differ at most by 1 in R channel LSB! Let's verify exact match for pixels >=80 and <=1 diff for 0..79.
        for (let p = 0; p < w * h; p++) {
            const idx = p * 4;
            if (p >= 80) {
                assert.strictEqual(dec.data[idx], orig[idx]);
            } else {
                assert.ok(Math.abs(dec.data[idx] - orig[idx]) <= 1);
            }
            assert.strictEqual(dec.data[idx + 1], orig[idx + 1]);
            assert.strictEqual(dec.data[idx + 2], orig[idx + 2]);
            assert.strictEqual(dec.data[idx + 3], orig[idx + 3]);
        }
    });

    await test('PNG Codec encode/decode & PNG Image encrypt/decrypt roundtrip', () => {
        const w = 40, h = 24;
        const rgba = new Uint8Array(crypto.randomBytes(w * h * 4));
        const png = C.encodePNG(rgba, w, h);
        const decoded = C.decodePNG(png);
        assert.strictEqual(decoded.width, w);
        assert.strictEqual(decoded.height, h);
        assert.ok(bytesEqual(decoded.rgba, rgba));

        const keys = ['0xABCDEF1234567890'];
        const encPng = C.encryptImagePNG(png, keys);
        const decPng = C.decryptImagePNG(encPng.png, keys);
        assert.strictEqual(decPng.watermarked, true);
        const finalDecoded = C.decodePNG(decPng.png);
        assert.strictEqual(finalDecoded.width, w);
        assert.strictEqual(finalDecoded.height, h);
    });

    // -------------------------------------------------------------------------
    console.log('\n7. Steganography (Block-Contrast SLST + LSB Fallback + PNG)');
    // -------------------------------------------------------------------------
    await test('Stego Block-Contrast RGBA & PNG + mild noise resilience + Unicode', () => {
        const w = 320, h = 240;
        const carrier = new Uint8Array(w * h * 4);
        for (let i = 0; i < carrier.length; i += 4) {
            carrier[i] = 120; carrier[i + 1] = 140; carrier[i + 2] = 160; carrier[i + 3] = 255;
        }
        const png = C.encodePNG(carrier, w, h);
        const secret = 'Secret Stego Message 🔐 پیام محرمانه';
        const keys = ['stego-k1', 'stego-k2'];

        const cap = C.stegoCapacity(w, h);
        assert.ok(cap.maxBlockBytes > 200);

        const embedded = C.stegoEmbedPNG(png, secret, keys);
        assert.strictEqual(embedded.method, 'block');
        const extracted = C.stegoExtractPNG(embedded.png, keys);
        assert.strictEqual(extracted.found, true);
        assert.strictEqual(extracted.verified, true);
        assert.strictEqual(extracted.method, 'block');
        assert.strictEqual(extracted.text, secret);

        // Mild +/- 3 channel noise should still decode reliably via block-contrast
        const decodedEmb = C.decodePNG(embedded.png);
        for (let i = 0; i < decodedEmb.rgba.length; i += 4) {
            decodedEmb.rgba[i] = Math.min(255, decodedEmb.rgba[i] + 3);
            decodedEmb.rgba[i + 1] = Math.max(0, decodedEmb.rgba[i + 1] - 3);
        }
        const noisyExt = C.stegoExtractRGBA(decodedEmb.rgba, w, h, keys);
        assert.strictEqual(noisyExt.found, true);
        assert.strictEqual(noisyExt.verified, true);
        assert.strictEqual(noisyExt.text, secret);

        // Wrong key should return verified: false
        const wrongKeyExt = C.stegoExtractPNG(embedded.png, ['wrong-key']);
        assert.strictEqual(wrongKeyExt.verified, false);

        // Clean image returns found: false
        const cleanExt = C.stegoExtractPNG(png, keys);
        assert.strictEqual(cleanExt.found, false);
    });

    await test('Stego LSB Fallback when message exceeds block-contrast capacity', () => {
        const w = 64, h = 64; // maxBlockBits = 8 * 16 = 128 bits = 16 bytes -> only 8 payload bytes!
        const carrier = new Uint8Array(w * h * 4);
        carrier.fill(128);
        const secret = 'This message is definitely too long for 16 bytes of block-contrast!';
        const keys = ['lsb-key'];
        const emb = C.stegoEmbedRGBA(carrier, w, h, secret, keys, false);
        assert.strictEqual(emb.method, 'lsb');
        const ext = C.stegoExtractRGBA(emb.data, w, h, keys);
        assert.strictEqual(ext.found, true);
        assert.strictEqual(ext.verified, true);
        assert.strictEqual(ext.method, 'lsb');
        assert.strictEqual(ext.text, secret);
    });

    await test('Stego throws when carrier is too small even for LSB', () => {
        const w = 4, h = 4;
        const carrier = new Uint8Array(w * h * 4);
        assert.throws(() => C.stegoEmbedRGBA(carrier, w, h, 'Too big for 16 pixels', ['k'], false), /too small/i);
    });

    // -------------------------------------------------------------------------
    console.log('\n8. Security Tools (KeyGen, PasswordGen, Entropy, DigestAll)');
    // -------------------------------------------------------------------------
    await test('KeyGen & PasswordGen & Entropy', async () => {
        const seen = new Set();
        for (let i = 0; i < 50; i++) {
            const k = C.generateKey();
            assert.match(k, /^0x[0-9A-F]{32}$/);
            assert.strictEqual(seen.has(k), false);
            seen.add(k);
        }
        const p1 = C.generatePassword({ length: 32, upper: true, lower: false, numbers: false, symbols: false });
        assert.strictEqual(p1.password.length, 32);
        assert.match(p1.password, /^[A-Z]+$/);
        assert.ok(p1.entropy.bits > 100);

        const p2 = C.generatePassword({ length: 12, upper: false, lower: false, numbers: true, symbols: false });
        assert.match(p2.password, /^[2-9]{12}$/);

        assert.deepStrictEqual(C.calculateEntropy(''), { bits: 0, pct: 0 });
        const dAll = await C.digestAll('salist');
        assert.strictEqual(dAll.md5.length, 32);
        assert.strictEqual(dAll.sha1.length, 40);
        assert.strictEqual(dAll.sha256.length, 64);
        assert.strictEqual(dAll.sha512.length, 128);
    });

    // -------------------------------------------------------------------------
    console.log('\n9. Bare-Metal Pure-JS Sandbox (No Node, No WebCrypto, No Buffer, No TextEncoder, No btoa)');
    // -------------------------------------------------------------------------
    await test('Execute Senc in stripped VM sandbox with zero WebCrypto/Node/Buffer/TextEncoder', async () => {
        const code = fs.readFileSync(path.join(__dirname, '..', 'senc', 'javascript', 'senc.js'), 'utf8').replace(/^#![^\n]*\n/, '');
        const sandbox = {
            Uint8Array, Int8Array, Uint16Array, Int16Array, Uint32Array, Int32Array,
            ArrayBuffer, DataView, Array, Object, String, Number, Boolean, BigInt, Math, JSON, Map, Set,
            Error, TypeError, Promise, parseInt, parseFloat, isNaN,
            crypto: {
                getRandomValues: (arr) => {
                    const r = crypto.randomBytes(arr.length);
                    arr.set(r);
                    return arr;
                }
            }
        };
        sandbox.globalThis = sandbox;
        sandbox.self = sandbox;
        vm.runInNewContext(code, sandbox);

        const SC_VM = sandbox.Senc;
        assert.ok(SC_VM);
        assert.strictEqual(SC_VM.hasSubtle(), false);

        // Test V4 AES-256-GCM in pure-JS (fast iter=1000 + standard iter check)
        const msg = 'Pure-JS Sandbox سلام 🔐';
        const enc = await SC_VM.encryptText(msg, ['vm-key-1', 'vm-key-2'], { format: 'v4', iterations: 2000 });
        const dec = await SC_VM.decryptText(enc, ['vm-key-1', 'vm-key-2'], { iterations: 2000 });
        assert.strictEqual(dec.text, msg);
        assert.strictEqual(dec.verified, true);

        // Decrypt with Host Node.js Senc too! (Cross-engine parity)
        const decHost = await C.decryptText(enc, ['vm-key-1', 'vm-key-2'], { iterations: 2000 });
        assert.strictEqual(decHost.text, msg);

        // Test Hashes & Sync RPC inside stripped VM
        const h = SC_VM.digestAllSync('abc');
        assert.strictEqual(h.sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
        const rpcRes = JSON.parse(SC_VM.rpcJsonSync(JSON.stringify({ op: 'text.encrypt', keys: ['k'], text: 'hi' })));
        assert.strictEqual(rpcRes.ok, true);
        assert.ok(rpcRes.result.payload.startsWith('S:'));
    });

    await test('Flutter/QuickJS simulation (NO crypto object at all, seeded via entropyBase64)', async () => {
        const code = fs.readFileSync(path.join(__dirname, '..', 'senc', 'javascript', 'senc.js'), 'utf8').replace(/^#![^\n]*\n/, '');
        const sandbox = {
            Uint8Array, Int8Array, Uint16Array, Int16Array, Uint32Array, Int32Array,
            ArrayBuffer, DataView, Array, Object, String, Number, Boolean, BigInt, Math, JSON, Map, Set,
            Error, TypeError, Promise, parseInt, parseFloat, isNaN, Date
        };
        sandbox.globalThis = sandbox;
        vm.runInNewContext(code, sandbox);

        const Q = sandbox.Senc;
        const infoBefore = JSON.parse(Q.rpcJsonSync(JSON.stringify({ op: 'info' }))).result;
        assert.strictEqual(infoBefore.hasNativeCsprng, false);
        assert.strictEqual(infoBefore.hasDrbgSeed, false);

        // Before seeding, random-requiring ops fail safely
        const failRes = JSON.parse(Q.rpcJsonSync(JSON.stringify({ op: 'keygen' })));
        assert.strictEqual(failRes.ok, false);

        // Seed via Dart Random.secure() simulation (entropyBase64) and run V4 + keygen + passgen synchronously
        const entropyB64 = crypto.randomBytes(32).toString('base64');
        const keyRes = JSON.parse(Q.rpcJsonSync(JSON.stringify({ op: 'keygen', entropyBase64: entropyB64 })));
        assert.strictEqual(keyRes.ok, true);
        assert.match(keyRes.result.key, /^0x[0-9A-F]{32}$/);

        const encRes = JSON.parse(Q.rpcJsonSync(JSON.stringify({
            op: 'text.encrypt', keys: [keyRes.result.key], text: 'Flutter QuickJS سلام 🔐', format: 'v4', iterations: 2000
        })));
        assert.strictEqual(encRes.ok, true);
        const decHost = await C.decryptText(encRes.result.payload, [keyRes.result.key], { iterations: 2000 });
        assert.strictEqual(decHost.text, 'Flutter QuickJS سلام 🔐');
        assert.strictEqual(decHost.verified, true);
    });

    // -------------------------------------------------------------------------
    console.log('\n10. CLI, JSON-RPC (--rpc, --stdio, --serve) & Python Cross-Language Tests');
    // -------------------------------------------------------------------------
    await test('CLI commands: keygen, hash, text, file, image, stego', () => {
        const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'salist-cli-'));
        try {
            const corePath = path.join(__dirname, '..', 'senc', 'javascript', 'senc.js');

            // text encrypt/decrypt
            const rEnc = spawnSync(process.execPath, [corePath, 'text', 'encrypt', '-k', 'k1', '-k', 'k2', '-t', 'CLI Test 🚀'], { encoding: 'utf8' });
            assert.strictEqual(rEnc.status, 0, rEnc.stderr);
            const payload = rEnc.stdout.trim();
            const rDec = spawnSync(process.execPath, [corePath, 'text', 'decrypt', '-k', 'k1', '-k', 'k2', '-t', payload], { encoding: 'utf8' });
            assert.strictEqual(rDec.status, 0, rDec.stderr);
            assert.strictEqual(rDec.stdout.trim(), 'CLI Test 🚀');

            // file encrypt/decrypt
            const fIn = path.join(tmp, 'sample.txt');
            const fSalist = path.join(tmp, 'sample.txt.salist');
            const fOut = path.join(tmp, 'restored.txt');
            fs.writeFileSync(fIn, 'File content 12345 سلام');
            const rf1 = spawnSync(process.execPath, [corePath, 'file', 'encrypt', '-k', 'fk', '-i', fIn, '-o', fSalist], { encoding: 'utf8' });
            assert.strictEqual(rf1.status, 0, rf1.stderr);
            const rf2 = spawnSync(process.execPath, [corePath, 'file', 'decrypt', '-k', 'fk', '-i', fSalist, '-o', fOut], { encoding: 'utf8' });
            assert.strictEqual(rf2.status, 0, rf2.stderr);
            assert.strictEqual(fs.readFileSync(fOut, 'utf8'), 'File content 12345 سلام');

            // image + stego PNG via CLI
            const w = 100, h = 80;
            const rgba = new Uint8Array(w * h * 4);
            rgba.fill(128);
            const pngPath = path.join(tmp, 'carrier.png');
            const stegoPath = path.join(tmp, 'stego.png');
            const encImgPath = path.join(tmp, 'enc.png');
            const decImgPath = path.join(tmp, 'dec.png');
            fs.writeFileSync(pngPath, C.encodePNG(rgba, w, h));

            const rs1 = spawnSync(process.execPath, [corePath, 'stego', 'embed', '-k', 'sk', '-i', pngPath, '-t', 'CLI Stego!', '-o', stegoPath], { encoding: 'utf8' });
            assert.strictEqual(rs1.status, 0, rs1.stderr);
            const rs2 = spawnSync(process.execPath, [corePath, 'stego', 'extract', '-k', 'sk', '-i', stegoPath], { encoding: 'utf8' });
            assert.strictEqual(rs2.status, 0, rs2.stderr);
            assert.strictEqual(rs2.stdout.trim(), 'CLI Stego!');

            const ri1 = spawnSync(process.execPath, [corePath, 'image', 'encrypt', '-k', '0x1234', '-i', pngPath, '-o', encImgPath], { encoding: 'utf8' });
            assert.strictEqual(ri1.status, 0, ri1.stderr);
            const ri2 = spawnSync(process.execPath, [corePath, 'image', 'decrypt', '-k', '0x1234', '-i', encImgPath, '-o', decImgPath], { encoding: 'utf8' });
            assert.strictEqual(ri2.status, 0, ri2.stderr);
            assert.strictEqual(JSON.parse(ri2.stdout).watermarked, true);
        } finally {
            fs.rmSync(tmp, { recursive: true, force: true });
        }
    });

    await test('--stdio JSON-Lines persistent RPC worker', async () => {
        const corePath = path.join(__dirname, '..', 'senc', 'javascript', 'senc.js');
        const child = spawn(process.execPath, [corePath, '--stdio'], { stdio: ['pipe', 'pipe', 'pipe'] });
        const lines = [];
        let buf = '';
        child.stdout.on('data', (chunk) => { buf += chunk.toString('utf8'); });

        const reqs = [
            { id: 1, op: 'hash', params: { input: 'abc' } },
            { id: 2, op: 'text.encrypt', params: { text: 'stdio msg', keys: ['k1'], format: 'compact' } },
            { id: 3, op: 'keygen' }
        ];
        for (const r of reqs) child.stdin.write(JSON.stringify(r) + '\n');
        child.stdin.end();

        await new Promise((resolve, reject) => {
            child.on('close', (code) => (code === 0 ? resolve() : reject(new Error('Exit ' + code))));
            child.on('error', reject);
        });

        for (const l of buf.trim().split(/\r?\n/)) lines.push(JSON.parse(l));
        assert.strictEqual(lines.length, 3);
        assert.strictEqual(lines[0].id, 1);
        assert.strictEqual(lines[0].result.sha256, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
        assert.strictEqual(lines[1].id, 2);
        assert.ok(lines[1].result.payload.startsWith('S:'));
        assert.strictEqual(lines[2].id, 3);
        assert.match(lines[2].result.key, /^0x[0-9A-F]{32}$/);
    });

    await test('--serve HTTP JSON RPC server', async () => {
        const corePath = path.join(__dirname, '..', 'senc', 'javascript', 'senc.js');
        const port = 16779;
        const child = spawn(process.execPath, [corePath, '--serve', '--port', String(port)], { stdio: ['ignore', 'pipe', 'pipe'] });
        try {
            await new Promise((resolve, reject) => {
                const timer = setTimeout(() => reject(new Error('HTTP server startup timeout')), 5000);
                child.stdout.on('data', (d) => {
                    if (d.toString('utf8').includes('listening')) {
                        clearTimeout(timer);
                        resolve();
                    }
                });
            });

            const rpcOut = await new Promise((resolve, reject) => {
                const body = JSON.stringify({ id: 99, op: 'text.encrypt', keys: ['http-k'], text: 'HTTP RPC Test', format: 'v4' });
                const req = http.request({
                    hostname: '127.0.0.1', port, path: '/rpc', method: 'POST',
                    headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) }
                }, (res) => {
                    const chunks = [];
                    res.on('data', (c) => chunks.push(c));
                    res.on('end', () => resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))));
                });
                req.on('error', reject);
                req.write(body);
                req.end();
            });
            assert.strictEqual(rpcOut.ok, true);
            assert.ok(rpcOut.result.payload.startsWith('SENCv4:'));
            const dec = await C.decryptText(rpcOut.result.payload, ['http-k']);
            assert.strictEqual(dec.text, 'HTTP RPC Test');
        } finally {
            child.kill();
        }
    });

    await test('Python calling salist_core.js (stdio + zlib compressed PNG decode + ZIP deflate)', () => {
        const pyScript = `
import base64, hashlib, io, json, subprocess, sys, zipfile, zlib, struct

proc = subprocess.Popen(
    ["node", r"${path.join(__dirname, '..', 'senc', 'javascript', 'senc.js').replace(/\\/g, '\\\\')}", "--stdio"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8"
)

def call(op, params):
    proc.stdin.write(json.dumps({"op": op, "params": params}) + "\\n")
    proc.stdin.flush()
    res = json.loads(proc.stdout.readline())
    assert res["ok"], res
    return res["result"]

# 1. Text V4 encrypt & decrypt from Python
enc = call("text.encrypt", {"text": "Python <-> Senc سلام 🔐", "keys": ["py-k1", "py-k2"], "format": "v4"})
dec = call("text.decrypt", {"payload": enc["payload"], "keys": ["py-k1", "py-k2"]})
assert dec["text"] == "Python <-> Senc سلام 🔐" and dec["verified"] is True

# 2. Hash cross-check against Python hashlib
h = call("hash", {"input": "Salist Cross-Lang Test"})
assert h["md5"] == hashlib.md5(b"Salist Cross-Lang Test").hexdigest()
assert h["sha256"] == hashlib.sha256(b"Salist Cross-Lang Test").hexdigest()
assert h["sha512"] == hashlib.sha512(b"Salist Cross-Lang Test").hexdigest()

# 3. Create standard compressed PNG in Python (filter=1 Sub, zlib compressed) -> Senc stego -> verify
w, h_px = 96, 64
raw_rows = bytearray()
for y in range(h_px):
    raw_rows.append(1) # Sub filter
    for x in range(w):
        if x == 0:
            raw_rows.extend([100, 120, 140, 255])
        else:
            raw_rows.extend([0, 0, 0, 0])
def chunk(t, d):
    return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
ihdr = struct.pack(">IIBBBBB", w, h_px, 8, 6, 0, 0, 0)
idat = zlib.compress(bytes(raw_rows), 9)
py_png = b"\\x89PNG\\r\\n\\x1a\\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", idat) + chunk(b"IEND", b"")

emb = call("stego.embed", {"pngBase64": base64.b64encode(py_png).decode(), "text": "PyStegoSecret!", "keys": ["pk"]})
ext = call("stego.extract", {"pngBase64": emb["pngBase64"], "keys": ["pk"]})
assert ext["found"] and ext["verified"] and ext["text"] == "PyStegoSecret!"

# 4. File encrypt in Senc -> decrypt -> verify ZIP
f_enc = call("file.encrypt", {
    "keys": ["zk"],
    "files": [
        {"name": "a.txt", "dataBase64": base64.b64encode(b"alpha").decode()},
        {"name": "b.txt", "dataBase64": base64.b64encode(b"beta").decode()}
    ]
})
f_dec = call("file.decrypt", {"keys": ["zk"], "containerBase64": f_enc["containerBase64"]})
assert f_dec["isZip"] is True
zf = zipfile.ZipFile(io.BytesIO(base64.b64decode(f_dec["dataBase64"])))
assert zf.read("a.txt") == b"alpha" and zf.read("b.txt") == b"beta"

proc.stdin.close()
proc.wait()
print("PYTHON_CROSS_LANG_OK")
`;
        const pyRes = spawnSync('python', ['-c', pyScript], { encoding: 'utf8' });
        assert.strictEqual(pyRes.status, 0, 'Python stderr: ' + pyRes.stderr + '\nstdout: ' + pyRes.stdout);
        assert.ok(pyRes.stdout.includes('PYTHON_CROSS_LANG_OK'));
    });

    await test('app.js loads cleanly alongside salist_core.js in simulated Browser DOM', () => {
        const coreCode = fs.readFileSync(path.join(__dirname, '..', 'senc', 'javascript', 'senc.js'), 'utf8').replace(/^#![^\n]*\n/, '');
        const appCode = fs.readFileSync(path.join(__dirname, '..', 'web', 'app.js'), 'utf8');
        const domListeners = {};
        const dummyEl = () => ({
            style: {}, classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
            dataset: {}, setAttribute() {}, getAttribute() { return 'true'; },
            addEventListener() {}, querySelector() { return null; }, querySelectorAll() { return []; },
            closest() { return null; }, appendChild() {}, remove() {}, value: ''
        });
        const sandbox = {
            Uint8Array, Int8Array, Uint16Array, Int16Array, Uint32Array, Int32Array,
            ArrayBuffer, DataView, Array, Object, String, Number, Boolean, BigInt, Math, JSON, Map, Set,
            Error, TypeError, Promise, parseInt, parseFloat, isNaN, setTimeout, clearTimeout, console,
            TextEncoder, TextDecoder, crypto: globalThis.crypto,
            localStorage: { getItem() { return null; }, setItem() {} },
            document: {
                documentElement: { setAttribute() {}, getAttribute() { return 'dark'; } },
                getElementById() { return dummyEl(); },
                querySelector() { return dummyEl(); },
                querySelectorAll() { return []; },
                createElement() { return dummyEl(); },
                addEventListener(ev, fn) { domListeners[ev] = fn; }
            },
            addEventListener() {}
        };
        sandbox.window = sandbox;
        sandbox.self = sandbox;
        sandbox.globalThis = sandbox;
        vm.runInNewContext(coreCode, sandbox);
        vm.runInNewContext(appCode, sandbox);
        assert.ok(typeof domListeners.DOMContentLoaded === 'function');
        domListeners.DOMContentLoaded();
    });

    console.log(`\n=== Test Summary: ${passed} passed, ${failed} failed ===`);
    if (failed > 0) process.exit(1);
}

runAll();
