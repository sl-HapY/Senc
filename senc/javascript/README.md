# `senc.js` — Universal JavaScript Core

<p align="center">
  <strong>English</strong> •
  <a href="README.fa.md">فارسی</a> •
  <a href="README.ru.md">Русский</a>
</p>

---

## Overview
`senc.js` is a zero-dependency, universal JavaScript cryptographic core that runs in **Browser, WebView (Android/Flutter), Node.js, Deno, Bun, QuickJS, GraalJS, and CLI**, and can also be called from **any programming language** via `--rpc`, `--stdio`, or `--serve` HTTP API.

It includes pure-JS implementations of **AES-256-GCM**, **PBKDF2-HMAC-SHA256**, **HMAC-SHA256**, **SHA-1 / SHA-256 / SHA-512**, **MD5**, **CRC32**, **ZIP (`SencZip`)**, and **PNG (`encodePNG` / `decodePNG`)**, while automatically using `crypto.subtle` or Node `crypto` when available.

## Installation / Loading

- **Browser / WebView**:
  ```html
  <script src="senc.js"></script>
  <script>
    const key = Senc.generateKey();
  </script>
  ```
- **Node.js (CommonJS / ESM)**:
  ```js
  const Senc = require('./senc/javascript/senc.js');
  ```

## API & Examples

### 1. Text Encryption (`S:`, `SENCv4:`, `SENC:`, legacy `SALIST*`)
```js
const keys = ['Layer1', 'Layer2'];

// Compact ('S:...')
const compact = await Senc.encryptText('Hello 🔐', keys, { format: 'compact' });
const dec1 = await Senc.decryptText(compact, keys); // { text, verified: true, format: 'compact', warning: false }

// V4 AES-256-GCM ('SENCv4:...')
const v4 = await Senc.encryptText('Top Secret', keys, { format: 'v4' });
const dec2 = await Senc.decryptText(v4, keys);

// Sync variants (available for all operations)
const sEnc = Senc.encryptTextSync('Sync Text', keys, { format: 'v4' });
const sDec = Senc.decryptTextSync(sEnc, keys);

// Auto-detection
const info = Senc.detectFormat(v4); // { type: 'v4', label: 'AES-256-GCM', ... }
```

### 2. Files & Multi-File ZIP Archives (`.senc`)
```js
const files = [
  { name: 'doc.txt', type: 'text/plain', data: Senc.utf8Encode('Secret doc') },
  { name: 'data.bin', data: new Uint8Array([1, 2, 3, 4]) }
];
const enc = await Senc.encryptFiles(files, ['file-key']);
// enc.container -> Uint8Array, enc.outName -> 'encrypted_archive.senc'

const dec = await Senc.decryptFiles(enc.container, ['file-key']);
// dec.isZip === true -> dec.entries['doc.txt'], dec.entries['data.bin']
```

### 3. Image Scrambling & Watermarking (RGBA + PNG)
```js
const encPng = Senc.encryptImagePNG(pngBytes, ['0xABCDEF123456']);
const decPng = Senc.decryptImagePNG(encPng.png, ['0xABCDEF123456']);
console.log(decPng.watermarked); // true

// Raw RGBA buffer (e.g. from <canvas>)
const scrambledRgba = Senc.encryptImageRGBA(rgbaBytes, ['0xABCDEF123456']);
const restored = Senc.decryptImageRGBA(scrambledRgba, ['0xABCDEF123456']);
```

### 4. Steganography (Block-Contrast `SENC`/`SLST` & LSB)
```js
const cap = Senc.stegoCapacity(width, height);
const embedded = Senc.stegoEmbedPNG(carrierPngBytes, 'Hidden text 🔐', ['stego-key']);
const extracted = Senc.stegoExtractPNG(embedded.png, ['stego-key']);
// { found: true, text: 'Hidden text 🔐', verified: true, method: 'block' | 'lsb' }
```

### 5. Security Tools & Hashes
```js
const key = Senc.generateKey(); // '0x...'
const pw = Senc.generatePassword({ length: 24, upper: true, lower: true, numbers: true, symbols: true });
const ent = Senc.calculateEntropy(pw.password); // { bits, pct }
const hashes = await Senc.digestAll('hello'); // { md5, sha1, sha256, sha512 }
```

### 6. Embedded Engines without `crypto.getRandomValues` (QuickJS / `flutter_js`)
```js
Senc.seedEntropy(entropyBase64FromHost); // or pass entropyBase64 in RPC params
const jsonReply = Senc.rpcJsonSync(JSON.stringify({
  op: 'text.encrypt',
  keys: ['k1'],
  text: 'Hello',
  format: 'v4'
}));
```

### 7. CLI & Cross-Language RPC (`--rpc`, `--stdio`, `--serve`)
```bash
node senc.js text encrypt -k "k1" -k "k2" -t "Hello" -f v4
node senc.js text decrypt -k "k1" -k "k2" -t "SENCv4:..."
node senc.js file encrypt -k "k1" -i a.txt -i b.bin -o archive.senc
node senc.js file decrypt -k "k1" -i archive.senc -o ./restored
node senc.js image encrypt -k "0x1234" -i in.png -o enc.png
node senc.js image decrypt -k "0x1234" -i enc.png -o dec.png
node senc.js stego embed -k "k1" -i carrier.png -t "Secret" -o stego.png
node senc.js stego extract -k "k1" -i stego.png
node senc.js hash -t "hello"
node senc.js keygen
node senc.js --rpc '{"op":"text.encrypt","keys":["k"],"text":"hi"}'
node senc.js --stdio
node senc.js --serve --port 6779
```
