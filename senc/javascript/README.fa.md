# `senc.js` — هسته جامع جاوااسکریپت

<p align="center">
  <a href="README.md">English</a> •
  <strong>فارسی</strong> •
  <a href="README.ru.md">Русский</a>
</p>

---

## معرفی
فایل `senc.js` هسته جامع و بدون وابستگی جاوااسکریپت برای **مرورگر، WebView (اندروید و فلاتر)، Node.js، Deno، Bun، QuickJS، GraalJS و خط فرمان (CLI)** است و از طریق `--rpc`، `--stdio` و سرویس HTTP (`--serve`) در **هر زبان برنامه‌نویسی دیگری** هم قابل استفاده است.

این هسته پیاده‌سازی Pure-JS برای **AES-256-GCM**، **PBKDF2-HMAC-SHA256**، **HMAC-SHA256**، **SHA-1 / SHA-256 / SHA-512**، **MD5**، **CRC32**، **ZIP (`SencZip`)** و **PNG (`encodePNG` / `decodePNG`)** را در خود دارد و در صورت وجود `crypto.subtle` یا `node:crypto` به‌صورت خودکار از آن‌ها برای سرعت بیشتر استفاده می‌کند.

## نحوه بارگذاری

- **در مرورگر / WebView**:
  ```html
  <script src="senc.js"></script>
  <script>
    const key = Senc.generateKey();
  </script>
  ```
- **در Node.js**:
  ```js
  const Senc = require('./senc/javascript/senc.js');
  ```

## راهنمای کامل بخش‌ها

### ۱. رمزنگاری و رمزگشایی متن
```js
const keys = ['Layer1', 'Layer2'];

// حالت فشرده ('S:...')
const compact = await Senc.encryptText('سلام 🔐', keys, { format: 'compact' });
const dec1 = await Senc.decryptText(compact, keys); // { text, verified: true, format: 'compact', warning: false }

// حالت V4 AES-256-GCM ('SENCv4:...')
const v4 = await Senc.encryptText('متن محرمانه', keys, { format: 'v4' });
const dec2 = await Senc.decryptText(v4, keys);

// نسخه همگام (Sync)
const sEnc = Senc.encryptTextSync('متن', keys, { format: 'v4' });
const sDec = Senc.decryptTextSync(sEnc, keys);

// تشخیص فرمت
const info = Senc.detectFormat(v4);
```

### ۲. رمزنگاری فایل و آرشیو ZIP (`.senc`)
```js
const files = [
  { name: 'doc.txt', type: 'text/plain', data: Senc.utf8Encode('متن فایل') },
  { name: 'data.bin', data: new Uint8Array([1, 2, 3, 4]) }
];
const enc = await Senc.encryptFiles(files, ['file-key']);
const dec = await Senc.decryptFiles(enc.container, ['file-key']);
// در حالت چندفایلی: dec.entries['doc.txt'] و dec.entries['data.bin']
```

### ۳. رمزنگاری تصویر و واترمارک (PNG و RGBA)
```js
const encPng = Senc.encryptImagePNG(pngBytes, ['0xABCDEF123456']);
const decPng = Senc.decryptImagePNG(encPng.png, ['0xABCDEF123456']);
console.log(decPng.watermarked); // true

// با بافر خام RGBA
const scrambled = Senc.encryptImageRGBA(rgbaBytes, ['0xABCDEF123456']);
const restored = Senc.decryptImageRGBA(scrambled, ['0xABCDEF123456']);
```

### ۴. نهان‌نگاری (Steganography)
```js
const cap = Senc.stegoCapacity(width, height);
const embedded = Senc.stegoEmbedPNG(carrierPngBytes, 'پیام مخفی 🔐', ['stego-key']);
const extracted = Senc.stegoExtractPNG(embedded.png, ['stego-key']);
```

### ۵. ابزارهای امنیتی و هش
```js
const key = Senc.generateKey();
const pw = Senc.generatePassword({ length: 24, upper: true, lower: true, numbers: true, symbols: true });
const ent = Senc.calculateEntropy(pw.password);
const hashes = await Senc.digestAll('hello'); // { md5, sha1, sha256, sha512 }
```

### ۶. استفاده در موتورهای بدون `crypto.getRandomValues` (مثل QuickJS / `flutter_js`)
```js
Senc.seedEntropy(entropyBase64FromHost);
const replyJson = Senc.rpcJsonSync(JSON.stringify({
  op: 'text.encrypt', keys: ['k1'], text: 'سلام', format: 'v4'
}));
```

### ۷. خط فرمان (CLI) و فراخوانی از هر زبان (`--rpc`, `--stdio`, `--serve`)
```bash
node senc.js text encrypt -k "k1" -k "k2" -t "سلام" -f v4
node senc.js file encrypt -k "k1" -i a.txt -o a.txt.senc
node senc.js stego embed -k "k1" -i carrier.png -t "Secret" -o stego.png
node senc.js --rpc '{"op":"keygen"}'
node senc.js --stdio
node senc.js --serve --port 6779
```
