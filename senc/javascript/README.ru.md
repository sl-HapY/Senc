# `senc.js` — Универсальное ядро JavaScript

<p align="center">
  <a href="README.md">English</a> •
  <a href="README.fa.md">فارسی</a> •
  <strong>Русский</strong>
</p>

---

## Обзор
`senc.js` — универсальное JavaScript-ядро без внешних зависимостей, работающее в **браузере, WebView (Android/Flutter), Node.js, Deno, Bun, QuickJS, GraalJS и CLI**, а также доступное из **любого языка программирования** через `--rpc`, `--stdio` и локальный HTTP API (`--serve`).

Внутри реализованы алгоритмы на чистом JS: **AES-256-GCM**, **PBKDF2-HMAC-SHA256**, **HMAC-SHA256**, **SHA-1 / SHA-256 / SHA-512**, **MD5**, **CRC32**, **ZIP (`SencZip`)** и **PNG (`encodePNG` / `decodePNG`)** с автоматическим ускорением через `crypto.subtle` или `node:crypto`.

## Подключение
- **Браузер / WebView**: `<script src="senc.js"></script>` -> глобальный объект `Senc`
- **Node.js**: `const Senc = require('./senc/javascript/senc.js');`

## Примеры использования

```js
const Senc = require('./senc/javascript/senc.js');
const keys = ['Layer1', 'Layer2'];

// 1. Шифрование текста (compact | v4 | legacy)
const v4 = await Senc.encryptText('Привет 🔐', keys, { format: 'v4' });
const plain = await Senc.decryptText(v4, keys);

// 2. Файлы и ZIP-архивы (.senc)
const encFiles = await Senc.encryptFiles([{ name: 'doc.txt', data: Senc.utf8Encode('Data') }], keys);
const decFiles = await Senc.decryptFiles(encFiles.container, keys);

// 3. Шифрование изображений (PNG / RGBA) и водяной знак
const encImg = Senc.encryptImagePNG(pngBytes, ['0xABCDEF123456']);
const decImg = Senc.decryptImagePNG(encImg.png, ['0xABCDEF123456']);

// 4. Стеганография (блочно-контрастная и LSB)
const stego = Senc.stegoEmbedPNG(pngBytes, 'Секрет', keys);
const extracted = Senc.stegoExtractPNG(stego.png, keys);

// 5. Генерация ключей, паролей и хеши
const k = Senc.generateKey();
const pw = Senc.generatePassword({ length: 24 });
const hashes = await Senc.digestAll('hello');
```

Для движков без `crypto.getRandomValues` (QuickJS / `flutter_js`) используйте `Senc.seedEntropy(entropyBase64)` и `Senc.rpcJsonSync(...)`.

CLI и межъязыковой запуск:
```bash
node senc.js text encrypt -k "k1" -t "Привет" -f v4
node senc.js file encrypt -k "k1" -i a.txt -o a.txt.senc
node senc.js --rpc '{"op":"hash","input":"abc"}'
node senc.js --stdio
node senc.js --serve --port 6779
```
