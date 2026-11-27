# Salist Encrypt — Universal Multi-Language Cryptographic Suite

<p align="center">
  <strong>Zero-Knowledge Client-Side & Cross-Platform Cryptography</strong><br>
  AES-256-GCM • PBKDF2-HMAC-SHA256 (250,000 iterations) • Cascaded Multi-Layer Keys • ZIP Archives • Image Scrambling • Steganography
</p>

<p align="center">
  <a href="#english">English</a> •
  <a href="#persian">فارسی</a> •
  <a href="#russian">Русский</a>
</p>

---

<a id="english"></a>
## English

### Overview

**Salist Encrypt** is a self-contained, zero-knowledge cryptographic application and universal core library suite. All encryption, decryption, archive packing, image scrambling, steganography, hashing, and key generation operate 100% offline with byte-for-byte interoperability across:

- **Web Application** ([index.html](index.html), [app.js](app.js), [style.css](style.css), [enc.py](enc.py))
- **Universal JavaScript Core** ([salist_core.js](salist_core.js)) — Browser, WebView, Node.js, Deno, Bun, QuickJS, CLI, JSON-RPC (`--stdio`), and HTTP API (`--serve`)
- **Flutter / Dart Library** ([salist_core.dart](salist_core.dart)) — Pure Dart with zero external dependencies (Android, iOS, Web, Windows, macOS, Linux)
- **Python Library** ([salist_core.py](salist_core.py)) — Pure Python stdlib fallback with optional `cryptography` / `pycryptodome` acceleration

---

### Project Structure

| File | Role |
| :--- | :--- |
| [index.html](index.html) | Standalone Web UI (with embedded QRCode, jsQR, and styles) |
| [app.js](app.js) | UI controller delegating all cryptography to `SalistCore` |
| [style.css](style.css) | Monochromatic dark/light UI theme |
| [enc.py](enc.py) | Local Flask static server (default `http://127.0.0.1:6778`) |
| [salist_core.js](salist_core.js) | Universal JS core + Pure-JS AES-256-GCM/PBKDF2/PNG/ZIP + CLI + RPC/HTTP |
| [salist_core.dart](salist_core.dart) | Complete Flutter / Dart core library (zero pub dependencies) |
| [salist_core.py](salist_core.py) | Complete Python core library (zero mandatory pip dependencies) |
| [test_salist_core.js](test_salist_core.js) | JS, sandbox, CLI, `--stdio`, `--serve`, and Python interop test suite (27 tests) |
| [test_salist_core.dart](test_salist_core.dart) | Dart/Flutter + 3-way Dart/JS/Python cross-compatibility test suite (8 tests) |
| [test_salist_core.py](test_salist_core.py) | Python + pure-Python AES-GCM + JS cross-compatibility test suite (9 tests) |

---

### Cryptographic Architecture & Formats

1. **Text Encryption Modes**:
   - **Compact (`S:<base64>`)**: Multi-layer BigInt-keyed stream cipher (`SC`) + 16-bit CRC32 integrity tag. Minimal payload overhead.
   - **V4 AEAD (`SALISTv4:<base64>`)**: Cascaded multi-layer **AES-256-GCM** using **PBKDF2-HMAC-SHA256** (250,000 iterations, 16-byte random salt, 12-byte random IV, 16-byte GCM auth tag per layer).
   - **JS Fallback Container (`SALISTjs`)**: Authenticated compact fallback container supported on decryption for backward compatibility.
   - **Legacy (`SALIST:<base64>`)**: Direct BigInt-keyed `SC` stream cipher for legacy payloads.
   - **Smart Auto-Detection**: Automatically identifies `S:`, `SALISTv4:`, `SALIST:`, hex hash digests, and prefixless payloads.
2. **File & Multi-File ZIP Containers (`.salist`)**:
   - Single files are packed as `[4B uint32 LE metadata length] + [UTF-8 JSON metadata] + [file bytes]`.
   - Multiple files (or `.salist` re-wrapping) are archived via `SalistZip` (ZIP Store with UTF-8 flag `0x0800`, unzipper supports Stored & Deflate) and encrypted with cascaded V4 AES-256-GCM.
3. **Image Scrambling & Watermark**:
   - Scrambles RGB channels in RGBA buffers using `SC` while preserving the Alpha channel intact.
   - Embeds/verifies the `SALIST2025` watermark in the LSB of the first 80 pixels' Red channel.
   - Built-in pure JS / pure Dart / pure Python PNG encoder & decoder (supports color types 0, 2, 3, 4, 6 and filters None/Sub/Up/Average/Paeth).
4. **Steganography**:
   - **Block-Contrast (`SLST`)**: Robust 4×4 pixel cell contrast modulation (`delta = 28`) with 16-bit CRC verification (resilient to minor pixel noise).
   - **LSB Fallback (`SL...ED`)**: Automatic fallback to Red-channel LSB embedding when payload exceeds block capacity.
5. **Security Tools**:
   - Cryptographic key generator (`0x` + 128-bit uppercase hex), unbiased password generator, Shannon pool entropy calculator, MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256, and CRC32.

---

### Quick Start

#### 1. Web App
```bash
python enc.py
# Open http://127.0.0.1:6778 (or open index.html directly)
```

#### 2. Universal JavaScript Core (`salist_core.js`)
**Node.js / CommonJS:**
```js
const SalistCore = require('./salist_core.js');

const payload = await SalistCore.encryptText('Hello 🔐', ['key1', 'key2'], { format: 'v4' });
const decoded = await SalistCore.decryptText(payload, ['key1', 'key2']);
console.log(decoded); // { text: 'Hello 🔐', verified: true, format: 'v4', warning: false }
```

**Browser / WebView:**
```html
<script src="salist_core.js"></script>
<script>
  const key = SalistCore.generateKey();
</script>
```

**Embedded JS Engines without `crypto.getRandomValues` (e.g. `flutter_js` / QuickJS):**
```js
SalistCore.seedEntropy(entropyBase64FromHost);
const resJson = SalistCore.rpcJsonSync(JSON.stringify({
  op: 'text.encrypt',
  keys: ['my-key'],
  text: 'Secret',
  format: 'v4'
}));
```

**CLI & Cross-Language Modes:**
```bash
# Text encryption / decryption
node salist_core.js text encrypt -k "key1" -k "key2" -t "Hello" -f v4
node salist_core.js text decrypt -k "key1" -k "key2" -t "SALISTv4:..."

# File & ZIP encryption / decryption
node salist_core.js file encrypt -k "secret" -i doc.pdf -o doc.pdf.salist
node salist_core.js file decrypt -k "secret" -i doc.pdf.salist -o restored.pdf

# Image scrambling & steganography (PNG)
node salist_core.js image encrypt -k "0x1234ABCD" -i in.png -o enc.png
node salist_core.js stego embed -k "secret" -i carrier.png -t "Hidden" -o stego.png
node salist_core.js stego extract -k "secret" -i stego.png

# Hash & tools
node salist_core.js hash -t "hello"
node salist_core.js keygen

# Cross-language RPC modes (callable from Go, Rust, Java, C#, PHP, Python, etc.)
node salist_core.js --rpc '{"op":"text.encrypt","keys":["k"],"text":"hi"}'
node salist_core.js --stdio
node salist_core.js --serve --port 6779
```

#### 3. Flutter / Dart Library (`salist_core.dart`)
Copy `salist_core.dart` into your Flutter `lib/` folder (no packages required):
```dart
import 'salist_core.dart';

void main() {
  final keys = ['Layer1', 'Layer2'];
  final encrypted = SalistCore.encryptText('Hello Flutter 🔐', keys, format: 'v4');
  final decrypted = SalistCore.decryptText(encrypted, keys);
  print('${decrypted.text} (verified=${decrypted.verified})');
}
```
> **Flutter UI Tip:** For heavy 250,000-iteration V4/file operations on mobile, run them inside `Isolate.run(...)` or Flutter's `compute(...)` to keep the UI thread smooth.

#### 4. Python Library (`salist_core.py`)
```python
import salist_core as sc

keys = ["Layer1", "Layer2"]
enc = sc.encrypt_text("Hello Python 🔐", keys, fmt="v4")
dec = sc.decrypt_text(enc, keys)
print(dec)  # {'text': 'Hello Python 🔐', 'verified': True, 'format': 'v4', 'warning': False}
```

---

### Running Tests
```bash
node test_salist_core.js
dart analyze salist_core.dart test_salist_core.dart && dart run test_salist_core.dart
python -m unittest test_salist_core.py -v
```

---

<a id="persian"></a>
## فارسی

### معرفی کلی

**Salist Encrypt** یک سامانه رمزنگاری آفلاین (Zero-Knowledge) همراه با هسته‌های مستقل و چندزبانه است. تمام عملیات رمزنگاری متن، فایل، آرشیو ZIP، تصویر، نهان‌نگاری (Steganography)، هش و تولید کلید بدون ارسال هیچ داده‌ای به سرور و با **سازگاری کامل بایت‌به‌بایت** بین زبان‌ها و سیستم‌های مختلف انجام می‌شود:

- **برنامه وب** ([index.html](index.html)، [app.js](app.js)، [style.css](style.css)، [enc.py](enc.py))
- **هسته جامع جاوااسکریپت** ([salist_core.js](salist_core.js)) — مرورگر، WebView، Node.js، Deno، Bun، QuickJS، خط فرمان (CLI)، JSON-RPC (`--stdio`) و سرویس HTTP (`--serve`)
- **کتابخانه Flutter / Dart** ([salist_core.dart](salist_core.dart)) — کاملاً Pure-Dart بدون نیاز به پکیج خارجی (اندروید، iOS، وب، ویندوز، مک، لینوکس)
- **کتابخانه Python** ([salist_core.py](salist_core.py)) — بدون وابستگی اجباری (با پشتیبانی از کتابخانه استاندارد پایتون و شتاب‌دهی خودکار با `cryptography` / `pycryptodome` در صورت نصب)

---

### ساختار فایل‌های پروژه

| فایل | نقش |
| :--- | :--- |
| [index.html](index.html) | رابط کاربری وب (همراه با QRCode و jsQR داخلی) |
| [app.js](app.js) | کنترلر رابط کاربری که تمام رمزنگاری را به `SalistCore` می‌سپارد |
| [style.css](style.css) | استایل مینیمال روشن و تاریک |
| [enc.py](enc.py) | سرور محلی Flask روی پورت پیش‌فرض `6778` |
| [salist_core.js](salist_core.js) | هسته جامع JS + پیاده‌سازی Pure-JS برای AES-256-GCM/PBKDF2/PNG/ZIP + CLI + RPC/HTTP |
| [salist_core.dart](salist_core.dart) | کتابخانه کامل فلاتر / دارت (بدون پکیج اضافی) |
| [salist_core.py](salist_core.py) | کتابخانه کامل پایتون (بدون وابستگی اجباری) |
| [test_salist_core.js](test_salist_core.js) | تست‌های کامل هسته JS، سندباکس، CLI، `--stdio`، `--serve` و تعامل با پایتون (۲۷ تست) |
| [test_salist_core.dart](test_salist_core.dart) | تست‌های کامل دارت/فلاتر و تست تبادل سه‌طرفه Dart ↔ JS ↔ Python (۸ تست) |
| [test_salist_core.py](test_salist_core.py) | تست‌های کامل پایتون، AES-GCM خالص و تبادل با JS (۹ تست) |

---

### معماری و بخش‌های رمزنگاری

1. **رمزنگاری متن**:
   - **حالت فشرده (`S:<base64>`)**: رمزنگار جریانی چندلایه `SC` با کلید `BigInt` + کد صحت‌سنجی ۱۶بیتی CRC32 (خروجی بسیار کوتاه).
   - **حالت پیشرفته V4 (`SALISTv4:<base64>`)**: رمزنگاری چندلایه آبشاری **AES-256-GCM** با مشتق‌سازی کلید **PBKDF2-HMAC-SHA256** (۲۵۰٬۰۰۰ تکرار، Salt شانزده‌بایتی و IV دوازده‌بایتی تصادفی در هر لایه).
   - **کانتینر جایگزین (`SALISTjs`)**: پشتیبانی کامل هنگام رمزگشایی برای سازگاری با نسخه‌های قبلی.
   - **حالت قدیمی (`SALIST:<base64>`)**: رمزنگار جریانی مستقیم `SC` برای داده‌های قدیمی.
   - **تشخیص خودکار فرمت (`detectFormat`)**: شناسایی خودکار `S:`، `SALISTv4:`، `SALIST:`، هش‌ها و متن‌های بدون پیشوند.
2. **فایل‌ها و آرشیو ZIP (`.salist`)**:
   - فایل تکی همراه با متادیتای JSON (`name`, `type`, `size`) بسته‌بندی و با V4 رمزنگاری می‌شود.
   - چند فایل با `SalistZip` (فرمت ZIP با پشتیبانی از UTF-8 و بازگشایی Stored/Deflate) آرشیو و سپس رمزنگاری می‌شوند.
3. **رمزنگاری تصویر و واترمارک**:
   - رمزنگاری پیکسل‌های RGB در بافر RGBA (با دست‌نخورده ماندن کانال Alpha) و درج/بررسی واترمارک `SALIST2025`.
   - دارای کدک کامل و داخلی PNG (ساخت و خواندن فایل PNG بدون نیاز به Canvas یا Pillow).
4. **نهان‌نگاری (Steganography)**:
   - **روش بلوکی مقاوم (`SLST`)**: تغییر کنتراست بلوک‌های ۴×۴ پیکسل همراه با CRC16 (مقاوم در برابر نویز خفیف).
   - **روش جایگزین LSB (`SL...ED`)**: سوئیچ خودکار به LSB کانال قرمز زمانی که پیام از ظرفیت بلوکی بزرگ‌تر باشد.
5. **ابزارهای امنیتی**:
   - تولید کلید امن (`0x...`)، تولید رمز عبور بدون بایاس آماری، محاسبه آنتروپی، و هش‌های **MD5**، **SHA-1**، **SHA-256**، **SHA-512**، **HMAC-SHA256**، **PBKDF2-HMAC-SHA256** و **CRC32**.

---

### راهنمای استفاده سریع

#### ۱. اجرای نسخه وب
```bash
python enc.py
# سپس آدرس http://127.0.0.1:6778 را باز کنید
```

#### ۲. استفاده از هسته JS در Node، مرورگر، CLI و زبان‌های دیگر
```js
const SalistCore = require('./salist_core.js');

const enc = await SalistCore.encryptText('سلام دنیا 🔐', ['key1', 'key2'], { format: 'v4' });
const dec = await SalistCore.decryptText(enc, ['key1', 'key2']);
console.log(dec.text, dec.verified);
```

در موتورهای بدون `crypto.getRandomValues` (مثل `flutter_js` / QuickJS) ابتدا آنتروپی بدهید:
```js
SalistCore.seedEntropy(entropyBase64FromDart);
const out = SalistCore.rpcJsonSync(JSON.stringify({
  op: 'text.encrypt', keys: ['k1'], text: 'متن محرمانه', format: 'v4'
}));
```

اجرای مستقیم از خط فرمان یا از هر زبان دیگر (Go، Rust، Java، C#، PHP و...):
```bash
node salist_core.js text encrypt -k "k1" -k "k2" -t "سلام" -f v4
node salist_core.js file encrypt -k "k1" -i sample.pdf -o sample.pdf.salist
node salist_core.js stego embed -k "k1" -i pic.png -t "راز" -o out.png
node salist_core.js --rpc '{"op":"keygen"}'
node salist_core.js --stdio
node salist_core.js --serve --port 6779
```

#### ۳. استفاده در Flutter / Dart (`salist_core.dart`)
کافی است فایل [salist_core.dart](salist_core.dart) را در پوشه `lib/` پروژه فلاتر قرار دهید:
```dart
import 'salist_core.dart';

void main() {
  final keys = ['کلید-اول', 'کلید-دوم'];
  final cipher = SalistCore.encryptText('سلام فلاتر 🔐', keys, format: 'v4');
  final plain = SalistCore.decryptText(cipher, keys);
  print('${plain.text} | verified=${plain.verified}');
}
```
> **نکته برای UI فلاتر:** عملیات سنگین V4 (۲۵۰٬۰۰۰ تکرار PBKDF2) را روی موبایل داخل `Isolate.run(...)` یا `compute(...)` اجرا کنید تا رابط کاربری روان بماند.

#### ۴. استفاده در Python (`salist_core.py`)
```python
import salist_core as sc

keys = ["کلید-اول", "کلید-دوم"]
cipher = sc.encrypt_text("سلام پایتون 🔐", keys, fmt="v4")
plain = sc.decrypt_text(cipher, keys)
print(plain["text"], plain["verified"])
```

---

### اجرای تست‌ها
```bash
node test_salist_core.js
dart analyze salist_core.dart test_salist_core.dart && dart run test_salist_core.dart
python -m unittest test_salist_core.py -v
```

---

<a id="russian"></a>
## Русский

### Обзор

**Salist Encrypt** — это автономное криптографическое приложение с архитектурой Zero-Knowledge и набор универсальных библиотек ядра. Все операции шифрования, архивации, шифрования изображений, стеганографии, хеширования и генерации ключей выполняются полностью локально с побайтовой совместимостью на всех платформах:

- **Веб-приложение** ([index.html](index.html), [app.js](app.js), [style.css](style.css), [enc.py](enc.py))
- **Универсальное ядро JavaScript** ([salist_core.js](salist_core.js)) — браузер, WebView, Node.js, Deno, Bun, QuickJS, CLI, JSON-RPC (`--stdio`) и HTTP API (`--serve`)
- **Библиотека Flutter / Dart** ([salist_core.dart](salist_core.dart)) — чистый Dart без внешних зависимостей (Android, iOS, Web, Windows, macOS, Linux)
- **Библиотека Python** ([salist_core.py](salist_core.py)) — чистый Python stdlib с опциональным ускорением через `cryptography` / `pycryptodome`

---

### Структура проекта

| Файл | Назначение |
| :--- | :--- |
| [index.html](index.html) | Автономный веб-интерфейс (со встроенными QRCode и jsQR) |
| [app.js](app.js) | Контроллер интерфейса, делегирующий всю криптографию в `SalistCore` |
| [style.css](style.css) | Минималистичная светлая/тёмная тема |
| [enc.py](enc.py) | Локальный сервер Flask (по умолчанию `http://127.0.0.1:6778`) |
| [salist_core.js](salist_core.js) | Универсальное JS-ядро + Pure-JS AES-256-GCM/PBKDF2/PNG/ZIP + CLI + RPC/HTTP |
| [salist_core.dart](salist_core.dart) | Полная библиотека для Flutter / Dart (без сторонних пакетов) |
| [salist_core.py](salist_core.py) | Полная библиотека для Python (без обязательных зависимостей) |
| [test_salist_core.js](test_salist_core.js) | Тесты JS-ядра, изолированной песочницы, CLI, `--stdio`, `--serve` и Python-интеропа (27 тестов) |
| [test_salist_core.dart](test_salist_core.dart) | Тесты Dart/Flutter + трёхсторонняя совместимость Dart ↔ JS ↔ Python (8 тестов) |
| [test_salist_core.py](test_salist_core.py) | Тесты Python + Pure-Python AES-GCM + совместимость с JS (9 тестов) |

---

### Криптографические модули и форматы

1. **Шифрование текста**:
   - **Compact (`S:<base64>`)**: многослойный потоковый шифр `SC` на `BigInt` + 16-битный CRC32 для контроля целостности.
   - **V4 AEAD (`SALISTv4:<base64>`)**: каскадное многослойное шифрование **AES-256-GCM** с выработкой ключа **PBKDF2-HMAC-SHA256** (250 000 итераций, случайные 16-байтная соль и 12-байтный IV на каждый слой).
   - **Резервный контейнер (`SALISTjs`)**: поддерживается при расшифровке для обратной совместимости.
   - **Legacy (`SALIST:<base64>`)**: прямой потоковый шифр `SC` для устаревших данных.
   - **Автоопределение (`detectFormat`)**: распознаёт `S:`, `SALISTv4:`, `SALIST:`, хеши и данные без префикса.
2. **Файлы и ZIP-архивы (`.salist`)**:
   - Одиночные файлы упаковываются с JSON-метаданными (`name`, `type`, `size`) и шифруются каскадным V4 AES-256-GCM.
   - Несколько файлов (или повторная упаковка `.salist`) архивируются через `SalistZip` (ZIP Store с флагом UTF-8 `0x0800`; распаковка поддерживает Stored и Deflate).
3. **Шифрование изображений и водяной знак**:
   - Шифрование RGB-каналов буфера RGBA с сохранением альфа-канала и проверкой водяного знака `SALIST2025`.
   - Встроенный кодек PNG на чистом JS / Dart / Python (поддерживает типы цвета 0, 2, 3, 4, 6 и фильтры None/Sub/Up/Average/Paeth).
4. **Стеганография**:
   - **Блочно-контрастный метод (`SLST`)**: модуляция контраста ячеек 4×4 (`delta = 28`) с проверкой CRC16 (устойчив к лёгкому шуму).
   - **LSB-режим (`SL...ED`)**: автоматический переход на LSB красного канала при превышении ёмкости блочного метода.
5. **Инструменты безопасности**:
   - Генератор ключей (`0x...`), генератор паролей без смещения, расчёт энтропии, MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256 и CRC32.

---

### Быстрый старт

#### 1. Веб-приложение
```bash
python enc.py
# Откройте http://127.0.0.1:6778 в браузере
```

#### 2. Универсальное JS-ядро (`salist_core.js`)
```js
const SalistCore = require('./salist_core.js');

const payload = await SalistCore.encryptText('Привет 🔐', ['key1', 'key2'], { format: 'v4' });
const decoded = await SalistCore.decryptText(payload, ['key1', 'key2']);
console.log(decoded.text, decoded.verified);
```

Для встраиваемых движков без `crypto.getRandomValues` (например, `flutter_js` / QuickJS):
```js
SalistCore.seedEntropy(entropyBase64FromHost);
const resJson = SalistCore.rpcJsonSync(JSON.stringify({
  op: 'text.encrypt', keys: ['key1'], text: 'Секрет', format: 'v4'
}));
```

CLI и вызов из любого языка (Go, Rust, Java, C#, PHP, Python и т. д.):
```bash
node salist_core.js text encrypt -k "k1" -k "k2" -t "Привет" -f v4
node salist_core.js file encrypt -k "k1" -i doc.pdf -o doc.pdf.salist
node salist_core.js stego embed -k "k1" -i carrier.png -t "Секрет" -o out.png
node salist_core.js --rpc '{"op":"keygen"}'
node salist_core.js --stdio
node salist_core.js --serve --port 6779
```

#### 3. Библиотека Flutter / Dart (`salist_core.dart`)
Скопируйте [salist_core.dart](salist_core.dart) в папку `lib/` вашего Flutter-проекта:
```dart
import 'salist_core.dart';

void main() {
  final keys = ['Layer1', 'Layer2'];
  final enc = SalistCore.encryptText('Привет Flutter 🔐', keys, format: 'v4');
  final dec = SalistCore.decryptText(enc, keys);
  print('${dec.text} (verified=${dec.verified})');
}
```
> **Совет для Flutter:** тяжёлые операции V4 (250 000 итераций PBKDF2) на мобильных устройствах лучше выносить в `Isolate.run(...)` или `compute(...)`.

#### 4. Библиотека Python (`salist_core.py`)
```python
import salist_core as sc

keys = ["Layer1", "Layer2"]
enc = sc.encrypt_text("Привет Python 🔐", keys, fmt="v4")
dec = sc.decrypt_text(enc, keys)
print(dec["text"], dec["verified"])
```

---

### Запуск тестов
```bash
node test_salist_core.js
dart analyze salist_core.dart test_salist_core.dart && dart run test_salist_core.dart
python -m unittest test_salist_core.py -v
```
