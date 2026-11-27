# senc — مجموعه جامع رمزنگاری چندپلتفرمی

<p align="center">
  <strong>رمزنگاری آفلاین سمت کاربر (Zero-Knowledge) و سازگار در همه زبان‌ها</strong><br>
  AES-256-GCM • PBKDF2-HMAC-SHA256 (۲۵۰٬۰۰۰ تکرار) • رمزنگاری چندلایه • آرشیو ZIP • رمزنگاری تصویر • نهان‌نگاری
</p>

<p align="center">
  <a href="README.md">English</a> •
  <strong>فارسی</strong> •
  <a href="README.ru.md">Русский</a>
</p>

---

## معرفی کلی

**senc** یک برنامه رمزنگاری کاملاً آفلاین به همراه سه هسته مستقل برای زبان‌های مختلف است. تمام عملیات رمزنگاری متن، فایل، آرشیو ZIP، تصویر، نهان‌نگاری (Steganography)، هش و تولید کلید بدون هیچ سروری و با **سازگاری کامل بایت‌به‌بایت** بین جاوااسکریپت، فلاتر/دارت و پایتون انجام می‌شود (و از فرمت‌های قدیمی `SALIST*` / `SLST` / `.salist` نیز پشتیبانی می‌کند).

## ساختار پروژه

```text
.
├── README.md
├── README.fa.md
├── README.ru.md
├── web/
│   ├── index.html
│   ├── app.js
│   ├── style.css
│   └── enc.py
├── senc/
│   ├── javascript/
│   │   ├── senc.js
│   │   ├── README.md
│   │   ├── README.fa.md
│   │   └── README.ru.md
│   ├── dart/
│   │   ├── senc.dart
│   │   ├── README.md
│   │   ├── README.fa.md
│   │   └── README.ru.md
│   └── python/
│       ├── senc.py
│       ├── README.md
│       ├── README.fa.md
│       └── README.ru.md
└── tests/
    ├── test_senc.js
    ├── test_senc.dart
    └── test_senc.py
```

## هسته‌ها (`senc/`)

| زبان | فایل هسته | مستندات (EN / FA / RU) | پلتفرم‌های پشتیبانی‌شده |
| :--- | :--- | :--- | :--- |
| JavaScript | [senc/javascript/senc.js](senc/javascript/senc.js) | [EN](senc/javascript/README.md) • [FA](senc/javascript/README.fa.md) • [RU](senc/javascript/README.ru.md) | مرورگر، WebView، Node.js، Deno، Bun، QuickJS، CLI، `--stdio`، سرور HTTP |
| Dart / Flutter | [senc/dart/senc.dart](senc/dart/senc.dart) | [EN](senc/dart/README.md) • [FA](senc/dart/README.fa.md) • [RU](senc/dart/README.ru.md) | اندروید، iOS، وب، ویندوز، مک، لینوکس (Pure-Dart بدون پکیج خارجی) |
| Python | [senc/python/senc.py](senc/python/senc.py) | [EN](senc/python/README.md) • [FA](senc/python/README.fa.md) • [RU](senc/python/README.ru.md) | پایتون ۳ (کتابخانه استاندارد + شتاب‌دهی اختیاری با `cryptography`/`pycryptodome`) |

## قابلیت‌های رمزنگاری

1. **رمزنگاری متن**:
   - **فشرده (`S:<base64>`)**: رمزنگار جریانی چندلایه `SC` با کلید `BigInt` + کد صحت‌سنجی ۱۶بیتی CRC32.
   - **V4 AEAD (`SENCv4:<base64>`)**: رمزنگاری چندلایه آبشاری **AES-256-GCM** با **PBKDF2-HMAC-SHA256** (۲۵۰٬۰۰۰ تکرار، Salt شانزده‌بایتی و IV دوازده‌بایتی در هر لایه).
   - **سازگاری با قبل**: پشتیبانی خودکار از `SENC:`، `SENCjs.0` و پیشوندهای قدیمی `SALIST*`.
2. **فایل و آرشیو ZIP (`.senc`)**: بسته‌بندی فایل تکی یا چندفایلی با `SencZip` و رمزنگاری چندلایه V4 AES-256-GCM.
3. **رمزنگاری تصویر و واترمارک**: رمزنگاری کانال‌های RGB با حفظ کانال Alpha و واترمارک `SENC_2025!` (و `SALIST2025`) همراه با انکودر/دیکودر داخلی PNG.
4. **نهان‌نگاری (Steganography)**: روش بلوکی مقاوم (`SENC`/`SLST` + CRC16) و Fallback خودکار به LSB (`SL...ED`).
5. **ابزارهای امنیتی**: تولید کلید (`0x...`)، تولید رمز عبور بدون بایاس، محاسبه آنتروپی، MD5، SHA-1، SHA-256، SHA-512، HMAC-SHA256، PBKDF2-HMAC-SHA256 و CRC32.

## شروع سریع

### اجرای سایت (`web/`)
```bash
python web/enc.py
# آدرس http://127.0.0.1:6778 را در مرورگر باز کنید
```

### اجرای همه تست‌ها (`tests/`)
```bash
node tests/test_senc.js
dart analyze senc/dart/senc.dart tests/test_senc.dart && dart run tests/test_senc.dart
python -m unittest tests/test_senc.py -v
```
