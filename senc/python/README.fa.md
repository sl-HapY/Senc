# `senc.py` — کتابخانه هسته پایتون

<p align="center">
  <a href="README.md">English</a> •
  <strong>فارسی</strong> •
  <a href="README.ru.md">Русский</a>
</p>

---

## معرفی
فایل `senc.py` یک کتابخانه کامل رمزنگاری در پایتون بدون هیچ پیش‌نیاز اجباری است که خروجی آن دقیقاً با `senc.js` و `senc.dart` سازگار است. به صورت پیش‌فرض تنها با کتابخانه استاندارد پایتون کار می‌کند (شامل AES-256-GCM و کدک PNG به صورت Pure-Python) و در صورت نصب بودن `cryptography` یا `pycryptodome` به‌طور خودکار از شتاب‌دهی سخت‌افزاری استفاده می‌کند.

## نحوه استفاده
فایل `senc.py` را کنار پروژه خود بگذارید یا مسیر `senc/python` را ایمپورت کنید:
```python
import senc
```

## راهنمای کامل بخش‌ها

### ۱. رمزنگاری و رمزگشایی متن
```python
import senc

keys = ["Layer1", "Layer2"]

# حالت پیشرفته V4 (AES-256-GCM + 250,000 PBKDF2)
v4 = senc.encrypt_text("سلام پایتون 🔐", keys, fmt="v4")
dec = senc.decrypt_text(v4, keys)
print(dec["text"], dec["verified"], dec["format"])

# حالت فشرده ('S:...')
compact = senc.encrypt_text("متن کوتاه", keys, fmt="compact")
dec_compact = senc.decrypt_text(compact, keys)

# تشخیص فرمت
info = senc.detect_format(v4)
```

### ۲. رمزنگاری فایل و آرشیو ZIP (`.senc`)
```python
enc = senc.encrypt_files([
    {"name": "report.txt", "type": "text/plain", "data": "محرمانه".encode("utf-8")},
    {"name": "data.bin", "data": bytes([1, 2, 3, 4])},
], keys)

dec = senc.decrypt_files(enc["container"], keys)
if dec["isZip"]:
    print(dec["entries"]["report.txt"])
```

### ۳. رمزنگاری تصویر، واترمارک و PNG
```python
with open("photo.png", "rb") as f:
    png_bytes = f.read()

enc_img = senc.encrypt_image_png(png_bytes, ["0xABCDEF123456"])
dec_img = senc.decrypt_image_png(enc_img["png"], ["0xABCDEF123456"])
print("Watermarked:", dec_img["watermarked"])

# یا روی پیکسل خام RGBA
scrambled = senc.encrypt_image_rgba(rgba_bytes, ["0xABCDEF123456"])
restored = senc.decrypt_image_rgba(scrambled, ["0xABCDEF123456"])
```

### ۴. نهان‌نگاری (Steganography)
```python
cap = senc.stego_capacity(width, height)
emb = senc.stego_embed_png(png_bytes, "پیام مخفی 🔐", ["stego-key"])
ext = senc.stego_extract_png(emb["png"], ["stego-key"])
```

### ۵. ابزارهای امنیتی و هش
```python
key = senc.generate_key()
pw = senc.generate_password(length=24)
ent = senc.calculate_entropy(pw["password"])
hashes = senc.digest_all(b"hello")  # md5, sha1, sha256, sha512
```
