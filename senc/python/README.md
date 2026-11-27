# `senc.py` — Python Core Library

<p align="center">
  <strong>English</strong> •
  <a href="README.fa.md">فارسی</a> •
  <a href="README.ru.md">Русский</a>
</p>

---

## Overview
`senc.py` is a complete, zero-mandatory-dependency Python cryptographic library compatible byte-for-byte with `senc.js` and `senc.dart`. It uses only the Python standard library by default (including a pure-Python AES-256-GCM fallback and pure-Python PNG encoder/decoder via `zlib`), and automatically uses `cryptography` or `pycryptodome` for hardware-accelerated AES-GCM when installed.

## Installation / Import
Add `senc/python` to your module path (or copy `senc.py` into your project):
```python
import senc
```

## API & Examples

### 1. Text Encryption (`S:`, `SENCv4:`, `SENC:`, legacy `SALIST*`)
```python
import senc

keys = ["Layer1", "Layer2"]

# V4 AES-256-GCM + PBKDF2 (250,000 iterations)
v4 = senc.encrypt_text("Hello Python 🔐", keys, fmt="v4")
dec = senc.decrypt_text(v4, keys)
print(dec)  # {'text': 'Hello Python 🔐', 'verified': True, 'format': 'v4', 'warning': False}

# Compact ('S:...')
compact = senc.encrypt_text("Short text", keys, fmt="compact")
dec_compact = senc.decrypt_text(compact, keys)

# Format detection
info = senc.detect_format(v4)
```

### 2. Files & Multi-File ZIP Archives (`.senc`)
```python
enc = senc.encrypt_files([
    {"name": "report.txt", "type": "text/plain", "data": b"Confidential"},
    {"name": "data.bin", "data": bytes([1, 2, 3, 4])},
], keys)
# enc["container"] -> bytes, enc["outName"] -> "encrypted_archive.senc"

dec = senc.decrypt_files(enc["container"], keys)
if dec["isZip"]:
    print(dec["entries"]["report.txt"])
```

### 3. Image Scrambling, Watermark & Pure-Python PNG Codec
```python
with open("photo.png", "rb") as f:
    png_bytes = f.read()

enc_img = senc.encrypt_image_png(png_bytes, ["0xABCDEF123456"])
dec_img = senc.decrypt_image_png(enc_img["png"], ["0xABCDEF123456"])
print("Watermarked:", dec_img["watermarked"])

# Or raw RGBA pixels
scrambled = senc.encrypt_image_rgba(rgba_bytes, ["0xABCDEF123456"])
restored = senc.decrypt_image_rgba(scrambled, ["0xABCDEF123456"])
```

### 4. Steganography (Block-Contrast `SENC`/`SLST` & LSB Fallback)
```python
cap = senc.stego_capacity(width, height)
emb = senc.stego_embed_png(png_bytes, "Hidden secret 🔐", ["stego-key"])
ext = senc.stego_extract_png(emb["png"], ["stego-key"])
# {'found': True, 'text': 'Hidden secret 🔐', 'verified': True, 'method': 'block' | 'lsb'}
```

### 5. Security Tools, Hashes & KDF
```python
key = senc.generate_key()
pw = senc.generate_password(length=24, upper=True, lower=True, numbers=True, symbols=True)
ent = senc.calculate_entropy(pw["password"])
hashes = senc.digest_all(b"hello")  # {'md5', 'sha1', 'sha256', 'sha512'}
```
