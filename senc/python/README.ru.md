# `senc.py` — Библиотека ядра Python

<p align="center">
  <a href="README.md">English</a> •
  <a href="README.fa.md">فارسی</a> •
  <strong>Русский</strong>
</p>

---

## Обзор
`senc.py` — полная криптографическая библиотека на Python без обязательных сторонних зависимостей, полностью совместимая с `senc.js` и `senc.dart`. По умолчанию работает только на стандартной библиотеке Python (включая резервный AES-256-GCM и кодек PNG на базе `zlib`) и автоматически ускоряется при наличии `cryptography` или `pycryptodome`.

## Импорт
Поместите `senc.py` в проект или добавьте `senc/python` в `sys.path`:
```python
import senc
```

## Примеры использования
```python
import senc

keys = ["Layer1", "Layer2"]

# 1. Шифрование текста (compact | v4 | legacy)
v4 = senc.encrypt_text("Привет Python 🔐", keys, fmt="v4")
dec = senc.decrypt_text(v4, keys)

# 2. Файлы и ZIP-архивы (.senc)
enc_files = senc.encrypt_files([{"name": "doc.txt", "data": b"Secret"}], keys)
dec_files = senc.decrypt_files(enc_files["container"], keys)

# 3. Шифрование изображений (PNG / RGBA) и водяной знак
enc_img = senc.encrypt_image_png(png_bytes, ["0xABCDEF123456"])
dec_img = senc.decrypt_image_png(enc_img["png"], ["0xABCDEF123456"])

# 4. Стеганография
stego = senc.stego_embed_png(png_bytes, "Секрет", ["stego-key"])
ext = senc.stego_extract_png(stego["png"], ["stego-key"])

# 5. Инструменты безопасности и хеши
k = senc.generate_key()
pw = senc.generate_password(length=24)
hashes = senc.digest_all(b"hello")
```
