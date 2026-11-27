# senc — Универсальный криптографический комплекс

<p align="center">
  <strong>Автономное клиентское и кроссплатформенное шифрование (Zero-Knowledge)</strong><br>
  AES-256-GCM • PBKDF2-HMAC-SHA256 (250 000 итераций) • Каскадные ключи • ZIP-архивы • Шифрование изображений • Стеганография
</p>

<p align="center">
  <a href="README.md">English</a> •
  <a href="README.fa.md">فارسی</a> •
  <strong>Русский</strong>
</p>

---

## Обзор

**senc** — это автономное криптографическое веб-приложение и набор независимых ядер для разных языков программирования. Все операции шифрования текста, файлов, ZIP-архивов, изображений, стеганографии, хеширования и генерации ключей выполняются полностью локально с побайтовой совместимостью между JavaScript, Flutter/Dart и Python (с обратной совместимостью со старыми форматами `SALIST*` / `SLST` / `.salist`).

## Структура проекта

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

## Ядра (`senc/`)

| Язык | Файл ядра | Документация (EN / FA / RU) | Платформы |
| :--- | :--- | :--- | :--- |
| JavaScript | [senc/javascript/senc.js](senc/javascript/senc.js) | [EN](senc/javascript/README.md) • [FA](senc/javascript/README.fa.md) • [RU](senc/javascript/README.ru.md) | Браузер, WebView, Node.js, Deno, Bun, QuickJS, CLI, `--stdio`, HTTP API |
| Dart / Flutter | [senc/dart/senc.dart](senc/dart/senc.dart) | [EN](senc/dart/README.md) • [FA](senc/dart/README.fa.md) • [RU](senc/dart/README.ru.md) | Android, iOS, Web, Windows, macOS, Linux (чистый Dart, без зависимостей) |
| Python | [senc/python/senc.py](senc/python/senc.py) | [EN](senc/python/README.md) • [FA](senc/python/README.fa.md) • [RU](senc/python/README.ru.md) | Python 3.x (stdlib + опционально `cryptography`/`pycryptodome`) |

## Возможности

1. **Шифрование текста**:
   - **Compact (`S:<base64>`)**: многослойный потоковый шифр `SC` на `BigInt` + 16-битный CRC32.
   - **V4 AEAD (`SENCv4:<base64>`)**: каскадный **AES-256-GCM** + **PBKDF2-HMAC-SHA256** (250 000 итераций, случайные соль 16 Б и IV 12 Б).
   - **Обратная совместимость**: автоматическая поддержка `SENC:`, `SENCjs.0` и старых форматов `SALIST*`.
2. **Файлы и ZIP-архивы (`.senc`)**: упаковка одиночных и множественных файлов (`SencZip`) с шифрованием V4 AES-256-GCM.
3. **Шифрование изображений и водяной знак**: шифрование RGB-каналов с сохранением альфа-канала, водяной знак `SENC_2025!` (и `SALIST2025`), встроенный PNG-кодек.
4. **Стеганография**: блочно-контрастный метод (`SENC`/`SLST` + CRC16) и автоматический LSB-режим (`SL...ED`).
5. **Инструменты безопасности**: генератор ключей (`0x...`), генератор паролей, оценка энтропии, MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256 и CRC32.

## Быстрый старт

### Веб-приложение (`web/`)
```bash
python web/enc.py
# Откройте http://127.0.0.1:6778 в браузере
```

### Запуск всех тестов (`tests/`)
```bash
node tests/test_senc.js
dart analyze senc/dart/senc.dart tests/test_senc.dart && dart run tests/test_senc.dart
python -m unittest tests/test_senc.py -v
```
