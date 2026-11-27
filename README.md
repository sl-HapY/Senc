# senc — Universal Cryptographic Suite

<p align="center">
  <strong>Zero-Knowledge Client-Side & Cross-Platform Cryptography</strong><br>
  AES-256-GCM • PBKDF2-HMAC-SHA256 (250,000 iterations) • Cascaded Multi-Layer Keys • ZIP Archives • Image Scrambling • Steganography
</p>

<p align="center">
  <strong>English</strong> •
  <a href="README.fa.md">فارسی</a> •
  <a href="README.ru.md">Русский</a>
</p>

---

## Overview

**senc** is a self-contained, zero-knowledge cryptographic web application and multi-language core library suite. All encryption, decryption, archive packing, image scrambling, steganography, hashing, and key generation run 100% offline with byte-for-byte interoperability across JavaScript, Flutter/Dart, and Python (while maintaining backward compatibility with legacy `SALIST*` / `SLST` / `.salist` payloads).

## Project Structure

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

## Cores (`senc/`)

| Language | Core File | Documentation (EN / FA / RU) | Supported Platforms |
| :--- | :--- | :--- | :--- |
| JavaScript | [senc/javascript/senc.js](senc/javascript/senc.js) | [EN](senc/javascript/README.md) • [FA](senc/javascript/README.fa.md) • [RU](senc/javascript/README.ru.md) | Browser, WebView, Node.js, Deno, Bun, QuickJS, CLI, `--stdio`, `--serve` HTTP API |
| Dart / Flutter | [senc/dart/senc.dart](senc/dart/senc.dart) | [EN](senc/dart/README.md) • [FA](senc/dart/README.fa.md) • [RU](senc/dart/README.ru.md) | Android, iOS, Web, Windows, macOS, Linux (Pure Dart, zero dependencies) |
| Python | [senc/python/senc.py](senc/python/senc.py) | [EN](senc/python/README.md) • [FA](senc/python/README.fa.md) • [RU](senc/python/README.ru.md) | Python 3.x (stdlib + optional `cryptography`/`pycryptodome` acceleration) |

## Cryptographic Capabilities

1. **Text Encryption**:
   - **Compact (`S:<base64>`)**: Multi-layer BigInt-keyed stream cipher (`SC`) + 16-bit CRC32 integrity check.
   - **V4 AEAD (`SENCv4:<base64>`)**: Cascaded multi-layer **AES-256-GCM** with **PBKDF2-HMAC-SHA256** (250,000 iterations, random 16-byte salt & 12-byte IV per layer).
   - **Legacy & Fallback**: Supports `SENC:`, `SENCjs.0`, and legacy `SALIST*` formats automatically.
2. **Files & ZIP Archives (`.senc`)**: Single-file metadata container and multi-file `SencZip` archives encrypted with V4 AES-256-GCM.
3. **Image Scrambling & Watermark**: RGB pixel cipher preserving Alpha channel + `SENC_2025!` watermark (plus legacy `SALIST2025` verification) and built-in PNG encoder/decoder.
4. **Steganography**: Block-contrast (`SENC`/`SLST` + CRC16) and automatic LSB fallback (`SL...ED`).
5. **Security Tools**: Key generator (`0x...`), unbiased password generator, entropy meter, MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256, and CRC32.

## Quick Start

### Web App (`web/`)
```bash
python web/enc.py
# Open http://127.0.0.1:6778 (or open web/index.html directly)
```

### Run All Tests (`tests/`)
```bash
node tests/test_senc.js
dart analyze senc/dart/senc.dart tests/test_senc.dart && dart run tests/test_senc.dart
python -m unittest tests/test_senc.py -v
```
