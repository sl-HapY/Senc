# `senc.dart` — Flutter & Dart Core Library

<p align="center">
  <strong>English</strong> •
  <a href="README.fa.md">فارسی</a> •
  <a href="README.ru.md">Русский</a>
</p>

---

## Overview
`senc.dart` is a complete, **zero-dependency Pure-Dart** cryptographic library for Flutter and Dart. It does not import `dart:io`, `dart:ui`, or any third-party `pub.dev` package, so it runs identically across **Android, iOS, Web, Windows, macOS, Linux**, and inside `Isolate.run` / Flutter `compute()`.

## Installation
Copy `senc.dart` into your project's `lib/` folder and import it:
```dart
import 'package:your_app/senc/senc.dart';
```

## API & Examples

### 1. Text Encryption (`S:`, `SENCv4:`, `SENC:`, legacy `SALIST*`)
```dart
final keys = ['Layer1', 'Layer2'];

// V4 AES-256-GCM + PBKDF2 (250,000 iterations)
final v4 = Senc.encryptText('Hello Flutter 🔐', keys, format: 'v4');
final dec = Senc.decryptText(v4, keys);
print('${dec.text} | verified=${dec.verified} | format=${dec.format}');

// Compact ('S:...')
final compact = Senc.encryptText('Short message', keys, format: 'compact');
final decCompact = Senc.decryptText(compact, keys);

// Format detection
final info = Senc.detectFormat(v4); // info.type == 'v4'
```

### 2. Files & Multi-File ZIP Archives (`.senc`)
```dart
final enc = Senc.encryptFiles([
  SencFileEntry(name: 'notes.txt', type: 'text/plain', data: Senc.utf8Encode('Secret')),
  SencFileEntry(name: 'raw.bin', data: Uint8List.fromList([1, 2, 3, 4])),
], keys);
// enc.container -> Uint8List, enc.outName -> 'encrypted_archive.senc'

final dec = Senc.decryptFiles(enc.container, keys);
if (dec.isZip) {
  final notesBytes = dec.entries!['notes.txt']!;
  print(Senc.utf8Decode(notesBytes));
}
```

### 3. Image Scrambling, Watermark & Pure-Dart PNG Codec
```dart
// Direct PNG bytes
final encPng = Senc.encryptImagePNG(pngBytes, ['0xABCDEF123456']);
final decPng = Senc.decryptImagePNG(encPng.png, ['0xABCDEF123456']);
print('Watermarked: ${decPng.watermarked}');

// Raw RGBA pixels (e.g. decoded via dart:ui from JPEG/WebP/PNG)
final scrambledRgba = Senc.encryptImageRGBA(rgbaBytes, ['0xABCDEF123456']);
final restored = Senc.decryptImageRGBA(scrambledRgba, ['0xABCDEF123456']);
```

### 4. Steganography (Block-Contrast `SENC`/`SLST` & LSB Fallback)
```dart
final cap = Senc.stegoCapacity(width, height);
final emb = Senc.stegoEmbedPNG(carrierPngBytes, 'Hidden secret 🔐', ['stego-key']);
final ext = Senc.stegoExtractPNG(emb.png, ['stego-key']);
if (ext.found && ext.verified) {
  print('Secret: ${ext.text} (method=${ext.method})');
}
```

### 5. Security Tools, Hashes & KDF
```dart
final key = Senc.generateKey();
final pw = Senc.generatePassword(length: 24, upper: true, lower: true, numbers: true, symbols: true);
final entropy = Senc.calculateEntropy(pw.password);
final digests = Senc.digestAllString('hello'); // {'md5', 'sha1', 'sha256', 'sha512'}
```

### 6. Flutter Performance Tip (Background Isolate)
Run heavy 250,000-iteration V4/file operations inside `Isolate.run(...)` or Flutter's `compute(...)` on mobile UIs:
```dart
final encrypted = await Isolate.run(() => Senc.encryptText('Hello', keys, format: 'v4'));
```
