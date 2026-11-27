# `senc.dart` — Библиотека для Flutter и Dart

<p align="center">
  <a href="README.md">English</a> •
  <a href="README.fa.md">فارسی</a> •
  <strong>Русский</strong>
</p>

---

## Обзор
`senc.dart` — полная библиотека на **чистом Dart** без внешних зависимостей из `pub.dev` и без привязки к `dart:io` или `dart:ui`. Работает одинаково на **Android, iOS, Web, Windows, macOS, Linux** и внутри `Isolate.run` / `compute()`.

## Подключение
Скопируйте `senc.dart` в папку `lib/` вашего Flutter-проекта:
```dart
import 'package:your_app/senc/senc.dart';
```

## Примеры использования
```dart
final keys = ['Layer1', 'Layer2'];

// 1. Текст (compact | v4 | legacy)
final v4 = Senc.encryptText('Привет Flutter 🔐', keys, format: 'v4');
final dec = Senc.decryptText(v4, keys);

// 2. Файлы и ZIP-архивы (.senc)
final encFiles = Senc.encryptFiles([
  SencFileEntry(name: 'doc.txt', data: Senc.utf8Encode('Секрет')),
], keys);
final decFiles = Senc.decryptFiles(encFiles.container, keys);

// 3. Изображения (PNG / RGBA) и водяной знак
final encImg = Senc.encryptImagePNG(pngBytes, ['0xABCDEF123456']);
final decImg = Senc.decryptImagePNG(encImg.png, ['0xABCDEF123456']);

// 4. Стеганография
final stego = Senc.stegoEmbedPNG(pngBytes, 'Секрет', ['stego-key']);
final ext = Senc.stegoExtractPNG(stego.png, ['stego-key']);

// 5. Инструменты безопасности и хеши
final k = Senc.generateKey();
final pw = Senc.generatePassword(length: 24);
final hashes = Senc.digestAllString('hello');
```

> **Совет:** тяжёлые операции V4 (250 000 итераций PBKDF2) запускайте внутри `Isolate.run(...)` или `compute(...)`.
