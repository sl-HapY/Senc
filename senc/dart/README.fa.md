# `senc.dart` — کتابخانه فلاتر و دارت

<p align="center">
  <a href="README.md">English</a> •
  <strong>فارسی</strong> •
  <a href="README.ru.md">Русский</a>
</p>

---

## معرفی
فایل `senc.dart` یک کتابخانه کامل و **کاملاً مستقل (Pure-Dart)** برای فلاتر و دارت است. این فایل هیچ پکیج خارجی از `pub.dev` و هیچ کتابخانه وابسته به پلتفرم (`dart:io` یا `dart:ui`) ندارد؛ بنابراین روی **Android، iOS، Web، Windows، macOS، Linux** و داخل `Isolate.run` / `compute()` بدون تغییر اجرا می‌شود.

## نصب و استفاده
فایل `senc.dart` را داخل پوشه `lib/` پروژه فلاتر کپی کنید و وارد نمایید:
```dart
import 'package:your_app/senc/senc.dart';
```

## راهنمای کامل بخش‌ها

### ۱. رمزنگاری و رمزگشایی متن
```dart
final keys = ['Layer1', 'Layer2'];

// حالت پیشرفته V4 (AES-256-GCM + 250,000 PBKDF2)
final v4 = Senc.encryptText('سلام فلاتر 🔐', keys, format: 'v4');
final dec = Senc.decryptText(v4, keys);
print('${dec.text} | verified=${dec.verified} | format=${dec.format}');

// حالت فشرده ('S:...')
final compact = Senc.encryptText('پیام کوتاه', keys, format: 'compact');
final decCompact = Senc.decryptText(compact, keys);

// تشخیص خودکار فرمت
final info = Senc.detectFormat(v4);
```

### ۲. رمزنگاری فایل و آرشیو ZIP (`.senc`)
```dart
final enc = Senc.encryptFiles([
  SencFileEntry(name: 'notes.txt', type: 'text/plain', data: Senc.utf8Encode('محرمانه')),
  SencFileEntry(name: 'raw.bin', data: Uint8List.fromList([1, 2, 3, 4])),
], keys);

final dec = Senc.decryptFiles(enc.container, keys);
if (dec.isZip) {
  print(Senc.utf8Decode(dec.entries!['notes.txt']!));
}
```

### ۳. رمزنگاری تصویر، واترمارک و کدک PNG
```dart
// مستقیم روی بایت‌های فایل PNG
final encPng = Senc.encryptImagePNG(pngBytes, ['0xABCDEF123456']);
final decPng = Senc.decryptImagePNG(encPng.png, ['0xABCDEF123456']);
print('Watermark: ${decPng.watermarked}');

// روی پیکسل خام RGBA (مثلاً پس از تبدیل JPEG با dart:ui)
final scrambled = Senc.encryptImageRGBA(rgbaBytes, ['0xABCDEF123456']);
final restored = Senc.decryptImageRGBA(scrambled, ['0xABCDEF123456']);
```

### ۴. نهان‌نگاری (Steganography)
```dart
final cap = Senc.stegoCapacity(width, height);
final emb = Senc.stegoEmbedPNG(carrierPngBytes, 'پیام مخفی 🔐', ['stego-key']);
final ext = Senc.stegoExtractPNG(emb.png, ['stego-key']);
if (ext.found && ext.verified) {
  print('${ext.text} (${ext.method})');
}
```

### ۵. ابزارهای امنیتی و هش
```dart
final key = Senc.generateKey();
final pw = Senc.generatePassword(length: 24);
final entropy = Senc.calculateEntropy(pw.password);
final digests = Senc.digestAllString('hello'); // md5, sha1, sha256, sha512
```

### ۶. نکته اجرایی در UI فلاتر
برای اینکه ۲۵۰٬۰۰۰ تکرار PBKDF2 روی گوشی باعث کندی انیمیشن‌های UI نشود، متدهای V4 / فایل را داخل `Isolate.run` یا `compute` صدا بزنید:
```dart
final encrypted = await Isolate.run(() => Senc.encryptText('سلام', keys, format: 'v4'));
```
