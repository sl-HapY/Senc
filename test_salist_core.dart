import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'salist_core.dart';

int _passed = 0;
int _failed = 0;

void expect(bool cond, String msg) {
  if (!cond) throw AssertionError(msg);
}

void expectEq<T>(T actual, T expected, String msg) {
  if (actual != expected) {
    throw AssertionError('$msg: expected <$expected>, got <$actual>');
  }
}

void expectBytes(Uint8List actual, Uint8List expected, String msg) {
  if (actual.length != expected.length) {
    throw AssertionError('$msg: length mismatch ${actual.length} != ${expected.length}');
  }
  for (var i = 0; i < actual.length; i++) {
    if (actual[i] != expected[i]) {
      throw AssertionError('$msg: byte mismatch at index $i (${actual[i]} != ${expected[i]})');
    }
  }
}

void test(String name, void Function() fn) {
  try {
    fn();
    _passed++;
    print('  [PASS] $name');
  } catch (e, st) {
    _failed++;
    print('  [FAIL] $name\n    $e\n    $st');
  }
}

Map<String, dynamic> runJsRpc(String op, Map<String, dynamic> params) {
  final req = jsonEncode({'op': op, 'params': params});
  final res = Process.runSync('node', ['salist_core.js', '--rpc', req], stdoutEncoding: utf8, stderrEncoding: utf8);
  if (res.exitCode != 0) {
    throw StateError('JS RPC failed: ${res.stderr} ${res.stdout}');
  }
  final decoded = jsonDecode(res.stdout as String) as Map<String, dynamic>;
  expect(decoded['ok'] == true, 'JS RPC ok=false: ${decoded['error']}');
  return decoded['result'] as Map<String, dynamic>;
}

Map<String, dynamic> runPyHelper(String script) {
  final res = Process.runSync('python', ['-c', script], stdoutEncoding: utf8, stderrEncoding: utf8);
  if (res.exitCode != 0) {
    throw StateError('Python failed: ${res.stderr} ${res.stdout}');
  }
  return jsonDecode(res.stdout as String) as Map<String, dynamic>;
}

void main() {
  print('=== SalistCore Flutter/Dart Comprehensive Test Suite (v${SalistCore.version}) ===\n');

  test('UTF-8, Base64, Hex, constantTimeEqual', () {
    for (final s in ['', 'hello', 'سلام دنیا 🔐', '🚀👨‍👩‍👧‍👦✨']) {
      expectEq(SalistCore.utf8Decode(SalistCore.utf8Encode(s)), s, 'UTF-8 roundtrip');
    }
    for (final len in [0, 1, 2, 3, 4, 17, 65, 257]) {
      final raw = SalistCore.randomBytes(len);
      expectBytes(SalistCore.b64u8(SalistCore.u8b64(raw)), raw, 'Base64 len $len');
    }
    final hx = Uint8List.fromList([0x00, 0x0f, 0xa5, 0xff]);
    expectEq(SalistCore.bytesToHex(hx, upper: true), '000FA5FF', 'Hex upper');
    expectBytes(SalistCore.hexToBytes('0x000FA5FF'), hx, 'Hex decode');
    expect(SalistCore.constantTimeEqual(hx, Uint8List.fromList([0x00, 0x0f, 0xa5, 0xff])), 'CT eq');
    expect(!SalistCore.constantTimeEqual(hx, Uint8List.fromList([0x00, 0x0f, 0xa5, 0xfe])), 'CT neq');
  });

  test('CRC32, MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256', () {
    expectEq(SalistCore.crc32String('123456789'), 0xCBF43926, 'CRC32');
    expectEq(SalistCore.md5String(''), 'd41d8cd98f00b204e9800998ecf8427e', 'MD5 empty');
    expectEq(SalistCore.md5String('abc'), '900150983cd24fb0d6963f7d28e17f72', 'MD5 abc');
    expectEq(SalistCore.sha1String('abc'), 'a9993e364706816aba3e25717850c26c9cd0d89d', 'SHA1 abc');
    expectEq(
      SalistCore.sha256String('abc'),
      'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      'SHA256 abc',
    );
    expectEq(
      SalistCore.sha512String('abc'),
      'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'
          '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
      'SHA512 abc',
    );
    expectEq(
      SalistCore.bytesToHex(
        SalistCore.hmacSha256(SalistCore.utf8Encode('Jefe'), SalistCore.utf8Encode('what do ya want for nothing?')),
      ),
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
      'HMAC RFC 4231',
    );
    final dk = SalistCore.pbkdf2Sha256(
      SalistCore.utf8Encode('password'),
      SalistCore.utf8Encode('salt'),
      iterations: 4096,
      dkLen: 32,
    );
    expectEq(
      SalistCore.bytesToHex(dk),
      'c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a',
      'PBKDF2 RFC 6070-like',
    );
  });

  test('Pure-Dart AES-256-GCM NIST Test Case 14 + Tamper Check', () {
    final key14 = Uint8List(32);
    final iv14 = Uint8List(12);
    final ct14 = SalistCore.aes256GcmEncryptPure(Uint8List(0), key14, iv14);
    expectEq(SalistCore.bytesToHex(ct14), '530f8afbc74536b9a963b4f1c4cb738b', 'NIST TC14');
    expectBytes(SalistCore.aes256GcmDecryptPure(ct14, key14, iv14), Uint8List(0), 'NIST TC14 dec');

    final pt = SalistCore.utf8Encode('AES-GCM Dart Test 🔐');
    final key = SalistCore.randomBytes(32);
    final iv = SalistCore.randomBytes(12);
    final aad = SalistCore.utf8Encode('aad-header');
    final enc = SalistCore.aes256GcmEncryptPure(pt, key, iv, aad: aad);
    expectBytes(SalistCore.aes256GcmDecryptPure(enc, key, iv, aad: aad), pt, 'GCM roundtrip');

    final tampered = Uint8List.fromList(enc);
    tampered[tampered.length - 1] ^= 1;
    var threw = false;
    try {
      SalistCore.aes256GcmDecryptPure(tampered, key, iv, aad: aad);
    } catch (_) {
      threw = true;
    }
    expect(threw, 'Tampered GCM must fail');
  });

  test('Text Encryption (Compact, V4, Legacy, SALISTjs, Auto-detect)', () {
    final keys = ['Layer1-🔑', '0xCAFEBABE1234', 'Layer3'];
    for (final txt in ['', 'Hello Flutter', 'متن آزمایشی فلاتر 🔐🚀', 'a' * 1200]) {
      for (final fmt in ['compact', 'v4']) {
        final enc = SalistCore.encryptText(txt, keys, format: fmt, iterations: 1000);
        expectEq(SalistCore.detectFormat(enc).type, fmt, 'detectFormat $fmt');
        final dec = SalistCore.decryptText(enc, keys, iterations: 1000);
        expectEq(dec.text, txt, 'decrypt $fmt');
        expect(dec.verified, 'verified $fmt');
        final noPrefix = enc.substring(enc.indexOf(':') + 1);
        final dec2 = SalistCore.decryptText(noPrefix, keys, iterations: 1000);
        expectEq(dec2.text, txt, 'prefixless $fmt');
        expect(dec2.verified, 'prefixless verified $fmt');
      }
    }

    final legKeys = [SalistCore.generateKey(), '0x123456789ABCDEF0'];
    final encLeg = SalistCore.encryptText('Legacy Dart سلام', legKeys, format: 'legacy');
    expectEq(SalistCore.detectFormat(encLeg).type, 'legacy', 'legacy detect');
    expectEq(SalistCore.decryptText(encLeg, legKeys).text, 'Legacy Dart سلام', 'legacy dec');

    final jsFallback = SalistCore.multiLayerJsEncrypt(SalistCore.utf8Encode('Fallback!'), keys);
    expectEq(
      SalistCore.utf8Decode(SalistCore.multiLayerV4Decrypt(jsFallback, keys)),
      'Fallback!',
      'SALISTjs decrypt',
    );

    final encCompact = SalistCore.encryptText('Secret text', ['good']);
    final wrongCompact = SalistCore.decryptText(encCompact, ['wrong']);
    expect(!wrongCompact.verified && wrongCompact.warning, 'wrong compact key returns warning without throw');
  });

  test('Files & ZIP Archive Containers + Deflate Inflate', () {
    final keys = ['fk1', 'fk2'];
    final data = SalistCore.randomBytes(4096);
    final enc1 = SalistCore.encryptFiles(
      [SalistFileEntry(name: 'سند.bin', data: data)],
      keys,
      iterations: 1000,
    );
    expectEq(enc1.outName, 'سند.bin.salist', 'single outName');
    final dec1 = SalistCore.decryptFiles(enc1.container, keys, iterations: 1000);
    expect(!dec1.isZip, 'single not zip');
    expectEq(dec1.name, 'سند.bin', 'single name');
    expectBytes(dec1.data, data, 'single data');

    final encZip = SalistCore.encryptFiles(
      [
        SalistFileEntry(name: 'hello.txt', data: SalistCore.utf8Encode('Hello ZIP!')),
        SalistFileEntry(name: 'empty.bin', data: Uint8List(0)),
      ],
      keys,
      iterations: 1000,
    );
    expectEq(encZip.outName, 'encrypted_archive.salist', 'zip outName');
    final decZip = SalistCore.decryptFiles(encZip.container, keys, iterations: 1000);
    expect(decZip.isZip, 'isZip');
    expectBytes(decZip.entries!['hello.txt']!, SalistCore.utf8Encode('Hello ZIP!'), 'zip entry 1');
    expectBytes(decZip.entries!['empty.bin']!, Uint8List(0), 'zip entry 2');
  });

  test('Image RGBA + PNG Codec + Watermark + Steganography (Block & LSB)', () {
    const w = 320, h = 240;
    final rgba = Uint8List(w * h * 4);
    for (var i = 0; i < rgba.length; i += 4) {
      rgba[i] = 120;
      rgba[i + 1] = 140;
      rgba[i + 2] = 160;
      rgba[i + 3] = 222;
    }
    final png = SalistCore.encodePNG(rgba, w, h);
    final decoded = SalistCore.decodePNG(png);
    expectEq(decoded.width, w, 'png width');
    expectEq(decoded.height, h, 'png height');
    expectBytes(decoded.rgba, rgba, 'png roundtrip');

    final keys = [SalistCore.generateKey(), 'text-ignored'];
    final encImg = SalistCore.encryptImagePNG(png, keys);
    final decImg = SalistCore.decryptImagePNG(encImg.png, keys);
    expect(decImg.watermarked, 'watermark verified');
    final restored = SalistCore.decodePNG(decImg.png).rgba;
    for (var p = 0; p < w * h; p++) {
      final idx = p * 4;
      if (p >= 80) {
        expectEq(restored[idx], rgba[idx], 'R exact p=$p');
      } else {
        expect((restored[idx] - rgba[idx]).abs() <= 1, 'R wm lsb');
      }
      expectEq(restored[idx + 1], rgba[idx + 1], 'G exact');
      expectEq(restored[idx + 2], rgba[idx + 2], 'B exact');
      expectEq(restored[idx + 3], 222, 'Alpha exact');
    }

    // Stego Block-Contrast + mild noise
    const secret = 'Flutter Stego 🔐 پیام مخفی';
    final emb = SalistCore.stegoEmbedPNG(png, secret, ['sk1', 'sk2']);
    expectEq(emb.method, 'block', 'stego block method');
    final ext = SalistCore.stegoExtractPNG(emb.png, ['sk1', 'sk2']);
    expect(ext.found && ext.verified, 'stego block found+verified');
    expectEq(ext.text, secret, 'stego block text');

    final noisy = Uint8List.fromList(SalistCore.decodePNG(emb.png).rgba);
    for (var i = 0; i < noisy.length; i += 4) {
      noisy[i] = noisy[i] + 3 > 255 ? 255 : noisy[i] + 3;
      noisy[i + 1] = noisy[i + 1] - 3 < 0 ? 0 : noisy[i + 1] - 3;
    }
    final extNoisy = SalistCore.stegoExtractRGBA(noisy, w, h, ['sk1', 'sk2']);
    expect(extNoisy.found && extNoisy.verified, 'stego noisy verified');
    expectEq(extNoisy.text, secret, 'stego noisy text');

    // Stego LSB fallback
    const sw = 64, sh = 64;
    final small = Uint8List(sw * sh * 4)..fillRange(0, sw * sh * 4, 128);
    const lsbSecret = 'Long Flutter LSB secret message exceeding 16 bytes!';
    final embLsb = SalistCore.stegoEmbedRGBA(small, sw, sh, lsbSecret, ['lk']);
    expectEq(embLsb.method, 'lsb', 'stego lsb method');
    final extLsb = SalistCore.stegoExtractRGBA(embLsb.data, sw, sh, ['lk']);
    expect(extLsb.found && extLsb.verified, 'stego lsb verified');
    expectEq(extLsb.text, lsbSecret, 'stego lsb text');
  });

  test('Security Tools (KeyGen, PasswordGen, Entropy)', () {
    final keys = <String>{};
    for (var i = 0; i < 30; i++) {
      final k = SalistCore.generateKey();
      expect(RegExp(r'^0x[0-9A-F]{32}$').hasMatch(k), 'key regex');
      expect(keys.add(k), 'unique key');
    }
    final pw = SalistCore.generatePassword(length: 20, upper: true, lower: false, numbers: true, symbols: false);
    expectEq(pw.password.length, 20, 'pw len');
    expect(RegExp(r'^[A-Z2-9]{20}$').hasMatch(pw.password), 'pw charset');
    expectEq(SalistCore.calculateEntropy('').bits, 0, 'empty entropy');
  });

  test('3-Way Cross-Compatibility: Dart <-> JS <-> Python (Full 250k PBKDF2)', () {
    final keys = ['3Way-🔑', 'Layer2!'];
    const msg = 'Dart ↔ JS ↔ Python سلام 🔐';

    // Dart V4 encrypt -> JS decrypt + Python decrypt
    final dartV4 = SalistCore.encryptText(msg, keys, format: 'v4');
    final jsDec = runJsRpc('text.decrypt', {'payload': dartV4, 'keys': keys});
    expectEq(jsDec['text'], msg, 'JS decrypted Dart V4');
    expect(jsDec['verified'] == true, 'JS verified Dart V4');

    final pyRes = runPyHelper('''
import json, base64, salist_core as S
res = S.decrypt_text(${jsonEncode(dartV4)}, ${jsonEncode(keys)})
assert res["text"] == ${jsonEncode(msg)} and res["verified"] is True
enc_py = S.encrypt_text(${jsonEncode(msg)}, ${jsonEncode(keys)}, fmt="v4")
w, h = 160, 120
png = S.encode_png(bytes([128] * (w * h * 4)), w, h)
stego = S.stego_embed_png(png, "Py->Dart Stego!", ["stk"])
img = S.encrypt_image_png(png, ["0x99887766"])
f_enc = S.encrypt_files([{"name": "hello.txt", "data": b"from-py"}], ["fk"])
print(json.dumps({
  "pyV4": enc_py,
  "stegoB64": base64.b64encode(stego["png"]).decode(),
  "imgB64": base64.b64encode(img["png"]).decode(),
  "fileB64": base64.b64encode(f_enc["container"]).decode()
}))
''');

    // Dart decrypts Python V4, Python Stego PNG, Python Encrypted PNG, Python .salist File!
    final dartDecPy = SalistCore.decryptText(pyRes['pyV4'] as String, keys);
    expectEq(dartDecPy.text, msg, 'Dart decrypted Python V4');
    expect(dartDecPy.verified, 'Dart verified Python V4');

    final dartStegoExt = SalistCore.stegoExtractPNG(SalistCore.b64u8(pyRes['stegoB64'] as String), ['stk']);
    expect(dartStegoExt.found && dartStegoExt.verified, 'Dart extracted Python Stego PNG');
    expectEq(dartStegoExt.text, 'Py->Dart Stego!', 'Dart stego text');

    final dartImgDec = SalistCore.decryptImagePNG(SalistCore.b64u8(pyRes['imgB64'] as String), ['0x99887766']);
    expect(dartImgDec.watermarked, 'Dart verified Python Image watermark');

    final dartFileDec = SalistCore.decryptFiles(SalistCore.b64u8(pyRes['fileB64'] as String), ['fk']);
    expectEq(dartFileDec.name, 'hello.txt', 'Dart decrypted Python file name');
    expectEq(SalistCore.utf8Decode(dartFileDec.data), 'from-py', 'Dart decrypted Python file data');

    // JS -> Dart V4 + Stego PNG
    final jsV4 = runJsRpc('text.encrypt', {'text': msg, 'keys': keys, 'format': 'v4'})['payload'] as String;
    final dartDecJs = SalistCore.decryptText(jsV4, keys);
    expectEq(dartDecJs.text, msg, 'Dart decrypted JS V4');
    expect(dartDecJs.verified, 'Dart verified JS V4');
  });

  print('\n=== Dart/Flutter Test Summary: $_passed passed, $_failed failed ===');
  if (_failed > 0) exit(1);
}
