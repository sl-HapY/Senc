/// SALIST ENCRYPT — COMPLETE FLUTTER & DART CRYPTOGRAPHIC LIBRARY (salist_core.dart)
/// =================================================================================
/// 100% byte-for-byte compatible with salist_core.js and salist_core.py.
/// Zero external pub dependencies & zero platform-specific imports (no dart:io, no dart:ui),
/// so it works seamlessly across ALL 6 Flutter platforms:
/// Android, iOS, Web, Windows, macOS, Linux — and inside Isolate.run / compute().
///
/// Features:
///   - Text Encryption     : Compact ('S:...'), V4 AES-256-GCM ('SALISTv4:...'),
///                           JS Fallback ('SALISTjs'), Legacy ('SALIST:...'),
///                           auto-format detection & prefixless trial decryption
///   - File & Zip Archive  : SalistZip (CRC32 + ZIP Store/Deflate), single-file &
///                           multi-file V4 cascaded containers
///   - Image Scrambling    : Raw RGBA & PNG cipher + SALIST2025 watermark
///                           (includes pure-Dart PNG encoder/decoder)
///   - Steganography       : Block-contrast ('SLST' + CRC16) & LSB ('SL...ED')
///                           on raw RGBA and PNG images
///   - Security Tools      : Key generator, unbiased password generator, entropy,
///                           MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256
library salist_core;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

// =============================================================================
// TYPED RESULT & INPUT MODELS
// =============================================================================

class SalistCompactResult {
  final Uint8List data;
  final bool verified;
  const SalistCompactResult({required this.data, required this.verified});
}

class SalistFormatInfo {
  final String type;
  final String label;
  final String? description;
  final int? bits;
  const SalistFormatInfo({
    required this.type,
    required this.label,
    this.description,
    this.bits,
  });

  Map<String, dynamic> toJson() => {
        'type': type,
        'label': label,
        if (description != null) 'description': description,
        if (bits != null) 'bits': bits,
      };
}

class SalistTextResult {
  final String text;
  final bool verified;
  final String format;
  final bool warning;
  const SalistTextResult({
    required this.text,
    required this.verified,
    required this.format,
    required this.warning,
  });

  Map<String, dynamic> toJson() => {
        'text': text,
        'verified': verified,
        'format': format,
        'warning': warning,
      };
}

class SalistFileEntry {
  final String name;
  final String type;
  final int? size;
  final Uint8List data;
  const SalistFileEntry({
    required this.name,
    this.type = 'application/octet-stream',
    this.size,
    required this.data,
  });
}

class SalistPackedPayload {
  final Uint8List payload;
  final String outName;
  final Map<String, dynamic> meta;
  const SalistPackedPayload({
    required this.payload,
    required this.outName,
    required this.meta,
  });
}

class SalistEncryptedFiles {
  final Uint8List container;
  final String outName;
  final Map<String, dynamic> meta;
  const SalistEncryptedFiles({
    required this.container,
    required this.outName,
    required this.meta,
  });
}

class SalistDecryptedFiles {
  final String name;
  final String type;
  final bool isZip;
  final Map<String, dynamic> meta;
  final Uint8List data;
  final Map<String, Uint8List>? entries;
  const SalistDecryptedFiles({
    required this.name,
    required this.type,
    required this.isZip,
    required this.meta,
    required this.data,
    this.entries,
  });
}

class SalistPngImage {
  final int width;
  final int height;
  final Uint8List rgba;
  const SalistPngImage({
    required this.width,
    required this.height,
    required this.rgba,
  });
}

class SalistImageDecryptResult {
  final Uint8List data;
  final bool watermarked;
  final bool verified;
  const SalistImageDecryptResult({
    required this.data,
    required this.watermarked,
    required this.verified,
  });
}

class SalistPngEncryptResult {
  final Uint8List png;
  final int width;
  final int height;
  const SalistPngEncryptResult({
    required this.png,
    required this.width,
    required this.height,
  });
}

class SalistPngDecryptResult {
  final Uint8List png;
  final int width;
  final int height;
  final bool watermarked;
  final bool verified;
  const SalistPngDecryptResult({
    required this.png,
    required this.width,
    required this.height,
    required this.watermarked,
    required this.verified,
  });
}

class SalistStegoCapacity {
  final int maxChars;
  final int maxBlockBits;
  final int maxBlockBytes;
  final int maxLsbBytes;
  const SalistStegoCapacity({
    required this.maxChars,
    required this.maxBlockBits,
    required this.maxBlockBytes,
    required this.maxLsbBytes,
  });

  Map<String, int> toJson() => {
        'maxChars': maxChars,
        'maxBlockBits': maxBlockBits,
        'maxBlockBytes': maxBlockBytes,
        'maxLsbBytes': maxLsbBytes,
      };
}

class SalistStegoEmbedResult {
  final Uint8List data;
  final String method;
  const SalistStegoEmbedResult({required this.data, required this.method});
}

class SalistStegoPngEmbedResult {
  final Uint8List png;
  final int width;
  final int height;
  final String method;
  const SalistStegoPngEmbedResult({
    required this.png,
    required this.width,
    required this.height,
    required this.method,
  });
}

class SalistStegoExtractResult {
  final bool found;
  final String? text;
  final bool verified;
  final String? method;
  const SalistStegoExtractResult({
    required this.found,
    required this.text,
    required this.verified,
    required this.method,
  });

  Map<String, dynamic> toJson() => {
        'found': found,
        'text': text,
        'verified': verified,
        'method': method,
      };
}

class SalistEntropyResult {
  final int bits;
  final int pct;
  const SalistEntropyResult({required this.bits, required this.pct});

  Map<String, int> toJson() => {'bits': bits, 'pct': pct};
}

class SalistPasswordResult {
  final String password;
  final SalistEntropyResult entropy;
  const SalistPasswordResult({required this.password, required this.entropy});

  Map<String, dynamic> toJson() => {
        'password': password,
        'entropy': entropy.toJson(),
      };
}

// =============================================================================
// STREAM CIPHER (SC)
// =============================================================================

/// Salist BigInt-keyed RC4-like Stream Cipher (matches JS SC class).
class SalistStreamCipher {
  final BigInt k;
  late final List<int> _s;

  SalistStreamCipher(this.k) {
    _s = _init();
  }

  List<int> _init() {
    final s = List<int>.generate(256, (i) => i);
    var j = 0;
    var kv = k;
    final mask = BigInt.from(0xFF);
    for (var i = 0; i < 256; i++) {
      j = (j + s[i] + (kv & mask).toInt()) % 256;
      kv = kv >> 8;
      final tmp = s[i];
      s[i] = s[j];
      s[j] = tmp;
    }
    return s;
  }

  Uint8List prga(int n) {
    final s = List<int>.from(_s);
    var i = 0;
    var j = 0;
    final out = Uint8List(n);
    for (var c = 0; c < n; c++) {
      i = (i + 1) % 256;
      j = (j + s[i]) % 256;
      final tmp = s[i];
      s[i] = s[j];
      s[j] = tmp;
      out[c] = s[(s[i] + s[j]) % 256];
    }
    return out;
  }

  Uint8List enc(Uint8List data) {
    final ks = prga(data.length);
    final out = Uint8List(data.length);
    for (var i = 0; i < data.length; i++) {
      out[i] = data[i] ^ ks[i];
    }
    return out;
  }

  Uint8List encString(String text) => enc(SalistCore.utf8Encode(text));

  Uint8List dec(Uint8List data) => enc(data);
}

// =============================================================================
// ZIP ARCHIVE ENGINE (SalistZip)
// =============================================================================

class SalistZip {
  static int crc32(Uint8List buf) => SalistCore.crc32(buf);

  static Uint8List zipSync(Map<String, Uint8List> files) {
    final entries = <({
      String name,
      Uint8List nameBytes,
      Uint8List data,
      int crc,
      int size,
    })>[];

    for (final e in files.entries) {
      final nameBytes = SalistCore.utf8Encode(e.key);
      final data = e.value;
      entries.add((
        name: e.key,
        nameBytes: nameBytes,
        data: data,
        crc: SalistCore.crc32(data),
        size: data.length,
      ));
    }

    var offset = 0;
    final localHeaders = <({Uint8List lfh, Uint8List data})>[];
    final cdHeaders = <Uint8List>[];

    for (final f in entries) {
      final lfh = Uint8List(30 + f.nameBytes.length);
      final lv = ByteData.sublistView(lfh);
      lv.setUint32(0, 0x04034b50, Endian.little);
      lv.setUint16(4, 20, Endian.little);
      lv.setUint16(6, 0x0800, Endian.little);
      lv.setUint16(8, 0, Endian.little);
      lv.setUint16(10, 0, Endian.little);
      lv.setUint16(12, 0, Endian.little);
      lv.setUint32(14, f.crc, Endian.little);
      lv.setUint32(18, f.size, Endian.little);
      lv.setUint32(22, f.size, Endian.little);
      lv.setUint16(26, f.nameBytes.length, Endian.little);
      lv.setUint16(28, 0, Endian.little);
      lfh.setRange(30, 30 + f.nameBytes.length, f.nameBytes);
      localHeaders.add((lfh: lfh, data: f.data));

      final cdh = Uint8List(46 + f.nameBytes.length);
      final cv = ByteData.sublistView(cdh);
      cv.setUint32(0, 0x02014b50, Endian.little);
      cv.setUint16(4, 20, Endian.little);
      cv.setUint16(6, 20, Endian.little);
      cv.setUint16(8, 0x0800, Endian.little);
      cv.setUint16(10, 0, Endian.little);
      cv.setUint16(12, 0, Endian.little);
      cv.setUint16(14, 0, Endian.little);
      cv.setUint32(16, f.crc, Endian.little);
      cv.setUint32(20, f.size, Endian.little);
      cv.setUint32(24, f.size, Endian.little);
      cv.setUint16(28, f.nameBytes.length, Endian.little);
      cv.setUint16(30, 0, Endian.little);
      cv.setUint16(32, 0, Endian.little);
      cv.setUint16(34, 0, Endian.little);
      cv.setUint16(36, 0, Endian.little);
      cv.setUint32(38, 0, Endian.little);
      cv.setUint32(42, offset, Endian.little);
      cdh.setRange(46, 46 + f.nameBytes.length, f.nameBytes);
      cdHeaders.add(cdh);

      offset += lfh.length + f.data.length;
    }

    final cdOffset = offset;
    var cdSize = 0;
    for (final cdh in cdHeaders) {
      cdSize += cdh.length;
    }

    final eocd = Uint8List(22);
    final ev = ByteData.sublistView(eocd);
    ev.setUint32(0, 0x06054b50, Endian.little);
    ev.setUint16(4, 0, Endian.little);
    ev.setUint16(6, 0, Endian.little);
    ev.setUint16(8, entries.length, Endian.little);
    ev.setUint16(10, entries.length, Endian.little);
    ev.setUint32(12, cdSize, Endian.little);
    ev.setUint32(16, cdOffset, Endian.little);
    ev.setUint16(20, 0, Endian.little);

    final out = Uint8List(cdOffset + cdSize + 22);
    var p = 0;
    for (final item in localHeaders) {
      out.setRange(p, p + item.lfh.length, item.lfh);
      p += item.lfh.length;
      out.setRange(p, p + item.data.length, item.data);
      p += item.data.length;
    }
    for (final cdh in cdHeaders) {
      out.setRange(p, p + cdh.length, cdh);
      p += cdh.length;
    }
    out.setRange(p, p + 22, eocd);
    return out;
  }

  static Map<String, Uint8List> unzipSync(Uint8List buf) {
    final view = ByteData.sublistView(buf);
    final files = <String, Uint8List>{};
    var p = 0;
    while (p <= buf.length - 30) {
      if (view.getUint32(p, Endian.little) != 0x04034b50) break;
      final compMethod = view.getUint16(p + 8, Endian.little);
      final compSize = view.getUint32(p + 18, Endian.little);
      final nameLen = view.getUint16(p + 26, Endian.little);
      final extraLen = view.getUint16(p + 28, Endian.little);
      final name = SalistCore.utf8Decode(buf.sublist(p + 30, p + 30 + nameLen));
      final dataStart = p + 30 + nameLen + extraLen;
      if (dataStart + compSize > buf.length) {
        throw FormatException('Truncated ZIP entry: $name');
      }
      final rawSlice = Uint8List.sublistView(buf, dataStart, dataStart + compSize);
      if (compMethod == 0) {
        files[name] = Uint8List.fromList(rawSlice);
      } else if (compMethod == 8) {
        files[name] = SalistCore._inflateRaw(rawSlice);
      } else {
        throw UnsupportedError('Unsupported ZIP compression method: $compMethod');
      }
      p = dataStart + compSize;
    }
    return files;
  }
}

// =============================================================================
// MAIN SALIST CORE CLASS
// =============================================================================

class SalistCore {
  static const String version = '4.12.4-dart.1';
  static const String marker = 'SALIST';
  static const String markerV4 = 'SALISTv4';
  static const String markerJs = 'SALISTjs';
  static const int pbkdf2Iterations = 250000;
  static final Uint8List watermarkBytes = Uint8List.fromList(
    const [83, 65, 76, 73, 83, 84, 50, 48, 50, 53],
  );

  static final Random _secureRng = Random.secure();

  // ---------------------------------------------------------------------------
  // 1. BYTE & ENCODING UTILITIES
  // ---------------------------------------------------------------------------

  static Uint8List randomBytes(int length) {
    final out = Uint8List(length);
    for (var i = 0; i < length; i++) {
      out[i] = _secureRng.nextInt(256);
    }
    return out;
  }

  static Uint8List utf8Encode(String text) => Uint8List.fromList(utf8.encode(text));

  static String utf8Decode(Uint8List bytes, {bool allowMalformed = false}) =>
      utf8.decode(bytes, allowMalformed: allowMalformed);

  static String u8b64(Uint8List bytes) => base64.encode(bytes);

  static Uint8List b64u8(String str) {
    final clean = str.replaceAll(RegExp(r'\s+'), '').replaceAll('-', '+').replaceAll('_', '/');
    if (clean.isEmpty) return Uint8List(0);
    final padLen = (4 - (clean.length % 4)) % 4;
    if (padLen == 3) throw const FormatException('Invalid Base64 string length');
    return Uint8List.fromList(base64.decode(clean + ('=' * padLen)));
  }

  static String bytesToHex(Uint8List bytes, {bool upper = false}) {
    final sb = StringBuffer();
    for (final b in bytes) {
      sb.write(b.toRadixString(16).padLeft(2, '0'));
    }
    final res = sb.toString();
    return upper ? res.toUpperCase() : res;
  }

  static Uint8List hexToBytes(String hex) {
    var clean = hex.replaceAll(RegExp(r'\s+'), '');
    if (clean.toLowerCase().startsWith('0x')) clean = clean.substring(2);
    if (clean.length % 2 != 0 || !RegExp(r'^[0-9a-fA-F]*$').hasMatch(clean)) {
      throw const FormatException('Invalid hex string');
    }
    final out = Uint8List(clean.length ~/ 2);
    for (var i = 0; i < out.length; i++) {
      out[i] = int.parse(clean.substring(i * 2, i * 2 + 2), radix: 16);
    }
    return out;
  }

  static bool constantTimeEqual(Uint8List a, Uint8List b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  static Uint8List concatBytes(List<Uint8List> parts) {
    var total = 0;
    for (final p in parts) {
      total += p.length;
    }
    final out = Uint8List(total);
    var offset = 0;
    for (final p in parts) {
      out.setRange(offset, offset + p.length, p);
      offset += p.length;
    }
    return out;
  }

  static List<String> normalizeKeys(List<String> keys) {
    final list = <String>[];
    for (final k in keys) {
      final t = k.trim();
      if (t.isNotEmpty) list.add(t);
    }
    if (list.isEmpty) {
      throw ArgumentError('At least one non-empty key is required');
    }
    return list;
  }

  // ---------------------------------------------------------------------------
  // 2. CRC32, MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256 & PBKDF2-HMAC-SHA256
  // ---------------------------------------------------------------------------

  static final Uint32List _crcTable = _buildCrcTable();

  static Uint32List _buildCrcTable() {
    final t = Uint32List(256);
    for (var i = 0; i < 256; i++) {
      var c = i;
      for (var k = 0; k < 8; k++) {
        c = ((c & 1) != 0) ? (0xEDB88320 ^ ((c & 0xFFFFFFFF) >>> 1)) : ((c & 0xFFFFFFFF) >>> 1);
      }
      t[i] = c & 0xFFFFFFFF;
    }
    return t;
  }

  static int crc32(Uint8List buf) {
    var crc = 0xFFFFFFFF;
    for (var i = 0; i < buf.length; i++) {
      crc = ((crc & 0xFFFFFFFF) >>> 8) ^ _crcTable[(crc ^ buf[i]) & 0xFF];
    }
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF;
  }

  static int crc32String(String text) => crc32(utf8Encode(text));

  static String md5(Uint8List bytes) {
    int add32(int a, int b) => (a + b) & 0xFFFFFFFF;
    int cmn(int q, int a, int b, int x, int s, int t) {
      final v = add32(add32(a, q), add32(x, t));
      return add32(((v << s) & 0xFFFFFFFF) | ((v & 0xFFFFFFFF) >>> (32 - s)), b);
    }
    int ff(int a, int b, int c, int d, int x, int s, int t) => cmn((b & c) | ((~b) & d), a, b, x, s, t);
    int gg(int a, int b, int c, int d, int x, int s, int t) => cmn((b & d) | (c & (~d)), a, b, x, s, t);
    int hh(int a, int b, int c, int d, int x, int s, int t) => cmn(b ^ c ^ d, a, b, x, s, t);
    int ii(int a, int b, int c, int d, int x, int s, int t) => cmn(c ^ (b | (~d)), a, b, x, s, t);

    void md5cycle(List<int> x, List<int> k) {
      var a = x[0], b = x[1], c = x[2], d = x[3];
      a = ff(a, b, c, d, k[0], 7, 0xd76aa478); d = ff(d, a, b, c, k[1], 12, 0xe8c7b756); c = ff(c, d, a, b, k[2], 17, 0x242070db); b = ff(b, c, d, a, k[3], 22, 0xc1bdceee);
      a = ff(a, b, c, d, k[4], 7, 0xf57c0faf); d = ff(d, a, b, c, k[5], 12, 0x4787c62a); c = ff(c, d, a, b, k[6], 17, 0xa8304613); b = ff(b, c, d, a, k[7], 22, 0xfd469501);
      a = ff(a, b, c, d, k[8], 7, 0x698098d8); d = ff(d, a, b, c, k[9], 12, 0x8b44f7af); c = ff(c, d, a, b, k[10], 17, 0xffff5bb1); b = ff(b, c, d, a, k[11], 22, 0x895cd7be);
      a = ff(a, b, c, d, k[12], 7, 0x6b901122); d = ff(d, a, b, c, k[13], 12, 0xfd987193); c = ff(c, d, a, b, k[14], 17, 0xa679438e); b = ff(b, c, d, a, k[15], 22, 0x49b40821);
      a = gg(a, b, c, d, k[1], 5, 0xf61e2562); d = gg(d, a, b, c, k[6], 9, 0xc040b340); c = gg(c, d, a, b, k[11], 14, 0x265e5a51); b = gg(b, c, d, a, k[0], 20, 0xe9b6c7aa);
      a = gg(a, b, c, d, k[5], 5, 0xd62f105d); d = gg(d, a, b, c, k[10], 9, 0x02441453); c = gg(c, d, a, b, k[15], 14, 0xd8a1e681); b = gg(b, c, d, a, k[4], 20, 0xe7d3fbc8);
      a = gg(a, b, c, d, k[9], 5, 0x21e1cde6); d = gg(d, a, b, c, k[14], 9, 0xc33707d6); c = gg(c, d, a, b, k[3], 14, 0xf4d50d87); b = gg(b, c, d, a, k[8], 20, 0x455a14ed);
      a = gg(a, b, c, d, k[13], 5, 0xa9e3e905); d = gg(d, a, b, c, k[2], 9, 0xfcefa3f8); c = gg(c, d, a, b, k[7], 14, 0x676f02d9); b = gg(b, c, d, a, k[12], 20, 0x8d2a4c8a);
      a = hh(a, b, c, d, k[5], 4, 0xfffa3942); d = hh(d, a, b, c, k[8], 11, 0x8771f681); c = hh(c, d, a, b, k[11], 16, 0x6d9d6122); b = hh(b, c, d, a, k[14], 23, 0xfde5380c);
      a = hh(a, b, c, d, k[1], 4, 0xa4beea44); d = hh(d, a, b, c, k[4], 11, 0x4bdecfa9); c = hh(c, d, a, b, k[7], 16, 0xf6bb4b60); b = hh(b, c, d, a, k[10], 23, 0xbebfbc70);
      a = hh(a, b, c, d, k[13], 4, 0x289b7ec6); d = hh(d, a, b, c, k[0], 11, 0xeaa127fa); c = hh(c, d, a, b, k[3], 16, 0xd4ef3085); b = hh(b, c, d, a, k[6], 23, 0x04881d05);
      a = hh(a, b, c, d, k[9], 4, 0xd9d4d039); d = hh(d, a, b, c, k[12], 11, 0xe6db99e5); c = hh(c, d, a, b, k[15], 16, 0x1fa27cf8); b = hh(b, c, d, a, k[2], 23, 0xc4ac5665);
      a = ii(a, b, c, d, k[0], 6, 0xf4292244); d = ii(d, a, b, c, k[7], 10, 0x432aff97); c = ii(c, d, a, b, k[14], 15, 0xab9423a7); b = ii(b, c, d, a, k[5], 21, 0xfc93a039);
      a = ii(a, b, c, d, k[12], 6, 0x655b59c3); d = ii(d, a, b, c, k[3], 10, 0x8f0ccc92); c = ii(c, d, a, b, k[10], 15, 0xffeff47d); b = ii(b, c, d, a, k[1], 21, 0x85845dd1);
      a = ii(a, b, c, d, k[8], 6, 0x6fa87e4f); d = ii(d, a, b, c, k[15], 10, 0xfe2ce6e0); c = ii(c, d, a, b, k[6], 15, 0xa3014314); b = ii(b, c, d, a, k[13], 21, 0x4e0811a1);
      a = ii(a, b, c, d, k[4], 6, 0xf7537e82); d = ii(d, a, b, c, k[11], 10, 0xbd3af235); c = ii(c, d, a, b, k[2], 15, 0x2ad7d2bb); b = ii(b, c, d, a, k[9], 21, 0xeb86d391);
      x[0] = add32(a, x[0]); x[1] = add32(b, x[1]); x[2] = add32(c, x[2]); x[3] = add32(d, x[3]);
    }

    final n = bytes.length;
    final state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
    final blk = List<int>.filled(16, 0);
    var i = 0;
    for (; i + 64 <= n; i += 64) {
      for (var j = 0; j < 16; j++) {
        final o = i + (j << 2);
        blk[j] = bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24);
      }
      md5cycle(state, blk);
    }
    final tail = List<int>.filled(16, 0);
    var r = 0;
    for (; i < n; i++, r++) {
      tail[r >> 2] |= bytes[i] << ((r % 4) << 3);
    }
    tail[r >> 2] |= 0x80 << ((r % 4) << 3);
    if (r > 55) {
      md5cycle(state, tail);
      for (var z = 0; z < 16; z++) tail[z] = 0;
    }
    final bitLen = n * 8;
    tail[14] = bitLen & 0xFFFFFFFF;
    tail[15] = bitLen ~/ 4294967296;
    md5cycle(state, tail);

    const hexChr = '0123456789abcdef';
    final sb = StringBuffer();
    for (var k = 0; k < 4; k++) {
      final v = state[k];
      for (var j = 0; j < 4; j++) {
        sb.write(hexChr[(v >> (j * 8 + 4)) & 0x0F]);
        sb.write(hexChr[(v >> (j * 8)) & 0x0F]);
      }
    }
    return sb.toString();
  }

  static String md5String(String text) => md5(utf8Encode(text));

  static Uint8List sha1Bytes(Uint8List data) {
    final len = data.length;
    final totalLen = ((len + 9 + 63) ~/ 64) * 64;
    final padded = Uint8List(totalLen);
    padded.setRange(0, len, data);
    padded[len] = 0x80;
    final dv = ByteData.sublistView(padded);
    final bitLen = len * 8;
    dv.setUint32(totalLen - 8, bitLen ~/ 4294967296, Endian.big);
    dv.setUint32(totalLen - 4, bitLen & 0xFFFFFFFF, Endian.big);

    var h0 = 0x67452301;
    var h1 = 0xEFCDAB89;
    var h2 = 0x98BADCFE;
    var h3 = 0x10325476;
    var h4 = 0xC3D2E1F0;
    final w = Uint32List(80);

    int rotl32(int v, int n) => ((v << n) & 0xFFFFFFFF) | ((v & 0xFFFFFFFF) >>> (32 - n));

    for (var off = 0; off < totalLen; off += 64) {
      for (var i = 0; i < 16; i++) {
        w[i] = dv.getUint32(off + i * 4, Endian.big);
      }
      for (var i = 16; i < 80; i++) {
        w[i] = rotl32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
      }
      var a = h0, b = h1, c = h2, d = h3, e = h4;
      for (var i = 0; i < 80; i++) {
        int f, k;
        if (i < 20) {
          f = (b & c) | ((~b) & d);
          k = 0x5A827999;
        } else if (i < 40) {
          f = b ^ c ^ d;
          k = 0x6ED9EBA1;
        } else if (i < 60) {
          f = (b & c) | (b & d) | (c & d);
          k = 0x8F1BBCDC;
        } else {
          f = b ^ c ^ d;
          k = 0xCA62C1D6;
        }
        final temp = (rotl32(a, 5) + f + e + k + w[i]) & 0xFFFFFFFF;
        e = d;
        d = c;
        c = rotl32(b, 30);
        b = a;
        a = temp;
      }
      h0 = (h0 + a) & 0xFFFFFFFF;
      h1 = (h1 + b) & 0xFFFFFFFF;
      h2 = (h2 + c) & 0xFFFFFFFF;
      h3 = (h3 + d) & 0xFFFFFFFF;
      h4 = (h4 + e) & 0xFFFFFFFF;
    }

    final out = Uint8List(20);
    final odv = ByteData.sublistView(out);
    odv.setUint32(0, h0, Endian.big);
    odv.setUint32(4, h1, Endian.big);
    odv.setUint32(8, h2, Endian.big);
    odv.setUint32(12, h3, Endian.big);
    odv.setUint32(16, h4, Endian.big);
    return out;
  }

  static String sha1(Uint8List data) => bytesToHex(sha1Bytes(data));
  static String sha1String(String text) => sha1(utf8Encode(text));

  static final Uint32List _sha256K = Uint32List.fromList(const [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);

  static final Uint32List _sha256Iv = Uint32List.fromList(const [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);

  static final Uint32List _sha256W = Uint32List(64);

  static void _sha256Compress(Uint32List state, Uint8List block, int off) {
    final w = _sha256W;
    for (var i = 0; i < 16; i++) {
      final p = off + (i << 2);
      w[i] = ((block[p] << 24) | (block[p + 1] << 16) | (block[p + 2] << 8) | block[p + 3]) & 0xFFFFFFFF;
    }
    for (var i = 16; i < 64; i++) {
      final s0w = w[i - 15];
      final s0 = (s0w >>> 7) ^ ((s0w << 25) & 0xFFFFFFFF) ^ (s0w >>> 18) ^ ((s0w << 14) & 0xFFFFFFFF) ^ (s0w >>> 3);
      final s1w = w[i - 2];
      final s1 = (s1w >>> 17) ^ ((s1w << 15) & 0xFFFFFFFF) ^ (s1w >>> 19) ^ ((s1w << 13) & 0xFFFFFFFF) ^ (s1w >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF;
    }
    var a = state[0], b = state[1], c = state[2], d = state[3];
    var e = state[4], f = state[5], g = state[6], h = state[7];
    for (var i = 0; i < 64; i++) {
      final s1 = (e >>> 6) ^ ((e << 26) & 0xFFFFFFFF) ^ (e >>> 11) ^ ((e << 21) & 0xFFFFFFFF) ^ (e >>> 25) ^ ((e << 7) & 0xFFFFFFFF);
      final ch = (e & f) ^ ((~e) & g);
      final temp1 = (h + s1 + ch + _sha256K[i] + w[i]) & 0xFFFFFFFF;
      final s0 = (a >>> 2) ^ ((a << 30) & 0xFFFFFFFF) ^ (a >>> 13) ^ ((a << 19) & 0xFFFFFFFF) ^ (a >>> 22) ^ ((a << 10) & 0xFFFFFFFF);
      final maj = (a & b) ^ (a & c) ^ (b & c);
      final temp2 = (s0 + maj) & 0xFFFFFFFF;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) & 0xFFFFFFFF;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) & 0xFFFFFFFF;
    }
    state[0] = (state[0] + a) & 0xFFFFFFFF;
    state[1] = (state[1] + b) & 0xFFFFFFFF;
    state[2] = (state[2] + c) & 0xFFFFFFFF;
    state[3] = (state[3] + d) & 0xFFFFFFFF;
    state[4] = (state[4] + e) & 0xFFFFFFFF;
    state[5] = (state[5] + f) & 0xFFFFFFFF;
    state[6] = (state[6] + g) & 0xFFFFFFFF;
    state[7] = (state[7] + h) & 0xFFFFFFFF;
  }

  static Uint8List sha256Bytes(Uint8List data) {
    final len = data.length;
    final state = Uint32List.fromList(_sha256Iv);
    var off = 0;
    while (off + 64 <= len) {
      _sha256Compress(state, data, off);
      off += 64;
    }
    final rem = len - off;
    final tail = Uint8List(rem >= 56 ? 128 : 64);
    tail.setRange(0, rem, data, off);
    tail[rem] = 0x80;
    final dv = ByteData.sublistView(tail);
    final bitLen = len * 8;
    dv.setUint32(tail.length - 8, bitLen ~/ 4294967296, Endian.big);
    dv.setUint32(tail.length - 4, bitLen & 0xFFFFFFFF, Endian.big);
    _sha256Compress(state, tail, 0);
    if (tail.length == 128) _sha256Compress(state, tail, 64);

    final out = Uint8List(32);
    final odv = ByteData.sublistView(out);
    for (var i = 0; i < 8; i++) {
      odv.setUint32(i * 4, state[i], Endian.big);
    }
    return out;
  }

  static String sha256(Uint8List data) => bytesToHex(sha256Bytes(data));
  static String sha256String(String text) => sha256(utf8Encode(text));

  static final List<BigInt> _sha512K = const [
    '428a2f98d728ae22', '7137449123ef65cd', 'b5c0fbcfec4d3b2f', 'e9b5dba58189dbbc',
    '3956c25bf348b538', '59f111f1b605d019', '923f82a4af194f9b', 'ab1c5ed5da6d8118',
    'd807aa98a3030242', '12835b0145706fbe', '243185be4ee4b28c', '550c7dc3d5ffb4e2',
    '72be5d74f27b896f', '80deb1fe3b1696b1', '9bdc06a725c71235', 'c19bf174cf692694',
    'e49b69c19ef14ad2', 'efbe4786384f25e3', '0fc19dc68b8cd5b5', '240ca1cc77ac9c65',
    '2de92c6f592b0275', '4a7484aa6ea6e483', '5cb0a9dcbd41fbd4', '76f988da831153b5',
    '983e5152ee66dfab', 'a831c66d2db43210', 'b00327c898fb213f', 'bf597fc7beef0ee4',
    'c6e00bf33da88fc2', 'd5a79147930aa725', '06ca6351e003826f', '142929670a0e6e70',
    '27b70a8546d22ffc', '2e1b21385c26c926', '4d2c6dfc5ac42aed', '53380d139d95b3df',
    '650a73548baf63de', '766a0abb3c77b2a8', '81c2c92e47edaee6', '92722c851482353b',
    'a2bfe8a14cf10364', 'a81a664bbc423001', 'c24b8b70d0f89791', 'c76c51a30654be30',
    'd192e819d6ef5218', 'd69906245565a910', 'f40e35855771202a', '106aa07032bbd1b8',
    '19a4c116b8d2d0c8', '1e376c085141ab53', '2748774cdf8eeb99', '34b0bcb5e19b48a8',
    '391c0cb3c5c95a63', '4ed8aa4ae3418acb', '5b9cca4f7763e373', '682e6ff3d6b2b8a3',
    '748f82ee5defb2fc', '78a5636f43172f60', '84c87814a1f0ab72', '8cc702081a6439ec',
    '90befffa23631e28', 'a4506cebde82bde9', 'bef9a3f7b2c67915', 'c67178f2e372532b',
    'ca273eceea26619c', 'd186b8c721c0c207', 'eada7dd6cde0eb1e', 'f57d4f7fee6ed178',
    '06f067aa72176fba', '0a637dc5a2c898a6', '113f9804bef90dae', '1b710b35131c471b',
    '28db77f523047d84', '32caab7b40c72493', '3c9ebe0a15c9bebc', '431d67c49c100d4c',
    '4cc5d4becb3e42b6', '597f299cfc657e2a', '5fcb6fab3ad6faec', '6c44198c4a475817',
  ].map((s) => BigInt.parse(s, radix: 16)).toList(growable: false);

  static final List<BigInt> _sha512Iv = const [
    '6a09e667f3bcc908', 'bb67ae8584caa73b', '3c6ef372fe94f82b', 'a54ff53a5f1d36f1',
    '510e527fade682d1', '9b05688c2b3e6c1f', '1f83d9abfb41bd6b', '5be0cd19137e2179',
  ].map((s) => BigInt.parse(s, radix: 16)).toList(growable: false);

  static final BigInt _m64 = BigInt.parse('FFFFFFFFFFFFFFFF', radix: 16);
  static final BigInt _m32 = BigInt.from(0xFFFFFFFF);

  static Uint8List sha512Bytes(Uint8List data) {
    BigInt rotr64(BigInt x, int n) => ((x >> n) | (x << (64 - n))) & _m64;

    final len = data.length;
    final totalLen = ((len + 17 + 127) ~/ 128) * 128;
    final padded = Uint8List(totalLen);
    padded.setRange(0, len, data);
    padded[len] = 0x80;
    final dv = ByteData.sublistView(padded);
    final bitLen = BigInt.from(len) * BigInt.from(8);
    dv.setUint32(totalLen - 8, ((bitLen >> 32) & _m32).toInt(), Endian.big);
    dv.setUint32(totalLen - 4, (bitLen & _m32).toInt(), Endian.big);

    final h = List<BigInt>.from(_sha512Iv);
    final w = List<BigInt>.filled(80, BigInt.zero);

    for (var off = 0; off < totalLen; off += 128) {
      for (var i = 0; i < 16; i++) {
        final hi = BigInt.from(dv.getUint32(off + i * 8, Endian.big));
        final lo = BigInt.from(dv.getUint32(off + i * 8 + 4, Endian.big));
        w[i] = (hi << 32) | lo;
      }
      for (var i = 16; i < 80; i++) {
        final x15 = w[i - 15];
        final s0 = rotr64(x15, 1) ^ rotr64(x15, 8) ^ (x15 >> 7);
        final x2 = w[i - 2];
        final s1 = rotr64(x2, 19) ^ rotr64(x2, 61) ^ (x2 >> 6);
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _m64;
      }
      var a = h[0], b = h[1], c = h[2], d = h[3];
      var e = h[4], f = h[5], g = h[6], hh = h[7];
      for (var i = 0; i < 80; i++) {
        final s1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
        final ch = (e & f) ^ ((~e & _m64) & g);
        final temp1 = (hh + s1 + ch + _sha512K[i] + w[i]) & _m64;
        final s0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
        final maj = (a & b) ^ (a & c) ^ (b & c);
        final temp2 = (s0 + maj) & _m64;
        hh = g;
        g = f;
        f = e;
        e = (d + temp1) & _m64;
        d = c;
        c = b;
        b = a;
        a = (temp1 + temp2) & _m64;
      }
      h[0] = (h[0] + a) & _m64; h[1] = (h[1] + b) & _m64;
      h[2] = (h[2] + c) & _m64; h[3] = (h[3] + d) & _m64;
      h[4] = (h[4] + e) & _m64; h[5] = (h[5] + f) & _m64;
      h[6] = (h[6] + g) & _m64; h[7] = (h[7] + hh) & _m64;
    }

    final out = Uint8List(64);
    final odv = ByteData.sublistView(out);
    for (var i = 0; i < 8; i++) {
      odv.setUint32(i * 8, ((h[i] >> 32) & _m32).toInt(), Endian.big);
      odv.setUint32(i * 8 + 4, (h[i] & _m32).toInt(), Endian.big);
    }
    return out;
  }

  static String sha512(Uint8List data) => bytesToHex(sha512Bytes(data));
  static String sha512String(String text) => sha512(utf8Encode(text));

  static Map<String, String> digestAll(Uint8List data) => {
        'md5': md5(data),
        'sha1': sha1(data),
        'sha256': sha256(data),
        'sha512': sha512(data),
      };

  static Map<String, String> digestAllString(String text) => digestAll(utf8Encode(text));

  static ({Uint32List innerInit, Uint32List outerInit}) _hmacContext(Uint8List keyBytes) {
    final key = keyBytes.length > 64 ? sha256Bytes(keyBytes) : keyBytes;
    final ipad = Uint8List(64)..fillRange(0, 64, 0x36);
    final opad = Uint8List(64)..fillRange(0, 64, 0x5c);
    for (var i = 0; i < key.length; i++) {
      ipad[i] ^= key[i];
      opad[i] ^= key[i];
    }
    final innerInit = Uint32List.fromList(_sha256Iv);
    _sha256Compress(innerInit, ipad, 0);
    final outerInit = Uint32List.fromList(_sha256Iv);
    _sha256Compress(outerInit, opad, 0);
    return (innerInit: innerInit, outerInit: outerInit);
  }

  static Uint8List hmacSha256(Uint8List keyBytes, Uint8List dataBytes) {
    final ctx = _hmacContext(keyBytes);
    final innerState = Uint32List.fromList(ctx.innerInit);
    var off = 0;
    while (off + 64 <= dataBytes.length) {
      _sha256Compress(innerState, dataBytes, off);
      off += 64;
    }
    final rem = dataBytes.length - off;
    final tail = Uint8List(rem >= 56 ? 128 : 64);
    tail.setRange(0, rem, dataBytes, off);
    tail[rem] = 0x80;
    final totalBits = (64 + dataBytes.length) * 8;
    final dv = ByteData.sublistView(tail);
    dv.setUint32(tail.length - 8, totalBits ~/ 4294967296, Endian.big);
    dv.setUint32(tail.length - 4, totalBits & 0xFFFFFFFF, Endian.big);
    _sha256Compress(innerState, tail, 0);
    if (tail.length == 128) _sha256Compress(innerState, tail, 64);

    final outerBlk = Uint8List(64);
    for (var i = 0; i < 8; i++) {
      final v = innerState[i];
      outerBlk[i * 4] = (v >>> 24) & 0xFF;
      outerBlk[i * 4 + 1] = (v >>> 16) & 0xFF;
      outerBlk[i * 4 + 2] = (v >>> 8) & 0xFF;
      outerBlk[i * 4 + 3] = v & 0xFF;
    }
    outerBlk[32] = 0x80;
    outerBlk[62] = 0x03;
    final outerState = Uint32List.fromList(ctx.outerInit);
    _sha256Compress(outerState, outerBlk, 0);

    final out = Uint8List(32);
    final odv = ByteData.sublistView(out);
    for (var i = 0; i < 8; i++) {
      odv.setUint32(i * 4, outerState[i], Endian.big);
    }
    return out;
  }

  static Uint8List pbkdf2Sha256(
    Uint8List passBytes,
    Uint8List saltBytes, {
    int iterations = pbkdf2Iterations,
    int dkLen = 32,
  }) {
    final ctx = _hmacContext(passBytes);
    final numBlocks = (dkLen + 31) ~/ 32;
    final out = Uint8List(numBlocks * 32);
    final uBytes = Uint8List(32);
    final accWords = Uint32List(8);
    final innerBlk = Uint8List(64);
    innerBlk[32] = 0x80;
    innerBlk[62] = 0x03;
    final outerBlk = Uint8List(64);
    outerBlk[32] = 0x80;
    outerBlk[62] = 0x03;
    final innerState = Uint32List(8);
    final outerState = Uint32List(8);

    for (var blockIdx = 1; blockIdx <= numBlocks; blockIdx++) {
      final initInput = Uint8List(saltBytes.length + 4);
      initInput.setRange(0, saltBytes.length, saltBytes);
      initInput[saltBytes.length] = (blockIdx >>> 24) & 0xFF;
      initInput[saltBytes.length + 1] = (blockIdx >>> 16) & 0xFF;
      initInput[saltBytes.length + 2] = (blockIdx >>> 8) & 0xFF;
      initInput[saltBytes.length + 3] = blockIdx & 0xFF;

      final u1 = hmacSha256(passBytes, initInput);
      uBytes.setAll(0, u1);
      for (var k = 0; k < 8; k++) {
        accWords[k] = (uBytes[k * 4] << 24) |
            (uBytes[k * 4 + 1] << 16) |
            (uBytes[k * 4 + 2] << 8) |
            uBytes[k * 4 + 3];
      }

      for (var iter = 1; iter < iterations; iter++) {
        innerState.setAll(0, ctx.innerInit);
        innerBlk.setRange(0, 32, uBytes);
        _sha256Compress(innerState, innerBlk, 0);

        for (var k = 0; k < 8; k++) {
          final v = innerState[k];
          outerBlk[k * 4] = (v >>> 24) & 0xFF;
          outerBlk[k * 4 + 1] = (v >>> 16) & 0xFF;
          outerBlk[k * 4 + 2] = (v >>> 8) & 0xFF;
          outerBlk[k * 4 + 3] = v & 0xFF;
        }
        outerState.setAll(0, ctx.outerInit);
        _sha256Compress(outerState, outerBlk, 0);

        for (var k = 0; k < 8; k++) {
          final w = outerState[k];
          accWords[k] = (accWords[k] ^ w) & 0xFFFFFFFF;
          uBytes[k * 4] = (w >>> 24) & 0xFF;
          uBytes[k * 4 + 1] = (w >>> 16) & 0xFF;
          uBytes[k * 4 + 2] = (w >>> 8) & 0xFF;
          uBytes[k * 4 + 3] = w & 0xFF;
        }
      }

      final base = (blockIdx - 1) * 32;
      for (var k = 0; k < 8; k++) {
        final v = accWords[k];
        out[base + k * 4] = (v >>> 24) & 0xFF;
        out[base + k * 4 + 1] = (v >>> 16) & 0xFF;
        out[base + k * 4 + 2] = (v >>> 8) & 0xFF;
        out[base + k * 4 + 3] = v & 0xFF;
      }
    }
    return Uint8List.sublistView(out, 0, dkLen);
  }

  // ---------------------------------------------------------------------------
  // 3. PURE-DART AES-256-GCM (FIPS 197 + NIST SP 800-38D)
  // ---------------------------------------------------------------------------

  static const List<int> _aesSbox = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
  ];
  static const List<int> _aesRcon = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

  static Uint8List _aes256ExpandKey(Uint8List key32) {
    if (key32.length != 32) throw ArgumentError('AES-256 requires a 32-byte key');
    final rk = Uint8List(240);
    rk.setRange(0, 32, key32);
    var bytesGen = 32;
    var rconIdx = 1;
    final temp = Uint8List(4);
    while (bytesGen < 240) {
      for (var i = 0; i < 4; i++) {
        temp[i] = rk[bytesGen - 4 + i];
      }
      if (bytesGen % 32 == 0) {
        final t = temp[0];
        temp[0] = _aesSbox[temp[1]] ^ _aesRcon[rconIdx++];
        temp[1] = _aesSbox[temp[2]];
        temp[2] = _aesSbox[temp[3]];
        temp[3] = _aesSbox[t];
      } else if (bytesGen % 32 == 16) {
        temp[0] = _aesSbox[temp[0]];
        temp[1] = _aesSbox[temp[1]];
        temp[2] = _aesSbox[temp[2]];
        temp[3] = _aesSbox[temp[3]];
      }
      for (var i = 0; i < 4; i++) {
        rk[bytesGen] = rk[bytesGen - 32] ^ temp[i];
        bytesGen++;
      }
    }
    return rk;
  }

  static int _aesXtime(int a) => ((a << 1) ^ ((a & 0x80) != 0 ? 0x1b : 0)) & 0xFF;

  static Uint8List _aes256EncryptBlock(Uint8List input16, Uint8List rk, [Uint8List? out16]) {
    final s = Uint8List(16);
    for (var i = 0; i < 16; i++) {
      s[i] = input16[i] ^ rk[i];
    }
    for (var rnd = 1; rnd <= 14; rnd++) {
      for (var i = 0; i < 16; i++) {
        s[i] = _aesSbox[s[i]];
      }
      var t = s[1]; s[1] = s[5]; s[5] = s[9]; s[9] = s[13]; s[13] = t;
      t = s[2]; s[2] = s[10]; s[10] = t;
      t = s[6]; s[6] = s[14]; s[14] = t;
      t = s[15]; s[15] = s[11]; s[11] = s[7]; s[7] = s[3]; s[3] = t;
      if (rnd < 14) {
        for (var c = 0; c < 16; c += 4) {
          final a0 = s[c], a1 = s[c + 1], a2 = s[c + 2], a3 = s[c + 3];
          final xorAll = a0 ^ a1 ^ a2 ^ a3;
          s[c] = a0 ^ xorAll ^ _aesXtime(a0 ^ a1);
          s[c + 1] = a1 ^ xorAll ^ _aesXtime(a1 ^ a2);
          s[c + 2] = a2 ^ xorAll ^ _aesXtime(a2 ^ a3);
          s[c + 3] = a3 ^ xorAll ^ _aesXtime(a3 ^ a0);
        }
      }
      final rkOff = rnd * 16;
      for (var i = 0; i < 16; i++) {
        s[i] ^= rk[rkOff + i];
      }
    }
    if (out16 != null) {
      out16.setRange(0, 16, s);
      return out16;
    }
    return s;
  }

  static Uint8List _gf128Mul(Uint8List x, Uint8List y) {
    final z = Uint8List(16);
    final v = Uint8List.fromList(x);
    for (var i = 0; i < 128; i++) {
      if (((y[i >> 3] >> (7 - (i & 7))) & 1) != 0) {
        for (var k = 0; k < 16; k++) {
          z[k] ^= v[k];
        }
      }
      final lsb = v[15] & 1;
      for (var k = 15; k > 0; k--) {
        v[k] = (v[k] >>> 1) | ((v[k - 1] & 1) << 7);
      }
      v[0] = v[0] >>> 1;
      if (lsb != 0) v[0] ^= 0xE1;
    }
    return z;
  }

  static Uint8List _ghash(Uint8List h, Uint8List? aad, Uint8List? cipher) {
    var y = Uint8List(16);
    void feed(Uint8List buf) {
      for (var off = 0; off < buf.length; off += 16) {
        final end = min(off + 16, buf.length);
        for (var i = 0; i < end - off; i++) {
          y[i] ^= buf[off + i];
        }
        y = _gf128Mul(y, h);
      }
    }
    if (aad != null && aad.isNotEmpty) feed(aad);
    if (cipher != null && cipher.isNotEmpty) feed(cipher);

    final lenBlk = Uint8List(16);
    final dv = ByteData.sublistView(lenBlk);
    final aadBits = (aad?.length ?? 0) * 8;
    final cBits = (cipher?.length ?? 0) * 8;
    dv.setUint32(0, aadBits ~/ 4294967296, Endian.big);
    dv.setUint32(4, aadBits & 0xFFFFFFFF, Endian.big);
    dv.setUint32(8, cBits ~/ 4294967296, Endian.big);
    dv.setUint32(12, cBits & 0xFFFFFFFF, Endian.big);
    for (var i = 0; i < 16; i++) {
      y[i] ^= lenBlk[i];
    }
    return _gf128Mul(y, h);
  }

  static void _gcmInc32(Uint8List cb) {
    for (var i = 15; i >= 12; i--) {
      cb[i] = (cb[i] + 1) & 0xFF;
      if (cb[i] != 0) break;
    }
  }

  static Uint8List _gcmComputeJ0(Uint8List h, Uint8List iv) {
    if (iv.length == 12) {
      final j0 = Uint8List(16);
      j0.setRange(0, 12, iv);
      j0[15] = 1;
      return j0;
    }
    return _ghash(h, null, iv);
  }

  static Uint8List _gcmGctr(Uint8List rk, Uint8List icb, Uint8List input) {
    final out = Uint8List(input.length);
    final cb = Uint8List.fromList(icb);
    final ks = Uint8List(16);
    for (var off = 0; off < input.length; off += 16) {
      _aes256EncryptBlock(cb, rk, ks);
      final n = min(16, input.length - off);
      for (var i = 0; i < n; i++) {
        out[off + i] = input[off + i] ^ ks[i];
      }
      _gcmInc32(cb);
    }
    return out;
  }

  static Uint8List aes256GcmEncryptPure(
    Uint8List plainBytes,
    Uint8List key32,
    Uint8List iv, {
    Uint8List? aad,
  }) {
    final rk = _aes256ExpandKey(key32);
    final h = _aes256EncryptBlock(Uint8List(16), rk);
    final j0 = _gcmComputeJ0(h, iv);
    final icb = Uint8List.fromList(j0);
    _gcmInc32(icb);
    final ct = _gcmGctr(rk, icb, plainBytes);
    final s = _ghash(h, aad, ct);
    final tag = _gcmGctr(rk, j0, s);
    return concatBytes([ct, tag]);
  }

  static Uint8List aes256GcmDecryptPure(
    Uint8List cipherAndTag,
    Uint8List key32,
    Uint8List iv, {
    Uint8List? aad,
  }) {
    if (cipherAndTag.length < 16) {
      throw const FormatException('Invalid AES-GCM ciphertext: too short');
    }
    final ct = Uint8List.sublistView(cipherAndTag, 0, cipherAndTag.length - 16);
    final expectedTag = Uint8List.sublistView(cipherAndTag, cipherAndTag.length - 16);
    final rk = _aes256ExpandKey(key32);
    final h = _aes256EncryptBlock(Uint8List(16), rk);
    final j0 = _gcmComputeJ0(h, iv);
    final s = _ghash(h, aad, ct);
    final computedTag = _gcmGctr(rk, j0, s);
    if (!constantTimeEqual(computedTag, expectedTag)) {
      throw StateError('AES-GCM authentication failed');
    }
    final icb = Uint8List.fromList(j0);
    _gcmInc32(icb);
    return _gcmGctr(rk, icb, ct);
  }

  // ---------------------------------------------------------------------------
  // 4. COMPACT, LEGACY & V4 AEAD CIPHERS
  // ---------------------------------------------------------------------------

  static BigInt deriveCompactKeyBig(String keyStr) {
    var keyBig = BigInt.zero;
    for (var i = 0; i < keyStr.length; i++) {
      keyBig = (keyBig << 5) - keyBig + BigInt.from(keyStr.codeUnitAt(i));
    }
    return keyBig == BigInt.zero ? BigInt.from(123456789) : keyBig;
  }

  static Uint8List compactEncrypt(Uint8List plainBytes, List<String> keys) {
    final keyList = normalizeKeys(keys);
    var data = plainBytes;
    for (final k in keyList) {
      data = SalistStreamCipher(deriveCompactKeyBig(k)).enc(data);
    }
    final crc = crc32(plainBytes) & 0xFFFF;
    final res = Uint8List(data.length + 2);
    res.setRange(0, data.length, data);
    res[data.length] = (crc >> 8) & 0xFF;
    res[data.length + 1] = crc & 0xFF;
    return res;
  }

  static SalistCompactResult compactDecrypt(Uint8List cipherWithCrc, List<String> keys) {
    if (cipherWithCrc.length < 2) {
      throw const FormatException('Compact ciphertext too short');
    }
    final keyList = normalizeKeys(keys);
    final dataLen = cipherWithCrc.length - 2;
    final cipherBytes = Uint8List.sublistView(cipherWithCrc, 0, dataLen);
    final expectedCrc = (cipherWithCrc[dataLen] << 8) | cipherWithCrc[dataLen + 1];

    var data = cipherBytes;
    for (var i = keyList.length - 1; i >= 0; i--) {
      data = SalistStreamCipher(deriveCompactKeyBig(keyList[i])).dec(data);
    }
    final calcCrc = crc32(data) & 0xFFFF;
    return SalistCompactResult(data: data, verified: calcCrc == expectedCrc);
  }

  static Uint8List mEncLegacy(Uint8List data, List<String> keys) {
    final keyList = normalizeKeys(keys);
    var r = data;
    for (final k in keyList) {
      r = SalistStreamCipher(BigInt.parse(k)).enc(r);
    }
    return r;
  }

  static Uint8List mDecLegacy(Uint8List data, List<String> keys) {
    final keyList = normalizeKeys(keys);
    var r = data;
    for (var i = keyList.length - 1; i >= 0; i--) {
      r = SalistStreamCipher(BigInt.parse(keyList[i])).dec(r);
    }
    return r;
  }

  static Uint8List aesGcmEncrypt(
    Uint8List plainBytes,
    String password, {
    int iterations = pbkdf2Iterations,
  }) {
    final salt = randomBytes(16);
    final iv = randomBytes(12);
    final key32 = pbkdf2Sha256(utf8Encode(password), salt, iterations: iterations, dkLen: 32);
    final cipherBytes = aes256GcmEncryptPure(plainBytes, key32, iv);
    return concatBytes([utf8Encode(markerV4), salt, iv, cipherBytes]);
  }

  static Uint8List aesGcmDecrypt(
    Uint8List containerBytes,
    String password, {
    int iterations = pbkdf2Iterations,
  }) {
    if (containerBytes.length < 52) {
      throw const FormatException('Invalid V4 Container: too short');
    }
    if (utf8Decode(Uint8List.sublistView(containerBytes, 0, 8)) != markerV4) {
      throw const FormatException('Invalid V4 Container');
    }
    final salt = Uint8List.sublistView(containerBytes, 8, 24);
    final iv = Uint8List.sublistView(containerBytes, 24, 36);
    final cipherBytes = Uint8List.sublistView(containerBytes, 36);
    final key32 = pbkdf2Sha256(utf8Encode(password), salt, iterations: iterations, dkLen: 32);
    return aes256GcmDecryptPure(cipherBytes, key32, iv);
  }

  static Uint8List multiLayerJsEncrypt(Uint8List plainBytes, List<String> keys) {
    return concatBytes([utf8Encode(markerJs), compactEncrypt(plainBytes, keys)]);
  }

  static Uint8List multiLayerV4Encrypt(
    Uint8List plainBytes,
    List<String> keys, {
    String mode = 'v4',
    int iterations = pbkdf2Iterations,
  }) {
    final keyList = normalizeKeys(keys);
    if (mode == 'js') {
      return multiLayerJsEncrypt(plainBytes, keyList);
    }
    var data = plainBytes;
    for (final k in keyList) {
      data = aesGcmEncrypt(data, k, iterations: iterations);
    }
    return data;
  }

  static Uint8List multiLayerV4Decrypt(
    Uint8List containerBytes,
    List<String> keys, {
    int iterations = pbkdf2Iterations,
  }) {
    if (containerBytes.length < 8) {
      throw const FormatException('Invalid container format');
    }
    final keyList = normalizeKeys(keys);
    final magic = utf8Decode(Uint8List.sublistView(containerBytes, 0, 8));
    if (magic == markerJs) {
      final res = compactDecrypt(Uint8List.sublistView(containerBytes, 8), keyList);
      if (!res.verified) {
        throw StateError('Authentication failed or incorrect key');
      }
      return res.data;
    }
    if (magic != markerV4) {
      throw const FormatException('Invalid container format');
    }
    var data = containerBytes;
    for (var i = keyList.length - 1; i >= 0; i--) {
      data = aesGcmDecrypt(data, keyList[i], iterations: iterations);
    }
    return data;
  }

  // ---------------------------------------------------------------------------
  // 5. HIGH-LEVEL TEXT ENCRYPTION / DECRYPTION / AUTO-DETECTION
  // ---------------------------------------------------------------------------

  static SalistFormatInfo detectFormat(String str) {
    final trimmed = str.trim();
    if (trimmed.length < 2) {
      return const SalistFormatInfo(type: 'unknown', label: 'UNKNOWN');
    }
    if (trimmed.startsWith('S:')) {
      return const SalistFormatInfo(
        type: 'compact',
        label: 'COMPACT CIPHER',
        description: 'Encrypted Stream Payload',
      );
    }
    if (trimmed.startsWith('$markerV4:')) {
      return const SalistFormatInfo(
        type: 'v4',
        label: 'AES-256-GCM',
        description: 'Cascaded Authenticated Payload',
      );
    }
    if (trimmed.startsWith('$marker:')) {
      return const SalistFormatInfo(
        type: 'legacy',
        label: 'LEGACY CIPHER',
        description: 'Encrypted Stream Payload',
      );
    }
    if (trimmed.length >= 8 && RegExp(r'^[a-fA-F0-9]{32,128}$').hasMatch(trimmed)) {
      return SalistFormatInfo(
        type: 'hash',
        label: 'HASH CHECKSUM',
        bits: trimmed.length * 4,
      );
    }
    return const SalistFormatInfo(type: 'unknown', label: 'UNKNOWN');
  }

  static String encryptText(
    String text,
    List<String> keys, {
    String format = 'compact',
    String mode = 'v4',
    int iterations = pbkdf2Iterations,
  }) {
    final plain = utf8Encode(text);
    if (format == 'compact') {
      return 'S:${u8b64(compactEncrypt(plain, keys))}';
    }
    if (format == 'v4') {
      return '$markerV4:${u8b64(multiLayerV4Encrypt(plain, keys, mode: mode, iterations: iterations))}';
    }
    if (format == 'legacy') {
      return '$marker:${u8b64(mEncLegacy(plain, keys))}';
    }
    throw ArgumentError('Unknown text encryption format: $format');
  }

  static SalistTextResult decryptText(
    String payload,
    List<String> keys, {
    int iterations = pbkdf2Iterations,
  }) {
    final enc = payload.trim();
    if (enc.isEmpty) {
      return const SalistTextResult(text: '', verified: false, format: 'empty', warning: false);
    }
    if (enc.startsWith('S:')) {
      final res = compactDecrypt(b64u8(enc.substring(2)), keys);
      return SalistTextResult(
        text: utf8Decode(res.data, allowMalformed: !res.verified),
        verified: res.verified,
        format: 'compact',
        warning: !res.verified,
      );
    }
    if (enc.startsWith('$markerV4:')) {
      final dec = multiLayerV4Decrypt(
        b64u8(enc.substring(markerV4.length + 1)),
        keys,
        iterations: iterations,
      );
      return SalistTextResult(text: utf8Decode(dec), verified: true, format: 'v4', warning: false);
    }
    if (enc.startsWith('$marker:')) {
      final dec = mDecLegacy(b64u8(enc.substring(marker.length + 1)), keys);
      return SalistTextResult(text: utf8Decode(dec, allowMalformed: true), verified: true, format: 'legacy', warning: false);
    }

    final raw = b64u8(enc);
    try {
      final res = compactDecrypt(raw, keys);
      if (res.verified) {
        return SalistTextResult(text: utf8Decode(res.data), verified: true, format: 'compact', warning: false);
      }
      try {
        final decV4 = multiLayerV4Decrypt(raw, keys, iterations: iterations);
        return SalistTextResult(text: utf8Decode(decV4), verified: true, format: 'v4', warning: false);
      } catch (_) {
        return SalistTextResult(text: utf8Decode(res.data, allowMalformed: true), verified: false, format: 'compact', warning: true);
      }
    } catch (_) {
      try {
        final decV4 = multiLayerV4Decrypt(raw, keys, iterations: iterations);
        return SalistTextResult(text: utf8Decode(decV4), verified: true, format: 'v4', warning: false);
      } catch (_) {
        final decLeg = mDecLegacy(raw, keys);
        return SalistTextResult(text: utf8Decode(decLeg, allowMalformed: true), verified: false, format: 'legacy', warning: true);
      }
    }
  }

  // ---------------------------------------------------------------------------
  // 6. FILE & ARCHIVE CONTAINERS
  // ---------------------------------------------------------------------------

  static SalistPackedPayload packFilesPayload(List<SalistFileEntry> files) {
    if (files.isEmpty) {
      throw ArgumentError('At least one file entry is required');
    }
    late Uint8List payloadData;
    late Map<String, dynamic> meta;
    late String outName;

    if (files.length == 1 && !files[0].name.endsWith('.salist')) {
      final f = files[0];
      meta = {
        'name': f.name,
        'type': f.type,
        'size': f.size ?? f.data.length,
      };
      payloadData = f.data;
      outName = '${f.name}.salist';
    } else {
      final entries = <String, Uint8List>{};
      for (final f in files) {
        entries[f.name] = f.data;
      }
      payloadData = SalistZip.zipSync(entries);
      meta = {'name': 'archive.zip', 'type': 'application/zip', 'isZip': true};
      outName = 'encrypted_archive.salist';
    }

    final metaBytes = utf8Encode(jsonEncode(meta));
    final combined = Uint8List(4 + metaBytes.length + payloadData.length);
    ByteData.sublistView(combined).setUint32(0, metaBytes.length, Endian.little);
    combined.setRange(4, 4 + metaBytes.length, metaBytes);
    combined.setRange(4 + metaBytes.length, combined.length, payloadData);
    return SalistPackedPayload(payload: combined, outName: outName, meta: meta);
  }

  static SalistDecryptedFiles unpackFilesPayload(Uint8List decBytes) {
    if (decBytes.length < 4) {
      throw const FormatException('Invalid decrypted file payload');
    }
    final metaLen = ByteData.sublistView(decBytes).getUint32(0, Endian.little);
    if (4 + metaLen > decBytes.length) {
      throw const FormatException('Corrupted file metadata length');
    }
    final meta = jsonDecode(utf8Decode(Uint8List.sublistView(decBytes, 4, 4 + metaLen))) as Map<String, dynamic>;
    final rawData = Uint8List.fromList(Uint8List.sublistView(decBytes, 4 + metaLen));
    final isZip = meta['isZip'] == true;
    return SalistDecryptedFiles(
      name: (meta['name'] as String?) ?? 'decrypted_file',
      type: (meta['type'] as String?) ?? 'application/octet-stream',
      isZip: isZip,
      meta: meta,
      data: rawData,
      entries: isZip ? SalistZip.unzipSync(rawData) : null,
    );
  }

  static SalistEncryptedFiles encryptFiles(
    List<SalistFileEntry> files,
    List<String> keys, {
    String mode = 'v4',
    int iterations = pbkdf2Iterations,
  }) {
    final packed = packFilesPayload(files);
    final container = multiLayerV4Encrypt(packed.payload, keys, mode: mode, iterations: iterations);
    return SalistEncryptedFiles(container: container, outName: packed.outName, meta: packed.meta);
  }

  static SalistDecryptedFiles decryptFiles(
    Uint8List cipherBytes,
    List<String> keys, {
    int iterations = pbkdf2Iterations,
  }) {
    final decBytes = multiLayerV4Decrypt(cipherBytes, keys, iterations: iterations);
    return unpackFilesPayload(decBytes);
  }

  // ---------------------------------------------------------------------------
  // 7. PURE-DART ZLIB INFLATE & PNG CODEC (Works on Flutter Web + Mobile + Desktop)
  // ---------------------------------------------------------------------------

  static int _adler32(Uint8List data) {
    var a = 1;
    var b = 0;
    for (var i = 0; i < data.length; i++) {
      a = (a + data[i]) % 65521;
      b = (b + a) % 65521;
    }
    return ((b << 16) | a) & 0xFFFFFFFF;
  }

  static ({Map<int, int> map, int maxBits}) _buildHuffmanTable(List<int> lengths) {
    var maxBits = 0;
    for (final l in lengths) {
      if (l > maxBits) maxBits = l;
    }
    final blCount = List<int>.filled(maxBits + 1, 0);
    for (final l in lengths) {
      if (l > 0) blCount[l]++;
    }
    final nextCode = List<int>.filled(maxBits + 1, 0);
    var code = 0;
    for (var bits = 1; bits <= maxBits; bits++) {
      code = (code + blCount[bits - 1]) << 1;
      nextCode[bits] = code;
    }
    final map = <int, int>{};
    for (var sym = 0; sym < lengths.length; sym++) {
      final len = lengths[sym];
      if (len != 0) {
        final c = nextCode[len]++;
        map[(len << 16) | c] = sym;
      }
    }
    return (map: map, maxBits: maxBits);
  }

  static final _fixedLitTable = () {
    final lens = List<int>.filled(288, 8);
    for (var i = 144; i <= 255; i++) {
      lens[i] = 9;
    }
    for (var i = 256; i <= 279; i++) {
      lens[i] = 7;
    }
    return _buildHuffmanTable(lens);
  }();

  static final _fixedDistTable = _buildHuffmanTable(List<int>.filled(32, 5));

  static const List<int> _lenBase = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59,
    67, 83, 99, 115, 131, 163, 195, 227, 258
  ];
  static const List<int> _lenExtra = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
  ];
  static const List<int> _distBase = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769,
    1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577
  ];
  static const List<int> _distExtra = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
  ];
  static const List<int> _clOrder = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

  static Uint8List _inflateRaw(Uint8List src) {
    var bytePos = 0, bitBuf = 0, bitCount = 0;

    int readBits(int n) {
      while (bitCount < n) {
        if (bytePos >= src.length) throw const FormatException('Unexpected end of deflate stream');
        bitBuf |= src[bytePos++] << bitCount;
        bitCount += 8;
      }
      final val = bitBuf & ((1 << n) - 1);
      bitBuf = bitBuf >>> n;
      bitCount -= n;
      return val;
    }

    int readHuff(({Map<int, int> map, int maxBits}) table) {
      var code = 0;
      for (var len = 1; len <= table.maxBits; len++) {
        code = (code << 1) | readBits(1);
        final sym = table.map[(len << 16) | code];
        if (sym != null) return sym;
      }
      throw const FormatException('Invalid Huffman symbol in deflate stream');
    }

    final out = <int>[];
    var bfinal = 0;
    do {
      bfinal = readBits(1);
      final btype = readBits(2);
      if (btype == 0) {
        bitBuf = 0;
        bitCount = 0;
        if (bytePos + 4 > src.length) throw const FormatException('Truncated stored deflate block');
        final len = src[bytePos] | (src[bytePos + 1] << 8);
        final nlen = src[bytePos + 2] | (src[bytePos + 3] << 8);
        bytePos += 4;
        if ((len ^ 0xFFFF) != nlen) throw const FormatException('Invalid stored deflate block length');
        for (var i = 0; i < len; i++) {
          out.add(src[bytePos++]);
        }
      } else if (btype == 1 || btype == 2) {
        late ({Map<int, int> map, int maxBits}) litTable;
        late ({Map<int, int> map, int maxBits}) distTable;
        if (btype == 1) {
          litTable = _fixedLitTable;
          distTable = _fixedDistTable;
        } else {
          final hlit = readBits(5) + 257;
          final hdist = readBits(5) + 1;
          final hclen = readBits(4) + 4;
          final clLens = List<int>.filled(19, 0);
          for (var i = 0; i < hclen; i++) {
            clLens[_clOrder[i]] = readBits(3);
          }
          final clTable = _buildHuffmanTable(clLens);
          final total = hlit + hdist;
          final allLens = List<int>.filled(total, 0);
          var idx = 0;
          while (idx < total) {
            final sym = readHuff(clTable);
            if (sym < 16) {
              allLens[idx++] = sym;
            } else if (sym == 16) {
              final rep = readBits(2) + 3;
              final prev = allLens[idx - 1];
              for (var r = 0; r < rep; r++) {
                allLens[idx++] = prev;
              }
            } else if (sym == 17) {
              final rep = readBits(3) + 3;
              for (var r = 0; r < rep; r++) {
                allLens[idx++] = 0;
              }
            } else {
              final rep = readBits(7) + 11;
              for (var r = 0; r < rep; r++) {
                allLens[idx++] = 0;
              }
            }
          }
          litTable = _buildHuffmanTable(allLens.sublist(0, hlit));
          distTable = _buildHuffmanTable(allLens.sublist(hlit));
        }

        while (true) {
          final sym = readHuff(litTable);
          if (sym < 256) {
            out.add(sym);
          } else if (sym == 256) {
            break;
          } else {
            final lIdx = sym - 257;
            final length = _lenBase[lIdx] + readBits(_lenExtra[lIdx]);
            final dIdx = readHuff(distTable);
            final dist = _distBase[dIdx] + readBits(_distExtra[dIdx]);
            for (var i = 0; i < length; i++) {
              out.add(out[out.length - dist]);
            }
          }
        }
      } else {
        throw FormatException('Invalid deflate block type: $btype');
      }
    } while (bfinal == 0);

    return Uint8List.fromList(out);
  }

  static Uint8List _zlibCompressStored(Uint8List raw) {
    final blocks = <Uint8List>[];
    const maxBlock = 65535;
    var offset = 0;
    while (offset < raw.length || offset == 0) {
      final len = min(maxBlock, raw.length - offset);
      final isFinal = (offset + len >= raw.length) ? 1 : 0;
      final hdr = Uint8List(5);
      hdr[0] = isFinal;
      hdr[1] = len & 0xFF;
      hdr[2] = (len >> 8) & 0xFF;
      final nlen = (~len) & 0xFFFF;
      hdr[3] = nlen & 0xFF;
      hdr[4] = (nlen >> 8) & 0xFF;
      blocks.add(hdr);
      if (len > 0) blocks.add(Uint8List.sublistView(raw, offset, offset + len));
      offset += len;
      if (len == 0) break;
    }
    var bodyLen = 2;
    for (final b in blocks) {
      bodyLen += b.length;
    }
    final out = Uint8List(bodyLen + 4);
    out[0] = 0x78;
    out[1] = 0x01;
    var p = 2;
    for (final b in blocks) {
      out.setRange(p, p + b.length, b);
      p += b.length;
    }
    ByteData.sublistView(out).setUint32(p, _adler32(raw), Endian.big);
    return out;
  }

  static Uint8List _zlibDecompress(Uint8List zbuf) {
    if (zbuf.length < 6) throw const FormatException('Invalid zlib stream');
    final cmf = zbuf[0], flg = zbuf[1];
    if ((cmf & 0x0F) != 8 || ((cmf * 256 + flg) % 31) != 0) {
      throw const FormatException('Invalid zlib header');
    }
    final hasDict = (flg & 0x20) != 0;
    final start = hasDict ? 6 : 2;
    final raw = _inflateRaw(Uint8List.sublistView(zbuf, start, zbuf.length - 4));
    final expectedAdler = ByteData.sublistView(zbuf, zbuf.length - 4, zbuf.length).getUint32(0, Endian.big);
    if (_adler32(raw) != expectedAdler) {
      throw const FormatException('Zlib Adler-32 checksum mismatch');
    }
    return raw;
  }

  static Uint8List _makePngChunk(String typeStr, Uint8List data) {
    final chunk = Uint8List(12 + data.length);
    final dv = ByteData.sublistView(chunk);
    dv.setUint32(0, data.length, Endian.big);
    for (var i = 0; i < 4; i++) {
      chunk[4 + i] = typeStr.codeUnitAt(i);
    }
    chunk.setRange(8, 8 + data.length, data);
    final crc = crc32(Uint8List.sublistView(chunk, 4, 8 + data.length));
    dv.setUint32(8 + data.length, crc, Endian.big);
    return chunk;
  }

  static Uint8List encodePNG(Uint8List rgba, int width, int height) {
    if (rgba.length != width * height * 4) {
      throw ArgumentError('RGBA buffer size mismatch: expected ${width * height * 4}, got ${rgba.length}');
    }
    final sig = Uint8List.fromList(const [137, 80, 78, 71, 13, 10, 26, 10]);
    final ihdr = Uint8List(13);
    final idv = ByteData.sublistView(ihdr);
    idv.setUint32(0, width, Endian.big);
    idv.setUint32(4, height, Endian.big);
    ihdr[8] = 8;
    ihdr[9] = 6;

    final stride = width * 4;
    final raw = Uint8List(height * (1 + stride));
    for (var y = 0; y < height; y++) {
      final rowOut = y * (1 + stride);
      raw[rowOut] = 0;
      raw.setRange(rowOut + 1, rowOut + 1 + stride, rgba, y * stride);
    }
    final compressed = _zlibCompressStored(raw);
    return concatBytes([
      sig,
      _makePngChunk('IHDR', ihdr),
      _makePngChunk('IDAT', compressed),
      _makePngChunk('IEND', Uint8List(0)),
    ]);
  }

  static int _paeth(int a, int b, int c) {
    final p = a + b - c;
    final pa = (p - a).abs();
    final pb = (p - b).abs();
    final pc = (p - c).abs();
    if (pa <= pb && pa <= pc) return a;
    return pb <= pc ? b : c;
  }

  static SalistPngImage decodePNG(Uint8List pngBytes) {
    const sig = [137, 80, 78, 71, 13, 10, 26, 10];
    if (pngBytes.length < 8) throw const FormatException('Invalid PNG signature');
    for (var i = 0; i < 8; i++) {
      if (pngBytes[i] != sig[i]) throw const FormatException('Invalid PNG signature');
    }
    final dv = ByteData.sublistView(pngBytes);
    var pos = 8;
    var width = 0, height = 0, bitDepth = 0, colorType = 0;
    final idatChunks = <Uint8List>[];
    Uint8List? palette;
    Uint8List? trns;

    while (pos + 12 <= pngBytes.length) {
      final length = dv.getUint32(pos, Endian.big);
      final type = String.fromCharCodes(pngBytes.sublist(pos + 4, pos + 8));
      final dataStart = pos + 8;
      if (dataStart + length + 4 > pngBytes.length) {
        throw FormatException('Truncated PNG chunk: $type');
      }
      final data = Uint8List.sublistView(pngBytes, dataStart, dataStart + length);
      if (type == 'IHDR') {
        width = dv.getUint32(dataStart, Endian.big);
        height = dv.getUint32(dataStart + 4, Endian.big);
        bitDepth = data[8];
        colorType = data[9];
        if (data[10] != 0 || data[11] != 0) throw UnsupportedError('Unsupported PNG compression/filter');
        if (data[12] != 0) throw UnsupportedError('Interlaced PNG is not supported');
      } else if (type == 'PLTE') {
        palette = data;
      } else if (type == 'tRNS') {
        trns = data;
      } else if (type == 'IDAT') {
        idatChunks.add(data);
      } else if (type == 'IEND') {
        break;
      }
      pos = dataStart + length + 4;
    }

    if (width == 0 || height == 0 || idatChunks.isEmpty) {
      throw const FormatException('Invalid or empty PNG');
    }

    final raw = _zlibDecompress(concatBytes(idatChunks));
    const channelsMap = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4};
    final channels = channelsMap[colorType];
    if (channels == null) throw UnsupportedError('Unsupported PNG colorType: $colorType');

    final bpp = max(1, (channels * bitDepth + 7) ~/ 8);
    final scanline = (width * channels * bitDepth + 7) ~/ 8;
    final unfiltered = Uint8List(height * scanline);

    for (var y = 0; y < height; y++) {
      final srcRow = y * (1 + scanline);
      final dstRow = y * scanline;
      final flt = raw[srcRow];
      for (var x = 0; x < scanline; x++) {
        final val = raw[srcRow + 1 + x];
        final a = x >= bpp ? unfiltered[dstRow + x - bpp] : 0;
        final b = y > 0 ? unfiltered[dstRow - scanline + x] : 0;
        final c = (x >= bpp && y > 0) ? unfiltered[dstRow - scanline + x - bpp] : 0;
        late int recon;
        if (flt == 0) {
          recon = val;
        } else if (flt == 1) {
          recon = (val + a) & 0xFF;
        } else if (flt == 2) {
          recon = (val + b) & 0xFF;
        } else if (flt == 3) {
          recon = (val + ((a + b) >> 1)) & 0xFF;
        } else if (flt == 4) {
          recon = (val + _paeth(a, b, c)) & 0xFF;
        } else {
          throw FormatException('Unknown PNG filter type: $flt');
        }
        unfiltered[dstRow + x] = recon;
      }
    }

    final rgba = Uint8List(width * height * 4);
    if (colorType == 6 && bitDepth == 8) {
      rgba.setAll(0, unfiltered);
    } else if (colorType == 2 && bitDepth == 8) {
      for (var i = 0, p = 0; i < width * height; i++, p += 3) {
        rgba[i * 4] = unfiltered[p];
        rgba[i * 4 + 1] = unfiltered[p + 1];
        rgba[i * 4 + 2] = unfiltered[p + 2];
        rgba[i * 4 + 3] = 255;
      }
    } else if (colorType == 0 && bitDepth == 8) {
      for (var i = 0; i < width * height; i++) {
        final g = unfiltered[i];
        rgba[i * 4] = g;
        rgba[i * 4 + 1] = g;
        rgba[i * 4 + 2] = g;
        rgba[i * 4 + 3] = 255;
      }
    } else if (colorType == 4 && bitDepth == 8) {
      for (var i = 0; i < width * height; i++) {
        final g = unfiltered[i * 2];
        rgba[i * 4] = g;
        rgba[i * 4 + 1] = g;
        rgba[i * 4 + 2] = g;
        rgba[i * 4 + 3] = unfiltered[i * 2 + 1];
      }
    } else if (colorType == 3) {
      if (palette == null) throw const FormatException('Indexed PNG missing PLTE chunk');
      for (var y = 0; y < height; y++) {
        final rowOff = y * scanline;
        for (var x = 0; x < width; x++) {
          late int idx;
          if (bitDepth == 8) {
            idx = unfiltered[rowOff + x];
          } else {
            final perByte = 8 ~/ bitDepth;
            final byteVal = unfiltered[rowOff + (x ~/ perByte)];
            final shift = 8 - bitDepth * (1 + (x % perByte));
            idx = (byteVal >> shift) & ((1 << bitDepth) - 1);
          }
          final outIdx = (y * width + x) * 4;
          rgba[outIdx] = palette[idx * 3];
          rgba[outIdx + 1] = palette[idx * 3 + 1];
          rgba[outIdx + 2] = palette[idx * 3 + 2];
          rgba[outIdx + 3] = (trns != null && idx < trns.length) ? trns[idx] : 255;
        }
      }
    } else {
      throw UnsupportedError('Unsupported PNG colorType/bitDepth: $colorType/$bitDepth');
    }

    return SalistPngImage(width: width, height: height, rgba: rgba);
  }

  // ---------------------------------------------------------------------------
  // 8. IMAGE PIXEL SCRAMBLING & WATERMARK
  // ---------------------------------------------------------------------------

  static Uint8List addWatermarkRGBA(Uint8List rgba) {
    for (var i = 0; i < watermarkBytes.length; i++) {
      for (var b = 0; b < 8; b++) {
        final p = i * 8 + b;
        if (p * 4 < rgba.length) {
          rgba[p * 4] = (rgba[p * 4] & 0xFE) | ((watermarkBytes[i] >> b) & 1);
        }
      }
    }
    return rgba;
  }

  static bool hasWatermarkRGBA(Uint8List rgba) {
    var m = 0;
    for (var i = 0; i < min(watermarkBytes.length, 10); i++) {
      var e = 0;
      for (var b = 0; b < 8; b++) {
        final p = i * 8 + b;
        if (p * 4 < rgba.length) e |= (rgba[p * 4] & 1) << b;
      }
      if (e == watermarkBytes[i]) m++;
    }
    return m >= 5;
  }

  static BigInt _deriveImageKeyBig(List<String> keys) {
    final keyList = normalizeKeys(keys);
    var ck = BigInt.zero;
    for (final k in keyList) {
      final parsed = BigInt.tryParse(k);
      if (parsed != null) ck ^= parsed;
    }
    return ck == BigInt.zero ? BigInt.from(123456789) : ck;
  }

  static Uint8List processImageRGBA(
    Uint8List rgba,
    List<String> keys, {
    required bool encrypt,
    bool inPlace = false,
  }) {
    final d = inPlace ? rgba : Uint8List.fromList(rgba);
    final ks = SalistStreamCipher(_deriveImageKeyBig(keys)).prga(d.length);
    for (var i = 0; i < d.length; i += 4) {
      d[i] ^= ks[i];
      d[i + 1] ^= ks[i + 1];
      d[i + 2] ^= ks[i + 2];
    }
    if (encrypt) addWatermarkRGBA(d);
    return d;
  }

  static Uint8List encryptImageRGBA(Uint8List rgba, List<String> keys, {bool inPlace = false}) {
    return processImageRGBA(rgba, keys, encrypt: true, inPlace: inPlace);
  }

  static SalistImageDecryptResult decryptImageRGBA(
    Uint8List rgba,
    List<String> keys, {
    bool inPlace = false,
  }) {
    final wm = hasWatermarkRGBA(rgba);
    final data = processImageRGBA(rgba, keys, encrypt: false, inPlace: inPlace);
    return SalistImageDecryptResult(data: data, watermarked: wm, verified: wm);
  }

  static SalistPngEncryptResult encryptImagePNG(Uint8List pngBytes, List<String> keys) {
    final decoded = decodePNG(pngBytes);
    final scrambled = encryptImageRGBA(decoded.rgba, keys, inPlace: true);
    return SalistPngEncryptResult(
      png: encodePNG(scrambled, decoded.width, decoded.height),
      width: decoded.width,
      height: decoded.height,
    );
  }

  static SalistPngDecryptResult decryptImagePNG(Uint8List pngBytes, List<String> keys) {
    final decoded = decodePNG(pngBytes);
    final res = decryptImageRGBA(decoded.rgba, keys, inPlace: true);
    return SalistPngDecryptResult(
      png: encodePNG(res.data, decoded.width, decoded.height),
      width: decoded.width,
      height: decoded.height,
      watermarked: res.watermarked,
      verified: res.verified,
    );
  }

  // ---------------------------------------------------------------------------
  // 9. STEGANOGRAPHY (Block-Contrast 'SLST' + LSB Fallback 'SL...ED')
  // ---------------------------------------------------------------------------

  static SalistStegoCapacity stegoCapacity(int width, int height) {
    final maxChars = (width * height * 3) ~/ 12;
    final cols = width ~/ 8;
    final rows = height ~/ 4;
    final maxBlockBits = cols * rows;
    final maxBlockBytes = max(0, (maxBlockBits ~/ 8) - 8);
    final maxLsbBytes = (width * height) ~/ 8;
    return SalistStegoCapacity(
      maxChars: maxChars,
      maxBlockBits: maxBlockBits,
      maxBlockBytes: maxBlockBytes,
      maxLsbBytes: maxLsbBytes,
    );
  }

  static SalistStegoEmbedResult stegoEmbedRGBA(
    Uint8List rgba,
    int width,
    int height,
    String text,
    List<String> keys, {
    bool inPlace = false,
  }) {
    final d = inPlace ? rgba : Uint8List.fromList(rgba);
    if (d.length != width * height * 4) {
      throw ArgumentError('RGBA buffer size does not match width * height * 4');
    }
    final keyList = normalizeKeys(keys);
    final enc = compactEncrypt(utf8Encode(text), keyList);
    final crc = crc32(enc) & 0xFFFF;
    final payload = Uint8List(8 + enc.length);
    payload[0] = 83; payload[1] = 76; payload[2] = 83; payload[3] = 84;
    payload[4] = (enc.length >> 8) & 0xFF;
    payload[5] = enc.length & 0xFF;
    payload.setRange(6, 6 + enc.length, enc);
    payload[6 + enc.length] = (crc >> 8) & 0xFF;
    payload[7 + enc.length] = crc & 0xFF;

    final bits = <int>[];
    for (final b in payload) {
      for (var j = 7; j >= 0; j--) {
        bits.add((b >> j) & 1);
      }
    }

    const cellW = 4, cellH = 4;
    const bitBlockW = 8, bitBlockH = 4;
    final cols = width ~/ bitBlockW;
    final rows = height ~/ bitBlockH;
    final maxBits = cols * rows;

    if (bits.length > maxBits || enc.length > 65535) {
      final full = 'SL${u8b64(enc)}ED';
      if (full.length * 8 * 4 > d.length) {
        throw StateError('Carrier image is too small for this message');
      }
      var idx = 0;
      for (var i = 0; i < full.length; i++) {
        final b = full.codeUnitAt(i);
        for (var j = 7; j >= 0; j--) {
          if (idx * 4 < d.length) {
            d[idx * 4] = (d[idx * 4] & 0xFE) | ((b >> j) & 1);
          }
          idx++;
        }
      }
      return SalistStegoEmbedResult(data: d, method: 'lsb');
    }

    const delta = 28;
    for (var bi = 0; bi < bits.length; bi++) {
      final bit = bits[bi];
      final col = bi % cols;
      final row = bi ~/ cols;
      final bx = col * bitBlockW;
      final by = row * bitBlockH;

      for (var y = by; y < by + cellH; y++) {
        for (var x = bx; x < bx + cellW; x++) {
          final pi = (y * width + x) * 4;
          if (bit == 1) {
            d[pi] = min(255, d[pi] + delta);
            d[pi + 1] = min(255, d[pi + 1] + delta);
            d[pi + 2] = min(255, d[pi + 2] + delta);
          } else {
            d[pi] = max(0, d[pi] - delta);
            d[pi + 1] = max(0, d[pi + 1] - delta);
            d[pi + 2] = max(0, d[pi + 2] - delta);
          }
        }
        for (var x = bx + cellW; x < bx + bitBlockW; x++) {
          final pi = (y * width + x) * 4;
          if (bit == 1) {
            d[pi] = max(0, d[pi] - delta);
            d[pi + 1] = max(0, d[pi + 1] - delta);
            d[pi + 2] = max(0, d[pi + 2] - delta);
          } else {
            d[pi] = min(255, d[pi] + delta);
            d[pi + 1] = min(255, d[pi + 1] + delta);
            d[pi + 2] = min(255, d[pi + 2] + delta);
          }
        }
      }
    }
    return SalistStegoEmbedResult(data: d, method: 'block');
  }

  static SalistStegoExtractResult stegoExtractRGBA(
    Uint8List rgba,
    int width,
    int height,
    List<String> keys,
  ) {
    final keyList = normalizeKeys(keys);
    const cellW = 4, cellH = 4;
    const bitBlockW = 8, bitBlockH = 4;
    final cols = width ~/ bitBlockW;
    final rows = height ~/ bitBlockH;
    final totalBits = cols * rows;

    if (totalBits >= 64) {
      final bits = <int>[];
      for (var bi = 0; bi < totalBits; bi++) {
        final col = bi % cols;
        final row = bi ~/ cols;
        final bx = col * bitBlockW;
        final by = row * bitBlockH;
        var sum1 = 0, sum2 = 0;
        for (var y = by; y < by + cellH; y++) {
          for (var x = bx; x < bx + cellW; x++) {
            final pi = (y * width + x) * 4;
            sum1 += rgba[pi] + rgba[pi + 1] + rgba[pi + 2];
          }
          for (var x = bx + cellW; x < bx + bitBlockW; x++) {
            final pi = (y * width + x) * 4;
            sum2 += rgba[pi] + rgba[pi + 1] + rgba[pi + 2];
          }
        }
        bits.add(sum1 > sum2 ? 1 : 0);
      }

      final bytes = <int>[];
      for (var i = 0; i + 8 <= bits.length; i += 8) {
        var b = 0;
        for (var j = 0; j < 8; j++) {
          b = (b << 1) | bits[i + j];
        }
        bytes.add(b);
      }

      if (bytes.length >= 8 && bytes[0] == 83 && bytes[1] == 76 && bytes[2] == 83 && bytes[3] == 84) {
        final encLen = (bytes[4] << 8) | bytes[5];
        if (encLen > 0 && bytes.length >= 8 + encLen) {
          final encBytes = Uint8List.fromList(bytes.sublist(6, 6 + encLen));
          final storedCrc = (bytes[6 + encLen] << 8) | bytes[7 + encLen];
          if (storedCrc == (crc32(encBytes) & 0xFFFF)) {
            try {
              final res = compactDecrypt(encBytes, keyList);
              return SalistStegoExtractResult(
                found: true,
                text: utf8Decode(res.data, allowMalformed: !res.verified),
                verified: res.verified,
                method: 'block',
              );
            } catch (_) {}
          }
        }
      }
    }

    final maxPixels = min(rgba.length ~/ 4, 100000);
    final sb = StringBuffer();
    var cur = 0;
    var cnt = 0;
    var txt = '';
    for (var i = 0; i < maxPixels; i++) {
      cur = (cur << 1) | (rgba[i * 4] & 1);
      cnt++;
      if (cnt == 8) {
        sb.writeCharCode(cur);
        cur = 0;
        cnt = 0;
        final s = sb.toString();
        if (s.endsWith('ED') && s.contains('SL')) {
          txt = s;
          break;
        }
      }
    }
    if (txt.isEmpty) txt = sb.toString();
    final hi = txt.indexOf('SL');
    if (hi != -1) {
      final ei = txt.indexOf('ED', hi);
      if (ei != -1) {
        final b64Str = txt.substring(hi + 2, ei);
        try {
          final enc = b64u8(b64Str);
          final res = compactDecrypt(enc, keyList);
          return SalistStegoExtractResult(
            found: true,
            text: utf8Decode(res.data, allowMalformed: !res.verified),
            verified: res.verified,
            method: 'lsb',
          );
        } catch (_) {
          try {
            final enc = b64u8(b64Str);
            return SalistStegoExtractResult(
              found: true,
              text: utf8Decode(mDecLegacy(enc, keyList), allowMalformed: true),
              verified: false,
              method: 'lsb-legacy',
            );
          } catch (_) {
            return const SalistStegoExtractResult(found: false, text: null, verified: false, method: null);
          }
        }
      }
    }
    return const SalistStegoExtractResult(found: false, text: null, verified: false, method: null);
  }

  static SalistStegoPngEmbedResult stegoEmbedPNG(
    Uint8List pngBytes,
    String text,
    List<String> keys,
  ) {
    final decoded = decodePNG(pngBytes);
    final res = stegoEmbedRGBA(decoded.rgba, decoded.width, decoded.height, text, keys, inPlace: true);
    return SalistStegoPngEmbedResult(
      png: encodePNG(res.data, decoded.width, decoded.height),
      width: decoded.width,
      height: decoded.height,
      method: res.method,
    );
  }

  static SalistStegoExtractResult stegoExtractPNG(Uint8List pngBytes, List<String> keys) {
    final decoded = decodePNG(pngBytes);
    return stegoExtractRGBA(decoded.rgba, decoded.width, decoded.height, keys);
  }

  // ---------------------------------------------------------------------------
  // 10. SECURITY TOOLS
  // ---------------------------------------------------------------------------

  static String generateKey() => '0x${bytesToHex(randomBytes(16), upper: true)}';

  static SalistEntropyResult calculateEntropy(String pass) {
    if (pass.isEmpty) return const SalistEntropyResult(bits: 0, pct: 0);
    var pool = 0;
    if (RegExp(r'[a-z]').hasMatch(pass)) pool += 26;
    if (RegExp(r'[A-Z]').hasMatch(pass)) pool += 26;
    if (RegExp(r'[0-9]').hasMatch(pass)) pool += 10;
    if (RegExp(r'[^a-zA-Z0-9]').hasMatch(pass)) pool += 33;
    if (pool == 0) pool = 1;
    final bits = (pass.length * (log(pool) / ln2)).floor();
    final pct = min(((bits / 128) * 100).floor(), 100);
    return SalistEntropyResult(bits: bits, pct: pct);
  }

  static SalistPasswordResult generatePassword({
    int length = 24,
    bool upper = true,
    bool lower = true,
    bool numbers = true,
    bool symbols = true,
  }) {
    final len = length.clamp(1, 256);
    final sb = StringBuffer();
    if (upper) sb.write('ABCDEFGHJKLMNPQRSTUVWXYZ');
    if (lower) sb.write('abcdefghjkmnpqrstuvwxyz');
    if (numbers) sb.write('23456789');
    if (symbols) sb.write(r'!@#$%^&*()_+-=[]{}|;:,.<>?');
    var charset = sb.toString();
    if (charset.isEmpty) {
      charset = r'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789!@#$%^&*';
    }
    final pass = StringBuffer();
    for (var i = 0; i < len; i++) {
      pass.write(charset[_secureRng.nextInt(charset.length)]);
    }
    final pwd = pass.toString();
    return SalistPasswordResult(password: pwd, entropy: calculateEntropy(pwd));
  }
}
