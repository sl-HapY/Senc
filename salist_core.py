"""
SALIST ENCRYPT — COMPLETE PYTHON CRYPTOGRAPHIC LIBRARY (salist_core.py)
========================================================================
100% byte-for-byte compatible with salist_core.js and salist_core.dart.
Zero mandatory external dependencies (pure Python stdlib fallback built in;
automatically uses `cryptography` or `pycryptodome` for AES-256-GCM if installed).

Features:
  - Text Encryption     : Compact ('S:...'), V4 AES-256-GCM ('SALISTv4:...'),
                          JS Fallback ('SALISTjs'), Legacy ('SALIST:...'),
                          auto-format detection & prefixless trial decryption
  - File & Zip Archive  : SalistZip (CRC32 + ZIP Store/Deflate), single-file &
                          multi-file V4 cascaded containers
  - Image Scrambling    : Raw RGBA & PNG cipher + SALIST2025 watermark
                          (includes pure-Python PNG encoder/decoder via stdlib zlib)
  - Steganography       : Block-contrast ('SLST' + CRC16) & LSB ('SL...ED')
                          on raw RGBA and PNG images
  - Security Tools      : Key generator, unbiased password generator, entropy,
                          MD5, SHA-1, SHA-256, SHA-512, HMAC-SHA256, PBKDF2-HMAC-SHA256
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
import re
import secrets
import struct
import zipfile
import io
import zlib
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

VERSION = "4.12.4-py.1"
MARKER = "SALIST"
MARKER_V4 = "SALISTv4"
MARKER_JS = "SALISTjs"
PBKDF2_ITERATIONS = 250_000
WATERMARK_BYTES = bytes([83, 65, 76, 73, 83, 84, 50, 48, 50, 53])  # b"SALIST2025"

# Optional accelerated AES-256-GCM backends
try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _CryptoAESGCM
    _HAS_CRYPTOGRAPHY = True
except Exception:
    _CryptoAESGCM = None
    _HAS_CRYPTOGRAPHY = False

try:
    from Crypto.Cipher import AES as _PyCryptoAES
    _HAS_PYCRYPTODOME = True
except Exception:
    _PyCryptoAES = None
    _HAS_PYCRYPTODOME = False


BytesLike = Union[bytes, bytearray, memoryview, str]
KeysLike = Union[str, Sequence[str]]


# =============================================================================
# 1. BYTE, ENCODING & KEY HELPERS
# =============================================================================

def to_bytes(data: BytesLike) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    if isinstance(data, str):
        return data.encode("utf-8")
    raise TypeError(f"Expected bytes, bytearray, memoryview, or str; got {type(data).__name__}")


def utf8_encode(text: str) -> bytes:
    if not isinstance(text, str):
        raise TypeError("utf8_encode expects a str")
    return text.encode("utf-8")


def utf8_decode(data: BytesLike, errors: str = "strict") -> str:
    return to_bytes(data).decode("utf-8", errors=errors)


def u8b64(data: BytesLike) -> str:
    return base64.b64encode(to_bytes(data)).decode("ascii")


def b64u8(text: str) -> bytes:
    if not isinstance(text, str):
        raise TypeError("b64u8 expects a str")
    clean = re.sub(r"\s+", "", text)
    if not clean:
        return b""
    # Tolerate URL-safe - and _ just like salist_core.js
    clean = clean.replace("-", "+").replace("_", "/")
    pad = (-len(clean)) % 4
    if pad == 3:
        raise ValueError("Invalid Base64 string length")
    return base64.b64decode(clean + ("=" * pad), validate=True)


def bytes_to_hex(data: BytesLike, upper: bool = False) -> str:
    h = to_bytes(data).hex()
    return h.upper() if upper else h


def hex_to_bytes(hex_str: str) -> bytes:
    clean = re.sub(r"\s+", "", str(hex_str))
    if clean.lower().startswith("0x"):
        clean = clean[2:]
    return bytes.fromhex(clean)


def constant_time_equal(a: BytesLike, b: BytesLike) -> bool:
    return hmac.compare_digest(to_bytes(a), to_bytes(b))


def normalize_keys(keys: KeysLike) -> List[str]:
    if isinstance(keys, str):
        k = keys.strip()
        if not k:
            raise ValueError("At least one non-empty key is required")
        return [k]
    if not isinstance(keys, (list, tuple)):
        raise TypeError("Keys must be a str or sequence of str")
    out: List[str] = []
    for item in keys:
        k = ("" if item is None else str(item)).strip()
        if k:
            out.append(k)
    if not out:
        raise ValueError("At least one non-empty key is required")
    return out


def _parse_js_bigint(s: str) -> int:
    s = s.strip()
    if not s:
        raise ValueError("Empty integer literal")
    low = s.lower()
    if low.startswith(("0x", "-0x", "+0x", "0b", "-0b", "+0b", "0o", "-0o", "+0o")):
        return int(s, 0)
    return int(s, 10)


# =============================================================================
# 2. HASHES, CRC32, HMAC-SHA256 & PBKDF2-HMAC-SHA256
# =============================================================================

def crc32(data: BytesLike) -> int:
    return zlib.crc32(to_bytes(data)) & 0xFFFFFFFF


def md5(data: BytesLike) -> str:
    return hashlib.md5(to_bytes(data)).hexdigest()


def sha1_bytes(data: BytesLike) -> bytes:
    return hashlib.sha1(to_bytes(data)).digest()


def sha256_bytes(data: BytesLike) -> bytes:
    return hashlib.sha256(to_bytes(data)).digest()


def sha512_bytes(data: BytesLike) -> bytes:
    return hashlib.sha512(to_bytes(data)).digest()


def sha1(data: BytesLike) -> str:
    return sha1_bytes(data).hex()


def sha256(data: BytesLike) -> str:
    return sha256_bytes(data).hex()


def sha512(data: BytesLike) -> str:
    return sha512_bytes(data).hex()


def digest_all(data: BytesLike) -> Dict[str, str]:
    raw = to_bytes(data)
    return {
        "md5": md5(raw),
        "sha1": sha1(raw),
        "sha256": sha256(raw),
        "sha512": sha512(raw),
    }


def hmac_sha256(key: BytesLike, data: BytesLike) -> bytes:
    return hmac.new(to_bytes(key), to_bytes(data), hashlib.sha256).digest()


def pbkdf2_sha256(password: BytesLike, salt: BytesLike, iterations: int = PBKDF2_ITERATIONS, dk_len: int = 32) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", to_bytes(password), to_bytes(salt), iterations, dk_len)


# =============================================================================
# 3. PURE-PYTHON AES-256-GCM FALLBACK (FIPS 197 + NIST SP 800-38D)
# =============================================================================

_AES_SBOX = (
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
)
_AES_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)
_GF128_R = 0xE1000000000000000000000000000000


def _aes256_expand_key(key32: bytes) -> List[int]:
    if len(key32) != 32:
        raise ValueError("AES-256 requires a 32-byte key")
    rk = list(key32)
    rcon_idx = 1
    while len(rk) < 240:
        temp = rk[-4:]
        if len(rk) % 32 == 0:
            temp = [
                _AES_SBOX[temp[1]] ^ _AES_RCON[rcon_idx],
                _AES_SBOX[temp[2]],
                _AES_SBOX[temp[3]],
                _AES_SBOX[temp[0]],
            ]
            rcon_idx += 1
        elif len(rk) % 32 == 16:
            temp = [_AES_SBOX[b] for b in temp]
        base = len(rk) - 32
        for i in range(4):
            rk.append(rk[base + i] ^ temp[i])
    return rk


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1) & 0xFF


def _aes256_encrypt_block(block16: bytes, rk: List[int]) -> bytes:
    s = [block16[i] ^ rk[i] for i in range(16)]
    for rnd in range(1, 15):
        s = [_AES_SBOX[b] for b in s]
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[10] = s[10], s[2]
        s[6], s[14] = s[14], s[6]
        s[15], s[11], s[7], s[3] = s[11], s[7], s[3], s[15]
        if rnd < 14:
            for c in range(0, 16, 4):
                a0, a1, a2, a3 = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[c] = a0 ^ t ^ _xtime(a0 ^ a1)
                s[c + 1] = a1 ^ t ^ _xtime(a1 ^ a2)
                s[c + 2] = a2 ^ t ^ _xtime(a2 ^ a3)
                s[c + 3] = a3 ^ t ^ _xtime(a3 ^ a0)
        off = rnd * 16
        for i in range(16):
            s[i] ^= rk[off + i]
    return bytes(s)


def _gf128_mul_int(x: int, y: int) -> int:
    z = 0
    v = x
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= _GF128_R
    return z


def _ghash(h_int: int, aad: bytes, cipher: bytes) -> bytes:
    y = 0
    for buf in (aad, cipher):
        for off in range(0, len(buf), 16):
            blk = buf[off:off + 16]
            if len(blk) < 16:
                blk = blk + b"\x00" * (16 - len(blk))
            y ^= int.from_bytes(blk, "big")
            y = _gf128_mul_int(y, h_int)
    len_blk = struct.pack(">QQ", len(aad) * 8, len(cipher) * 8)
    y ^= int.from_bytes(len_blk, "big")
    y = _gf128_mul_int(y, h_int)
    return y.to_bytes(16, "big")


def _inc32(cb: bytearray) -> None:
    val = (int.from_bytes(cb[12:16], "big") + 1) & 0xFFFFFFFF
    cb[12:16] = val.to_bytes(4, "big")


def _gcm_gctr(rk: List[int], icb: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    cb = bytearray(icb)
    for off in range(0, len(data), 16):
        ks = _aes256_encrypt_block(bytes(cb), rk)
        chunk = data[off:off + 16]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ ks[i]
        _inc32(cb)
    return bytes(out)


def aes256_gcm_encrypt_pure(plain: BytesLike, key32: bytes, iv: bytes, aad: BytesLike = b"") -> bytes:
    pt = to_bytes(plain)
    aad_b = to_bytes(aad)
    rk = _aes256_expand_key(key32)
    h_int = int.from_bytes(_aes256_encrypt_block(b"\x00" * 16, rk), "big")
    j0 = (iv + b"\x00\x00\x00\x01") if len(iv) == 12 else _ghash(h_int, b"", iv)
    icb = bytearray(j0)
    _inc32(icb)
    ct = _gcm_gctr(rk, bytes(icb), pt)
    s = _ghash(h_int, aad_b, ct)
    tag = _gcm_gctr(rk, j0, s)
    return ct + tag


def aes256_gcm_decrypt_pure(cipher_and_tag: BytesLike, key32: bytes, iv: bytes, aad: BytesLike = b"") -> bytes:
    buf = to_bytes(cipher_and_tag)
    if len(buf) < 16:
        raise ValueError("Invalid AES-GCM ciphertext: too short")
    aad_b = to_bytes(aad)
    ct = buf[:-16]
    expected_tag = buf[-16:]
    rk = _aes256_expand_key(key32)
    h_int = int.from_bytes(_aes256_encrypt_block(b"\x00" * 16, rk), "big")
    j0 = (iv + b"\x00\x00\x00\x01") if len(iv) == 12 else _ghash(h_int, b"", iv)
    s = _ghash(h_int, aad_b, ct)
    computed_tag = _gcm_gctr(rk, j0, s)
    if not hmac.compare_digest(computed_tag, expected_tag):
        raise ValueError("AES-GCM authentication failed")
    icb = bytearray(j0)
    _inc32(icb)
    return _gcm_gctr(rk, bytes(icb), ct)


def _aes_gcm_encrypt_raw(plain: bytes, key32: bytes, iv: bytes, force_pure: bool = False) -> bytes:
    if not force_pure:
        if _HAS_CRYPTOGRAPHY:
            return _CryptoAESGCM(key32).encrypt(iv, plain, None)
        if _HAS_PYCRYPTODOME:
            cipher = _PyCryptoAES.new(key32, _PyCryptoAES.MODE_GCM, nonce=iv)
            ct, tag = cipher.encrypt_and_digest(plain)
            return ct + tag
    return aes256_gcm_encrypt_pure(plain, key32, iv, b"")


def _aes_gcm_decrypt_raw(cipher_and_tag: bytes, key32: bytes, iv: bytes, force_pure: bool = False) -> bytes:
    if len(cipher_and_tag) < 16:
        raise ValueError("Invalid V4 ciphertext")
    if not force_pure:
        if _HAS_CRYPTOGRAPHY:
            return _CryptoAESGCM(key32).decrypt(iv, cipher_and_tag, None)
        if _HAS_PYCRYPTODOME:
            cipher = _PyCryptoAES.new(key32, _PyCryptoAES.MODE_GCM, nonce=iv)
            return cipher.decrypt_and_verify(cipher_and_tag[:-16], cipher_and_tag[-16:])
    return aes256_gcm_decrypt_pure(cipher_and_tag, key32, iv, b"")


# =============================================================================
# 4. SALIST CIPHERS (SC, COMPACT, LEGACY, V4 AEAD, SALISTjs)
# =============================================================================

class SC:
    """Salist BigInt-keyed RC4-like Stream Cipher (matches JS SC class)."""

    def __init__(self, k: int) -> None:
        self.k = int(k)
        self.s = self._init()

    def _init(self) -> List[int]:
        s = list(range(256))
        j = 0
        k = self.k
        for i in range(256):
            j = (j + s[i] + (k & 0xFF)) % 256
            k = k >> 8
            s[i], s[j] = s[j], s[i]
        return s

    def prga(self, n: int) -> bytes:
        s = self.s[:]
        i = 0
        j = 0
        out = bytearray(n)
        for c in range(n):
            i = (i + 1) % 256
            j = (j + s[i]) % 256
            s[i], s[j] = s[j], s[i]
            out[c] = s[(s[i] + s[j]) % 256]
        return bytes(out)

    def enc(self, data: BytesLike) -> bytes:
        b = to_bytes(data)
        ks = self.prga(len(b))
        return bytes(a ^ k for a, k in zip(b, ks))

    def dec(self, data: BytesLike) -> bytes:
        return self.enc(data)


def derive_compact_key_big(key_str: str) -> int:
    # Match JS String.prototype.charCodeAt() over UTF-16 code units
    u16 = key_str.encode("utf-16-le")
    key_big = 0
    for off in range(0, len(u16), 2):
        code_unit = u16[off] | (u16[off + 1] << 8)
        key_big = (key_big << 5) - key_big + code_unit
    return key_big if key_big != 0 else 123456789


def compact_encrypt(plain_bytes: BytesLike, keys: KeysLike) -> bytes:
    inp = to_bytes(plain_bytes)
    key_list = normalize_keys(keys)
    data = inp
    for k in key_list:
        data = SC(derive_compact_key_big(k)).enc(data)
    crc = crc32(inp) & 0xFFFF
    return data + bytes([(crc >> 8) & 0xFF, crc & 0xFF])


def compact_decrypt(cipher_with_crc: BytesLike, keys: KeysLike) -> Dict[str, Any]:
    inp = to_bytes(cipher_with_crc)
    if len(inp) < 2:
        raise ValueError("Compact ciphertext too short")
    key_list = normalize_keys(keys)
    cipher_bytes = inp[:-2]
    expected_crc = (inp[-2] << 8) | inp[-1]
    data = cipher_bytes
    for k in reversed(key_list):
        data = SC(derive_compact_key_big(k)).dec(data)
    calc_crc = crc32(data) & 0xFFFF
    return {"data": data, "verified": calc_crc == expected_crc}


def m_enc_legacy(data: BytesLike, keys: KeysLike) -> bytes:
    key_list = normalize_keys(keys)
    r = to_bytes(data)
    for k in key_list:
        r = SC(_parse_js_bigint(k)).enc(r)
    return r


def m_dec_legacy(data: BytesLike, keys: KeysLike) -> bytes:
    key_list = normalize_keys(keys)
    r = to_bytes(data)
    for k in reversed(key_list):
        r = SC(_parse_js_bigint(k)).dec(r)
    return r


def aes_gcm_encrypt(
    plain_bytes: BytesLike,
    password: str,
    *,
    iterations: int = PBKDF2_ITERATIONS,
    force_pure: bool = False,
) -> bytes:
    plain = to_bytes(plain_bytes)
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(12)
    key32 = pbkdf2_sha256(password.encode("utf-8"), salt, iterations, 32)
    cipher_bytes = _aes_gcm_encrypt_raw(plain, key32, iv, force_pure=force_pure)
    return MARKER_V4.encode("ascii") + salt + iv + cipher_bytes


def aes_gcm_decrypt(
    container_bytes: BytesLike,
    password: str,
    *,
    iterations: int = PBKDF2_ITERATIONS,
    force_pure: bool = False,
) -> bytes:
    container = to_bytes(container_bytes)
    if len(container) < 52:
        raise ValueError("Invalid V4 Container: too short")
    if container[:8] != b"SALISTv4":
        raise ValueError("Invalid V4 Container")
    salt = container[8:24]
    iv = container[24:36]
    cipher_bytes = container[36:]
    key32 = pbkdf2_sha256(password.encode("utf-8"), salt, iterations, 32)
    return _aes_gcm_decrypt_raw(cipher_bytes, key32, iv, force_pure=force_pure)


def multi_layer_js_encrypt(plain_bytes: BytesLike, keys: KeysLike) -> bytes:
    return MARKER_JS.encode("ascii") + compact_encrypt(plain_bytes, keys)


def multi_layer_v4_encrypt(
    plain_bytes: BytesLike,
    keys: KeysLike,
    *,
    mode: str = "v4",
    iterations: int = PBKDF2_ITERATIONS,
    force_pure: bool = False,
) -> bytes:
    key_list = normalize_keys(keys)
    data = to_bytes(plain_bytes)
    if mode == "js":
        return multi_layer_js_encrypt(data, key_list)
    for k in key_list:
        data = aes_gcm_encrypt(data, k, iterations=iterations, force_pure=force_pure)
    return data


def multi_layer_v4_decrypt(
    cipher_bytes: BytesLike,
    keys: KeysLike,
    *,
    iterations: int = PBKDF2_ITERATIONS,
    force_pure: bool = False,
) -> bytes:
    container = to_bytes(cipher_bytes)
    if len(container) < 8:
        raise ValueError("Invalid container format")
    key_list = normalize_keys(keys)
    magic = container[:8]
    if magic == b"SALISTjs":
        res = compact_decrypt(container[8:], key_list)
        if not res["verified"]:
            raise ValueError("Authentication failed or incorrect key")
        return res["data"]
    if magic != b"SALISTv4":
        raise ValueError("Invalid container format")
    data = container
    for k in reversed(key_list):
        data = aes_gcm_decrypt(data, k, iterations=iterations, force_pure=force_pure)
    return data


# =============================================================================
# 5. HIGH-LEVEL TEXT ENCRYPTION / DECRYPTION / FORMAT DETECTION
# =============================================================================

def detect_format(text: str) -> Dict[str, Any]:
    if not isinstance(text, str) or len(text.strip()) < 2:
        return {"type": "unknown", "label": "UNKNOWN"}
    trimmed = text.strip()
    if trimmed.startswith("S:"):
        return {"type": "compact", "label": "COMPACT CIPHER", "description": "Encrypted Stream Payload"}
    if trimmed.startswith(MARKER_V4 + ":"):
        return {"type": "v4", "label": "AES-256-GCM", "description": "Cascaded Authenticated Payload"}
    if trimmed.startswith(MARKER + ":"):
        return {"type": "legacy", "label": "LEGACY CIPHER", "description": "Encrypted Stream Payload"}
    if len(trimmed) >= 8 and re.fullmatch(r"[a-fA-F0-9]{32,128}", trimmed):
        return {"type": "hash", "label": "HASH CHECKSUM", "bits": len(trimmed) * 4}
    return {"type": "unknown", "label": "UNKNOWN"}


def encrypt_text(
    text: str,
    keys: KeysLike,
    *,
    fmt: str = "compact",
    iterations: int = PBKDF2_ITERATIONS,
    mode: str = "v4",
    force_pure: bool = False,
) -> str:
    if not isinstance(text, str):
        raise TypeError("encrypt_text expects a str")
    plain = utf8_encode(text)
    if fmt == "compact":
        return "S:" + u8b64(compact_encrypt(plain, keys))
    if fmt == "v4":
        return MARKER_V4 + ":" + u8b64(
            multi_layer_v4_encrypt(plain, keys, mode=mode, iterations=iterations, force_pure=force_pure)
        )
    if fmt == "legacy":
        return MARKER + ":" + u8b64(m_enc_legacy(plain, keys))
    raise ValueError(f"Unknown text encryption format: {fmt}")


def decrypt_text(
    payload: str,
    keys: KeysLike,
    *,
    iterations: int = PBKDF2_ITERATIONS,
    force_pure: bool = False,
) -> Dict[str, Any]:
    if not isinstance(payload, str):
        raise TypeError("decrypt_text expects a str")
    enc = payload.strip()
    if not enc:
        return {"text": "", "verified": False, "format": "empty", "warning": False}

    if enc.startswith("S:"):
        res = compact_decrypt(b64u8(enc[2:]), keys)
        return {
            "text": utf8_decode(res["data"], errors="strict" if res["verified"] else "replace"),
            "verified": res["verified"],
            "format": "compact",
            "warning": not res["verified"],
        }
    if enc.startswith(MARKER_V4 + ":"):
        dec = multi_layer_v4_decrypt(b64u8(enc[len(MARKER_V4) + 1:]), keys, iterations=iterations, force_pure=force_pure)
        return {"text": utf8_decode(dec), "verified": True, "format": "v4", "warning": False}
    if enc.startswith(MARKER + ":"):
        dec = m_dec_legacy(b64u8(enc[len(MARKER) + 1:]), keys)
        return {"text": utf8_decode(dec, errors="replace"), "verified": True, "format": "legacy", "warning": False}

    raw = b64u8(enc)
    try:
        res = compact_decrypt(raw, keys)
        if res["verified"]:
            return {"text": utf8_decode(res["data"]), "verified": True, "format": "compact", "warning": False}
        try:
            dec_v4 = multi_layer_v4_decrypt(raw, keys, iterations=iterations, force_pure=force_pure)
            return {"text": utf8_decode(dec_v4), "verified": True, "format": "v4", "warning": False}
        except Exception:
            return {"text": utf8_decode(res["data"], errors="replace"), "verified": False, "format": "compact", "warning": True}
    except Exception:
        try:
            dec_v4 = multi_layer_v4_decrypt(raw, keys, iterations=iterations, force_pure=force_pure)
            return {"text": utf8_decode(dec_v4), "verified": True, "format": "v4", "warning": False}
        except Exception:
            dec_leg = m_dec_legacy(raw, keys)
            return {"text": utf8_decode(dec_leg, errors="replace"), "verified": False, "format": "legacy", "warning": True}


# =============================================================================
# 6. SalistZip & FILE / ARCHIVE CONTAINERS
# =============================================================================

class SalistZip:
    """ZIP Store/Unzip compatible with SalistZip in salist_core.js & salist_core.dart."""

    crc32 = staticmethod(crc32)

    @staticmethod
    def zip_sync(files: Dict[str, BytesLike]) -> bytes:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
            for name, content in files.items():
                zi = zipfile.ZipInfo(name)
                zi.flag_bits |= 0x0800  # UTF-8 filename flag
                zf.writestr(zi, to_bytes(content))
        return buf.getvalue()

    @staticmethod
    def unzip_sync(data: BytesLike) -> Dict[str, bytes]:
        raw = to_bytes(data)
        out: Dict[str, bytes] = {}
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            for info in zf.infolist():
                out[info.filename] = zf.read(info.filename)
        return out


def pack_files_payload(files: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    if not files:
        raise ValueError("At least one file entry is required")
    if len(files) == 1 and not str(files[0].get("name", "")).endswith(".salist"):
        f = files[0]
        file_bytes = to_bytes(f["data"])
        name = str(f.get("name") or "file.bin")
        meta = {
            "name": name,
            "type": str(f.get("type") or "application/octet-stream"),
            "size": int(f["size"]) if "size" in f and f["size"] is not None else len(file_bytes),
        }
        payload_data = file_bytes
        out_name = name + ".salist"
    else:
        entries: Dict[str, bytes] = {}
        for idx, f in enumerate(files):
            entries[str(f.get("name") or f"file_{idx}")] = to_bytes(f["data"])
        payload_data = SalistZip.zip_sync(entries)
        meta = {"name": "archive.zip", "type": "application/zip", "isZip": True}
        out_name = "encrypted_archive.salist"

    meta_bytes = json.dumps(meta, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    combined = struct.pack("<I", len(meta_bytes)) + meta_bytes + payload_data
    return {"payload": combined, "outName": out_name, "meta": meta}


def unpack_files_payload(dec_bytes: BytesLike) -> Dict[str, Any]:
    buf = to_bytes(dec_bytes)
    if len(buf) < 4:
        raise ValueError("Invalid decrypted file payload")
    meta_len = struct.unpack("<I", buf[:4])[0]
    if 4 + meta_len > len(buf):
        raise ValueError("Corrupted file metadata length")
    meta = json.loads(buf[4:4 + meta_len].decode("utf-8"))
    raw_data = buf[4 + meta_len:]
    result: Dict[str, Any] = {
        "name": meta.get("name") or "decrypted_file",
        "type": meta.get("type") or "application/octet-stream",
        "isZip": bool(meta.get("isZip")),
        "meta": meta,
        "data": raw_data,
    }
    if result["isZip"]:
        result["entries"] = SalistZip.unzip_sync(raw_data)
    return result


def encrypt_files(
    files: Sequence[Dict[str, Any]],
    keys: KeysLike,
    *,
    mode: str = "v4",
    iterations: int = PBKDF2_ITERATIONS,
    force_pure: bool = False,
) -> Dict[str, Any]:
    packed = pack_files_payload(files)
    container = multi_layer_v4_encrypt(
        packed["payload"], keys, mode=mode, iterations=iterations, force_pure=force_pure
    )
    return {"container": container, "outName": packed["outName"], "meta": packed["meta"]}


def decrypt_files(
    cipher_bytes: BytesLike,
    keys: KeysLike,
    *,
    iterations: int = PBKDF2_ITERATIONS,
    force_pure: bool = False,
) -> Dict[str, Any]:
    dec_bytes = multi_layer_v4_decrypt(cipher_bytes, keys, iterations=iterations, force_pure=force_pure)
    return unpack_files_payload(dec_bytes)


# =============================================================================
# 7. PURE-PYTHON PNG CODEC (Zero Pillow/PIL Dependency)
# =============================================================================

def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def encode_png(rgba: BytesLike, width: int, height: int) -> bytes:
    pixels = to_bytes(rgba)
    if len(pixels) != width * height * 4:
        raise ValueError(f"RGBA buffer size mismatch: expected {width * height * 4}, got {len(pixels)}")
    stride = width * 4
    raw = bytearray(height * (1 + stride))
    for y in range(height):
        row_out = y * (1 + stride)
        raw[row_out] = 0
        raw[row_out + 1:row_out + 1 + stride] = pixels[y * stride:(y + 1) * stride]
    compressed = zlib.compress(bytes(raw), 6)
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _png_chunk(b"IHDR", ihdr)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    return b if pb <= pc else c


def decode_png(png_bytes: BytesLike) -> Dict[str, Any]:
    buf = to_bytes(png_bytes)
    if buf[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("Invalid PNG signature")
    pos = 8
    width = height = bit_depth = color_type = interlace = 0
    idat_parts: List[bytes] = []
    palette: Optional[bytes] = None
    trns: Optional[bytes] = None

    while pos + 12 <= len(buf):
        length = struct.unpack(">I", buf[pos:pos + 4])[0]
        ctype = buf[pos + 4:pos + 8]
        d_start = pos + 8
        d_end = d_start + length
        if d_end + 4 > len(buf):
            raise ValueError(f"Truncated PNG chunk: {ctype!r}")
        data = buf[d_start:d_end]
        if ctype == b"IHDR":
            width, height, bit_depth, color_type, comp, flt, interlace = struct.unpack(">IIBBBBB", data)
            if comp != 0 or flt != 0:
                raise ValueError("Unsupported PNG compression/filter method")
            if interlace != 0:
                raise ValueError("Interlaced PNG is not supported")
        elif ctype == b"PLTE":
            palette = data
        elif ctype == b"tRNS":
            trns = data
        elif ctype == b"IDAT":
            idat_parts.append(data)
        elif ctype == b"IEND":
            break
        pos = d_end + 4

    if not width or not height or not idat_parts:
        raise ValueError("Invalid or empty PNG")

    raw = zlib.decompress(b"".join(idat_parts))
    channels_map = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
    if color_type not in channels_map:
        raise ValueError(f"Unsupported PNG colorType: {color_type}")
    channels = channels_map[color_type]
    bpp = max(1, math.ceil((channels * bit_depth) / 8))
    scanline = math.ceil((width * channels * bit_depth) / 8)
    unfiltered = bytearray(height * scanline)

    for y in range(height):
        src_row = y * (1 + scanline)
        dst_row = y * scanline
        flt = raw[src_row]
        for x in range(scanline):
            val = raw[src_row + 1 + x]
            a = unfiltered[dst_row + x - bpp] if x >= bpp else 0
            b = unfiltered[dst_row - scanline + x] if y > 0 else 0
            c = unfiltered[dst_row - scanline + x - bpp] if (x >= bpp and y > 0) else 0
            if flt == 0:
                recon = val
            elif flt == 1:
                recon = (val + a) & 0xFF
            elif flt == 2:
                recon = (val + b) & 0xFF
            elif flt == 3:
                recon = (val + ((a + b) >> 1)) & 0xFF
            elif flt == 4:
                recon = (val + _paeth(a, b, c)) & 0xFF
            else:
                raise ValueError(f"Unknown PNG filter type: {flt}")
            unfiltered[dst_row + x] = recon

    rgba = bytearray(width * height * 4)
    if color_type == 6 and bit_depth == 8:
        rgba[:] = unfiltered
    elif color_type == 2 and bit_depth == 8:
        for i in range(width * height):
            p = i * 3
            rgba[i * 4:i * 4 + 4] = bytes((unfiltered[p], unfiltered[p + 1], unfiltered[p + 2], 255))
    elif color_type == 0 and bit_depth == 8:
        for i in range(width * height):
            g = unfiltered[i]
            rgba[i * 4:i * 4 + 4] = bytes((g, g, g, 255))
    elif color_type == 4 and bit_depth == 8:
        for i in range(width * height):
            g = unfiltered[i * 2]
            rgba[i * 4:i * 4 + 4] = bytes((g, g, g, unfiltered[i * 2 + 1]))
    elif color_type == 3:
        if palette is None:
            raise ValueError("Indexed PNG missing PLTE chunk")
        for y in range(height):
            row_off = y * scanline
            for x in range(width):
                if bit_depth == 8:
                    idx = unfiltered[row_off + x]
                else:
                    per_byte = 8 // bit_depth
                    byte_val = unfiltered[row_off + (x // per_byte)]
                    shift = 8 - bit_depth * (1 + (x % per_byte))
                    idx = (byte_val >> shift) & ((1 << bit_depth) - 1)
                o = (y * width + x) * 4
                rgba[o] = palette[idx * 3]
                rgba[o + 1] = palette[idx * 3 + 1]
                rgba[o + 2] = palette[idx * 3 + 2]
                rgba[o + 3] = trns[idx] if (trns is not None and idx < len(trns)) else 255
    else:
        raise ValueError(f"Unsupported PNG colorType/bitDepth: {color_type}/{bit_depth}")

    return {"width": width, "height": height, "rgba": bytes(rgba)}


# =============================================================================
# 8. IMAGE PIXEL SCRAMBLING & WATERMARK
# =============================================================================

def add_watermark_rgba(rgba: bytearray) -> bytearray:
    for i, wb in enumerate(WATERMARK_BYTES):
        for b in range(8):
            p = i * 8 + b
            if p * 4 < len(rgba):
                rgba[p * 4] = (rgba[p * 4] & 0xFE) | ((wb >> b) & 1)
    return rgba


def has_watermark_rgba(rgba: BytesLike) -> bool:
    d = to_bytes(rgba)
    matches = 0
    for i in range(min(len(WATERMARK_BYTES), 10)):
        e = 0
        for b in range(8):
            p = i * 8 + b
            if p * 4 < len(d):
                e |= (d[p * 4] & 1) << b
        if e == WATERMARK_BYTES[i]:
            matches += 1
    return matches >= 5


def _derive_image_key_big(keys: KeysLike) -> int:
    key_list = normalize_keys(keys)
    ck = 0
    for k in key_list:
        try:
            ck ^= _parse_js_bigint(k)
        except Exception:
            pass
    return ck if ck != 0 else 123456789


def process_image_rgba(rgba: BytesLike, keys: KeysLike, encrypt: bool) -> bytes:
    d = bytearray(to_bytes(rgba))
    ks = SC(_derive_image_key_big(keys)).prga(len(d))
    for i in range(0, len(d), 4):
        d[i] ^= ks[i]
        d[i + 1] ^= ks[i + 1]
        d[i + 2] ^= ks[i + 2]
    if encrypt:
        add_watermark_rgba(d)
    return bytes(d)


def encrypt_image_rgba(rgba: BytesLike, keys: KeysLike) -> bytes:
    return process_image_rgba(rgba, keys, True)


def decrypt_image_rgba(rgba: BytesLike, keys: KeysLike) -> Dict[str, Any]:
    raw = to_bytes(rgba)
    wm = has_watermark_rgba(raw)
    data = process_image_rgba(raw, keys, False)
    return {"data": data, "watermarked": wm, "verified": wm}


def encrypt_image_png(png_bytes: BytesLike, keys: KeysLike) -> Dict[str, Any]:
    dec = decode_png(png_bytes)
    scrambled = encrypt_image_rgba(dec["rgba"], keys)
    return {
        "png": encode_png(scrambled, dec["width"], dec["height"]),
        "width": dec["width"],
        "height": dec["height"],
    }


def decrypt_image_png(png_bytes: BytesLike, keys: KeysLike) -> Dict[str, Any]:
    dec = decode_png(png_bytes)
    res = decrypt_image_rgba(dec["rgba"], keys)
    return {
        "png": encode_png(res["data"], dec["width"], dec["height"]),
        "width": dec["width"],
        "height": dec["height"],
        "watermarked": res["watermarked"],
        "verified": res["verified"],
    }


# =============================================================================
# 9. STEGANOGRAPHY (Block-Contrast 'SLST' + LSB Fallback 'SL...ED')
# =============================================================================

def stego_capacity(width: int, height: int) -> Dict[str, int]:
    max_chars = (width * height * 3) // 12
    cols = width // 8
    rows = height // 4
    max_block_bits = cols * rows
    max_block_bytes = max(0, (max_block_bits // 8) - 8)
    max_lsb_bytes = (width * height) // 8
    return {
        "maxChars": max_chars,
        "maxBlockBits": max_block_bits,
        "maxBlockBytes": max_block_bytes,
        "maxLsbBytes": max_lsb_bytes,
    }


def stego_embed_rgba(rgba: BytesLike, width: int, height: int, text: str, keys: KeysLike) -> Dict[str, Any]:
    d = bytearray(to_bytes(rgba))
    if len(d) != width * height * 4:
        raise ValueError("RGBA buffer size does not match width * height * 4")
    key_list = normalize_keys(keys)
    enc = compact_encrypt(utf8_encode(text), key_list)
    crc = crc32(enc) & 0xFFFF
    payload = b"SLST" + struct.pack(">H", len(enc) & 0xFFFF) + enc + struct.pack(">H", crc)

    bits: List[int] = []
    for b in payload:
        for j in range(7, -1, -1):
            bits.append((b >> j) & 1)

    cell_w, cell_h = 4, 4
    bit_block_w, bit_block_h = 8, 4
    cols = width // bit_block_w
    rows = height // bit_block_h
    max_bits = cols * rows

    if len(bits) > max_bits or len(enc) > 65535:
        full = "SL" + u8b64(enc) + "ED"
        if len(full) * 8 * 4 > len(d):
            raise ValueError("Carrier image is too small for this message")
        idx = 0
        for ch in full:
            code = ord(ch)
            for j in range(7, -1, -1):
                bit = (code >> j) & 1
                if idx * 4 < len(d):
                    d[idx * 4] = (d[idx * 4] & 0xFE) | bit
                idx += 1
        return {"data": bytes(d), "method": "lsb"}

    delta = 28
    for bi, bit in enumerate(bits):
        col = bi % cols
        row = bi // cols
        bx = col * bit_block_w
        by = row * bit_block_h
        for y in range(by, by + cell_h):
            for x in range(bx, bx + cell_w):
                pi = (y * width + x) * 4
                if bit == 1:
                    d[pi] = min(255, d[pi] + delta)
                    d[pi + 1] = min(255, d[pi + 1] + delta)
                    d[pi + 2] = min(255, d[pi + 2] + delta)
                else:
                    d[pi] = max(0, d[pi] - delta)
                    d[pi + 1] = max(0, d[pi + 1] - delta)
                    d[pi + 2] = max(0, d[pi + 2] - delta)
            for x in range(bx + cell_w, bx + bit_block_w):
                pi = (y * width + x) * 4
                if bit == 1:
                    d[pi] = max(0, d[pi] - delta)
                    d[pi + 1] = max(0, d[pi + 1] - delta)
                    d[pi + 2] = max(0, d[pi + 2] - delta)
                else:
                    d[pi] = min(255, d[pi] + delta)
                    d[pi + 1] = min(255, d[pi + 1] + delta)
                    d[pi + 2] = min(255, d[pi + 2] + delta)
    return {"data": bytes(d), "method": "block"}


def stego_extract_rgba(rgba: BytesLike, width: int, height: int, keys: KeysLike) -> Dict[str, Any]:
    d = to_bytes(rgba)
    key_list = normalize_keys(keys)
    cell_w, cell_h = 4, 4
    bit_block_w, bit_block_h = 8, 4
    cols = width // bit_block_w
    rows = height // bit_block_h
    total_bits = cols * rows

    if total_bits >= 64:
        bits: List[int] = []
        for bi in range(total_bits):
            col = bi % cols
            row = bi // cols
            bx = col * bit_block_w
            by = row * bit_block_h
            sum1 = 0
            sum2 = 0
            for y in range(by, by + cell_h):
                for x in range(bx, bx + cell_w):
                    pi = (y * width + x) * 4
                    sum1 += d[pi] + d[pi + 1] + d[pi + 2]
                for x in range(bx + cell_w, bx + bit_block_w):
                    pi = (y * width + x) * 4
                    sum2 += d[pi] + d[pi + 1] + d[pi + 2]
            bits.append(1 if sum1 > sum2 else 0)

        out_bytes = bytearray()
        for i in range(0, len(bits) - 7, 8):
            b = 0
            for j in range(8):
                b = (b << 1) | bits[i + j]
            out_bytes.append(b)

        if len(out_bytes) >= 8 and out_bytes[:4] == b"SLST":
            enc_len = (out_bytes[4] << 8) | out_bytes[5]
            if enc_len > 0 and len(out_bytes) >= 8 + enc_len:
                enc_bytes = bytes(out_bytes[6:6 + enc_len])
                stored_crc = (out_bytes[6 + enc_len] << 8) | out_bytes[7 + enc_len]
                if stored_crc == (crc32(enc_bytes) & 0xFFFF):
                    try:
                        res = compact_decrypt(enc_bytes, key_list)
                        return {"found": True, "text": utf8_decode(res["data"], errors="strict" if res["verified"] else "replace"), "verified": res["verified"], "method": "block"}
                    except Exception:
                        pass

    max_pixels = min(len(d) // 4, 100_000)
    chars: List[str] = []
    cur = 0
    cnt = 0
    txt = ""
    for i in range(max_pixels):
        cur = (cur << 1) | (d[i * 4] & 1)
        cnt += 1
        if cnt == 8:
            chars.append(chr(cur))
            cur = 0
            cnt = 0
            if len(chars) >= 4 and chars[-2:] == ["E", "D"]:
                txt = "".join(chars)
                if "SL" in txt:
                    break
    if not txt:
        txt = "".join(chars)
    hi = txt.find("SL")
    if hi != -1:
        ei = txt.find("ED", hi)
        if ei != -1:
            b64_str = txt[hi + 2:ei]
            try:
                enc = b64u8(b64_str)
                res = compact_decrypt(enc, key_list)
                return {"found": True, "text": utf8_decode(res["data"], errors="strict" if res["verified"] else "replace"), "verified": res["verified"], "method": "lsb"}
            except Exception:
                try:
                    enc = b64u8(b64_str)
                    return {"found": True, "text": utf8_decode(m_dec_legacy(enc, key_list), errors="replace"), "verified": False, "method": "lsb-legacy"}
                except Exception:
                    return {"found": False, "text": None, "verified": False, "method": None}
    return {"found": False, "text": None, "verified": False, "method": None}


def stego_embed_png(png_bytes: BytesLike, text: str, keys: KeysLike) -> Dict[str, Any]:
    dec = decode_png(png_bytes)
    res = stego_embed_rgba(dec["rgba"], dec["width"], dec["height"], text, keys)
    return {
        "png": encode_png(res["data"], dec["width"], dec["height"]),
        "width": dec["width"],
        "height": dec["height"],
        "method": res["method"],
    }


def stego_extract_png(png_bytes: BytesLike, keys: KeysLike) -> Dict[str, Any]:
    dec = decode_png(png_bytes)
    return stego_extract_rgba(dec["rgba"], dec["width"], dec["height"], keys)


# =============================================================================
# 10. SECURITY TOOLS
# =============================================================================

def generate_key() -> str:
    return "0x" + secrets.token_hex(16).upper()


def calculate_entropy(password: str) -> Dict[str, int]:
    if not password:
        return {"bits": 0, "pct": 0}
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", password):
        pool += 33
    if pool == 0:
        pool = 1
    bits = math.floor(len(password) * math.log2(pool))
    pct = min(math.floor((bits / 128) * 100), 100)
    return {"bits": bits, "pct": pct}


def generate_password(
    *,
    length: int = 24,
    upper: bool = True,
    lower: bool = True,
    numbers: bool = True,
    symbols: bool = True,
) -> Dict[str, Any]:
    length = max(1, min(256, int(length)))
    charset = ""
    if upper:
        charset += "ABCDEFGHJKLMNPQRSTUVWXYZ"
    if lower:
        charset += "abcdefghjkmnpqrstuvwxyz"
    if numbers:
        charset += "23456789"
    if symbols:
        charset += "!@#$%^&*()_+-=[]{}|;:,.<>?"
    if not charset:
        charset = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789!@#$%^&*"
    pwd = "".join(secrets.choice(charset) for _ in range(length))
    return {"password": pwd, "entropy": calculate_entropy(pwd)}


__all__ = [
    "VERSION", "MARKER", "MARKER_V4", "MARKER_JS", "PBKDF2_ITERATIONS", "WATERMARK_BYTES",
    "to_bytes", "utf8_encode", "utf8_decode", "u8b64", "b64u8", "bytes_to_hex", "hex_to_bytes",
    "constant_time_equal", "normalize_keys",
    "crc32", "md5", "sha1_bytes", "sha256_bytes", "sha512_bytes", "sha1", "sha256", "sha512",
    "digest_all", "hmac_sha256", "pbkdf2_sha256",
    "aes256_gcm_encrypt_pure", "aes256_gcm_decrypt_pure",
    "SC", "derive_compact_key_big", "compact_encrypt", "compact_decrypt",
    "m_enc_legacy", "m_dec_legacy", "aes_gcm_encrypt", "aes_gcm_decrypt",
    "multi_layer_js_encrypt", "multi_layer_v4_encrypt", "multi_layer_v4_decrypt",
    "detect_format", "encrypt_text", "decrypt_text",
    "SalistZip", "pack_files_payload", "unpack_files_payload", "encrypt_files", "decrypt_files",
    "encode_png", "decode_png",
    "add_watermark_rgba", "has_watermark_rgba", "process_image_rgba",
    "encrypt_image_rgba", "decrypt_image_rgba", "encrypt_image_png", "decrypt_image_png",
    "stego_capacity", "stego_embed_rgba", "stego_extract_rgba", "stego_embed_png", "stego_extract_png",
    "generate_key", "calculate_entropy", "generate_password",
]
