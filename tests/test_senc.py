import base64
import hashlib
import hmac
import io
import json
import os
import struct
import subprocess
import unittest
import zipfile
import zlib

import sys
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT_DIR, "senc", "python"))
import senc as S

JS_CORE = os.path.join(ROOT_DIR, "senc", "javascript", "senc.js")


def js_rpc(op: str, params: dict):
    req = json.dumps({"op": op, "params": params})
    proc = subprocess.run(
        ["node", JS_CORE, "--rpc", req],
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"JS RPC failed: {proc.stderr} / {proc.stdout}")
    out = json.loads(proc.stdout)
    assert out["ok"], out
    return out["result"]


class TestSalistCorePython(unittest.TestCase):
    def test_encodings_and_bytes(self):
        for s in ["", "hello", "سلام دنیا 🔐", "🚀👨‍👩‍👧‍👦✨", "\x00\x7f\u0800\uffff"]:
            b = S.utf8_encode(s)
            self.assertEqual(S.utf8_decode(b), s)
        for length in [0, 1, 2, 3, 4, 17, 65, 257]:
            raw = os.urandom(length)
            self.assertEqual(S.b64u8(S.u8b64(raw)), raw)
        self.assertEqual(S.bytes_to_hex(b"\x00\x0f\xff", True), "000FFF")
        self.assertEqual(S.hex_to_bytes("0x000FFF"), b"\x00\x0f\xff")
        self.assertTrue(S.constant_time_equal(b"abc", b"abc"))
        self.assertFalse(S.constant_time_equal(b"abc", b"abd"))

    def test_hashes_and_kdf(self):
        self.assertEqual(S.crc32(b"123456789"), 0xCBF43926)
        self.assertEqual(S.md5(b"abc"), "900150983cd24fb0d6963f7d28e17f72")
        d = S.digest_all(b"abc")
        self.assertEqual(d["sha1"], hashlib.sha1(b"abc").hexdigest())
        self.assertEqual(d["sha256"], hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(d["sha512"], hashlib.sha512(b"abc").hexdigest())
        self.assertEqual(
            S.hmac_sha256(b"Jefe", b"what do ya want for nothing?").hex(),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        )
        self.assertEqual(
            S.pbkdf2_sha256(b"password", b"salt", 4096, 32),
            hashlib.pbkdf2_hmac("sha256", b"password", b"salt", 4096, 32),
        )

    def test_pure_python_aes_gcm_and_v4_interop(self):
        # NIST Test Case 14
        key14 = b"\x00" * 32
        iv14 = b"\x00" * 12
        ct14 = S.aes256_gcm_encrypt_pure(b"", key14, iv14)
        self.assertEqual(ct14.hex(), "530f8afbc74536b9a963b4f1c4cb738b")
        self.assertEqual(S.aes256_gcm_decrypt_pure(ct14, key14, iv14), b"")

        # Accelerated <-> Pure-Python parity across boundary lengths
        for ln in [0, 1, 15, 16, 17, 60, 129]:
            pt = os.urandom(ln)
            keys = ["pw1", "pw2-🔑"]
            c_fast = S.multi_layer_v4_encrypt(pt, keys, iterations=1000, force_pure=False)
            self.assertEqual(S.multi_layer_v4_decrypt(c_fast, keys, iterations=1000, force_pure=True), pt)

            c_pure = S.multi_layer_v4_encrypt(pt, keys, iterations=1000, force_pure=True)
            self.assertEqual(S.multi_layer_v4_decrypt(c_pure, keys, iterations=1000, force_pure=False), pt)

            # Tamper must fail
            bad = bytearray(c_pure)
            bad[-1] ^= 1
            with self.assertRaises(Exception):
                S.multi_layer_v4_decrypt(bytes(bad), keys, iterations=1000, force_pure=True)

    def test_text_all_modes_and_detection(self):
        keys = ["k1-🔑", "0x123456789ABCDEF0", "layer3"]
        samples = ["", "hello", "متن فارسی با ایموجی 🔐🚀", "z" * 1500]
        for txt in samples:
            for fmt in ("compact", "v4"):
                enc = S.encrypt_text(txt, keys, fmt=fmt, iterations=1000)
                self.assertEqual(S.detect_format(enc)["type"], fmt)
                dec = S.decrypt_text(enc, keys, iterations=1000)
                self.assertEqual(dec["text"], txt)
                self.assertTrue(dec["verified"])
                self.assertEqual(dec["format"], fmt)
                # Prefixless
                no_pref = enc.split(":", 1)[1]
                dec2 = S.decrypt_text(no_pref, keys, iterations=1000)
                self.assertEqual(dec2["text"], txt)
                self.assertTrue(dec2["verified"])

        # Legacy & SALISTjs
        leg_keys = [S.generate_key(), "0xABCD1234"]
        enc_leg = S.encrypt_text("Legacy OK سلام", leg_keys, fmt="legacy")
        self.assertEqual(S.detect_format(enc_leg)["type"], "legacy")
        self.assertEqual(S.decrypt_text(enc_leg, leg_keys)["text"], "Legacy OK سلام")

        js_cont = S.multi_layer_js_encrypt(b"JS fallback data", keys)
        self.assertEqual(S.multi_layer_v4_decrypt(js_cont, keys), b"JS fallback data")

        # Wrong key & wrong key order on V4
        enc_v4 = S.encrypt_text("Secret", ["a", "b"], fmt="v4", iterations=1000)
        with self.assertRaises(Exception):
            S.decrypt_text(enc_v4, ["b", "a"], iterations=1000)
        enc_c = S.encrypt_text("Secret", ["a"], fmt="compact")
        self.assertFalse(S.decrypt_text(enc_c, ["wrong"])["verified"])

    def test_files_and_zip_containers(self):
        keys = ["file-k1", "file-k2"]
        raw = os.urandom(8192)
        enc1 = S.encrypt_files([{"name": "گزارش.bin", "data": raw}], keys, iterations=1000)
        self.assertEqual(enc1["outName"], "گزارش.bin.senc")
        dec1 = S.decrypt_files(enc1["container"], keys, iterations=1000)
        self.assertFalse(dec1["isZip"])
        self.assertEqual(dec1["name"], "گزارش.bin")
        self.assertEqual(dec1["data"], raw)

        # Multi-file ZIP + single .salist re-wrap
        files = [
            {"name": "a.txt", "data": b"alpha"},
            {"name": "empty.dat", "data": b""},
            {"name": "ب.bin", "data": os.urandom(2048)},
        ]
        enc_zip = S.encrypt_files(files, keys, iterations=1000)
        self.assertEqual(enc_zip["outName"], "encrypted_archive.senc")
        dec_zip = S.decrypt_files(enc_zip["container"], keys, iterations=1000)
        self.assertTrue(dec_zip["isZip"])
        self.assertEqual(dec_zip["entries"]["a.txt"], b"alpha")
        self.assertEqual(dec_zip["entries"]["empty.dat"], b"")
        self.assertEqual(dec_zip["entries"]["ب.bin"], files[2]["data"])

        # ZIP Deflate created by Python zipfile -> SalistZip.unzip_sync
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("compressed.txt", b"hello " * 200)
        unzipped = S.SencZip.unzip_sync(zbuf.getvalue())
        self.assertEqual(unzipped["compressed.txt"], b"hello " * 200)

    def test_image_and_png_codec_and_stego(self):
        w, h = 320, 240
        rgba = bytearray(w * h * 4)
        for i in range(0, len(rgba), 4):
            rgba[i] = 120
            rgba[i + 1] = 140
            rgba[i + 2] = 160
            rgba[i + 3] = 210
        png = S.encode_png(bytes(rgba), w, h)
        dec_png = S.decode_png(png)
        self.assertEqual((dec_png["width"], dec_png["height"]), (w, h))
        self.assertEqual(dec_png["rgba"], bytes(rgba))

        # Image encrypt/decrypt + watermark
        keys = [S.generate_key(), "ignored-text"]
        enc_img = S.encrypt_image_png(png, keys)
        dec_img = S.decrypt_image_png(enc_img["png"], keys)
        self.assertTrue(dec_img["watermarked"])
        restored = S.decode_png(dec_img["png"])["rgba"]
        for p in range(w * h):
            idx = p * 4
            if p >= 80:
                self.assertEqual(restored[idx], rgba[idx])
            else:
                self.assertLessEqual(abs(restored[idx] - rgba[idx]), 1)
            self.assertEqual(restored[idx + 1], rgba[idx + 1])
            self.assertEqual(restored[idx + 2], rgba[idx + 2])
            self.assertEqual(restored[idx + 3], 210)

        # Stego Block-Contrast + mild noise
        secret = "Python Stego 🔐 پیام مخفی"
        emb = S.stego_embed_png(png, secret, ["sk1", "sk2"])
        self.assertEqual(emb["method"], "block")
        ext = S.stego_extract_png(emb["png"], ["sk1", "sk2"])
        self.assertTrue(ext["found"] and ext["verified"])
        self.assertEqual(ext["text"], secret)

        # Mild +/- 3 noise
        noisy = bytearray(S.decode_png(emb["png"])["rgba"])
        for i in range(0, len(noisy), 4):
            noisy[i] = min(255, noisy[i] + 3)
            noisy[i + 1] = max(0, noisy[i + 1] - 3)
        ext_noisy = S.stego_extract_rgba(bytes(noisy), w, h, ["sk1", "sk2"])
        self.assertTrue(ext_noisy["found"] and ext_noisy["verified"])
        self.assertEqual(ext_noisy["text"], secret)

        # Stego LSB fallback
        sw, sh = 64, 64
        small = bytes([128] * (sw * sh * 4))
        long_secret = "Long LSB payload " * 3
        emb_lsb = S.stego_embed_rgba(small, sw, sh, long_secret, ["k"])
        self.assertEqual(emb_lsb["method"], "lsb")
        ext_lsb = S.stego_extract_rgba(emb_lsb["data"], sw, sh, ["k"])
        self.assertTrue(ext_lsb["found"] and ext_lsb["verified"])
        self.assertEqual(ext_lsb["text"], long_secret)

        # Too small throws
        with self.assertRaises(ValueError):
            S.stego_embed_rgba(bytes(4 * 4 * 4), 4, 4, "too big", ["k"])

    def test_png_paeth_and_indexed_plte(self):
        # Build 2x2 indexed PNG (colorType=3, bitDepth=8) with PLTE + tRNS
        plte = bytes([255, 0, 0, 0, 255, 0, 0, 0, 255, 10, 20, 30])
        trns = bytes([255, 200, 100, 50])
        # Filter 0 on both rows: [0, 0, 1, 0, 2, 3]
        raw = bytes([0, 0, 1, 0, 2, 3])
        ihdr = struct.pack(">IIBBBBB", 2, 2, 8, 3, 0, 0, 0)
        png = (
            b"\x89PNG\r\n\x1a\n"
            + S._png_chunk(b"IHDR", ihdr)
            + S._png_chunk(b"PLTE", plte)
            + S._png_chunk(b"tRNS", trns)
            + S._png_chunk(b"IDAT", zlib.compress(raw))
            + S._png_chunk(b"IEND", b"")
        )
        dec = S.decode_png(png)
        self.assertEqual(
            dec["rgba"],
            bytes([255, 0, 0, 255, 0, 255, 0, 200, 0, 0, 255, 100, 10, 20, 30, 50]),
        )

    def test_security_tools(self):
        keys = {S.generate_key() for _ in range(30)}
        self.assertEqual(len(keys), 30)
        for k in keys:
            self.assertRegex(k, r"^0x[0-9A-F]{32}$")
        pw = S.generate_password(length=20, upper=True, lower=False, numbers=True, symbols=False)
        self.assertEqual(len(pw["password"]), 20)
        self.assertRegex(pw["password"], r"^[A-Z2-9]{20}$")
        self.assertEqual(S.calculate_entropy(""), {"bits": 0, "pct": 0})

    def test_cross_compatibility_python_and_js(self):
        keys = ["CrossKey-🔑", "Layer2!"]
        text = "Python ↔ JS Interop سلام 🔐"

        # 1. Text Compact + V4 (250,000 iter default!)
        py_compact = S.encrypt_text(text, keys, fmt="compact")
        self.assertEqual(js_rpc("text.decrypt", {"payload": py_compact, "keys": keys})["text"], text)

        js_v4 = js_rpc("text.encrypt", {"text": text, "keys": keys, "format": "v4"})["payload"]
        dec_v4 = S.decrypt_text(js_v4, keys)
        self.assertEqual(dec_v4["text"], text)
        self.assertTrue(dec_v4["verified"])

        # 2. Multi-file ZIP container: Python -> JS and JS -> Python
        py_files = S.encrypt_files(
            [{"name": "one.txt", "data": b"111"}, {"name": "two.bin", "data": b"\x00\xff\xaa"}],
            ["fk"],
        )
        js_dec_f = js_rpc("file.decrypt", {"containerBase64": S.u8b64(py_files["container"]), "keys": ["fk"]})
        self.assertTrue(js_dec_f["isZip"])
        self.assertEqual(base64.b64decode(js_dec_f["entries"]["one.txt"]), b"111")
        self.assertEqual(base64.b64decode(js_dec_f["entries"]["two.bin"]), b"\x00\xff\xaa")

        # 3. Image PNG & Stego PNG: Python -> JS and JS -> Python
        w, h = 160, 120
        carrier = bytes([128] * (w * h * 4))
        png = S.encode_png(carrier, w, h)
        js_img = js_rpc("image.encrypt", {"pngBase64": S.u8b64(png), "keys": ["0xCAFEBABE"]})
        py_img_dec = S.decrypt_image_png(base64.b64decode(js_img["pngBase64"]), ["0xCAFEBABE"])
        self.assertTrue(py_img_dec["watermarked"])

        py_stego = S.stego_embed_png(png, "Stego Py->JS 🔐", ["sk"])
        js_ext = js_rpc("stego.extract", {"pngBase64": S.u8b64(py_stego["png"]), "keys": ["sk"]})
        self.assertTrue(js_ext["found"] and js_ext["verified"])
        self.assertEqual(js_ext["text"], "Stego Py->JS 🔐")


if __name__ == "__main__":
    unittest.main(verbosity=2)
