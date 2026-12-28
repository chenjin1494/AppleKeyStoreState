#!/usr/bin/env python3
"""Host ASan+UBSan + ARM64 pure-integer verification for NativeCredentialManager and 24C101 AKS+ACM lifecycle."""
from pathlib import Path
import ctypes
import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


# ---- Independent Reference Implementations (OpenSSL 3.x libcrypto + Pure-Python NIST SP 800-38D / RFC 5869) ----

def ref_hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out = bytearray()
    prev = b""
    counter = 1
    while len(out) < length:
        prev = hmac.new(prk, prev + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(prev)
        counter += 1
    return bytes(out[:length])


# Pure-Python AES-256 (FIPS 197) + GHASH / GCM (NIST SP 800-38D) independent reference.
_AES_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1b) & 0xff if (a & 0x80) else (a << 1)


def _aes256_expand(key: bytes) -> list[bytes]:
    assert len(key) == 32
    w = [list(key[i:i + 4]) for i in range(0, 32, 4)]
    rcon = 1
    for i in range(8, 60):
        t = list(w[i - 1])
        if i % 8 == 0:
            t = [_AES_SBOX[t[1]] ^ rcon, _AES_SBOX[t[2]], _AES_SBOX[t[3]], _AES_SBOX[t[0]]]
            rcon = _xtime(rcon)
        elif i % 8 == 4:
            t = [_AES_SBOX[b] for b in t]
        w.append([w[i - 8][j] ^ t[j] for j in range(4)])
    return [bytes(sum(w[r * 4:(r + 1) * 4], [])) for r in range(15)]


def _aes256_encrypt_block(rks: list[bytes], blk: bytes) -> bytes:
    s = [blk[i] ^ rks[0][i] for i in range(16)]
    for r in range(1, 15):
        s = [_AES_SBOX[b] for b in s]
        s = [s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3],
             s[8], s[13], s[2], s[7], s[12], s[1], s[6], s[11]]
        if r < 14:
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                t = a0 ^ a1 ^ a2 ^ a3
                s[i] ^= t ^ _xtime(a0 ^ a1)
                s[i + 1] ^= t ^ _xtime(a1 ^ a2)
                s[i + 2] ^= t ^ _xtime(a2 ^ a3)
                s[i + 3] ^= t ^ _xtime(a3 ^ a0)
        rk = rks[r]
        s = [s[i] ^ rk[i] for i in range(16)]
    return bytes(s)


def _ghash_mul_int(x: int, h: int) -> int:
    z = 0
    v = h
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        lsb = v & 1
        v >>= 1
        if lsb:
            v ^= 0xe1000000000000000000000000000000
    return z


def _ghash_bytes(h_int: int, data: bytes) -> bytes:
    y = 0
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16].ljust(16, b"\x00")
        y = _ghash_mul_int(y ^ int.from_bytes(chunk, "big"), h_int)
    return y.to_bytes(16, "big")


def py_aes256_gcm_encrypt(key: bytes, iv: bytes, plain: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    rks = _aes256_expand(key)
    h_int = int.from_bytes(_aes256_encrypt_block(rks, b"\x00" * 16), "big")
    if len(iv) == 12:
        j0 = iv + b"\x00\x00\x00\x01"
    else:
        pad = (-len(iv)) % 16
        j0 = _ghash_bytes(h_int, iv + b"\x00" * (pad + 8) + (len(iv) * 8).to_bytes(8, "big"))
    ctr_prefix = j0[:12]
    ctr_val = int.from_bytes(j0[12:], "big")
    ct = bytearray()
    for off in range(0, len(plain), 16):
        ctr_val = (ctr_val + 1) & 0xffffffff
        ks = _aes256_encrypt_block(rks, ctr_prefix + ctr_val.to_bytes(4, "big"))
        chunk = plain[off:off + 16]
        ct.extend(a ^ b for a, b in zip(chunk, ks))
    ct_bytes = bytes(ct)
    pad_a = (-len(aad)) % 16
    pad_c = (-len(ct_bytes)) % 16
    s_in = aad + b"\x00" * pad_a + ct_bytes + b"\x00" * pad_c
    s_in += (len(aad) * 8).to_bytes(8, "big") + (len(ct_bytes) * 8).to_bytes(8, "big")
    s = _ghash_bytes(h_int, s_in)
    ej0 = _aes256_encrypt_block(rks, j0)
    tag = bytes(a ^ b for a, b in zip(s, ej0))
    return ct_bytes, tag


def py_aes256_gcm_decrypt(key: bytes, iv: bytes, ct: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    rks = _aes256_expand(key)
    h_int = int.from_bytes(_aes256_encrypt_block(rks, b"\x00" * 16), "big")
    if len(iv) == 12:
        j0 = iv + b"\x00\x00\x00\x01"
    else:
        pad = (-len(iv)) % 16
        j0 = _ghash_bytes(h_int, iv + b"\x00" * (pad + 8) + (len(iv) * 8).to_bytes(8, "big"))
    pad_a = (-len(aad)) % 16
    pad_c = (-len(ct)) % 16
    s_in = aad + b"\x00" * pad_a + ct + b"\x00" * pad_c
    s_in += (len(aad) * 8).to_bytes(8, "big") + (len(ct) * 8).to_bytes(8, "big")
    s = _ghash_bytes(h_int, s_in)
    ej0 = _aes256_encrypt_block(rks, j0)
    expected_tag = bytes(a ^ b for a, b in zip(s, ej0))
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("GCM tag mismatch")
    ctr_prefix = j0[:12]
    ctr_val = int.from_bytes(j0[12:], "big")
    pt = bytearray()
    for off in range(0, len(ct), 16):
        ctr_val = (ctr_val + 1) & 0xffffffff
        ks = _aes256_encrypt_block(rks, ctr_prefix + ctr_val.to_bytes(4, "big"))
        chunk = ct[off:off + 16]
        pt.extend(a ^ b for a, b in zip(chunk, ks))
    return bytes(pt)


def _load_openssl_libcrypto():
    candidates = [
        "/opt/local/libexec/openssl3/lib/libcrypto.3.dylib",
        "/opt/local/lib/libcrypto.3.dylib",
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib",
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib",
    ]
    for path in candidates:
        if os.path.exists(path):
            lib = ctypes.CDLL(path)
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
            lib.EVP_EncryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
            lib.EVP_DecryptInit_ex.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
            lib.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]
            lib.EVP_EncryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
            lib.EVP_DecryptUpdate.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int]
            lib.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
            lib.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            return lib, path
    return None, None


_OPENSSL_LIB, _OPENSSL_PATH = _load_openssl_libcrypto()


def openssl_aes256_gcm_encrypt(key: bytes, iv: bytes, plain: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    assert _OPENSSL_LIB is not None
    ctx = _OPENSSL_LIB.EVP_CIPHER_CTX_new()
    assert ctx
    try:
        assert _OPENSSL_LIB.EVP_EncryptInit_ex(ctx, _OPENSSL_LIB.EVP_aes_256_gcm(), None, None, None) == 1
        assert _OPENSSL_LIB.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(iv), None) == 1  # EVP_CTRL_GCM_SET_IVLEN
        assert _OPENSSL_LIB.EVP_EncryptInit_ex(ctx, None, None, key, iv) == 1
        outl = ctypes.c_int(0)
        if aad:
            assert _OPENSSL_LIB.EVP_EncryptUpdate(ctx, None, ctypes.byref(outl), aad, len(aad)) == 1
        ct_buf = ctypes.create_string_buffer(len(plain) + 16)
        if plain:
            assert _OPENSSL_LIB.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(outl), plain, len(plain)) == 1
            ct_len = outl.value
        else:
            ct_len = 0
        f_buf = ctypes.create_string_buffer(16)
        f_outl = ctypes.c_int(0)
        assert _OPENSSL_LIB.EVP_EncryptFinal_ex(ctx, f_buf, ctypes.byref(f_outl)) == 1
        assert f_outl.value == 0
        tag = ctypes.create_string_buffer(16)
        assert _OPENSSL_LIB.EVP_CIPHER_CTX_ctrl(ctx, 0x10, 16, tag) == 1  # EVP_CTRL_GCM_GET_TAG
        return ct_buf.raw[:ct_len], tag.raw
    finally:
        _OPENSSL_LIB.EVP_CIPHER_CTX_free(ctx)


def openssl_aes256_gcm_decrypt(key: bytes, iv: bytes, ct: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    assert _OPENSSL_LIB is not None
    ctx = _OPENSSL_LIB.EVP_CIPHER_CTX_new()
    assert ctx
    try:
        assert _OPENSSL_LIB.EVP_DecryptInit_ex(ctx, _OPENSSL_LIB.EVP_aes_256_gcm(), None, None, None) == 1
        assert _OPENSSL_LIB.EVP_CIPHER_CTX_ctrl(ctx, 0x9, len(iv), None) == 1
        assert _OPENSSL_LIB.EVP_DecryptInit_ex(ctx, None, None, key, iv) == 1
        outl = ctypes.c_int(0)
        if aad:
            assert _OPENSSL_LIB.EVP_DecryptUpdate(ctx, None, ctypes.byref(outl), aad, len(aad)) == 1
        pt_buf = ctypes.create_string_buffer(len(ct) + 16)
        if ct:
            assert _OPENSSL_LIB.EVP_DecryptUpdate(ctx, pt_buf, ctypes.byref(outl), ct, len(ct)) == 1
            pt_len = outl.value
        else:
            pt_len = 0
        tag_buf = ctypes.create_string_buffer(tag, 16)
        assert _OPENSSL_LIB.EVP_CIPHER_CTX_ctrl(ctx, 0x11, 16, tag_buf) == 1  # EVP_CTRL_GCM_SET_TAG
        f_buf = ctypes.create_string_buffer(16)
        f_outl = ctypes.c_int(0)
        rc = _OPENSSL_LIB.EVP_DecryptFinal_ex(ctx, f_buf, ctypes.byref(f_outl))
        if rc != 1:
            raise ValueError("OpenSSL GCM tag verification failed")
        return pt_buf.raw[:pt_len]
    finally:
        _OPENSSL_LIB.EVP_CIPHER_CTX_free(ctx)


def acm_transport_encrypt(ver: int, handle: bytes, seed: bytes, plain: bytes, iv: bytes | None = None) -> bytes:
    assert len(handle) == 16 and len(seed) == 32
    if iv is None:
        iv = os.urandom(16)
    assert len(iv) == 16
    if ver == 2:
        key = ref_hkdf_sha256(seed, handle, b"acm_transport", 32)
    elif ver == 1:
        key = ref_hkdf_sha256(seed, b"", handle, 32)
    else:
        raise ValueError(f"unsupported ver {ver}")
    ct_py, tag_py = py_aes256_gcm_encrypt(key, iv, plain)
    if _OPENSSL_LIB is not None:
        ct_ossl, tag_ossl = openssl_aes256_gcm_encrypt(key, iv, plain)
        assert ct_py == ct_ossl and tag_py == tag_ossl
    return (b"\x02" if ver == 2 else b"") + iv + ct_py + tag_py


def acm_transport_decrypt(ver: int, handle: bytes, seed: bytes, blob: bytes) -> bytes:
    assert len(handle) == 16 and len(seed) == 32
    if ver == 2:
        assert len(blob) >= 33 and blob[0] == 2
        iv = blob[1:17]
        ct = blob[17:-16]
        tag = blob[-16:]
        key = ref_hkdf_sha256(seed, handle, b"acm_transport", 32)
    elif ver == 1:
        assert len(blob) >= 32
        iv = blob[0:16]
        ct = blob[16:-16]
        tag = blob[-16:]
        key = ref_hkdf_sha256(seed, b"", handle, 32)
    else:
        raise ValueError(f"unsupported ver {ver}")
    pt_py = py_aes256_gcm_decrypt(key, iv, ct, tag)
    if _OPENSSL_LIB is not None:
        pt_ossl = openssl_aes256_gcm_decrypt(key, iv, ct, tag)
        assert pt_py == pt_ossl
    return pt_py


def generate_crypto_vectors_header() -> str:
    """Build cross-checked RFC 5869 + NIST SP 800-38D + OpenSSL 16-byte-IV vectors."""
    # Cross-check pure-Python vs OpenSSL 3.x across 12B, 8B, 16B, and 60B IVs.
    nist_vectors = [
        # NIST SP 800-38D / GCM Spec Test Case 13 (AES-256, 96-bit IV, empty PT/AAD)
        ("nist_tc13",
         "0000000000000000000000000000000000000000000000000000000000000000",
         "000000000000000000000000", "", "",
         "", "530f8afbc74536b9a963b4f1c4cb738b"),
        # Test Case 14 (AES-256, 96-bit IV, 16-byte zero PT)
        ("nist_tc14",
         "0000000000000000000000000000000000000000000000000000000000000000",
         "000000000000000000000000", "00000000000000000000000000000000", "",
         "cea7403d4d606b6e074ec5d3baf39d18", "d0d1c8a799996bf0265b98b5d48ab919"),
        # Test Case 16 (AES-256, 96-bit IV, 60-byte PT + 20-byte AAD)
        ("nist_tc16",
         "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
         "cafebabefacedbaddecaf888",
         "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
         "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
         "feedfacedeadbeeffeedfacedeadbeefabaddad2",
         "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa"
         "8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
         "76fc6ece0f4e1768cddf8853bb2d551b"),
        # Test Case 17 (AES-256, 64-bit / 8-byte IV != 12 -> GHASH J0 derivation!)
        ("nist_tc17",
         "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
         "cafebabefacedbad",
         "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
         "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
         "feedfacedeadbeeffeedfacedeadbeefabaddad2",
         "c3762df1ca787d32ae47c13bf19844cbaf1ae14d0b976afac52ff7d79bba9de0"
         "feb582d33934a4f0954cc2363bc73f7862ac430e64abe499f47c9b1f",
         "3a337dbf46a792c45e454913fe2ea8f2"),
        # Test Case 18 (AES-256, 480-bit / 60-byte IV != 12 -> multi-block GHASH J0 derivation!)
        ("nist_tc18",
         "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
         "9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728"
         "c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b",
         "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
         "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
         "feedfacedeadbeeffeedfacedeadbeefabaddad2",
         "5a8def2f0c9e53f1f75d7853659e2a20eeb2b22aafde6419a058ab4f6f746bf4"
         "0fc0c3b780f244452da3ebf1c5d82cdea2418997200ef82e44ae7e3f",
         "a44a8266ee1c8eb0c8b5d4cf5ae9f19a"),
    ]
    for name, kh, ivh, pth, aadh, cth, tagh in nist_vectors:
        ct, tag = py_aes256_gcm_encrypt(bytes.fromhex(kh), bytes.fromhex(ivh), bytes.fromhex(pth), bytes.fromhex(aadh))
        assert ct.hex() == cth and tag.hex() == tagh, f"{name} pure-Python mismatch"
        if _OPENSSL_LIB is not None:
            ct2, tag2 = openssl_aes256_gcm_encrypt(bytes.fromhex(kh), bytes.fromhex(ivh), bytes.fromhex(pth), bytes.fromhex(aadh))
            assert ct2.hex() == cth and tag2.hex() == tagh, f"{name} OpenSSL mismatch"

    # Apple acm_transport 16-byte IV vectors (0 B, 6 B "123456", 16 B, 31 B, 64 B, plus AAD case).
    iv16_cases = [
        ("iv16_empty", bytes(range(32)), bytes(range(0x10, 0x20)), b"", b""),
        ("iv16_pin6", bytes(range(32)), bytes(range(0x10, 0x20)), b"123456", b""),
        ("iv16_blk16", bytes(range(0xa0, 0xc0)), bytes(range(0xf0, 0x100)), bytes(range(16)), b""),
        ("iv16_len31", hashlib.sha256(b"k31").digest(), hashlib.sha256(b"iv31").digest()[:16],
         b"LongPasscode-With-31-UTF8-Bytes", b""),
        ("iv16_len64_aad", hashlib.sha256(b"k64").digest(), hashlib.sha256(b"iv64").digest()[:16],
         bytes((i * 7 + 3) & 0xff for i in range(64)), b"extra-aad-header-bytes"),
    ]
    all_gcm = list(nist_vectors)
    for name, k, iv, pt, aad in iv16_cases:
        ct, tag = py_aes256_gcm_encrypt(k, iv, pt, aad)
        if _OPENSSL_LIB is not None:
            ct2, tag2 = openssl_aes256_gcm_encrypt(k, iv, pt, aad)
            assert ct == ct2 and tag == tag2, f"{name} pure-Python vs OpenSSL mismatch"
            assert openssl_aes256_gcm_decrypt(k, iv, ct2, tag2, aad) == pt
        all_gcm.append((name, k.hex(), iv.hex(), pt.hex(), aad.hex(), ct.hex(), tag.hex()))

    # RFC 5869 HKDF-SHA256 Test Cases 1 & 3 + Apple acm_transport v2 & v1 exact KDF vectors.
    seed_sample = bytes(range(0x21, 0x41))
    handle_sample = bytes(range(0x81, 0x91))
    hkdf_cases = [
        ("rfc5869_tc1",
         "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
         "000102030405060708090a0b0c",
         "f0f1f2f3f4f5f6f7f8f9",
         "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"),
        ("rfc5869_tc3",
         "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
         "", "",
         "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"),
        ("acm_v2_kdf",
         seed_sample.hex(), handle_sample.hex(), b"acm_transport".hex(),
         ref_hkdf_sha256(seed_sample, handle_sample, b"acm_transport", 32).hex()),
        ("acm_v1_kdf",
         seed_sample.hex(), "", handle_sample.hex(),
         ref_hkdf_sha256(seed_sample, b"", handle_sample, 32).hex()),
    ]
    for name, ikmh, salth, infoh, okmh in hkdf_cases:
        got = ref_hkdf_sha256(bytes.fromhex(ikmh), bytes.fromhex(salth), bytes.fromhex(infoh), len(bytes.fromhex(okmh)))
        assert got.hex() == okmh, f"{name} HKDF self-check mismatch"

    lines = [
        "#pragma once",
        "struct GcmVec { const char *name; const char *key; const char *iv; const char *pt; const char *aad; const char *ct; const char *tag; };",
        "static const GcmVec kGcmVectors[] = {",
    ]
    for name, kh, ivh, pth, aadh, cth, tagh in all_gcm:
        lines.append(f'    {{"{name}", "{kh}", "{ivh}", "{pth}", "{aadh}", "{cth}", "{tagh}"}},')
    lines.append("};")
    lines.append("struct HkdfVec { const char *name; const char *ikm; const char *salt; const char *info; const char *okm; };")
    lines.append("static const HkdfVec kHkdfVectors[] = {")
    for name, ikmh, salth, infoh, okmh in hkdf_cases:
        lines.append(f'    {{"{name}", "{ikmh}", "{salth}", "{infoh}", "{okmh}"}},')
    lines.append("};")
    return "\n".join(lines) + "\n"


def write_iokit_stubs(work: Path) -> None:
    (work / "IOKit").mkdir(exist_ok=True)
    (work / "IOKit/IOService.h").write_text(r'''
#pragma once
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
using UInt32 = uint32_t;
using task_t = void *;
using IOReturn = int;
constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnNotReady = -7;
constexpr IOReturn kIOReturnBadArgument = -8;
constexpr IOReturn kIOReturnNoSpace = -9;
constexpr IOReturn kIOReturnNoMemory = -10;
constexpr IOReturn kIOReturnError = -11;
constexpr IOReturn kIOReturnVMError = -12;
class OSDictionary {};
class OSObject { public: virtual ~OSObject() = default; void release() { delete this; } };
class IOMemoryDescriptor {
public:
    uint8_t bytes[8192] = {};
    size_t length = 4096;
    int wireCount = 0;
    unsigned prepares = 0, completes = 0;
    size_t getLength() const { return length; }
    IOReturn prepare() { ++wireCount; ++prepares; return kIOReturnSuccess; }
    IOReturn complete() { assert(wireCount > 0); --wireCount; ++completes; return kIOReturnSuccess; }
    size_t readBytes(size_t offset, void *p, size_t n) const {
        assert(wireCount > 0);
        if (offset + n > length) return 0;
        memcpy(p, bytes + offset, n);
        return n;
    }
    size_t writeBytes(size_t offset, const void *p, size_t n) {
        assert(wireCount > 0);
        if (offset + n > sizeof bytes) return 0;
        memcpy(bytes + offset, p, n);
        return n;
    }
};
class IOService : public OSObject {
public:
    unsigned publications = 0;
    virtual bool start(IOService *) { return true; }
    virtual void stop(IOService *) {}
    void setName(const char *) {}
    bool setProperty(const char *, bool) { return true; }
    bool setProperty(const char *, const char *) { return true; }
    void registerService() { ++publications; }
    virtual IOReturn newUserClient(task_t, void *, UInt32, OSDictionary *, class IOUserClient **) { return kIOReturnError; }
    virtual IOReturn newUserClient(task_t, void *, UInt32, class IOUserClient **) { return kIOReturnError; }
};
#define OSDeclareDefaultStructors(c) public: virtual ~c() override = default;
#define OSDefineMetaClassAndStructors(c, b)
''')
    (work / "IOKit/IOUserClient.h").write_text(r'''
#pragma once
#include "IOService.h"
struct IOExternalMethodDispatch {};
struct IOExternalMethodArguments {
    const uint64_t *scalarInput = nullptr;
    uint32_t scalarInputCount = 0;
    uint64_t *scalarOutput = nullptr;
    uint32_t scalarOutputCount = 0;
    void *structureOutput = nullptr;
    uint32_t structureOutputSize = 0;
    IOMemoryDescriptor *structureOutputDescriptor = nullptr;
    uint32_t structureOutputDescriptorSize = 0;
    const void *structureInput = nullptr;
    uint32_t structureInputSize = 0;
    IOMemoryDescriptor *structureInputDescriptor = nullptr;
};
class IOUserClient : public IOService {
public:
    bool terminated = false;
    virtual bool initWithTask(task_t, void *, UInt32, OSDictionary *) { return true; }
    bool attach(IOService *) { return true; }
    void detach(IOService *) {}
    void terminate() { terminated = true; }
    virtual IOReturn clientClose() { return kIOReturnSuccess; }
    virtual IOReturn externalMethod(uint32_t, IOExternalMethodArguments *, IOExternalMethodDispatch * = nullptr,
                                    OSObject * = nullptr, void * = nullptr) { return kIOReturnError; }
};
''')


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="acm-host-test-") as td:
        work = Path(td)
        write_iokit_stubs(work)

        (work / "host_callbacks.cpp").write_text(r'''
#include <cassert>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <vector>
#include "NativeKeyStoreCrypto.h"

static uint8_t gDisk[2][4096];
static uint64_t gClock = 5000;
static std::mutex gKbMutex;
static std::mutex gAcmMutex;
static const uint8_t gId[8] = {0x24, 0xc1, 0x01, 0xde, 0xad, 0xbe, 0xef, 0x42};
static std::vector<uint32_t> gMessages;

extern "C" {
volatile uint32_t native_acm_opens = 0, native_acm_calls = 0, native_acm_contexts = 0, native_acm_last_op = 0;
volatile uint32_t native_acm_note_verified = 0, native_acm_clear_verified = 0;
volatile int32_t native_acm_last_rc = 0;

const uint8_t *test_get_slot(uint32_t idx) { return gDisk[idx]; }
void test_clear_messages(void) { gMessages.clear(); }
size_t test_message_count(void) { return gMessages.size(); }
uint32_t test_message_at(size_t i) { return gMessages[i]; }
void test_advance_clock(uint64_t sec) { gClock += sec; }

void native_aks_notify_clients(uint32_t msgType) { gMessages.push_back(msgType); }
void native_aks_keybag_lock(void) { gKbMutex.lock(); }
void native_aks_keybag_unlock(void) { gKbMutex.unlock(); }
void native_acm_host_lock(void) { gAcmMutex.lock(); }
void native_acm_host_unlock(void) { gAcmMutex.unlock(); }
uint64_t native_acm_host_now_seconds(void) { return gClock; }
int native_aks_keybag_copyin(uint64_t uaddr, void *dst, size_t len) {
    if (!uaddr || !dst) return 14;
    memcpy(dst, reinterpret_cast<const void *>(static_cast<uintptr_t>(uaddr)), len);
    return 0;
}
void native_keyevents_open_refused(void) { assert(false); }
bool native_aks_state_enabled(void) { return true; }
uint32_t native_aks_lock_state(void) { return 3; }
int native_aks_keybag_enabled(void) { return 1; }
int native_aks_passcode_reset(void) { return 0; }
int native_aks_ref_key_enabled(void) { return 1; }
uint64_t native_aks_keybag_now_seconds(void) { return gClock; }
bool native_aks_keybag_write_slot(uint32_t idx, const uint8_t data[4096]) {
    if (idx > 1) return false;
    memcpy(gDisk[idx], data, 4096);
    return true;
}
void *native_aks_keybag_alloc_scratch(size_t bytes) { return calloc(1, bytes); }
void native_aks_keybag_free_scratch(void *ptr, size_t bytes) {
    unixnu::aks_crypto::wipeMemory(ptr, bytes);
    free(ptr);
}
void native_aks_call(uint32_t, int32_t) {}
void native_aks_opened(void) {}
size_t native_aks_device_id(uint8_t *out, size_t cap) {
    if (cap < sizeof gId) return 0;
    memcpy(out, gId, sizeof gId);
    return sizeof gId;
}
}
''')

        (work / "test_acm_aks_24c101.cpp").write_text(r'''
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <map>
#include <string>
#include <vector>
#include "IOKit/IOService.h"
#include "IOKit/IOUserClient.h"
#include "NativeCredentialManager.h"
#include "NativeKeyStoreCrypto.h"
#include "NativeKeyStoreRefKey.h"

extern "C" {
IOService *native_keyevents_allocate(void);
IOService *native_acm_allocate(void);
int native_acm_is_active(void);
int32_t native_acm_copy_passcode(const uint8_t handle[16], uint8_t *out, size_t *ioLen);
int32_t native_aks_keybag_load_slots(const uint8_t *slot0, const uint8_t *slot1);
const uint8_t *test_get_slot(uint32_t idx);
void test_clear_messages(void);
size_t test_message_count(void);
uint32_t test_message_at(size_t i);
void test_advance_clock(uint64_t sec);
extern volatile uint32_t native_acm_opens, native_acm_calls, native_acm_contexts;
extern volatile uint32_t native_acm_note_verified, native_acm_clear_verified;
}

static void pushLe32(std::vector<uint8_t> &v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>((x >> (8 * i)) & 0xffu));
}
static uint32_t readLe32(const uint8_t *p) { return unixnu::aks_crypto::loadLe32(p); }
static uint64_t readLe64(const uint8_t *p) { return unixnu::aks_crypto::loadLe64(p); }

static std::vector<uint8_t> makeDrcs(uint8_t op, const std::vector<uint8_t> &payload = {}, uint8_t sub = 0) {
    std::vector<uint8_t> req;
    pushLe32(req, unixnu::acm::kCmdMagic);
    req.push_back(op);
    req.push_back(sub);
    req.push_back(0);
    req.push_back(unixnu::acm::kCmdVersion);
    req.insert(req.end(), payload.begin(), payload.end());
    return req;
}

static int32_t callAcm(IOUserClient *uc, const std::vector<uint8_t> &req,
                       std::vector<uint8_t> &resp, size_t outCap = 4096, bool useOol = false) {
    resp.clear();
    if (useOol) {
        IOMemoryDescriptor inDesc, outDesc;
        inDesc.length = req.size();
        memcpy(inDesc.bytes, req.data(), req.size());
        outDesc.length = outCap;
        IOExternalMethodArguments a;
        a.structureInputDescriptor = &inDesc;
        a.structureOutputDescriptor = &outDesc;
        IOReturn rc = uc->externalMethod(0, &a);
        assert(inDesc.wireCount == 0 && outDesc.wireCount == 0);
        if (rc == 0) resp.assign(outDesc.bytes, outDesc.bytes + a.structureOutputDescriptorSize);
        return static_cast<int32_t>(rc);
    }
    std::vector<uint8_t> out(outCap);
    IOExternalMethodArguments a;
    a.structureInput = req.data();
    a.structureInputSize = static_cast<uint32_t>(req.size());
    a.structureOutput = outCap ? out.data() : nullptr;
    a.structureOutputSize = static_cast<uint32_t>(outCap);
    IOReturn rc = uc->externalMethod(0, &a);
    if (rc == 0) resp.assign(out.begin(), out.begin() + a.structureOutputSize);
    return static_cast<int32_t>(rc);
}

static std::vector<uint8_t> makePassphraseCredPayload(const uint8_t handle[16], uint32_t purpose,
                                                      const std::string &pass, uint32_t scope) {
    std::vector<uint8_t> p(handle, handle + 16);
    pushLe32(p, unixnu::acm::kCredTypePassphrase);
    pushLe32(p, 0);  // field_04
    pushLe32(p, 0);  // field_08
    pushLe32(p, 0);  // prop5
    p.insert(p.end(), 12, 0);
    pushLe32(p, 0x88);  // dataLen
    pushLe32(p, purpose);
    pushLe32(p, static_cast<uint32_t>(pass.size()));
    p.insert(p.end(), pass.begin(), pass.end());
    p.insert(p.end(), 0x80 - pass.size(), 0);
    pushLe32(p, scope);
    assert(p.size() == 0xbc);
    return p;
}

static std::vector<uint8_t> makeVerifyPolicyPayload(const uint8_t handle[16], const std::string &policy,
                                                    uint8_t preflight = 0, uint32_t options = 0) {
    std::vector<uint8_t> p(handle, handle + 16);
    p.insert(p.end(), policy.begin(), policy.end());
    p.push_back(0);
    p.push_back(preflight);
    pushLe32(p, options);
    pushLe32(p, 0);  // 0 params
    return p;
}

static bool decodeDerInts(const uint8_t *p, size_t n, std::map<std::string, int64_t> &ints) {
    ints.clear();
    size_t i = 0;
    auto readLen = [&](size_t &l) {
        if (i >= n) return false;
        uint8_t b = p[i++];
        if (b < 0x80) { l = b; return true; }
        if (b != 0x81 || i >= n) return false;
        l = p[i++];
        return true;
    };
    if (n < 2 || p[i++] != 0x31) return false;
    size_t total = 0;
    if (!readLen(total) || i + total != n) return false;
    while (i < n) {
        if (p[i++] != 0x30) return false;
        size_t sl = 0;
        if (!readLen(sl) || i + sl > n) return false;
        size_t end = i + sl;
        if (p[i++] != 0x0c) return false;
        size_t kl = 0;
        if (!readLen(kl) || i + kl > end) return false;
        std::string key(reinterpret_cast<const char *>(p + i), kl);
        i += kl;
        if (i >= end) return false;
        uint8_t tag = p[i++];
        size_t vl = 0;
        if (!readLen(vl) || i + vl != end) return false;
        if (tag == 0x02) {
            int64_t v = static_cast<int8_t>(p[i]);
            for (size_t k = 1; k < vl; ++k) v = (v << 8) | p[i + k];
            ints[key] = v;
        }
        i = end;
    }
    return true;
}

static std::vector<uint8_t> pack24C101Verify(const void *item0, uint32_t len0) {
    // 24C101 _aks_pack_data wire format: u32 count (2) + rec0 + rec1 (empty).
    std::vector<uint8_t> out;
    pushLe32(out, 2);
    pushLe32(out, len0);
    const auto *b = static_cast<const uint8_t *>(item0);
    out.insert(out.end(), b, b + len0);
    uint32_t pad = (-len0) & 3u;
    out.insert(out.end(), pad, 0);
    pushLe32(out, 0);
    return out;
}

static std::vector<uint8_t> derTlv(uint8_t tag, const uint8_t *d, size_t l) {
    std::vector<uint8_t> o;
    o.push_back(tag);
    if (l < 0x80) o.push_back(static_cast<uint8_t>(l));
    else { o.push_back(0x81); o.push_back(static_cast<uint8_t>(l)); }
    o.insert(o.end(), d, d + l);
    return o;
}
static std::vector<uint8_t> derUtf8(const std::string &s) {
    return derTlv(0x0c, reinterpret_cast<const uint8_t *>(s.data()), s.size());
}
static std::vector<uint8_t> derInt(int64_t v) {
    uint8_t raw[16];
    unixnu::aks_refkey::DerBuf b{raw, sizeof raw};
    unixnu::aks_refkey::writeInt(b, v);
    assert(b.ok);
    return std::vector<uint8_t>(raw, raw + b.len);
}
static std::vector<uint8_t> derBool(uint8_t v) { return derTlv(0x01, &v, 1); }
static std::vector<uint8_t> derOctet(const std::vector<uint8_t> &v) { return derTlv(0x04, v.data(), v.size()); }
static std::vector<uint8_t> derDict(std::vector<std::pair<std::string, std::vector<uint8_t>>> kvs) {
    std::vector<std::vector<uint8_t>> elems;
    for (const auto &kv : kvs) {
        auto pair = derUtf8(kv.first);
        pair.insert(pair.end(), kv.second.begin(), kv.second.end());
        elems.push_back(derTlv(0x30, pair.data(), pair.size()));
    }
    std::sort(elems.begin(), elems.end());
    std::vector<uint8_t> body;
    for (const auto &e : elems) body.insert(body.end(), e.begin(), e.end());
    return derTlv(0x31, body.data(), body.size());
}

static std::map<std::string, int64_t> queryDeviceState(IOUserClient *aks) {
    uint64_t in[1] = {0};
    uint8_t buf[256] = {};
    IOExternalMethodArguments a;
    a.scalarInput = in;
    a.scalarInputCount = 1;
    a.structureOutput = buf;
    a.structureOutputSize = sizeof buf;
    assert(aks->externalMethod(17, &a) == kIOReturnSuccess);
    std::map<std::string, int64_t> m;
    assert(decodeDerInts(buf, a.structureOutputSize, m));
    return m;
}

int main() {
    auto *aksSvc = native_keyevents_allocate();
    auto *acmSvc = native_acm_allocate();
    assert(aksSvc->start(nullptr));
    assert(acmSvc->start(nullptr));
    assert(native_acm_is_active() == 1);

    IOUserClient *aks = nullptr;
    IOUserClient *acm = nullptr;
    assert(aksSvc->newUserClient(nullptr, nullptr, 0, nullptr, &aks) == kIOReturnSuccess && aks);
    assert(acmSvc->newUserClient(nullptr, nullptr, 0, nullptr, &acm) == kIOReturnSuccess && acm);
    assert(native_acm_opens == 1);

    // Load empty dual slots -> clean passwordless state (sls=3, ss=6).
    assert(native_aks_keybag_load_slots(test_get_slot(0), test_get_slot(1)) == 0);
    auto st0 = queryDeviceState(aks);
    assert(st0["sls"] == 3 && st0["ss"] == 6 && st0["sb"] == 0 && st0["sfa"] == 0);

    // 1. ACM sel 1 (DoubleClick) & sel 2 (LoggingLevel default 0x28 -> set via 0x0a -> 0x10).
    {
        uint64_t out1[1] = {99};
        IOExternalMethodArguments a1;
        a1.scalarOutput = out1;
        a1.scalarOutputCount = 1;
        assert(acm->externalMethod(1, &a1) == kIOReturnSuccess && out1[0] == 0);
        assert(acm->externalMethod(2, &a1) == kIOReturnSuccess && out1[0] == 0x28);
        std::vector<uint8_t> resp;
        assert(callAcm(acm, makeDrcs(0x0a, {}, 0x10), resp, 0) == 0);
        assert(acm->externalMethod(2, &a1) == kIOReturnSuccess && out1[0] == 0x10);
    }

    // 2. ACM ContextCreate: 0x01 (17 B), 0x24 & 0x34 (21 B: [16]=u8 flags, [17..20]=u32 tracking), 0x25 (9 B), 0x12 (5 B).
    std::vector<uint8_t> resp;
    assert(callAcm(acm, makeDrcs(0x01), resp) == 0 && resp.size() == 17);
    uint8_t hLegacy[16];
    memcpy(hLegacy, resp.data(), 16);

    assert(callAcm(acm, makeDrcs(0x24), resp, 4096, true) == 0 && resp.size() == 21);
    uint8_t h1[16];
    memcpy(h1, resp.data(), 16);
    assert(resp[16] == 0);
    uint32_t tracking1 = readLe32(resp.data() + 17);
    assert(tracking1 >= 2);

    assert(callAcm(acm, makeDrcs(0x34), resp) == 0 && resp.size() == 21);
    uint8_t h2[16];
    memcpy(h2, resp.data(), 16);
    assert(readLe32(resp.data() + 17) > tracking1);

    std::vector<uint8_t> h1Vec(h1, h1 + 16);
    assert(callAcm(acm, makeDrcs(0x25, h1Vec), resp) == 0 && resp.size() == 9);
    assert(readLe32(resp.data()) == 1 && resp[4] == 0 && readLe32(resp.data() + 5) == tracking1);
    assert(callAcm(acm, makeDrcs(0x12, h1Vec), resp) == 0 && resp.size() == 5);
    assert(readLe32(resp.data()) == 1 && resp[4] == 0);

    // 0x2e ContextGetInfo -> 12 B (valid=1 + tracking).
    {
        std::vector<uint8_t> gi;
        pushLe32(gi, 1);
        gi.insert(gi.end(), h1, h1 + 16);
        pushLe32(gi, 1);
        assert(callAcm(acm, makeDrcs(0x2e, gi), resp) == 0 && resp.size() == 12);
        assert(readLe32(resp.data()) == 1 && readLe64(resp.data() + 4) == tracking1);
    }

    // 3. ACM DTO Ratchet 0x33 ({1,2,0} -> exact 516 B with byte[4+0x14a]=3; {1,1,0} -> 4 B; other -> -6).
    {
        std::vector<uint8_t> sepQ(16, 0);
        pushLe32(sepQ, 0);   // paramCount
        pushLe32(sepQ, 12);  // payloadLen
        pushLe32(sepQ, 1);
        pushLe32(sepQ, 2);
        pushLe32(sepQ, 0);
        assert(callAcm(acm, makeDrcs(0x33, sepQ), resp, 4096, true) == 0);
        assert(resp.size() == 516);
        assert(readLe32(resp.data()) == 0x200);
        assert(readLe32(resp.data() + 4 + 0x100) == 0);  // NotStarted
        assert(resp[4 + 0x14a] == 3);                    // nullInstance grace state
        for (size_t i = 4; i < 516; ++i) {
            if (i != 4 + 0x14a) assert(resp[i] == 0);
        }

        std::vector<uint8_t> sepReset(16, 0);
        pushLe32(sepReset, 0);
        pushLe32(sepReset, 12);
        pushLe32(sepReset, 1);
        pushLe32(sepReset, 1);
        pushLe32(sepReset, 0);
        assert(callAcm(acm, makeDrcs(0x33, sepReset), resp) == 0 && resp.size() == 4 && readLe32(resp.data()) == 0);

        std::vector<uint8_t> sepBad(16, 0);
        pushLe32(sepBad, 0);
        pushLe32(sepBad, 12);
        pushLe32(sepBad, 9);
        pushLe32(sepBad, 9);
        pushLe32(sepBad, 0);
        assert(callAcm(acm, makeDrcs(0x33, sepBad), resp) == unixnu::acm::kErrNotSupported);
    }

    // 4. ACM EnvVars 0x19 & 0x2c, plus misc opcodes (0x0e, 0x11, 0x16, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x2f).
    {
        auto getEnv = [&](uint32_t id) {
            std::vector<uint8_t> p;
            pushLe32(p, id);
            return callAcm(acm, makeDrcs(0x19, p), resp);
        };
        assert(getEnv(6) == 0 && resp.size() == 1 && resp[0] == 0);
        assert(getEnv(30) == 0 && resp.size() == 1 && resp[0] == 0);
        assert(getEnv(43) == 0 && resp.size() == 1 && resp[0] == 0);
        assert(getEnv(45) == 0 && resp.size() == 0x38);
        for (size_t i = 0; i < 5; ++i) assert(readLe64(resp.data() + i * 8) > 0);
        // BUG-1D: envVar 69 (0x45) LACACMPoolsInfo exact 26-byte wire format:
        //   +0: totalPoolSize (64), +2: nonDisposablePoolSize (16),
        //   +6: disposableUsed (hLegacy + h1 = 2), +8: nonDisposableUsed (h2 = 1).
        assert(getEnv(69) == 0 && resp.size() == 26);
        auto readLe16 = [](const uint8_t *p) -> uint16_t {
            return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
        };
        assert(readLe16(resp.data() + 0) == unixnu::acm::kMaxContexts);
        assert(readLe16(resp.data() + 2) == unixnu::acm::kMaxNonDisposableContexts);
        assert(readLe16(resp.data() + 6) == 2);
        assert(readLe16(resp.data() + 8) == 1);
        assert(getEnv(999) == unixnu::acm::kErrNotFound);

        // Read-only dynamic envVars (69 pool info, 0x47 monotonic clock) cannot be overwritten via 0x2c.
        for (uint32_t roId : {69u, 0x47u}) {
            std::vector<uint8_t> setRo;
            pushLe32(setRo, roId);
            pushLe32(setRo, 2);
            pushLe32(setRo, 4);
            setRo.insert(setRo.end(), 32, 0);
            pushLe32(setRo, 0u);
            assert(callAcm(acm, makeDrcs(0x2c, setRo), resp, 0) == unixnu::acm::kErrNotAllowed);
        }

        std::vector<uint8_t> setE;
        pushLe32(setE, 77);
        pushLe32(setE, 2);
        pushLe32(setE, 4);
        setE.insert(setE.end(), 32, 0);
        pushLe32(setE, 0x12345678u);
        assert(callAcm(acm, makeDrcs(0x2c, setE), resp, 0) == 0);
        assert(getEnv(77) == 0 && resp.size() == 4 && readLe32(resp.data()) == 0x12345678u);

        assert(callAcm(acm, makeDrcs(0x1a, {1, 0, 0, 0}), resp) == unixnu::acm::kErrNotSupported);
        assert(callAcm(acm, makeDrcs(0x1c), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x1d), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x2f), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x0e), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x11, {0, 0, 0, 0}), resp) == 0 && resp.size() == 4 && readLe32(resp.data()) == 0);
        assert(callAcm(acm, makeDrcs(0x1e), resp) == 0 && resp.size() == 28 && readLe32(resp.data() + 4) == 1);
        assert(callAcm(acm, makeDrcs(0x1b, {2, 0, 0, 0, 1, 0, 0, 0}), resp) == unixnu::acm::kErrNotFound);
    }

    // 5. ACM VerifyPolicy (0x03) with NO passcode set: NoPasscode & Ratchet pass (24 B), Biometry-only & DOA fail closed.
    {
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h1, "DeviceOwnerAuthenticationOrNoPasscodeSet")), resp, 4096, true) == 0);
        assert(resp.size() == 24 && readLe32(resp.data()) == 1 && readLe32(resp.data() + 4) == 1 && readLe32(resp.data() + 8) == 2);

        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h1, "BiometricRatchetAuthentication")), resp) == 0);
        assert(resp.size() == 24 && readLe32(resp.data()) == 1 && readLe32(resp.data() + 8) == 2);

        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h1, "DeviceOwnerAuthentication")), resp) == 0);
        assert(resp.size() == 24 && readLe32(resp.data()) == 0 && readLe32(resp.data() + 8) == 1);

        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h1, "DeviceOwnerAuthenticationWithBiometrics")), resp) == 0);
        assert(resp.size() == 4 + 16 + 0xdd && readLe32(resp.data()) == 0 && readLe32(resp.data() + 4) == 3 && readLe32(resp.data() + 16) == 0xdd);
    }

    // 6. ACM ContextSetData (0x28), Two-Phase ContextGetData (0x29), ContextCopyData (0x35), GetUnlockSecret (0x32).
    const std::string pin1 = "123456";
    {
        std::vector<uint8_t> sd(h1, h1 + 16);
        pushLe32(sd, 7);  // dataType=7 (extractable passcode)
        pushLe32(sd, static_cast<uint32_t>(pin1.size()));
        sd.insert(sd.end(), pin1.begin(), pin1.end());
        pushLe32(sd, 0);  // 0 params
        assert(callAcm(acm, makeDrcs(0x28, sd), resp, 0) == 0);

        // Phase 1: getSizeOnly=1 -> exact 4 B u32(6).
        std::vector<uint8_t> gd1(h1, h1 + 16);
        pushLe32(gd1, 7);
        gd1.push_back(1);
        pushLe32(gd1, 0);
        assert(callAcm(acm, makeDrcs(0x29, gd1), resp, 4) == 0 && resp.size() == 4 && readLe32(resp.data()) == 6);

        // Phase 2: getSizeOnly=0 -> exact 6 raw bytes "123456".
        gd1[20] = 0;
        assert(callAcm(acm, makeDrcs(0x29, gd1), resp, 6) == 0 && resp.size() == 6 &&
               memcmp(resp.data(), pin1.data(), 6) == 0);

        // 0x35 ContextCopyData h1 -> h2.
        std::vector<uint8_t> cp;
        pushLe32(cp, 1);
        cp.insert(cp.end(), h1, h1 + 16);
        cp.insert(cp.end(), h2, h2 + 16);
        pushLe32(cp, 7);
        pushLe32(cp, 0);
        assert(callAcm(acm, makeDrcs(0x35, cp), resp, 0) == 0);
        uint8_t bridgeBuf[64] = {};
        size_t bridgeLen = sizeof bridgeBuf;
        assert(native_acm_copy_passcode(h2, bridgeBuf, &bridgeLen) == 0 && bridgeLen == 6 &&
               memcmp(bridgeBuf, pin1.data(), 6) == 0);

        // 0x32 GetUnlockSecret returns passcode + u8(1).
        assert(callAcm(acm, makeDrcs(0x32, h1Vec), resp) == 0 && resp.size() == 7 &&
               memcmp(resp.data(), pin1.data(), 6) == 0 && resp[6] == 1);
    }

    // 7. 24C101 AKS sel 1, 2 (system vs escrow), 16, 30/31 (config + mua>=10), 135.
    {
        IOExternalMethodArguments empty;
        assert(aks->externalMethod(1, &empty) == kIOReturnSuccess);
        assert(aks->externalMethod(16, &empty) == kIOReturnSuccess);
        assert(aks->externalMethod(135, &empty) == kIOReturnNotReady);

        uint64_t cbSysIn[7] = {0x00400000u, 0, 0, 0, 0, 0, 0}, cbOut[1] = {99};
        IOExternalMethodArguments cbSys;
        cbSys.scalarInput = cbSysIn; cbSys.scalarInputCount = 7;
        cbSys.scalarOutput = cbOut; cbSys.scalarOutputCount = 1;
        assert(aks->externalMethod(2, &cbSys) == kIOReturnSuccess && cbOut[0] == 0);

        uint64_t cbEscIn[7] = {2u, 0, 0, 0, 0, 0, 0};
        IOExternalMethodArguments cbEsc;
        cbEsc.scalarInput = cbEscIn; cbEsc.scalarInputCount = 7;
        cbEsc.scalarOutput = cbOut; cbEsc.scalarOutputCount = 1;
        assert(aks->externalMethod(2, &cbEsc) == kIOReturnSuccess && cbOut[0] != 0);

        // sel 30 set_configuration: gp=60, bd=7, mua=0 (clamped to keep >=10 default!).
        auto cfgDer = derDict({{"gp", derInt(60)}, {"bd", derInt(7)}, {"mua", derInt(0)}});
        uint64_t scIn[3] = {0, reinterpret_cast<uintptr_t>(cfgDer.data()), cfgDer.size()};
        IOExternalMethodArguments sc;
        sc.scalarInput = scIn; sc.scalarInputCount = 3;
        assert(aks->externalMethod(30, &sc) == kIOReturnSuccess);
        uint8_t cfgOut[256] = {};
        uint64_t gcIn[1] = {0};
        IOExternalMethodArguments gc;
        gc.scalarInput = gcIn; gc.scalarInputCount = 1;
        gc.structureOutput = cfgOut; gc.structureOutputSize = sizeof cfgOut;
        assert(aks->externalMethod(31, &gc) == kIOReturnSuccess);
        std::map<std::string, int64_t> cfgInts;
        assert(decodeDerInts(cfgOut, gc.structureOutputSize, cfgInts));
        assert(cfgInts["gp"] == 60 && cfgInts["bd"] == 7 && cfgInts["mua"] == 10);
    }

    // 8. FULL 24C101 TURN PASSCODE ON: sel 15 (is_acm=1) -> sel 105 -> sel 17 -> sel 43 akpu/prp.
    {
        test_clear_messages();
        uint64_t csIn[12] = {
            0, 0, 0xff,
            0, 0,
            reinterpret_cast<uintptr_t>(h1), 16,
            0, 0, 0, 0,
            0x4u  // bit 2 = is_acm
        };
        uint64_t csOut[1] = {99};
        IOExternalMethodArguments cs;
        cs.scalarInput = csIn; cs.scalarInputCount = 12;
        cs.scalarOutput = csOut; cs.scalarOutputCount = 1;
        assert(aks->externalMethod(15, &cs) == kIOReturnSuccess && cs.scalarOutputCount == 1 && csOut[0] == 0);
        assert(test_message_count() == 1 && test_message_at(0) == 0xe3ffd00du);

        // sel 105 (__aks_change_secret_epilogue) with 4 scalars.
        uint64_t epIn[4] = {0, reinterpret_cast<uintptr_t>(h1), 16, 1};
        IOExternalMethodArguments ep;
        ep.scalarInput = epIn; ep.scalarInputCount = 4;
        assert(aks->externalMethod(105, &ep) == kIOReturnSuccess);

        auto st = queryDeviceState(aks);
        assert(st["sls"] == 0 && st["ss"] == 4 && st["sfa"] == 0 && st["sb"] == 0);

        // sel 43 now allows kKeyClassAkpu (12) and "prp": true while passcode is set and unlocked!
        auto prpEd = derOctet(derDict({{"acl", derDict({{"prp", derBool(1)}, {"dacl", derBool(1)}})}}));
        auto ocAkpu = derDict({{"o", derUtf8("oc")}, {"bc", derInt(12)}, {"kt", derInt(0)}, {"ed", prpEd}});
        uint64_t rkBag[1] = {0};
        uint8_t rkOut[1024] = {};
        IOExternalMethodArguments rk;
        rk.scalarInput = rkBag; rk.scalarInputCount = 1;
        rk.structureInput = ocAkpu.data(); rk.structureInputSize = static_cast<uint32_t>(ocAkpu.size());
        rk.structureOutput = rkOut; rk.structureOutputSize = sizeof rkOut;
        assert(aks->externalMethod(43, &rk) == kIOReturnSuccess && rk.structureOutputSize > 20);
    }

    // 9. Lock (sel 8 with 0 scalars!) -> SpringBoard Lock Screen raw unlock (sel 9, is_acm=0) wrong then right!
    {
        test_clear_messages();
        IOExternalMethodArguments lk0;
        assert(aks->externalMethod(8, &lk0) == kIOReturnSuccess);
        assert(test_message_count() == 1 && test_message_at(0) == 0xe3ffd00du);
        auto st = queryDeviceState(aks);
        assert(st["sls"] == 1 && st["ss"] == 5);

        // Locking an already-locked keybag must NOT re-emit lock-state notification.
        test_clear_messages();
        assert(aks->externalMethod(8, &lk0) == kIOReturnSuccess);
        assert(test_message_count() == 0);

        // Wrong raw UTF-8 passcode from SpringBoard.
        const char badPin[] = "000000";
        uint64_t ulBadIn[4] = {0, reinterpret_cast<uintptr_t>(badPin), 6, 0};
        IOExternalMethodArguments ulBad;
        ulBad.scalarInput = ulBadIn; ulBad.scalarInputCount = 4;
        assert(aks->externalMethod(9, &ulBad) == static_cast<IOReturn>(0xe00002ce));
        st = queryDeviceState(aks);
        assert(st["sls"] == 1 && st["sfa"] == 1);

        // Right raw UTF-8 passcode "123456" from SpringBoard (cross-bridged from ACM sel 15!).
        test_clear_messages();
        uint64_t ulOkIn[4] = {0, reinterpret_cast<uintptr_t>(pin1.data()), 6, 0};
        IOExternalMethodArguments ulOk;
        ulOk.scalarInput = ulOkIn; ulOk.scalarInputCount = 4;
        assert(aks->externalMethod(9, &ulOk) == kIOReturnSuccess);
        assert(test_message_count() == 1 && test_message_at(0) == 0xe3ffd00du);
        st = queryDeviceState(aks);
        assert(st["sls"] == 0 && st["ss"] == 4 && st["sfa"] == 0);

        // Lock again and unlock with ACM handle (sel 9, is_acm=1).
        assert(aks->externalMethod(32, &lk0) == kIOReturnSuccess);
        uint64_t ulAcmIn[4] = {0, reinterpret_cast<uintptr_t>(h1), 16, 1};
        IOExternalMethodArguments ulAcm;
        ulAcm.scalarInput = ulAcmIn; ulAcm.scalarInputCount = 4;
        assert(aks->externalMethod(9, &ulAcm) == kIOReturnSuccess);
    }

    // 10. sel 42 (verify_password) with 24C101 counted _aks_pack_data + is_acm=1.
    {
        auto packedOk = pack24C101Verify(h1, 16);
        uint64_t vpIn[5] = {0, 0, reinterpret_cast<uintptr_t>(packedOk.data()), packedOk.size(), 1};
        IOExternalMethodArguments vp;
        vp.scalarInput = vpIn; vp.scalarInputCount = 5;
        assert(aks->externalMethod(42, &vp) == kIOReturnSuccess);

        // Set wrong passcode on hLegacy and verify sel 42 rejects it with 0xe00002ce.
        std::vector<uint8_t> sdBad(hLegacy, hLegacy + 16);
        pushLe32(sdBad, 7); pushLe32(sdBad, 4);
        sdBad.insert(sdBad.end(), {'9', '9', '9', '9'});
        pushLe32(sdBad, 0);
        assert(callAcm(acm, makeDrcs(0x28, sdBad), resp, 0) == 0);
        auto packedBad = pack24C101Verify(hLegacy, 16);
        uint64_t vpBadIn[5] = {0, 0, reinterpret_cast<uintptr_t>(packedBad.data()), packedBad.size(), 1};
        IOExternalMethodArguments vpBad;
        vpBad.scalarInput = vpBadIn; vpBad.scalarInputCount = 5;
        assert(aks->externalMethod(42, &vpBad) == static_cast<IOReturn>(0xe00002ce));
        // Clear failure counter by verifying right password, then let its 5 s global credType=1 expire.
        assert(aks->externalMethod(42, &vp) == kIOReturnSuccess);
        test_advance_clock(6);
    }

    // 11. ACM credential lifecycle (0x05, 0x04, 0x0d, 0x0f, 0x07, 0x36, 0x09, 0x10) + 0x03 VerifyPolicy!
    {
        // Create clean context h3 for VerifyPolicy test.
        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        uint8_t h3[16];
        memcpy(h3, resp.data(), 16);

        // Without credential -> unsatisfied.
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h3, "DeviceOwnerAuthentication")), resp) == 0);
        assert(resp.size() == 24 && readLe32(resp.data()) == 0);

        // Add wrong passphrase via 0x05 -> 0x03 fails ONCE (verifyCache prevents double-counting failures!).
        assert(callAcm(acm, makeDrcs(0x05, makePassphraseCredPayload(h3, 0, "wrong1", 1)), resp, 0) == 0);
        std::vector<uint8_t> containsReq(h3, h3 + 16);
        pushLe32(containsReq, 2); pushLe32(containsReq, 1);
        assert(callAcm(acm, makeDrcs(0x04, containsReq), resp) == 0 && resp.size() == 4 && readLe32(resp.data()) == 1);
        std::vector<uint8_t> containsPurp(h3, h3 + 16);
        pushLe32(containsPurp, 0); pushLe32(containsPurp, 1);
        assert(callAcm(acm, makeDrcs(0x0d, containsPurp), resp) == 0 && resp.size() == 4 && readLe32(resp.data()) == 1);

        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h3, "DeviceOwnerAuthentication")), resp) == 0);
        assert(readLe32(resp.data()) == 0);
        assert(queryDeviceState(aks)["sfa"] == 1);
        // Second 0x03 on same cached wrong credential must NOT increment sfa again!
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h3, "DeviceOwnerAuthentication")), resp) == 0);
        assert(readLe32(resp.data()) == 0);
        assert(queryDeviceState(aks)["sfa"] == 1);

        // Replace passphrase with right PIN via 0x0f -> 0x03 now succeeds and resets sfa=0!
        assert(callAcm(acm, makeDrcs(0x0f, makePassphraseCredPayload(h3, 0, pin1, 1)), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h3, "DeviceOwnerAuthentication")), resp) == 0);
        assert(resp.size() == 24 && readLe32(resp.data()) == 1 && readLe32(resp.data() + 8) == 2);
        assert(queryDeviceState(aks)["sfa"] == 0);

        // 0x36 ContextCredentialGetProperty reads passphrase (0xc8) and purpose (0xc9).
        std::vector<uint8_t> gp(h3, h3 + 16);
        pushLe32(gp, 2); pushLe32(gp, 0xc8);
        assert(callAcm(acm, makeDrcs(0x36, gp), resp) == 0 && resp.size() == 6 && memcmp(resp.data(), pin1.data(), 6) == 0);

        // 0x07 CopyCredentialsArrayEx returns 1 credential.
        assert(callAcm(acm, makeDrcs(0x07, containsReq), resp) == 0 && readLe32(resp.data()) == 1);

        // 0x09 RemoveCredentialsByTypeAndScope removes it.
        assert(callAcm(acm, makeDrcs(0x09, containsReq), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x04, containsReq), resp) == 0 && readLe32(resp.data()) == 0);

        // 0x02 ContextDelete wipes h3.
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(h3, h3 + 16)), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x25, std::vector<uint8_t>(h3, h3 + 16)), resp) == unixnu::acm::kErrNotFound);
    }

    // 12. Change passcode (123456 -> 654321) via sel 15 (is_acm=1), reboot reload persistence, first unlock (0xe3ffd00f + 0xe3ffd00d), then remove passcode!
    const std::string pin2 = "654321";
    {
        std::vector<uint8_t> sd2(h2, h2 + 16);
        pushLe32(sd2, 7); pushLe32(sd2, static_cast<uint32_t>(pin2.size()));
        sd2.insert(sd2.end(), pin2.begin(), pin2.end());
        pushLe32(sd2, 0);
        assert(callAcm(acm, makeDrcs(0x28, sd2), resp, 0) == 0);

        uint64_t csChgIn[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(h1), 16,
                                reinterpret_cast<uintptr_t>(h2), 16, 0, 0, 0, 0, 0x4u};
        uint64_t csOut[1] = {99};
        IOExternalMethodArguments csChg;
        csChg.scalarInput = csChgIn; csChg.scalarInputCount = 12;
        csChg.scalarOutput = csOut; csChg.scalarOutputCount = 1;
        assert(aks->externalMethod(15, &csChg) == kIOReturnSuccess);

        // Simulate reboot: reload persisted dual-slot disk image!
        assert(native_aks_keybag_load_slots(test_get_slot(0), test_get_slot(1)) == 0);
        auto stBoot = queryDeviceState(aks);
        assert(stBoot["sls"] == 1 && stBoot["ss"] == 1);  // locked, not yet unlocked since boot

        // Unlock after reboot via SpringBoard raw passcode "654321" -> emits BOTH 0xe3ffd00f (first_unlock) and 0xe3ffd00d (lock_status)!
        test_clear_messages();
        uint64_t ulPin2[4] = {0, reinterpret_cast<uintptr_t>(pin2.data()), 6, 0};
        IOExternalMethodArguments ul2;
        ul2.scalarInput = ulPin2; ul2.scalarInputCount = 4;
        assert(aks->externalMethod(9, &ul2) == kIOReturnSuccess);
        assert(test_message_count() == 2 && test_message_at(0) == 0xe3ffd00fu && test_message_at(1) == 0xe3ffd00du);
        auto stAfter = queryDeviceState(aks);
        assert(stAfter["sls"] == 0 && stAfter["ss"] == 4);

        // Remove passcode via sel 15 (is_acm=1, old=h2, new_len=0) -> sls=3, ss=6!
        test_clear_messages();
        uint64_t csRemIn[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(h2), 16, 0, 0, 0, 0, 0, 0, 0x4u};
        IOExternalMethodArguments csRem;
        csRem.scalarInput = csRemIn; csRem.scalarInputCount = 12;
        csRem.scalarOutput = csOut; csRem.scalarOutputCount = 1;
        assert(aks->externalMethod(15, &csRem) == kIOReturnSuccess);
        assert(test_message_count() == 1 && test_message_at(0) == 0xe3ffd00du);
        auto stRem = queryDeviceState(aks);
        assert(stRem["sls"] == 3 && stRem["ss"] == 6);

        // Reload after removal -> clean passwordless boot!
        assert(native_aks_keybag_load_slots(test_get_slot(0), test_get_slot(1)) == 0);
        auto stClean = queryDeviceState(aks);
        assert(stClean["sls"] == 3 && stClean["ss"] == 6);
    }

    // 13. Anti-lockout & security regressions:
    //   a) 0x35 ContextCopyData self-copy (h1 -> h1) preserves passcode intact (no zeroing / overlap UB).
    //   b) 0x07 CopyCredentials with non-1/2 scope never leaks credentials from unrelated contexts.
    //   c) VerifyCache invalidates on passcode change (old cached Passed rejected, old cached Failed rechecked).
    //   d) Backoff (0xe007c008) during VerifyPolicy does NOT poison VerifyCache::Failed.
    //   e) Dual-slot corruption -> sel=9 fails closed with 0xe00002e2 (never kIOReturnSuccess).
    {
        // a) Self-copy on h1 preserves pin1 ("123456").
        std::vector<uint8_t> selfCp;
        pushLe32(selfCp, 1);
        selfCp.insert(selfCp.end(), h1, h1 + 16);
        selfCp.insert(selfCp.end(), h1, h1 + 16);
        pushLe32(selfCp, 7);
        pushLe32(selfCp, 0);
        assert(callAcm(acm, makeDrcs(0x35, selfCp), resp, 0) == 0);
        uint8_t checkBuf[64] = {};
        size_t checkLen = sizeof checkBuf;
        assert(native_acm_copy_passcode(h1, checkBuf, &checkLen) == 0 && checkLen == pin1.size() &&
               memcmp(checkBuf, pin1.data(), pin1.size()) == 0);

        // b) Cross-context isolation in 0x07 CopyCredentials for non-1/2 scope (e.g. scope=3).
        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        uint8_t hIsoA[16], hIsoB[16];
        memcpy(hIsoA, resp.data(), 16);
        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        memcpy(hIsoB, resp.data(), 16);
        assert(callAcm(acm, makeDrcs(0x05, makePassphraseCredPayload(hIsoA, 0, "secretA", 1)), resp, 0) == 0);
        std::vector<uint8_t> copyReqB(hIsoB, hIsoB + 16);
        pushLe32(copyReqB, 2);
        pushLe32(copyReqB, 3);  // combined/unknown scope must not return hIsoA's context cred
        assert(callAcm(acm, makeDrcs(0x07, copyReqB), resp) == 0 && resp.size() == 4 && readLe32(resp.data()) == 0);

        // c) VerifyCache invalidation across passcode change (pin1 -> pin2).
        uint64_t csSet1[12] = {0, 0, 0xff, 0, 0, reinterpret_cast<uintptr_t>(h1), 16, 0, 0, 0, 0, 0x4u};
        uint64_t csOut[1] = {99};
        IOExternalMethodArguments cs1;
        cs1.scalarInput = csSet1; cs1.scalarInputCount = 12;
        cs1.scalarOutput = csOut; cs1.scalarOutputCount = 1;
        assert(aks->externalMethod(15, &cs1) == kIOReturnSuccess);

        // Cache Passed on hIsoA (pin1) and Failed on hIsoB (pin2).
        assert(callAcm(acm, makeDrcs(0x0f, makePassphraseCredPayload(hIsoA, 0, pin1, 1)), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x0f, makePassphraseCredPayload(hIsoB, 0, pin2, 1)), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hIsoA, "DeviceOwnerAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 1);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hIsoB, "DeviceOwnerAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0);

        // Change passcode from pin1 -> pin2 via sel 15.
        uint64_t csChg[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(h1), 16,
                              reinterpret_cast<uintptr_t>(h2), 16, 0, 0, 0, 0, 0x4u};
        IOExternalMethodArguments cs2;
        cs2.scalarInput = csChg; cs2.scalarInputCount = 12;
        cs2.scalarOutput = csOut; cs2.scalarOutputCount = 1;
        assert(aks->externalMethod(15, &cs2) == kIOReturnSuccess);

        // Stale cached Passed (hIsoA with old pin1) must now FAIL; stale cached Failed (hIsoB with new pin2) must now PASS!
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hIsoA, "DeviceOwnerAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hIsoB, "DeviceOwnerAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 1);

        // d) Backoff (0xe007c008) must NOT poison VerifyCache::Failed on a valid credential.
        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        uint8_t hBackoff[16];
        memcpy(hBackoff, resp.data(), 16);
        assert(callAcm(acm, makeDrcs(0x05, makePassphraseCredPayload(hBackoff, 0, pin2, 1)), resp, 0) == 0);
        // Trigger 5 failed attempts directly via sel 42 to enter 60s backoff.
        auto packedWrong = pack24C101Verify("000000", 6);
        for (int attempt = 0; attempt < 5; ++attempt) {
            uint64_t vpWrongIn[5] = {0, 0, reinterpret_cast<uintptr_t>(packedWrong.data()), packedWrong.size(), 0};
            IOExternalMethodArguments vpW;
            vpW.scalarInput = vpWrongIn; vpW.scalarInputCount = 5;
            IOReturn vrc = aks->externalMethod(42, &vpW);
            assert(vrc == static_cast<IOReturn>(attempt < 4 ? 0xe00002ce : 0xe007c008));
        }
        assert(queryDeviceState(aks)["sb"] == 60);
        // VerifyPolicy during backoff fails (blocked), but must NOT cache Failed!
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hBackoff, "DeviceOwnerAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0);
        // Advance clock past backoff -> SAME context & SAME credential immediately succeeds!
        test_advance_clock(61);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hBackoff, "DeviceOwnerAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 1);

        // Clean up contexts & remove passcode.
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hIsoA, hIsoA + 16)), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hIsoB, hIsoB + 16)), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hBackoff, hBackoff + 16)), resp, 0) == 0);

        // e) Dual-slot corruption: sel=9 MUST fail closed with 0xe00002e2 (never kIOReturnSuccess).
        uint8_t badSlot0[4096], badSlot1[4096];
        memset(badSlot0, 0x5a, sizeof badSlot0);
        memset(badSlot1, 0xa5, sizeof badSlot1);
        assert(native_aks_keybag_load_slots(badSlot0, badSlot1) == static_cast<int32_t>(0xe00002e2));
        uint64_t ulCorruptIn[4] = {0, reinterpret_cast<uintptr_t>(pin2.data()), 6, 0};
        IOExternalMethodArguments ulCorrupt;
        ulCorrupt.scalarInput = ulCorruptIn; ulCorrupt.scalarInputCount = 4;
        assert(aks->externalMethod(9, &ulCorrupt) == static_cast<IOReturn>(0xe00002e2));
    }

    // 14. LAPasscodeRemovalService (credType=1 bridge), scoping, TTL/revocation, and ACL 0x0b/0x20.
    {
        // Re-initialize clean passwordless keybag and set pin1 ("123456").
        assert(native_aks_keybag_load_slots(nullptr, nullptr) == 0);
        {
            uint64_t csSet[12] = {0, 0, 0xff, 0, 0, reinterpret_cast<uintptr_t>(pin1.data()), pin1.size(), 0, 0, 0, 0, 0u};
            uint64_t csOut[1] = {0};
            IOExternalMethodArguments cs;
            cs.scalarInput = csSet; cs.scalarInputCount = 12;
            cs.scalarOutput = csOut; cs.scalarOutputCount = 1;
            assert(aks->externalMethod(15, &cs) == kIOReturnSuccess);
        }

        // Helper to build 0x0b / 0x20 VerifyAclConstraint requests matching 24C101 0x100021a78.
        auto makeVerifyAcl = [&](uint8_t op, const uint8_t handle[16], const std::vector<uint8_t> &acl,
                                 const std::vector<uint8_t> &opBytes = {}, uint8_t preflight = 0) {
            std::vector<uint8_t> p;
            if (handle) p.insert(p.end(), handle, handle + 16);
            else p.insert(p.end(), 16, 0);
            pushLe32(p, static_cast<uint32_t>(acl.size()));
            p.insert(p.end(), acl.begin(), acl.end());
            if (op == 0x20) {
                pushLe32(p, static_cast<uint32_t>(opBytes.size()));
                p.insert(p.end(), opBytes.begin(), opBytes.end());
            }
            p.push_back(preflight);
            pushLe32(p, 0);  // paramCount = 0
            return makeDrcs(op, p);
        };
        auto strBytes = [](const char *s) {
            return std::vector<uint8_t>(reinterpret_cast<const uint8_t *>(s),
                                        reinterpret_cast<const uint8_t *>(s) + strlen(s));
        };
        auto callSel42Plain = [&](const std::string &pin) -> IOReturn {
            auto packed = pack24C101Verify(pin.c_str(), pin.size());
            uint64_t vpIn[5] = {0, 0, reinterpret_cast<uintptr_t>(packed.data()), packed.size(), 0};
            IOExternalMethodArguments vp;
            vp.scalarInput = vpIn; vp.scalarInputCount = 5;
            return aks->externalMethod(42, &vp);
        };
        auto callSel42Acm = [&](const uint8_t handle[16]) -> IOReturn {
            auto packed = pack24C101Verify(reinterpret_cast<const char *>(handle), 16);
            uint64_t vpIn[5] = {0, 0, reinterpret_cast<uintptr_t>(packed.data()), packed.size(), 1};
            IOExternalMethodArguments vp;
            vp.scalarInput = vpIn; vp.scalarInputCount = 5;
            return aks->externalMethod(42, &vp);
        };

        // a) Full LAPasscodeRemovalService reproduction on ACMContext 65.
        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        uint8_t h65[16];
        memcpy(h65, resp.data(), 16);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               resp.size() == 24 && readLe32(resp.data()) == 0 &&
               readLe32(resp.data() + 4) == 1 && readLe32(resp.data() + 8) == 1);

        // Plain AKS sel=42 (isAcm=0) succeeds -> ACM immediately satisfies BiometricRatchetAuthentication (1:2).
        assert(callSel42Plain(pin1) == kIOReturnSuccess);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               resp.size() == 24 && readLe32(resp.data()) == 1 &&
               readLe32(resp.data() + 4) == 1 && readLe32(resp.data() + 8) == 2);

        // coreauthd RemoveCredByType(credType=1, scope=1) on h65 revokes global kernel-issued credType=1.
        std::vector<uint8_t> rmCred1(h65, h65 + 16);
        pushLe32(rmCred1, 1);  // kCredTypePasscodeValidated
        pushLe32(rmCred1, 1);  // kScopeContext
        assert(callAcm(acm, makeDrcs(0x09, rmCred1), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0 && readLe32(resp.data() + 8) == 1);

        // b) Cross-context bridge (24C101 LocalAuthenticationUIService path): isAcm=1 sel=42 on
        //    temporary hPre satisfies BOTH hPre AND coreauthd's separate policy context hOther.
        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        uint8_t hPre[16], hOther[16];
        memcpy(hPre, resp.data(), 16);
        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        memcpy(hOther, resp.data(), 16);
        {
            std::vector<uint8_t> sd(hPre, hPre + 16);
            pushLe32(sd, 7);
            pushLe32(sd, static_cast<uint32_t>(pin1.size()));
            sd.insert(sd.end(), pin1.begin(), pin1.end());
            assert(callAcm(acm, makeDrcs(0x28, sd), resp, 0) == 0);
        }
        const uint32_t verifiedBefore = native_acm_note_verified;
        assert(callSel42Acm(hPre) == kIOReturnSuccess);
        assert(native_acm_note_verified == verifiedBefore + 1);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hOther, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 1 && readLe32(resp.data() + 8) == 2);

        // Clear hPre's dataType=7 so only credType=1 can satisfy it.
        {
            std::vector<uint8_t> clr(hPre, hPre + 16);
            pushLe32(clr, 7);
            pushLe32(clr, 0);
            assert(callAcm(acm, makeDrcs(0x28, clr), resp, 0) == 0);
        }
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hPre, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 1);

        // coreauthd RemoveCredByType(credType=1, scope=1) on hOther revokes the global credType=1 too.
        {
            std::vector<uint8_t> rmOther(hOther, hOther + 16);
            pushLe32(rmOther, 1);  // kCredTypePasscodeValidated
            pushLe32(rmOther, 1);  // kScopeContext
            assert(callAcm(acm, makeDrcs(0x09, rmOther), resp, 0) == 0);
            assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hOther, "BiometricRatchetAuthentication")), resp) == 0 &&
                   readLe32(resp.data()) == 0 && readLe32(resp.data() + 8) == 1);
            // Re-establish on hPre for TTL expiry check.
            std::vector<uint8_t> sd(hPre, hPre + 16);
            pushLe32(sd, 7);
            pushLe32(sd, static_cast<uint32_t>(pin1.size()));
            sd.insert(sd.end(), pin1.begin(), pin1.end());
            assert(callAcm(acm, makeDrcs(0x28, sd), resp, 0) == 0);
            assert(callSel42Acm(hPre) == kIOReturnSuccess);
            std::vector<uint8_t> clr(hPre, hPre + 16);
            pushLe32(clr, 7);
            pushLe32(clr, 0);
            assert(callAcm(acm, makeDrcs(0x28, clr), resp, 0) == 0);
            assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hOther, "BiometricRatchetAuthentication")), resp) == 0 &&
                   readLe32(resp.data()) == 1);
        }

        // c) TTL expiry (> 5 s) invalidates both context and global credType=1.
        test_advance_clock(6);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hPre, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(hOther, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0);

        // d) Lock (sel=8) revokes credType=1; Unlock (sel=9) does NOT grant credType=1.
        const uint32_t clearedBefore = native_acm_clear_verified;
        assert(callSel42Plain(pin1) == kIOReturnSuccess);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 1);
        {
            IOExternalMethodArguments lk;
            assert(aks->externalMethod(8, &lk) == kIOReturnSuccess);
        }
        assert(native_acm_clear_verified > clearedBefore);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0);
        {
            uint64_t ulIn[4] = {0, reinterpret_cast<uintptr_t>(pin1.data()), pin1.size(), 0};
            IOExternalMethodArguments ul;
            ul.scalarInput = ulIn; ul.scalarInputCount = 4;
            assert(aks->externalMethod(9, &ul) == kIOReturnSuccess);
        }
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0);

        // e) Wrong sel=42 revokes existing credType=1.
        assert(callSel42Plain(pin1) == kIOReturnSuccess);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 1);
        assert(callSel42Plain("000000") == static_cast<IOReturn>(0xe00002ce));
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0);

        // f) Passcode change/remove (sel=15) revokes credType=1.
        assert(callSel42Plain(pin1) == kIOReturnSuccess);
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 1);
        {
            uint64_t csChg[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(pin1.data()), pin1.size(),
                                  reinterpret_cast<uintptr_t>(pin2.data()), pin2.size(), 0, 0, 0, 0, 0u};
            uint64_t csOut[1] = {0};
            IOExternalMethodArguments cs;
            cs.scalarInput = csChg; cs.scalarInputCount = 12;
            cs.scalarOutput = csOut; cs.scalarOutputCount = 1;
            assert(aks->externalMethod(15, &cs) == kIOReturnSuccess);
        }
        assert(callAcm(acm, makeDrcs(0x03, makeVerifyPolicyPayload(h65, "BiometricRatchetAuthentication")), resp) == 0 &&
               readLe32(resp.data()) == 0);

        // g) ACL constraint opcodes 0x0b & 0x20.
        const auto aclDoa = strBytes("ak;od(cpo(DeviceOwnerAuthentication));odel(true);oe(true)");
        const auto aclBio = strBytes("ak;od(cbio(BiometryAny));odel(true)");
        const std::vector<uint8_t> aclTrue = {0x01u, 0x01u, 0xffu};
        const auto opName = strBytes("od");

        // Unverified DOA ACL -> rc=0, satisfied=0 (1:1).
        assert(callAcm(acm, makeVerifyAcl(0x0b, h65, aclDoa), resp) == 0 &&
               resp.size() == 24 && readLe32(resp.data()) == 0 &&
               readLe32(resp.data() + 4) == 1 && readLe32(resp.data() + 8) == 1);
        assert(callAcm(acm, makeVerifyAcl(0x20, h65, aclDoa, opName), resp) == 0 &&
               resp.size() == 24 && readLe32(resp.data()) == 0 &&
               readLe32(resp.data() + 4) == 1 && readLe32(resp.data() + 8) == 1);
        // Global all-zero handle -> unverified returns 0 (1:1).
        assert(callAcm(acm, makeVerifyAcl(0x0b, nullptr, aclDoa), resp) == 0 &&
               resp.size() == 24 && readLe32(resp.data()) == 0);
        // After sel=42(pin2) -> both 0x0b, 0x20, and global all-zero handle return 1 (1:2).
        assert(callSel42Plain(pin2) == kIOReturnSuccess);
        assert(callAcm(acm, makeVerifyAcl(0x0b, h65, aclDoa), resp) == 0 &&
               resp.size() == 24 && readLe32(resp.data()) == 1 &&
               readLe32(resp.data() + 4) == 1 && readLe32(resp.data() + 8) == 2);
        assert(callAcm(acm, makeVerifyAcl(0x20, h65, aclDoa, opName), resp) == 0 &&
               resp.size() == 24 && readLe32(resp.data()) == 1);
        assert(callAcm(acm, makeVerifyAcl(0x0b, nullptr, aclDoa), resp) == 0 &&
               resp.size() == 24 && readLe32(resp.data()) == 1);
        // Biometry-only ACL -> satisfied=0, BiometryMatched (3:1).
        assert(callAcm(acm, makeVerifyAcl(0x0b, h65, aclBio), resp) == 0 &&
               readLe32(resp.data()) == 0 && readLe32(resp.data() + 4) == 3 &&
               readLe32(resp.data() + 8) == 1);
        // Unconstrained DER boolean true -> satisfied=1 (1:2).
        assert(callAcm(acm, makeVerifyAcl(0x0b, h65, aclTrue), resp) == 0 &&
               resp.size() == 24 && readLe32(resp.data()) == 1);

        // Clean up contexts & remove passcode via sel=15.
        {
            uint64_t csRm[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(pin2.data()), pin2.size(),
                                 0, 0, 0, 0, 0, 0, 0u};
            uint64_t csOut[1] = {0};
            IOExternalMethodArguments cs;
            cs.scalarInput = csRm; cs.scalarInputCount = 12;
            cs.scalarOutput = csOut; cs.scalarOutputCount = 1;
            assert(aks->externalMethod(15, &cs) == kIOReturnSuccess);
            auto stClean = queryDeviceState(aks);
            assert(stClean["sls"] == 3 && stClean["ss"] == 6);
        }
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(h65, h65 + 16)), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hPre, hPre + 16)), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hOther, hOther + 16)), resp, 0) == 0);
    }

    assert(acm->clientClose() == kIOReturnSuccess);
    assert(aks->clientClose() == kIOReturnSuccess);
    acm->release();
    aks->release();
    acmSvc->stop(nullptr);
    assert(native_acm_is_active() == 0);
    delete acmSvc;
    delete aksSvc;
    assert(native_acm_calls > 25);
    puts("PASS: NativeCredentialManager (all 24C101 DRCS v2 opcodes + DTO Ratchet 516B) & end-to-end AKS+ACM passcode lifecycle");
    return 0;
}
''')

        flags = [
            "clang++", "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-DNATIVE_AKS_HOST_TEST=1", "-DXNU_TARGET_OS_OSX=0",
            "-fsanitize=address,undefined",
            "-I", str(work), "-I", str(ROOT),
            "-Wl,-U,_native_aks_per_user_not_found",
            "-Wl,-U,_native_aks_soft_screen_lock",
            "-Wl,-U,_native_aks_call_detail",
            "-Wl,-U,_native_acm_host_random",
        ]
        subprocess.run([
            *flags,
            str(work / "test_acm_aks_24c101.cpp"),
            str(work / "host_callbacks.cpp"),
            str(ROOT / "NativeCredentialManager.cpp"),
            str(ROOT / "NativeKeyStoreEvents.cpp"),
            "-o", str(work / "test_acm_aks_24c101"),
        ], check=True)
        subprocess.run([str(work / "test_acm_aks_24c101")], check=True)

        # BUG-1A/1B/1C: HKDF-SHA256 + AES-256-GCM (NIST SP 800-38D & 16-byte IV) + acm_transport v2/v1 +
        # 0x0d seed + propId=1 creation time + envVar 0x47 + context-delete memory wipe + live Python<->C++ interop.
        (work / "test_vectors_gen.h").write_text(generate_crypto_vectors_header())
        (work / "test_acm_transport_bug1.cpp").write_text(r'''
#include <algorithm>
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>
#include "IOKit/IOService.h"
#include "IOKit/IOUserClient.h"
#include "NativeCredentialManager.h"
#include "NativeKeyStoreCrypto.h"
#include "test_vectors_gen.h"

extern "C" {
IOService *native_keyevents_allocate(void);
IOService *native_acm_allocate(void);
int32_t native_acm_copy_passcode(const uint8_t handle[16], uint8_t *out, size_t *ioLen);
int32_t native_aks_keybag_load_slots(const uint8_t *slot0, const uint8_t *slot1);
const uint8_t *test_get_slot(uint32_t idx);
void test_advance_clock(uint64_t sec);
}

static void pushLe32(std::vector<uint8_t> &v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>((x >> (8 * i)) & 0xffu));
}
static uint32_t readLe32(const uint8_t *p) { return unixnu::aks_crypto::loadLe32(p); }
static uint64_t readLe64(const uint8_t *p) { return unixnu::aks_crypto::loadLe64(p); }

static std::string toHex(const uint8_t *p, size_t n) {
    static const char d[] = "0123456789abcdef";
    std::string s;
    s.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        s.push_back(d[p[i] >> 4]);
        s.push_back(d[p[i] & 0xf]);
    }
    return s;
}

static std::vector<uint8_t> fromHex(const std::string &hex) {
    auto nib = [](char c) -> uint8_t {
        if (c >= '0' && c <= '9') return static_cast<uint8_t>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<uint8_t>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<uint8_t>(c - 'A' + 10);
        assert(false);
        return 0;
    };
    assert((hex.size() % 2) == 0);
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        out.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    }
    return out;
}

static std::vector<uint8_t> makeDrcs(uint8_t op, const std::vector<uint8_t> &payload = {}, uint8_t sub = 0) {
    std::vector<uint8_t> req;
    pushLe32(req, unixnu::acm::kCmdMagic);
    req.push_back(op);
    req.push_back(sub);
    req.push_back(0);
    req.push_back(unixnu::acm::kCmdVersion);
    req.insert(req.end(), payload.begin(), payload.end());
    return req;
}

static int32_t callAcm(IOUserClient *uc, const std::vector<uint8_t> &req,
                       std::vector<uint8_t> &resp, size_t outCap = 4096) {
    resp.clear();
    std::vector<uint8_t> out(outCap);
    IOExternalMethodArguments a;
    a.structureInput = req.data();
    a.structureInputSize = static_cast<uint32_t>(req.size());
    a.structureOutput = outCap ? out.data() : nullptr;
    a.structureOutputSize = static_cast<uint32_t>(outCap);
    IOReturn rc = uc->externalMethod(0, &a);
    if (rc == 0) resp.assign(out.begin(), out.begin() + a.structureOutputSize);
    return static_cast<int32_t>(rc);
}

static void appendParam(std::vector<uint8_t> &buf, uint32_t type, const std::vector<uint8_t> &val) {
    pushLe32(buf, type);
    pushLe32(buf, static_cast<uint32_t>(val.size()));
    buf.insert(buf.end(), val.begin(), val.end());
}

static std::vector<uint8_t> makeSetDataReq(const uint8_t handle[16], uint32_t dataType,
                                           const std::vector<uint8_t> &data,
                                           const std::vector<std::pair<uint32_t, std::vector<uint8_t>>> &params = {}) {
    std::vector<uint8_t> p(handle, handle + 16);
    pushLe32(p, dataType);
    pushLe32(p, static_cast<uint32_t>(data.size()));
    p.insert(p.end(), data.begin(), data.end());
    pushLe32(p, static_cast<uint32_t>(params.size()));
    for (const auto &kv : params) appendParam(p, kv.first, kv.second);
    return makeDrcs(0x28, p);
}

static std::vector<uint8_t> makeGetDataReq(const uint8_t handle[16], uint32_t rawDataType,
                                           uint8_t getSizeOnly,
                                           const std::vector<std::pair<uint32_t, std::vector<uint8_t>>> &params = {}) {
    std::vector<uint8_t> p(handle, handle + 16);
    pushLe32(p, rawDataType);
    p.push_back(getSizeOnly);
    pushLe32(p, static_cast<uint32_t>(params.size()));
    for (const auto &kv : params) appendParam(p, kv.first, kv.second);
    return makeDrcs(0x29, p);
}

static void testCryptoVectors() {
    namespace crypto = unixnu::aks_crypto;
    // (a1) HKDF-SHA256 vectors (RFC 5869 + Apple acm_transport v2/v1).
    for (const auto &v : kHkdfVectors) {
        auto ikm = fromHex(v.ikm);
        auto salt = fromHex(v.salt);
        auto info = fromHex(v.info);
        auto exp = fromHex(v.okm);
        std::vector<uint8_t> got(exp.size(), 0);
        assert(crypto::hkdfSha256(ikm.empty() ? nullptr : ikm.data(), ikm.size(),
                                  salt.empty() ? nullptr : salt.data(), salt.size(),
                                  info.empty() ? nullptr : info.data(), info.size(),
                                  got.data(), got.size()));
        assert(got == exp);
        if (exp.size() == 32) {
            uint8_t k32[32] = {};
            assert(crypto::hkdfSha256(ikm.empty() ? nullptr : ikm.data(), ikm.size(),
                                      salt.empty() ? nullptr : salt.data(), salt.size(),
                                      info.empty() ? nullptr : info.data(), info.size(),
                                      k32));
            assert(memcmp(k32, exp.data(), 32) == 0);
        }
    }

    // (a2) AES-256-GCM vectors (NIST SP 800-38D TC13/14/16/17/18 + 16-byte IV OpenSSL cross-checks).
    for (const auto &v : kGcmVectors) {
        auto key = fromHex(v.key);
        auto iv = fromHex(v.iv);
        auto pt = fromHex(v.pt);
        auto aad = fromHex(v.aad);
        auto expCt = fromHex(v.ct);
        auto expTag = fromHex(v.tag);
        assert(key.size() == 32 && expTag.size() == 16 && expCt.size() == pt.size());

        std::vector<uint8_t> ct(pt.size(), 0);
        uint8_t tag[16] = {};
        assert(crypto::aes256GcmEncrypt(
            key.data(), iv.data(), iv.size(),
            pt.empty() ? nullptr : pt.data(), pt.size(),
            ct.empty() ? nullptr : ct.data(), tag,
            aad.empty() ? nullptr : aad.data(), aad.size()));
        assert(ct == expCt);
        assert(memcmp(tag, expTag.data(), 16) == 0);

        // Decrypt + authenticate.
        std::vector<uint8_t> dec(ct.size(), 0xaa);
        assert(crypto::aes256GcmDecrypt(
            key.data(), iv.data(), iv.size(),
            ct.empty() ? nullptr : ct.data(), ct.size(),
            tag, dec.empty() ? nullptr : dec.data(),
            aad.empty() ? nullptr : aad.data(), aad.size()));
        assert(dec == pt);

        // In-place encrypt & decrypt round-trip.
        if (!pt.empty()) {
            std::vector<uint8_t> inplace = pt;
            uint8_t tag2[16] = {};
            assert(crypto::aes256GcmEncrypt(
                key.data(), iv.data(), iv.size(),
                inplace.data(), inplace.size(), inplace.data(), tag2,
                aad.empty() ? nullptr : aad.data(), aad.size()));
            assert(inplace == expCt && memcmp(tag2, expTag.data(), 16) == 0);
            assert(crypto::aes256GcmDecrypt(
                key.data(), iv.data(), iv.size(),
                inplace.data(), inplace.size(), tag2, inplace.data(),
                aad.empty() ? nullptr : aad.data(), aad.size()));
            assert(inplace == pt);
        }

        // Tampered tag must fail and wipe output buffer.
        uint8_t badTag[16];
        memcpy(badTag, tag, 16);
        badTag[15] ^= 0x01;
        std::vector<uint8_t> badDec(ct.size(), 0x55);
        assert(!crypto::aes256GcmDecrypt(
            key.data(), iv.data(), iv.size(),
            ct.empty() ? nullptr : ct.data(), ct.size(),
            badTag, badDec.empty() ? nullptr : badDec.data(),
            aad.empty() ? nullptr : aad.data(), aad.size()));
        for (uint8_t b : badDec) assert(b == 0);

        // Tampered ciphertext must fail.
        if (!ct.empty()) {
            std::vector<uint8_t> badCt = ct;
            badCt[0] ^= 0x80;
            std::vector<uint8_t> out2(ct.size(), 0x77);
            assert(!crypto::aes256GcmDecrypt(
                key.data(), iv.data(), iv.size(),
                badCt.data(), badCt.size(), tag, out2.data(),
                aad.empty() ? nullptr : aad.data(), aad.size()));
            for (uint8_t b : out2) assert(b == 0);
        }

        // Tampered IV must fail.
        std::vector<uint8_t> badIv = iv;
        badIv[0] ^= 0x01;
        assert(!crypto::aes256GcmDecrypt(
            key.data(), badIv.data(), badIv.size(),
            ct.empty() ? nullptr : ct.data(), ct.size(),
            tag, dec.empty() ? nullptr : dec.data(),
            aad.empty() ? nullptr : aad.data(), aad.size()));
    }
    // Reject invalid 0-length IV.
    uint8_t dummyKey[32] = {}, dummyTag[16] = {};
    assert(!crypto::aes256GcmEncrypt(dummyKey, dummyKey, 0, nullptr, 0, nullptr, dummyTag));
    assert(!crypto::aes256GcmDecrypt(dummyKey, dummyKey, 0, nullptr, 0, dummyTag, nullptr));
}

static void testEngineMemoryWipeAndClockFallbacks() {
    // (g) Direct engine verification: ContextDelete wipes 32 B transportSeed & plaintext slots from RAM,
    // and nowMs() clamps 0 -> 1ULL both with and without nowMilliseconds callback.
    auto *engine = new unixnu::acm::CredentialManagerEngine;
    engine->init();
    struct MockCb {
        uint64_t rngSeq = 1;
        uint64_t sec = 0;
        uint64_t ms = 0;
    } state;
    unixnu::acm::Callbacks cb;
    cb.ctx = &state;
    cb.randomBytes = [](void *c, uint8_t *dst, size_t len) -> bool {
        auto *s = static_cast<MockCb *>(c);
        for (size_t off = 0; off < len; off += 32) {
            uint8_t in[8];
            unixnu::aks_crypto::storeLe64(in, ++s->rngSeq);
            uint8_t d[32];
            unixnu::aks_crypto::sha256(in, sizeof in, d);
            size_t take = (len - off < 32) ? (len - off) : 32;
            memcpy(dst + off, d, take);
        }
        return true;
    };
    cb.nowSeconds = [](void *c) -> uint64_t { return static_cast<MockCb *>(c)->sec; };
    cb.nowMilliseconds = [](void *c) -> uint64_t { return static_cast<MockCb *>(c)->ms; };

    uint8_t out[4096];
    size_t outLen = 0;

    // With ms == 0, envVar 0x47 must clamp to 1ULL (never 0!).
    std::vector<uint8_t> env47;
    pushLe32(env47, 0x47u);
    auto reqEnv = makeDrcs(0x19, env47);
    assert(engine->dispatchSimpleCommand(reqEnv.data(), reqEnv.size(), out, sizeof out, outLen, cb) == 0);
    assert(outLen == 8 && readLe64(out) == 1ULL);

    // Without nowMilliseconds callback, fallback uses nowSeconds * 1000 + 1.
    unixnu::acm::Callbacks cbSecOnly = cb;
    cbSecOnly.nowMilliseconds = nullptr;
    state.sec = 42;
    assert(engine->dispatchSimpleCommand(reqEnv.data(), reqEnv.size(), out, sizeof out, outLen, cbSecOnly) == 0);
    assert(outLen == 8 && readLe64(out) == 42001ULL);

    // Real millisecond precision with nowMilliseconds callback.
    state.ms = 1234567ULL;
    auto reqCreate = makeDrcs(0x24);
    assert(engine->dispatchSimpleCommand(reqCreate.data(), reqCreate.size(), out, sizeof out, outLen, cb) == 0);
    assert(outLen == 21);
    uint8_t h[16];
    memcpy(h, out, 16);

    // Fetch 32-byte transportSeed.
    auto reqSeed = makeGetDataReq(h, 0x0d, 0);
    assert(engine->dispatchSimpleCommand(reqSeed.data(), reqSeed.size(), out, sizeof out, outLen, cb) == 0);
    assert(outLen == 32);
    uint8_t seed[32];
    memcpy(seed, out, 32);
    assert(!unixnu::acm::isAllZero(seed, 32));

    // Store unique secret marker via plaintext 0x28.
    const std::string marker = "UniqueSecretPasscode-WipeCheck-99";
    std::vector<uint8_t> markerBytes(marker.begin(), marker.end());
    auto reqSet = makeSetDataReq(h, 7, markerBytes);
    assert(engine->dispatchSimpleCommand(reqSet.data(), reqSet.size(), out, sizeof out, outLen, cb) == 0);

    // Check propId=1 creation time returns exact 1234567 ms.
    auto reqProp = makeGetDataReq(h, 0x00010007u, 0);
    assert(engine->dispatchSimpleCommand(reqProp.data(), reqProp.size(), out, sizeof out, outLen, cb) == 0);
    assert(outLen == 8 && readLe64(out) == 1234567ULL);

    // Confirm both seed and marker exist in engine RAM before delete.
    const uint8_t *raw = reinterpret_cast<const uint8_t *>(engine);
    const size_t rawSz = sizeof(*engine);
    assert(std::search(raw, raw + rawSz, seed, seed + 32) != raw + rawSz);
    assert(std::search(raw, raw + rawSz, markerBytes.begin(), markerBytes.end()) != raw + rawSz);

    // Delete context (0x02) -> BOTH transportSeed and plaintext marker MUST be completely wiped!
    auto reqDel = makeDrcs(0x02, std::vector<uint8_t>(h, h + 16));
    assert(engine->dispatchSimpleCommand(reqDel.data(), reqDel.size(), out, sizeof out, outLen, cb) == 0);
    assert(std::search(raw, raw + rawSz, seed, seed + 32) == raw + rawSz);
    assert(std::search(raw, raw + rawSz, markerBytes.begin(), markerBytes.end()) == raw + rawSz);

    // Subsequent queries on deleted context fail with kErrNotFound (-7).
    assert(engine->dispatchSimpleCommand(reqSeed.data(), reqSeed.size(), out, sizeof out, outLen, cb) == unixnu::acm::kErrNotFound);
    assert(engine->dispatchSimpleCommand(reqProp.data(), reqProp.size(), out, sizeof out, outLen, cb) == unixnu::acm::kErrNotFound);
    delete engine;
}

int main() {
    testCryptoVectors();
    testEngineMemoryWipeAndClockFallbacks();

    auto *aksSvc = native_keyevents_allocate();
    auto *acmSvc = native_acm_allocate();
    assert(aksSvc->start(nullptr) && acmSvc->start(nullptr));
    IOUserClient *aks = nullptr, *acm = nullptr;
    assert(aksSvc->newUserClient(nullptr, nullptr, 0, nullptr, &aks) == kIOReturnSuccess);
    assert(acmSvc->newUserClient(nullptr, nullptr, 0, nullptr, &acm) == kIOReturnSuccess);
    assert(native_aks_keybag_load_slots(test_get_slot(0), test_get_slot(1)) == 0);

    std::vector<uint8_t> resp;

    // (b) Create two contexts hA, hB -> unique 32 B transportSeed per context; 0x28(0x0d) & 0x35(0x0d) rejected.
    assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
    uint8_t hA[16];
    memcpy(hA, resp.data(), 16);
    assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
    uint8_t hB[16];
    memcpy(hB, resp.data(), 16);

    assert(callAcm(acm, makeGetDataReq(hA, 0x0d, 1), resp, 4) == 0 && resp.size() == 4 && readLe32(resp.data()) == 32);
    assert(callAcm(acm, makeGetDataReq(hA, 0x0d, 0), resp, 32) == 0 && resp.size() == 32);
    std::vector<uint8_t> seedA = resp;
    assert(!unixnu::acm::isAllZero(seedA.data(), 32));
    // Re-reading returns identical seed for hA.
    assert(callAcm(acm, makeGetDataReq(hA, 0x0d, 0), resp, 32) == 0 && resp == seedA);

    assert(callAcm(acm, makeGetDataReq(hB, 0x0d, 0), resp, 32) == 0 && resp.size() == 32);
    std::vector<uint8_t> seedB = resp;
    assert(!unixnu::acm::isAllZero(seedB.data(), 32));
    assert(seedA != seedB);

    // 0x28(0x0d) rejected with kErrNotAllowed (-2), seed unchanged.
    assert(callAcm(acm, makeSetDataReq(hA, 0x0d, std::vector<uint8_t>(32, 0x42)), resp, 0) == unixnu::acm::kErrNotAllowed);
    assert(callAcm(acm, makeGetDataReq(hA, 0x0d, 0), resp, 32) == 0 && resp == seedA);

    // 0x35(0x0d) rejected with kErrNotAllowed (-2).
    {
        std::vector<uint8_t> cp;
        pushLe32(cp, 1);
        cp.insert(cp.end(), hA, hA + 16);
        cp.insert(cp.end(), hB, hB + 16);
        pushLe32(cp, 0x0d);
        pushLe32(cp, 0);
        assert(callAcm(acm, makeDrcs(0x35, cp), resp, 0) == unixnu::acm::kErrNotAllowed);
    }

    // Live bidirectional handshake with Python (OpenSSL 3.x + pure-Python reference):
    // Print hA, seedA, hB, seedB; read OpenSSL-encrypted v2("123456"), v1("987654"), and v2("") blobs from stdin!
    printf("HANDSHAKE %s %s %s %s\n",
           toHex(hA, 16).c_str(), toHex(seedA.data(), 32).c_str(),
           toHex(hB, 16).c_str(), toHex(seedB.data(), 32).c_str());
    fflush(stdout);

    std::string hexV2Pin, hexV1Pin, hexV2Empty;
    assert(std::cin >> hexV2Pin >> hexV1Pin >> hexV2Empty);
    auto wireV2Pin = fromHex(hexV2Pin);
    auto wireV1Pin = fromHex(hexV1Pin);
    auto wireV2Empty = fromHex(hexV2Empty);
    assert(wireV2Pin.size() == 6 + 33 && wireV2Pin[0] == 2);
    assert(wireV1Pin.size() == 6 + 32);
    assert(wireV2Empty.size() == 33 && wireV2Empty[0] == 2);

    // (c) 0x28(param 0x0e=2, alongside extra dummy params) decrypts & stores plaintext "123456".
    const std::vector<std::pair<uint32_t, std::vector<uint8_t>>> paramsV2Multi = {
        {0x01u, {0xaa, 0xbb, 0xcc, 0xdd}},
        {0x0eu, {0x02u}},
        {0x99u, {0x55u}},
    };
    assert(callAcm(acm, makeSetDataReq(hA, 7, wireV2Pin, paramsV2Multi), resp, 0) == 0);

    // Kernel bridge native_acm_copy_passcode() sees plaintext "123456" (anti-lockout!).
    uint8_t bridgeBuf[64] = {};
    size_t bridgeLen = sizeof bridgeBuf;
    assert(native_acm_copy_passcode(hA, bridgeBuf, &bridgeLen) == 0 &&
           bridgeLen == 6 && memcmp(bridgeBuf, "123456", 6) == 0);

    // Plain 0x29 (paramCount=0 and explicit 0x0e=0) returns plaintext "123456" for ManagedConfiguration interop.
    assert(callAcm(acm, makeGetDataReq(hA, 7, 1), resp, 4) == 0 && resp.size() == 4 && readLe32(resp.data()) == 6);
    assert(callAcm(acm, makeGetDataReq(hA, 7, 0), resp, 6) == 0 && resp.size() == 6 && memcmp(resp.data(), "123456", 6) == 0);
    assert(callAcm(acm, makeGetDataReq(hA, 7, 0, {{0x0eu, {0x00u}}}), resp, 6) == 0 &&
           resp.size() == 6 && memcmp(resp.data(), "123456", 6) == 0);

    // End-to-end AKS sel 15 (is_acm=1) using encrypted-set hA -> lock (sel 8) -> SpringBoard raw UTF-8 unlock "123456" (sel 9)!
    {
        uint64_t csIn[12] = {0, 0, 0xff, 0, 0, reinterpret_cast<uintptr_t>(hA), 16, 0, 0, 0, 0, 0x4u};
        uint64_t csOut[1] = {99};
        IOExternalMethodArguments cs;
        cs.scalarInput = csIn; cs.scalarInputCount = 12;
        cs.scalarOutput = csOut; cs.scalarOutputCount = 1;
        assert(aks->externalMethod(15, &cs) == kIOReturnSuccess);
        IOExternalMethodArguments lk0;
        assert(aks->externalMethod(8, &lk0) == kIOReturnSuccess);
        const char rawPin[] = "123456";
        uint64_t ulIn[4] = {0, reinterpret_cast<uintptr_t>(rawPin), 6, 0};
        IOExternalMethodArguments ul;
        ul.scalarInput = ulIn; ul.scalarInputCount = 4;
        assert(aks->externalMethod(9, &ul) == kIOReturnSuccess);
    }

    // (e) Tampered GCM tag / ciphertext / IV / bad version / truncated / malformed params MUST fail
    // with kErrBadParameter WITHOUT corrupting existing "123456" slot!
    {
        auto assertSlotStill123456 = [&]() {
            size_t bl = sizeof bridgeBuf;
            assert(native_acm_copy_passcode(hA, bridgeBuf, &bl) == 0 &&
                   bl == 6 && memcmp(bridgeBuf, "123456", 6) == 0);
        };
        // Tampered tag
        auto badTag = wireV2Pin; badTag.back() ^= 0x01;
        assert(callAcm(acm, makeSetDataReq(hA, 7, badTag, {{0x0eu, {2}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assertSlotStill123456();
        // Tampered ciphertext
        auto badCt = wireV2Pin; badCt[17] ^= 0x80;
        assert(callAcm(acm, makeSetDataReq(hA, 7, badCt, {{0x0eu, {2}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assertSlotStill123456();
        // Tampered IV
        auto badIv = wireV2Pin; badIv[1] ^= 0x04;
        assert(callAcm(acm, makeSetDataReq(hA, 7, badIv, {{0x0eu, {2}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assertSlotStill123456();
        // Bad version byte in ciphertext header (0x01 instead of 0x02)
        auto badVerHdr = wireV2Pin; badVerHdr[0] = 1;
        assert(callAcm(acm, makeSetDataReq(hA, 7, badVerHdr, {{0x0eu, {2}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assertSlotStill123456();
        // Truncated ciphertext (< 33 B for v2, < 32 B for v1)
        assert(callAcm(acm, makeSetDataReq(hA, 7, std::vector<uint8_t>(32, 2), {{0x0eu, {2}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assert(callAcm(acm, makeSetDataReq(hA, 7, std::vector<uint8_t>(31, 0), {{0x0eu, {1}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assertSlotStill123456();
        // Wrong context ciphertext (hB's v1 blob sent to hA)
        assert(callAcm(acm, makeSetDataReq(hA, 7, wireV1Pin, {{0x0eu, {1}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assertSlotStill123456();
        // Unsupported encVer=3
        assert(callAcm(acm, makeSetDataReq(hA, 7, wireV2Pin, {{0x0eu, {3}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assertSlotStill123456();
        // Malformed parameter size (pSize=2 for 0x0e)
        assert(callAcm(acm, makeSetDataReq(hA, 7, wireV2Pin, {{0x0eu, {2, 0}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assertSlotStill123456();
        // Malformed huge paramCount (0xffffffff)
        {
            std::vector<uint8_t> badP(hA, hA + 16);
            pushLe32(badP, 7); pushLe32(badP, 4);
            badP.insert(badP.end(), {'x', 'y', 'z', 'w'});
            pushLe32(badP, 0xffffffffu);
            assert(callAcm(acm, makeDrcs(0x28, badP), resp, 0) == unixnu::acm::kErrBadParameter);
            assertSlotStill123456();
        }
        // Tampered empty-plaintext v2 envelope must NOT clear existing slot!
        auto badEmpty = wireV2Empty; badEmpty.back() ^= 0x10;
        assert(callAcm(acm, makeSetDataReq(hA, 7, badEmpty, {{0x0eu, {2}}}), resp, 0) == unixnu::acm::kErrBadParameter);
        assertSlotStill123456();
    }

    // Also test legacy encVer == 1 on hB ("987654").
    assert(callAcm(acm, makeSetDataReq(hB, 7, wireV1Pin, {{0x0eu, {1}}}), resp, 0) == 0);
    bridgeLen = sizeof bridgeBuf;
    assert(native_acm_copy_passcode(hB, bridgeBuf, &bridgeLen) == 0 &&
           bridgeLen == 6 && memcmp(bridgeBuf, "987654", 6) == 0);

    // (d) 0x29(param 0x0e=2) getSizeOnly=1 -> N+33 (=39); getSizeOnly=0 -> fresh random 16B IV each call!
    assert(callAcm(acm, makeGetDataReq(hA, 7, 1, {{0x0eu, {2}}}), resp, 4) == 0 &&
           resp.size() == 4 && readLe32(resp.data()) == 6 + 33);
    std::vector<uint8_t> encOut1, encOut2, encOutV1;
    assert(callAcm(acm, makeGetDataReq(hA, 7, 0, {{0x0eu, {2}}}), encOut1, 39) == 0 && encOut1.size() == 39 && encOut1[0] == 2);
    assert(callAcm(acm, makeGetDataReq(hA, 7, 0, paramsV2Multi), encOut2, 39) == 0 && encOut2.size() == 39 && encOut2[0] == 2);
    // Two calls MUST produce distinct random IVs and distinct ciphertexts!
    assert(memcmp(encOut1.data() + 1, encOut2.data() + 1, 16) != 0);
    assert(encOut1 != encOut2);

    // Legacy encVer == 1 on hB: getSizeOnly=1 -> 6+32=38; getSizeOnly=0 -> 38 B.
    assert(callAcm(acm, makeGetDataReq(hB, 7, 1, {{0x0eu, {1}}}), resp, 4) == 0 &&
           resp.size() == 4 && readLe32(resp.data()) == 6 + 32);
    assert(callAcm(acm, makeGetDataReq(hB, 7, 0, {{0x0eu, {1}}}), encOutV1, 38) == 0 && encOutV1.size() == 38);

    // Emit C++ encrypted blobs back to Python for independent OpenSSL 3.x + pure-Python decryption & tag verification!
    printf("OUTBLOBS %s %s %s\n",
           toHex(encOut1.data(), encOut1.size()).c_str(),
           toHex(encOut2.data(), encOut2.size()).c_str(),
           toHex(encOutV1.data(), encOutV1.size()).c_str());
    fflush(stdout);

    // (f) BUG-1C: 0x29(0x00010007) returns non-zero 8 B LE createdAtMs, 0x19(0x47) returns 8 B LE nowMs,
    // (nowMs - createdAtMs) < 600001; clock advancement reflected accurately; 0x35 preserves createdAtMs.
    {
        assert(callAcm(acm, makeGetDataReq(hA, 0x00010007u, 1), resp, 4) == 0 &&
               resp.size() == 4 && readLe32(resp.data()) == 8);
        assert(callAcm(acm, makeGetDataReq(hA, 0x00010007u, 0), resp, 8) == 0 && resp.size() == 8);
        const uint64_t createdAtMs = readLe64(resp.data());
        assert(createdAtMs != 0);

        // Missing slot or unsupported propId.
        assert(callAcm(acm, makeGetDataReq(hA, 0x00010005u, 0), resp, 8) == unixnu::acm::kErrNotFound);
        assert(callAcm(acm, makeGetDataReq(hA, 0x00020007u, 0), resp, 8) == unixnu::acm::kErrNotSupported);

        std::vector<uint8_t> env47;
        pushLe32(env47, 0x47u);
        assert(callAcm(acm, makeDrcs(0x19, env47), resp, 8) == 0 && resp.size() == 8);
        const uint64_t nowMs0 = readLe64(resp.data());
        assert(nowMs0 >= createdAtMs && (nowMs0 - createdAtMs) < 600001ULL);

        // Advance clock by 120 seconds -> nowMs increases by 120000 ms while createdAtMs stays fixed.
        test_advance_clock(120);
        assert(callAcm(acm, makeDrcs(0x19, env47), resp, 8) == 0 && resp.size() == 8);
        const uint64_t nowMs1 = readLe64(resp.data());
        assert(nowMs1 == nowMs0 + 120000ULL);
        assert((nowMs1 - createdAtMs) == 120000ULL && (nowMs1 - createdAtMs) < 600001ULL);

        // Copy hA -> hC via 0x35 preserves createdAtMs.
        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        uint8_t hC[16];
        memcpy(hC, resp.data(), 16);
        std::vector<uint8_t> cp;
        pushLe32(cp, 1);
        cp.insert(cp.end(), hA, hA + 16);
        cp.insert(cp.end(), hC, hC + 16);
        pushLe32(cp, 7);
        pushLe32(cp, 0);
        assert(callAcm(acm, makeDrcs(0x35, cp), resp, 0) == 0);
        assert(callAcm(acm, makeGetDataReq(hC, 0x00010007u, 0), resp, 8) == 0 &&
               resp.size() == 8 && readLe64(resp.data()) == createdAtMs);
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hC, hC + 16)), resp, 0) == 0);
    }

    // Valid empty-plaintext v2 envelope clears dataType=7 cleanly.
    assert(callAcm(acm, makeSetDataReq(hA, 7, wireV2Empty, {{0x0eu, {2}}}), resp, 0) == 0);
    assert(callAcm(acm, makeGetDataReq(hA, 7, 1), resp, 4) == unixnu::acm::kErrNotFound);

    // Explicit empty dataLen=0 with encVer=2 on hB also clears cleanly.
    assert(callAcm(acm, makeSetDataReq(hB, 7, {}, {{0x0eu, {2}}}), resp, 0) == 0);
    assert(callAcm(acm, makeGetDataReq(hB, 7, 1), resp, 4) == unixnu::acm::kErrNotFound);

    assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hA, hA + 16)), resp, 0) == 0);
    assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hB, hB + 16)), resp, 0) == 0);

    // (g) BUG-1D: LACACMPoolsInfo (0x19 varId=69) exact 26-byte wire format + LACACMPoolInfo math +
    //     simultaneous multi-context Preferences passcode confirmation + non-disposable protection + TTL reclaim.
    {
        auto readLe16 = [](const uint8_t *p) -> uint16_t {
            return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
        };
        auto queryPools = [&](uint16_t &totalOut, uint16_t &nonDispCapOut,
                              uint16_t &dispUsedOut, uint16_t &nonDispUsedOut) {
            std::vector<uint8_t> p69;
            pushLe32(p69, 69u);
            assert(callAcm(acm, makeDrcs(0x19, p69), resp, 26) == 0 && resp.size() == 26);
            totalOut = readLe16(resp.data() + 0);
            nonDispCapOut = readLe16(resp.data() + 2);
            dispUsedOut = readLe16(resp.data() + 6);
            nonDispUsedOut = readLe16(resp.data() + 8);
            assert(readLe16(resp.data() + 4) == 0);
            for (size_t i = 10; i < 26; ++i) assert(resp[i] == 0);
        };
        // Exact 24C101 -[LACACMPoolInfo initWithSize:used:] arithmetic.
        auto computeLaPool = [](int size, int used, int &freeForLA, int &reservedForLA) {
            int freeSlots = (size > used) ? (size - used) : 0;
            int reservedForACM = size / 10;
            freeForLA = (freeSlots > reservedForACM) ? (freeSlots - reservedForACM) : 0;
            reservedForLA = (size > reservedForACM) ? (size - reservedForACM) : 0;
        };

        uint16_t total = 0, nonDispCap = 0, dispUsed = 0, nonDispUsed = 0;
        queryPools(total, nonDispCap, dispUsed, nonDispUsed);
        assert(total == 64 && nonDispCap == 16 && dispUsed == 0 && nonDispUsed == 0);
        int dispFreeLA = 0, dispResLA = 0, ndFreeLA = 0, ndResLA = 0;
        computeLaPool(total - nonDispUsed, dispUsed, dispFreeLA, dispResLA);
        computeLaPool(nonDispCap, nonDispUsed, ndFreeLA, ndResLA);
        assert(dispResLA == 58 && dispFreeLA == 58 && ndResLA == 15 && ndFreeLA == 15);

        // Live Test 6 exact flow: Preferences allocates 2 simultaneous disposable LAContexts,
        // stores "123456" on both via 0x28(0x0e=2) and compares both via 0x29(0x0e=2) + propId=1!
        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        uint8_t c1[16], c2[16];
        memcpy(c1, resp.data(), 16);
        queryPools(total, nonDispCap, dispUsed, nonDispUsed);
        assert(dispUsed == 1 && nonDispUsed == 0);
        computeLaPool(total - nonDispUsed, dispUsed, dispFreeLA, dispResLA);
        assert(1 < dispResLA && dispFreeLA == 57);

        assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
        memcpy(c2, resp.data(), 16);
        queryPools(total, nonDispCap, dispUsed, nonDispUsed);
        assert(dispUsed == 2 && nonDispUsed == 0);
        computeLaPool(total - nonDispUsed, dispUsed, dispFreeLA, dispResLA);
        assert(2 < dispResLA && dispFreeLA == 56);

        // Encrypt & set "123456" on BOTH c1 and c2 using each context's unique 0x0d transportSeed!
        const std::vector<uint8_t> pinBytes = {'1', '2', '3', '4', '5', '6'};
        auto setAndVerifyEnc = [&](const uint8_t h[16], const std::vector<uint8_t> &plain) {
            assert(callAcm(acm, makeGetDataReq(h, 0x0d, 0), resp, 32) == 0 && resp.size() == 32);
            uint8_t seed[32];
            memcpy(seed, resp.data(), 32);
            static constexpr uint8_t kV2Info[13] = {'a','c','m','_','t','r','a','n','s','p','o','r','t'};
            uint8_t key[32];
            assert(unixnu::aks_crypto::hkdfSha256(seed, 32, h, 16, kV2Info, sizeof kV2Info, key));
            uint8_t iv[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
            std::vector<uint8_t> ct(plain.size()), tag(16);
            assert(unixnu::aks_crypto::aes256GcmEncrypt(key, iv, 16, plain.data(), plain.size(), ct.data(), tag.data()));
            std::vector<uint8_t> wire;
            wire.push_back(2u);
            wire.insert(wire.end(), iv, iv + 16);
            wire.insert(wire.end(), ct.begin(), ct.end());
            wire.insert(wire.end(), tag.begin(), tag.end());
            assert(callAcm(acm, makeSetDataReq(h, 7, wire, {{0x0eu, {2}}}), resp, 0) == 0);
        };
        auto extractAndCheckEnc = [&](const uint8_t h[16], const std::vector<uint8_t> &expect) {
            assert(callAcm(acm, makeGetDataReq(h, 0x00010007u, 0), resp, 8) == 0 &&
                   resp.size() == 8 && readLe64(resp.data()) != 0);
            assert(callAcm(acm, makeGetDataReq(h, 0x0d, 0), resp, 32) == 0 && resp.size() == 32);
            uint8_t seed[32];
            memcpy(seed, resp.data(), 32);
            static constexpr uint8_t kV2Info[13] = {'a','c','m','_','t','r','a','n','s','p','o','r','t'};
            uint8_t key[32];
            assert(unixnu::aks_crypto::hkdfSha256(seed, 32, h, 16, kV2Info, sizeof kV2Info, key));
            assert(callAcm(acm, makeGetDataReq(h, 7, 1, {{0x0eu, {2}}}), resp, 4) == 0 &&
                   readLe32(resp.data()) == expect.size() + 33);
            assert(callAcm(acm, makeGetDataReq(h, 7, 0, {{0x0eu, {2}}}), resp, expect.size() + 33) == 0 &&
                   resp.size() == expect.size() + 33 && resp[0] == 2);
            std::vector<uint8_t> outPlain(expect.size());
            assert(unixnu::aks_crypto::aes256GcmDecrypt(
                key, resp.data() + 1, 16, resp.data() + 17, expect.size(),
                resp.data() + 17 + expect.size(), outPlain.data()));
            assert(outPlain == expect);
        };
        setAndVerifyEnc(c1, pinBytes);
        setAndVerifyEnc(c2, pinBytes);
        // -[LAPSPasscode isEqual:] extracts both c1 AND c2 simultaneously without invalidation!
        extractAndCheckEnc(c1, pinBytes);
        extractAndCheckEnc(c2, pinBytes);
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(c1, c1 + 16)), resp, 0) == 0);
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(c2, c2 + 16)), resp, 0) == 0);

        // Non-disposable pool boundary (16 max) & eviction protection when total reaches 64.
        std::vector<std::vector<uint8_t>> ndHandles, dHandles;
        for (size_t i = 0; i < unixnu::acm::kMaxNonDisposableContexts; ++i) {
            assert(callAcm(acm, makeDrcs(0x34), resp) == 0 && resp.size() == 21);
            ndHandles.emplace_back(resp.begin(), resp.begin() + 16);
        }
        // 17th non-disposable MUST fail with kErrOutOfMemory (-4) instead of silently evicting!
        assert(callAcm(acm, makeDrcs(0x34), resp) == unixnu::acm::kErrOutOfMemory);
        queryPools(total, nonDispCap, dispUsed, nonDispUsed);
        assert(dispUsed == 0 && nonDispUsed == 16);
        computeLaPool(total - nonDispUsed, dispUsed, dispFreeLA, dispResLA);
        assert(dispResLA == 44 && dispFreeLA == 44);  // 48 - 4 = 44

        // Fill remaining 48 disposable slots (total 64), then create 5 extra disposables -> evicts
        // oldest disposables ONLY while ALL 16 non-disposable contexts stay intact!
        const size_t dispRoom = unixnu::acm::kMaxContexts - unixnu::acm::kMaxNonDisposableContexts;
        for (size_t i = 0; i < dispRoom + 5u; ++i) {
            assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
            dHandles.emplace_back(resp.begin(), resp.begin() + 16);
        }
        queryPools(total, nonDispCap, dispUsed, nonDispUsed);
        assert(dispUsed == dispRoom && nonDispUsed == 16);
        for (const auto &nh : ndHandles) {
            assert(callAcm(acm, makeDrcs(0x25, nh), resp) == 0 && resp.size() == 9);
        }
        // First 5 disposables were LRU-evicted.
        for (size_t i = 0; i < 5u; ++i) {
            assert(callAcm(acm, makeDrcs(0x25, dHandles[i]), resp) == unixnu::acm::kErrNotFound);
        }
        // Advance clock past TTL (3600s) -> 0x19(69) reclaims expired contexts and reports 0/0!
        test_advance_clock(4000);
        queryPools(total, nonDispCap, dispUsed, nonDispUsed);
        assert(dispUsed == 0 && nonDispUsed == 0);
    }

    // (h) BUG-1E-1 & BUG-1E-2: Full 24C101 keybagd KBChangeSystemNonSeSecret two-phase lifecycle
    //     (sel 15 flags=4 -> tempHandle != 0/-1 -> sel 3 save_bag -> sel 5 set_system -> sel 105 -> sel 4)
    //     for Turn Passcode On, Change Passcode, fail-closed invalid-handle rejection, and Turn Passcode Off
    //     using a real empty ACM context (+[LAPSPasscode emptyPasscode])!
    {
        // Reset clean passwordless keybag state first (remove "123456" set earlier in this test).
        {
            const char curPin[] = "123456";
            uint64_t rmIn[12] = {0, 0, 0xff, reinterpret_cast<uintptr_t>(curPin), 6, 0, 0, 0, 0, 0, 0, 0};
            uint64_t rmOut[1] = {99};
            IOExternalMethodArguments rm;
            rm.scalarInput = rmIn; rm.scalarInputCount = 12;
            rm.scalarOutput = rmOut; rm.scalarOutputCount = 1;
            assert(aks->externalMethod(15, &rm) == kIOReturnSuccess);
        }

        auto makeCtx = [&](const std::string &pin, uint8_t hOut[16]) {
            assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
            memcpy(hOut, resp.data(), 16);
            std::vector<uint8_t> bytes(pin.begin(), pin.end());
            assert(callAcm(acm, makeSetDataReq(hOut, 7, bytes), resp, 0) == 0);
        };
        auto runKeybagdTwoPhase = [&](const uint8_t *oldH, size_t oldLen,
                                      const uint8_t *newH, size_t newLen,
                                      uint64_t &tempOut) -> IOReturn {
            uint64_t csIn[12] = {
                0, 4u /* two-phase flags (non-xART keybagd) */, 0xff,
                reinterpret_cast<uintptr_t>(oldH), oldLen,
                reinterpret_cast<uintptr_t>(newH), newLen,
                0, 0, 0, 0,
                0x4u /* is_acm */
            };
            uint64_t csOut[1] = {0xffffffffu};
            IOExternalMethodArguments cs;
            cs.scalarInput = csIn; cs.scalarInputCount = 12;
            cs.scalarOutput = csOut; cs.scalarOutputCount = 1;
            IOReturn rc = aks->externalMethod(15, &cs);
            if (rc != kIOReturnSuccess) return rc;
            assert(cs.scalarOutputCount == 1);
            // Exact keybagd 0x10001c5f0..0x10001c5fc check: temp_handle != -1 && temp_handle != old_handle(0)!
            const uint32_t th = static_cast<uint32_t>(csOut[0]);
            assert(th != 0u && th != 0xffffffffu && th < 0x80000000u);
            tempOut = csOut[0];

            // Step 2: KBSaveSystemBagHandle(tempHandle) -> _aks_save_bag (sel 3).
            uint64_t sbIn[1] = {tempOut};
            uint8_t slotOut[4096] = {};
            IOExternalMethodArguments sb;
            sb.scalarInput = sbIn; sb.scalarInputCount = 1;
            sb.structureOutput = slotOut; sb.structureOutputSize = sizeof slotOut;
            assert(aks->externalMethod(3, &sb) == kIOReturnSuccess && sb.structureOutputSize == 4096);

            // Step 3: _aks_set_system_with_opts(isAcm=1, tempHandle, oldHandle=0, newH, newLen) -> sel 5.
            uint64_t ssIn[5] = {tempOut, 0, reinterpret_cast<uintptr_t>(newH), newLen, 1u};
            IOExternalMethodArguments ss;
            ss.scalarInput = ssIn; ss.scalarInputCount = 5;
            assert(aks->externalMethod(5, &ss) == kIOReturnSuccess);

            // Step 4: _aks_change_secret_epilogue_with_opts -> sel 105.
            uint64_t epIn[4] = {0, reinterpret_cast<uintptr_t>(newH), newLen, 1u};
            IOExternalMethodArguments ep;
            ep.scalarInput = epIn; ep.scalarInputCount = 4;
            assert(aks->externalMethod(105, &ep) == kIOReturnSuccess);

            // Step 5: _aks_unload_bag(tempHandle) -> sel 4.
            uint64_t ulbIn[1] = {tempOut};
            IOExternalMethodArguments ulb;
            ulb.scalarInput = ulbIn; ulb.scalarInputCount = 1;
            assert(aks->externalMethod(4, &ulb) == kIOReturnSuccess);
            return kIOReturnSuccess;
        };

        uint8_t hEmptyOld[16], hPin1[16], hPin2[16], hEmptyNew[16], hDeleted[16];
        makeCtx("", hEmptyOld);
        makeCtx("112233", hPin1);
        makeCtx("445566", hPin2);
        makeCtx("", hEmptyNew);
        makeCtx("999999", hDeleted);
        assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hDeleted, hDeleted + 16)), resp, 0) == 0);

        // 1) Turn Passcode On: empty ACM -> "112233".
        uint64_t th1 = 0, th2 = 0, th3 = 0;
        assert(runKeybagdTwoPhase(hEmptyOld, 16, hPin1, 16, th1) == kIOReturnSuccess);
        IOExternalMethodArguments lk0;
        assert(aks->externalMethod(8, &lk0) == kIOReturnSuccess);
        const char p1[] = "112233";
        uint64_t ul1In[4] = {0, reinterpret_cast<uintptr_t>(p1), 6, 0};
        IOExternalMethodArguments ul1;
        ul1.scalarInput = ul1In; ul1.scalarInputCount = 4;
        assert(aks->externalMethod(9, &ul1) == kIOReturnSuccess);

        // 2) Change Passcode: "112233" -> "445566".
        assert(runKeybagdTwoPhase(hPin1, 16, hPin2, 16, th2) == kIOReturnSuccess);
        assert(th2 != th1);
        assert(aks->externalMethod(8, &lk0) == kIOReturnSuccess);
        assert(aks->externalMethod(9, &ul1) == static_cast<IOReturn>(0xe00002ce));  // old pin rejected
        const char p2[] = "445566";
        uint64_t ul2In[4] = {0, reinterpret_cast<uintptr_t>(p2), 6, 0};
        IOExternalMethodArguments ul2;
        ul2.scalarInput = ul2In; ul2.scalarInputCount = 4;
        assert(aks->externalMethod(9, &ul2) == kIOReturnSuccess);

        // 3) Security fail-closed check: deleted/invalid ACM handle MUST NEVER remove passcode!
        uint64_t thBad = 0;
        assert(runKeybagdTwoPhase(hPin2, 16, hDeleted, 16, thBad) == static_cast<IOReturn>(0xe00002f0));
        // Passcode "445566" MUST still be active!
        assert(aks->externalMethod(8, &lk0) == kIOReturnSuccess);
        assert(aks->externalMethod(9, &ul2) == kIOReturnSuccess);

        // 4) Turn Passcode Off via valid empty ACM context (hEmptyNew, BUG-1E-2)!
        assert(runKeybagdTwoPhase(hPin2, 16, hEmptyNew, 16, th3) == kIOReturnSuccess);
        assert(th3 != th2);

        // Verify sel 5 rejects deleted ACM handle even when passwordless (fail-closed!).
        uint64_t ssBadIn[5] = {th3, 0, reinterpret_cast<uintptr_t>(hDeleted), 16, 1u};
        IOExternalMethodArguments ssBad;
        ssBad.scalarInput = ssBadIn; ssBad.scalarInputCount = 5;
        assert(aks->externalMethod(5, &ssBad) == static_cast<IOReturn>(0xe00002f0));

        // Confirm passwordless state restored (lock_state == 6: unlockedSinceBoot | noPasscode).
        uint64_t lsIn[1] = {0}, lsOut[1] = {0};
        IOExternalMethodArguments ls;
        ls.scalarInput = lsIn; ls.scalarInputCount = 1;
        ls.scalarOutput = lsOut; ls.scalarOutputCount = 1;
        assert(aks->externalMethod(7, &ls) == kIOReturnSuccess && lsOut[0] == 6u);

        for (auto *hPtr : {hEmptyOld, hPin1, hPin2, hEmptyNew}) {
            assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(hPtr, hPtr + 16)), resp, 0) == 0);
        }
    }

    assert(acm->clientClose() == kIOReturnSuccess && aks->clientClose() == kIOReturnSuccess);
    acm->release(); aks->release();
    acmSvc->stop(nullptr);
    delete acmSvc; delete aksSvc;
    puts("PASS: BUG-1A/1B/1C/1D/1E crypto vectors, acm_transport, LACACMPoolsInfo 26B, keybagd two-phase lifecycle, fail-closed wipe");
    return 0;
}
''')
        subprocess.run([
            *flags,
            str(work / "test_acm_transport_bug1.cpp"),
            str(work / "host_callbacks.cpp"),
            str(ROOT / "NativeCredentialManager.cpp"),
            str(ROOT / "NativeKeyStoreEvents.cpp"),
            "-o", str(work / "test_acm_transport_bug1"),
        ], check=True)

        proc = subprocess.Popen(
            [str(work / "test_acm_transport_bug1")],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        hs_line = proc.stdout.readline().strip()
        assert hs_line.startswith("HANDSHAKE "), f"Unexpected handshake line: {hs_line!r}, stderr={proc.stderr.read()}"
        _, hA_hex, seedA_hex, hB_hex, seedB_hex = hs_line.split()
        hA_b, seedA_b = bytes.fromhex(hA_hex), bytes.fromhex(seedA_hex)
        hB_b, seedB_b = bytes.fromhex(hB_hex), bytes.fromhex(seedB_hex)
        wire_v2_pin = acm_transport_encrypt(2, hA_b, seedA_b, b"123456")
        wire_v1_pin = acm_transport_encrypt(1, hB_b, seedB_b, b"987654")
        wire_v2_empty = acm_transport_encrypt(2, hA_b, seedA_b, b"")
        proc.stdin.write(f"{wire_v2_pin.hex()} {wire_v1_pin.hex()} {wire_v2_empty.hex()}\n")
        proc.stdin.flush()

        out_line = proc.stdout.readline().strip()
        assert out_line.startswith("OUTBLOBS "), f"Unexpected outblobs line: {out_line!r}, stderr={proc.stderr.read()}"
        _, blob1_hex, blob2_hex, blob_v1_hex = out_line.split()
        assert acm_transport_decrypt(2, hA_b, seedA_b, bytes.fromhex(blob1_hex)) == b"123456"
        assert acm_transport_decrypt(2, hA_b, seedA_b, bytes.fromhex(blob2_hex)) == b"123456"
        assert acm_transport_decrypt(1, hB_b, seedB_b, bytes.fromhex(blob_v1_hex)) == b"987654"

        rest_out, rest_err = proc.communicate(timeout=30)
        assert proc.returncode == 0, f"test_acm_transport_bug1 failed ({proc.returncode}): {rest_out}\n{rest_err}"
        print(rest_out.strip())
        if _OPENSSL_LIB is not None:
            print(f"PASS: Bi-directional acm_transport v2/v1 16-byte-IV AES-256-GCM cross-checked against OpenSSL ({_OPENSSL_PATH}) + pure-Python NIST SP 800-38D")
        else:
            print("PASS: Bi-directional acm_transport v2/v1 16-byte-IV AES-256-GCM cross-checked against pure-Python NIST SP 800-38D")

        # Concurrent TSan stress test across ACM (0x24/0x28/0x05/0x03/0x02) + AKS (sel 9/17/42).
        (work / "test_acm_tsan.cpp").write_text(r'''
#include <cassert>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <thread>
#include <vector>
#include "IOKit/IOService.h"
#include "IOKit/IOUserClient.h"
#include "NativeCredentialManager.h"
#include "NativeKeyStoreCrypto.h"

extern "C" {
IOService *native_keyevents_allocate(void);
IOService *native_acm_allocate(void);
int32_t native_aks_keybag_load_slots(const uint8_t *slot0, const uint8_t *slot1);
int32_t native_aks_set_passcode_kernel(const uint8_t *oldPass, size_t oldLen,
                                       const uint8_t *newPass, size_t newLen, uint32_t kdfId);
const uint8_t *test_get_slot(uint32_t idx);
}

static void pushLe32(std::vector<uint8_t> &v, uint32_t x) {
    for (int i = 0; i < 4; ++i) v.push_back(static_cast<uint8_t>((x >> (8 * i)) & 0xffu));
}
static std::vector<uint8_t> makeDrcs(uint8_t op, const std::vector<uint8_t> &payload = {}) {
    std::vector<uint8_t> req;
    pushLe32(req, unixnu::acm::kCmdMagic);
    req.push_back(op); req.push_back(0); req.push_back(0); req.push_back(unixnu::acm::kCmdVersion);
    req.insert(req.end(), payload.begin(), payload.end());
    return req;
}
static int32_t callAcm(IOUserClient *uc, const std::vector<uint8_t> &req, std::vector<uint8_t> &resp) {
    resp.clear();
    std::vector<uint8_t> out(1024);
    IOExternalMethodArguments a;
    a.structureInput = req.data();
    a.structureInputSize = static_cast<uint32_t>(req.size());
    a.structureOutput = out.data();
    a.structureOutputSize = static_cast<uint32_t>(out.size());
    IOReturn rc = uc->externalMethod(0, &a);
    if (rc == 0) resp.assign(out.begin(), out.begin() + a.structureOutputSize);
    return static_cast<int32_t>(rc);
}

int main() {
    auto *aksSvc = native_keyevents_allocate();
    auto *acmSvc = native_acm_allocate();
    assert(aksSvc->start(nullptr) && acmSvc->start(nullptr));
    IOUserClient *aks = nullptr, *acm = nullptr;
    assert(aksSvc->newUserClient(nullptr, nullptr, 0, nullptr, &aks) == kIOReturnSuccess);
    assert(acmSvc->newUserClient(nullptr, nullptr, 0, nullptr, &acm) == kIOReturnSuccess);
    assert(native_aks_keybag_load_slots(test_get_slot(0), test_get_slot(1)) == 0);
    const std::string pin = "246810";
    // Use PBKDF2 (2) for fast multi-threaded TSan iterations.
    assert(native_aks_set_passcode_kernel(nullptr, 0, reinterpret_cast<const uint8_t *>(pin.data()), pin.size(), 2) == 0);

    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < 4; ++i) {
                std::vector<uint8_t> resp;
                assert(callAcm(acm, makeDrcs(0x24), resp) == 0 && resp.size() == 21);
                uint8_t h[16];
                memcpy(h, resp.data(), 16);
                // Exercise 0x29(0x0d), 0x28(plain), 0x29(param 0x0e=2), 0x29(0x00010007), and 0x19(0x47) under TSan.
                {
                    std::vector<uint8_t> gSeed(h, h + 16);
                    pushLe32(gSeed, 0x0d); gSeed.push_back(0); pushLe32(gSeed, 0);
                    assert(callAcm(acm, makeDrcs(0x29, gSeed), resp) == 0 && resp.size() == 32);
                }
                std::vector<uint8_t> sd(h, h + 16);
                pushLe32(sd, 7); pushLe32(sd, static_cast<uint32_t>(pin.size()));
                sd.insert(sd.end(), pin.begin(), pin.end()); pushLe32(sd, 0);
                assert(callAcm(acm, makeDrcs(0x28, sd), resp) == 0);
                {
                    std::vector<uint8_t> gEnc(h, h + 16);
                    pushLe32(gEnc, 7); gEnc.push_back(0);
                    pushLe32(gEnc, 1); pushLe32(gEnc, 0x0e); pushLe32(gEnc, 1); gEnc.push_back(2);
                    assert(callAcm(acm, makeDrcs(0x29, gEnc), resp) == 0 && resp.size() == pin.size() + 33 && resp[0] == 2);
                    std::vector<uint8_t> gTs(h, h + 16);
                    pushLe32(gTs, 0x00010007u); gTs.push_back(0); pushLe32(gTs, 0);
                    assert(callAcm(acm, makeDrcs(0x29, gTs), resp) == 0 && resp.size() == 8 &&
                           unixnu::aks_crypto::loadLe64(resp.data()) != 0);
                    std::vector<uint8_t> e47;
                    pushLe32(e47, 0x47u);
                    assert(callAcm(acm, makeDrcs(0x19, e47), resp) == 0 && resp.size() == 8);
                    std::vector<uint8_t> e69;
                    pushLe32(e69, 69u);
                    assert(callAcm(acm, makeDrcs(0x19, e69), resp) == 0 && resp.size() == 26 &&
                           resp[0] == 64 && resp[2] == 16);
                }

                std::vector<uint8_t> vp(h, h + 16);
                const std::string pol = "DeviceOwnerAuthentication";
                vp.insert(vp.end(), pol.begin(), pol.end());
                vp.push_back(0); vp.push_back(0); pushLe32(vp, 0); pushLe32(vp, 0);
                assert(callAcm(acm, makeDrcs(0x03, vp), resp) == 0 && resp.size() == 24 &&
                       unixnu::aks_crypto::loadLe32(resp.data()) == 1);

                // Concurrent AKS sel 9 (is_acm=1) and sel 17 while ACMVerifyPolicy runs on sibling threads.
                uint64_t ulIn[4] = {0, reinterpret_cast<uintptr_t>(h), 16, 1};
                IOExternalMethodArguments ul;
                ul.scalarInput = ulIn; ul.scalarInputCount = 4;
                assert(aks->externalMethod(9, &ul) == kIOReturnSuccess);

                uint64_t stIn[1] = {0};
                uint8_t der[256] = {};
                IOExternalMethodArguments st;
                st.scalarInput = stIn; st.scalarInputCount = 1;
                st.structureOutput = der; st.structureOutputSize = sizeof der;
                assert(aks->externalMethod(17, &st) == kIOReturnSuccess);

                assert(callAcm(acm, makeDrcs(0x02, std::vector<uint8_t>(h, h + 16)), resp) == 0);
            }
        });
    }
    for (auto &th : threads) th.join();
    assert(acm->clientClose() == kIOReturnSuccess && aks->clientClose() == kIOReturnSuccess);
    acm->release(); aks->release();
    acmSvc->stop(nullptr);
    delete acmSvc; delete aksSvc;
    puts("PASS: 4-thread TSan concurrent ACM+AKS lock-order & VerifyPolicy stress test");
    return 0;
}
''')
        tsan_flags = [
            "clang++", "-std=c++17", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
            "-DNATIVE_AKS_HOST_TEST=1", "-DXNU_TARGET_OS_OSX=0",
            "-fsanitize=thread", "-pthread",
            "-I", str(work), "-I", str(ROOT),
            "-Wl,-U,_native_aks_per_user_not_found",
            "-Wl,-U,_native_aks_soft_screen_lock",
            "-Wl,-U,_native_aks_call_detail",
            "-Wl,-U,_native_acm_host_random",
        ]
        subprocess.run([
            *tsan_flags,
            str(work / "test_acm_tsan.cpp"),
            str(work / "host_callbacks.cpp"),
            str(ROOT / "NativeCredentialManager.cpp"),
            str(ROOT / "NativeKeyStoreEvents.cpp"),
            "-o", str(work / "test_acm_tsan"),
        ], check=True)
        subprocess.run([str(work / "test_acm_tsan")], check=True)

        # Verify pure-integer ARM64 freestanding compilation (zero FP/NEON instructions).
        objdump_candidates = [
            shutil.which("llvm-objdump"),
            "/opt/local/libexec/llvm-23/bin/llvm-objdump",
            "/opt/homebrew/opt/llvm/bin/llvm-objdump",
        ]
        llvm_objdump = next((Path(p) for p in objdump_candidates if p and Path(p).exists()), None)
        if llvm_objdump is not None:
            (work / "check_acm_nofp.cpp").write_text(r'''
#include "NativeCredentialManager.h"
extern "C" void keep_acm_refs(unixnu::acm::CredentialManagerEngine *e, const uint8_t *in, size_t inLen,
                              uint8_t *out, size_t outCap, size_t *outLen,
                              const uint8_t key[32], const uint8_t iv[16], uint8_t tag[16]) {
    unixnu::acm::Callbacks cb{};
    e->init();
    (void)e->dispatchSimpleCommand(in, inLen, out, outCap, *outLen, cb);
    unixnu::acm::VerifyPolicyPlan plan;
    e->prepareVerifyPolicy(in, inLen, out, outCap, cb, plan);
    (void)e->finishVerifyPolicy(plan, true, true, true, out, outCap, *outLen);
    uint8_t derived[32];
    (void)unixnu::aks_crypto::hkdfSha256(key, 32, iv, 16, in, inLen, derived);
    (void)unixnu::aks_crypto::aes256GcmEncrypt(derived, iv, 16, in, inLen, out, tag);
    (void)unixnu::aks_crypto::aes256GcmDecrypt(derived, iv, 16, out, inLen, tag, out);
}
''')
            obj = work / "check_acm_nofp.o"
            subprocess.run([
                "clang++", "-target", "arm64-apple-darwin", "-std=c++17", "-O2",
                "-ffreestanding", "-nostdinc++", "-fno-exceptions", "-fno-rtti",
                "-mgeneral-regs-only", "-Wall", "-Wextra", "-Werror",
                "-I", str(ROOT), "-c", str(work / "check_acm_nofp.cpp"), "-o", str(obj),
            ], check=True)
            dis = subprocess.check_output([str(llvm_objdump), "-d", str(obj)], text=True)
            bad = re.findall(r"\b(fadd|fsub|fmul|fdiv|fmov|fcmp|ld1|st1|fmla|fcvt)\b|\bq[0-9]+\b|\bv[0-9]+\b", dis)
            assert not bad, f"Unexpected FP/NEON instructions: {bad[:10]}"
            print("PASS: NativeCredentialManager.h arm64 freestanding -nostdinc++ -mgeneral-regs-only (zero FP/NEON)")


if __name__ == "__main__":
    main()
