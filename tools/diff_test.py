#!/usr/bin/env python3
"""Differential test harness comparing rattle-noise against an independent
OpenSSL 3 (libcrypto) Noise Protocol Framework rev. 34 reference implementation,
plus tampered packet, nonce boundary, rekey, and hybrid PQNoise end-to-end checks.
"""

import argparse
import ctypes
import ctypes.util
import hashlib
import hmac
import random
import struct
import subprocess
import sys

EVP_PKEY_X25519 = 1034
EVP_CTRL_AEAD_SET_IVLEN = 0x9
EVP_CTRL_AEAD_GET_TAG = 0x10
EVP_CTRL_AEAD_SET_TAG = 0x11

PATTERNS = [
    (0, "NN", [], [["e"], ["e", "ee"]], False),
    (1, "NK", [("r", "s")], [["e", "es"], ["e", "ee"]], False),
    (2, "NX", [], [["e"], ["e", "ee", "s", "es"]], False),
    (3, "KN", [("i", "s")], [["e"], ["e", "ee", "se"]], False),
    (4, "KK", [("i", "s"), ("r", "s")], [["e", "es", "ss"], ["e", "ee", "se"]], False),
    (5, "KX", [("i", "s")], [["e"], ["e", "ee", "se", "s", "es"]], False),
    (6, "XN", [], [["e"], ["e", "ee"], ["s", "se"]], False),
    (7, "XK", [("r", "s")], [["e", "es"], ["e", "ee"], ["s", "se"]], False),
    (8, "IN", [], [["e", "s"], ["e", "ee", "se"]], False),
    (9, "IK", [("r", "s")], [["e", "es", "s", "ss"], ["e", "ee", "se"]], False),
    (10, "IX", [], [["e", "s"], ["e", "ee", "se", "s", "es"]], False),
    (11, "XX", [], [["e"], ["e", "ee", "s", "es"], ["s", "se"]], False),
    (12, "XXpsk3", [], [["e"], ["e", "ee", "s", "es"], ["s", "se", "psk"]], True),
    (13, "IKpsk2", [("r", "s")], [["e", "es", "s", "ss"], ["e", "ee", "se", "psk"]], True),
]


class OpenSSLPrim:
    def __init__(self) -> None:
        lib_name = ctypes.util.find_library("crypto") or "libcrypto.so.3"
        lib = ctypes.CDLL(lib_name)
        self.lib = lib

        lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
        lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_chacha20_poly1305.restype = ctypes.c_void_p
        lib.EVP_EncryptInit_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_char_p, ctypes.c_char_p,
        ]
        lib.EVP_EncryptUpdate.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int),
            ctypes.c_char_p, ctypes.c_int,
        ]
        lib.EVP_EncryptFinal_ex.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int),
        ]
        lib.EVP_CIPHER_CTX_ctrl.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p,
        ]

        lib.EVP_PKEY_new_raw_private_key.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ]
        lib.EVP_PKEY_new_raw_private_key.restype = ctypes.c_void_p
        lib.EVP_PKEY_new_raw_public_key.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_size_t,
        ]
        lib.EVP_PKEY_new_raw_public_key.restype = ctypes.c_void_p
        lib.EVP_PKEY_get_raw_public_key.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
        ]
        lib.EVP_PKEY_free.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_CTX_new.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.EVP_PKEY_CTX_new.restype = ctypes.c_void_p
        lib.EVP_PKEY_CTX_free.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_derive_init.argtypes = [ctypes.c_void_p]
        lib.EVP_PKEY_derive_set_peer.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.EVP_PKEY_derive.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t),
        ]

    def x25519_pub(self, sk: bytes) -> bytes:
        pkey = self.lib.EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, None, sk, len(sk))
        assert pkey
        try:
            out = ctypes.create_string_buffer(32)
            out_len = ctypes.c_size_t(32)
            assert self.lib.EVP_PKEY_get_raw_public_key(pkey, out, ctypes.byref(out_len)) == 1
            return out.raw[: out_len.value]
        finally:
            self.lib.EVP_PKEY_free(pkey)

    def x25519_dh(self, sk: bytes, peer_pk: bytes) -> bytes:
        pkey = self.lib.EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, None, sk, len(sk))
        peer = self.lib.EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, None, peer_pk, len(peer_pk))
        ctx = self.lib.EVP_PKEY_CTX_new(pkey, None)
        assert pkey and peer and ctx
        try:
            assert self.lib.EVP_PKEY_derive_init(ctx) == 1
            assert self.lib.EVP_PKEY_derive_set_peer(ctx, peer) == 1
            out = ctypes.create_string_buffer(32)
            out_len = ctypes.c_size_t(32)
            assert self.lib.EVP_PKEY_derive(ctx, out, ctypes.byref(out_len)) == 1
            return out.raw[: out_len.value]
        finally:
            self.lib.EVP_PKEY_CTX_free(ctx)
            self.lib.EVP_PKEY_free(peer)
            self.lib.EVP_PKEY_free(pkey)

    def aead_encrypt(self, key: bytes, nonce: bytes, ad: bytes, pt: bytes) -> bytes:
        ctx = self.lib.EVP_CIPHER_CTX_new()
        assert ctx
        try:
            cipher = self.lib.EVP_chacha20_poly1305()
            assert self.lib.EVP_EncryptInit_ex(ctx, cipher, None, None, None) == 1
            assert self.lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, None) == 1
            assert self.lib.EVP_EncryptInit_ex(ctx, None, None, key, nonce) == 1
            out_len = ctypes.c_int(0)
            if ad:
                assert self.lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(out_len), ad, len(ad)) == 1
            ct_buf = ctypes.create_string_buffer(len(pt) + 16)
            if pt:
                assert self.lib.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(out_len), pt, len(pt)) == 1
                ct_len = out_len.value
            else:
                ct_len = 0
            fin_len = ctypes.c_int(0)
            assert self.lib.EVP_EncryptFinal_ex(ctx, None, ctypes.byref(fin_len)) == 1
            tag = ctypes.create_string_buffer(16)
            assert self.lib.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag) == 1
            return ct_buf.raw[:ct_len] + tag.raw
        finally:
            self.lib.EVP_CIPHER_CTX_free(ctx)


class RefCipherState:
    def __init__(self, ossl: OpenSSLPrim, k: bytes | None = None) -> None:
        self.ossl = ossl
        self.k = k
        self.n = 0

    def has_key(self) -> bool:
        return self.k is not None

    def encrypt_with_ad(self, ad: bytes, pt: bytes) -> bytes:
        if self.k is None:
            return pt
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", self.n)
        ct = self.ossl.aead_encrypt(self.k, nonce, ad, pt)
        self.n += 1
        return ct

    def rekey(self) -> None:
        assert self.k is not None
        nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", (1 << 64) - 1)
        self.k = self.ossl.aead_encrypt(self.k, nonce, b"", b"\x00" * 32)[:32]


class RefSymmetricState:
    def __init__(self, ossl: OpenSSLPrim, hash_name: str, proto_name: bytes) -> None:
        self.ossl = ossl
        self.hash_name = hash_name
        self.hash_fn = hashlib.sha512 if hash_name == "SHA512" else hashlib.sha256
        self.hlen = 64 if hash_name == "SHA512" else 32
        if len(proto_name) <= self.hlen:
            self.h = proto_name + b"\x00" * (self.hlen - len(proto_name))
        else:
            self.h = self.hash_fn(proto_name).digest()
        self.ck = self.h
        self.cs = RefCipherState(ossl)

    def _hmac(self, key: bytes, data: bytes) -> bytes:
        return hmac.new(key, data, self.hash_fn).digest()

    def _hkdf(self, ck: bytes, ikm: bytes, n: int) -> list[bytes]:
        tk = self._hmac(ck, ikm)
        o1 = self._hmac(tk, b"\x01")
        o2 = self._hmac(tk, o1 + b"\x02")
        if n == 2:
            return [o1, o2]
        o3 = self._hmac(tk, o2 + b"\x03")
        return [o1, o2, o3]

    def mix_key(self, ikm: bytes) -> None:
        self.ck, tk = self._hkdf(self.ck, ikm, 2)
        self.cs = RefCipherState(self.ossl, tk[:32])

    def mix_hash(self, data: bytes) -> None:
        self.h = self.hash_fn(self.h + data).digest()

    def mix_key_and_hash(self, ikm: bytes) -> None:
        self.ck, th, tk = self._hkdf(self.ck, ikm, 3)
        self.mix_hash(th)
        self.cs = RefCipherState(self.ossl, tk[:32])

    def encrypt_and_hash(self, pt: bytes) -> bytes:
        ct = self.cs.encrypt_with_ad(self.h, pt)
        self.mix_hash(ct)
        return ct

    def split(self) -> tuple[RefCipherState, RefCipherState]:
        k1, k2 = self._hkdf(self.ck, b"", 2)
        return RefCipherState(self.ossl, k1[:32]), RefCipherState(self.ossl, k2[:32])


def run_ref_session(
    ossl: OpenSSLPrim,
    pat_tuple,
    hash_name: str,
    prologue: bytes,
    init_s: bytes,
    init_e: bytes,
    resp_s: bytes,
    resp_e: bytes,
    psk: bytes,
    p0: bytes,
    p1: bytes,
    p2: bytes,
    t0: bytes,
    t1: bytes,
    do_rekey: bool,
):
    _, pat_name, pre_msgs, msgs, is_psk = pat_tuple
    proto = f"Noise_{pat_name}_25519_ChaChaPoly_{hash_name}".encode("ascii")
    init_s_pub = ossl.x25519_pub(init_s)
    init_e_pub = ossl.x25519_pub(init_e)
    resp_s_pub = ossl.x25519_pub(resp_s)
    resp_e_pub = ossl.x25519_pub(resp_e)

    sym = RefSymmetricState(ossl, hash_name, proto)
    sym.mix_hash(prologue)
    for role, _ in pre_msgs:
        sym.mix_hash(init_s_pub if role == "i" else resp_s_pub)

    payloads = [p0, p1, p2]
    wire_msgs = []
    for idx, tokens in enumerate(msgs):
        is_init = (idx % 2 == 0)
        buf = bytearray()
        for tok in tokens:
            if tok == "e":
                epub = init_e_pub if is_init else resp_e_pub
                buf += epub
                sym.mix_hash(epub)
                if is_psk:
                    sym.mix_key(epub)
            elif tok == "s":
                spub = init_s_pub if is_init else resp_s_pub
                buf += sym.encrypt_and_hash(spub)
            elif tok == "ee":
                sym.mix_key(ossl.x25519_dh(init_e, resp_e_pub))
            elif tok == "es":
                sym.mix_key(ossl.x25519_dh(init_e, resp_s_pub))
            elif tok == "se":
                sym.mix_key(ossl.x25519_dh(init_s, resp_e_pub))
            elif tok == "ss":
                sym.mix_key(ossl.x25519_dh(init_s, resp_s_pub))
            elif tok == "psk":
                sym.mix_key_and_hash(psk)
        buf += sym.encrypt_and_hash(payloads[idx])
        wire_msgs.append(bytes(buf))

    hhash = sym.h
    c1, c2 = sym.split()
    tc0 = c1.encrypt_with_ad(b"", t0)
    if do_rekey:
        c1.rekey()
        c2.rekey()
    tc1 = c2.encrypt_with_ad(b"", t1)
    c2_wire = wire_msgs[2].hex() if len(wire_msgs) == 3 else "-"
    return hhash.hex(), wire_msgs[0].hex(), wire_msgs[1].hex(), c2_wire, tc0.hex(), tc1.hex()


def opt_hex(b: bytes) -> str:
    return b.hex() if b else "-"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--cases", type=int, default=300)
    ap.add_argument("--pq-cases", type=int, default=60)
    ap.add_argument("--seed", type=int, default=20261220)
    args = ap.parse_args()

    rng = random.Random(args.seed)
    ossl = OpenSSLPrim()

    proc = subprocess.Popen(
        [args.binary],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdin and proc.stdout

    def ask(line: str) -> str:
        proc.stdin.write(line + "\n")
        proc.stdin.flush()
        resp = proc.stdout.readline()
        if not resp:
            err = proc.stderr.read() if proc.stderr else ""
            raise RuntimeError(f"oracle terminated unexpectedly: {err}")
        return resp.strip()

    checks = 0

    # 1. Randomized classical Noise sessions vs OpenSSL 3 reference across all 14 patterns x SHA256/SHA512
    for i in range(args.cases):
        pat = PATTERNS[i % len(PATTERNS)]
        hash_alg = i % 2  # 0=SHA256, 1=SHA512
        hash_name = "SHA512" if hash_alg == 1 else "SHA256"
        do_rekey = (i % 3 == 0)

        prologue = rng.randbytes(rng.choice([0, 7, 16, 48]))
        init_s = rng.randbytes(32)
        init_e = rng.randbytes(32)
        resp_s = rng.randbytes(32)
        resp_e = rng.randbytes(32)
        psk = rng.randbytes(32)
        p0 = rng.randbytes(rng.choice([0, 1, 16, 64]))
        p1 = rng.randbytes(rng.choice([0, 5, 32, 96]))
        p2 = rng.randbytes(rng.choice([0, 11, 48]))
        t0 = rng.randbytes(rng.choice([0, 1, 31, 128, 512]))
        t1 = rng.randbytes(rng.choice([0, 17, 64, 256]))

        expected = run_ref_session(
            ossl, pat, hash_name, prologue,
            init_s, init_e, resp_s, resp_e, psk,
            p0, p1, p2, t0, t1, do_rekey,
        )
        cmd = (
            f"SESSION {pat[0]} {hash_alg} {opt_hex(prologue)} "
            f"{init_s.hex()} {init_e.hex()} {resp_s.hex()} {resp_e.hex()} {psk.hex()} "
            f"{opt_hex(p0)} {opt_hex(p1)} {opt_hex(p2)} {opt_hex(t0)} {opt_hex(t1)} "
            f"{1 if do_rekey else 0}"
        )
        resp = ask(cmd)
        parts = resp.split()
        if len(parts) != 7 or parts[0] != "OK" or tuple(parts[1:]) != expected:
            print(f"MISMATCH at session {i} ({pat[1]}/{hash_name}):")
            print("  expected:", expected)
            print("  got:     ", resp)
            return 1
        checks += 1

    # 2. Tampered packet fail-closed zeroization + nonce preservation across all patterns
    for i in range(56):
        pat = PATTERNS[i % len(PATTERNS)]
        hash_alg = i % 3
        init_s = rng.randbytes(32)
        init_e = rng.randbytes(32)
        resp_s = rng.randbytes(32)
        resp_e = rng.randbytes(32)
        psk = rng.randbytes(32)
        payload = rng.randbytes(rng.choice([0, 1, 32, 128]))
        flip_idx = rng.randint(0, 200)
        cmd = (
            f"TAMPER {pat[0]} {hash_alg} {init_s.hex()} {init_e.hex()} "
            f"{resp_s.hex()} {resp_e.hex()} {psk.hex()} {opt_hex(payload)} {flip_idx}"
        )
        resp = ask(cmd)
        if resp != "OK":
            print(f"TAMPER FAILURE at case {i}: {resp}")
            return 1
        checks += 1

    # 3. Nonce u64::MAX - 1 -> u64::MAX boundary vs OpenSSL 3
    for i in range(40):
        key = rng.randbytes(32)
        ad = rng.randbytes(rng.choice([0, 12, 32]))
        pt = rng.randbytes(rng.choice([0, 1, 63, 256]))
        max_minus_1_nonce = b"\x00\x00\x00\x00" + struct.pack("<Q", (1 << 64) - 2)
        exp_ct = ossl.aead_encrypt(key, max_minus_1_nonce, ad, pt).hex()
        resp = ask(f"NONCE_BOUNDARY {key.hex()} {opt_hex(ad)} {opt_hex(pt)}")
        parts = resp.split()
        if len(parts) != 2 or parts[0] != "OK" or parts[1] != exp_ct:
            print(f"NONCE_BOUNDARY MISMATCH at {i}: got={resp} expected={exp_ct}")
            return 1
        checks += 1

    # 4. End-to-end hybrid PQNoise (X25519 + ML-KEM-768) sessions across PQNN/PQXX x SHA256/SHA512/BLAKE3
    for i in range(args.pq_cases):
        pq_pat = i % 2
        hash_alg = i % 3
        do_rekey = (i % 2 == 1)
        prologue = rng.randbytes(rng.choice([0, 16]))
        init_s = rng.randbytes(32)
        init_e = rng.randbytes(32)
        resp_s = rng.randbytes(32)
        resp_e = rng.randbytes(32)
        d_seed = rng.randbytes(32)
        z_seed = rng.randbytes(32)
        m_seed = rng.randbytes(32)
        p0 = rng.randbytes(rng.choice([0, 16, 48]))
        p1 = rng.randbytes(rng.choice([0, 24, 64]))
        p2 = rng.randbytes(rng.choice([0, 12, 32]))
        t0 = rng.randbytes(rng.choice([1, 64, 256]))
        t1 = rng.randbytes(rng.choice([1, 64, 256]))
        cmd = (
            f"PQ_SESSION {pq_pat} {hash_alg} {opt_hex(prologue)} "
            f"{init_s.hex()} {init_e.hex()} {resp_s.hex()} {resp_e.hex()} "
            f"{d_seed.hex()} {z_seed.hex()} {m_seed.hex()} "
            f"{opt_hex(p0)} {opt_hex(p1)} {opt_hex(p2)} {opt_hex(t0)} {opt_hex(t1)} "
            f"{1 if do_rekey else 0}"
        )
        resp = ask(cmd)
        parts = resp.split()
        if len(parts) != 4 or parts[0] != "OK":
            print(f"PQ_SESSION FAILURE at {i}: {resp}")
            return 1
        checks += 1

    proc.stdin.close()
    proc.wait(timeout=10)
    print(
        f"PASS: {checks} checks "
        f"({args.cases} Noise rev.34 sessions vs OpenSSL 3, "
        f"56 tampered-frame zeroization checks, 40 u64::MAX nonce-boundary checks, "
        f"{args.pq_cases} hybrid X25519+ML-KEM-768 PQNoise sessions)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
