#!/usr/bin/env python3
"""
PC-side tool for the FPGA AES-128 / AES-CCM demo (rtl/aes_uart_top.v).

Install:  pip install pyserial cryptography
Examples:
  python aes_ccm_host.py --port COM5 selftest          # Windows
  python aes_ccm_host.py --port /dev/ttyUSB1 selftest  # Linux
  python aes_ccm_host.py --port COM5 encrypt --key 000102030405060708090a0b0c0d0e0f \
         --nonce 00000003020100a0a1a2a3a4a5 --aad 0001020304050607 --msg "hello FPGA"

`selftest` runs FIPS-197 vectors and random CCM messages through the board
and compares every byte with the Python `cryptography` library.
"""
import argparse, os, random, sys, time
import serial
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM


class AesFpga:
    def __init__(self, port, baud=115200, timeout=3.0):
        self.s = serial.Serial(port, baud, timeout=timeout)
        time.sleep(0.1)
        self.s.reset_input_buffer()

    def _read(self, n):
        d = self.s.read(n)
        if len(d) != n:
            raise IOError(f"expected {n} bytes, got {len(d)} - check wiring/baud/reset")
        return d

    def set_key(self, key: bytes):
        assert len(key) == 16
        self.s.write(b"K" + key)
        assert self._read(1) == b"k"

    def set_seed(self, seed: bytes):
        """Seed the side-channel shuffling PRNG (use os.urandom(4))."""
        self.s.write(b"S" + seed)
        assert self._read(1) == b"s"

    def ecb(self, block: bytes) -> bytes:
        self.s.write(b"B" + block)
        return self._read(16)

    def _hdr(self, nonce, aad, n, tlen):
        assert len(nonce) == 13 and tlen in (4, 6, 8, 10, 12, 14, 16)
        return nonce + len(aad).to_bytes(2, "big") + n.to_bytes(2, "big") + bytes([tlen])

    def ccm_encrypt(self, nonce, aad, pt, tlen=8):
        self.s.write(b"E" + self._hdr(nonce, aad, len(pt), tlen) + aad + pt)
        out = self._read(len(pt) + tlen + 1)
        assert out[-1:] == b"P"
        return out[:-1]                      # ciphertext || tag

    def ccm_decrypt(self, nonce, aad, ct_tag, tlen=8):
        """Returns plaintext, or None if the tag check failed."""
        n = len(ct_tag) - tlen
        self.s.write(b"D" + self._hdr(nonce, aad, n, tlen) + aad + ct_tag)
        out = self._read(n + 1)
        return out[:-1] if out[-1:] == b"P" else None


def selftest(dev):
    ok = True
    def check(name, got, exp):
        nonlocal ok
        good = got == exp
        ok &= good
        print(f"  {'PASS' if good else 'FAIL'}  {name}")
    dev.set_seed(os.urandom(4))
    print("FIPS-197 known-answer tests")
    for k, p, c in [("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
                     "69c4e0d86a7b0430d8cdb78070b4c55a"),
                    ("2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734",
                     "3925841d02dc09fbdc118597196a0b32")]:
        dev.set_key(bytes.fromhex(k))
        check(f"AES-128 key {k[:8]}...", dev.ecb(bytes.fromhex(p)).hex(), c)
    print("AES-CCM vs Python reference")
    rnd = random.Random()
    for i in range(10):
        key, nonce = os.urandom(16), os.urandom(13)
        aad, pt = os.urandom(rnd.randint(0, 40)), os.urandom(rnd.randint(0, 70))
        t = rnd.choice((4, 6, 8, 16))
        ref = AESCCM(key, tag_length=t).encrypt(nonce, pt, aad or None)
        dev.set_key(key)
        check(f"encrypt aad={len(aad):2d} msg={len(pt):2d} tag={t:2d}",
              dev.ccm_encrypt(nonce, aad, pt, t), ref)
        check("decrypt", dev.ccm_decrypt(nonce, aad, ref, t), pt)
        bad = bytearray(ref); bad[-1] ^= 1
        check("tampered tag rejected", dev.ccm_decrypt(nonce, aad, bytes(bad), t), None)
    print("ALL PASS" if ok else "SOME TESTS FAILED")
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port", required=True)
    ap.add_argument("--baud", type=int, default=115200)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("selftest")
    for c in ("encrypt", "decrypt"):
        p = sub.add_parser(c)
        p.add_argument("--key", required=True, help="32 hex chars")
        p.add_argument("--nonce", required=True, help="26 hex chars (13 bytes)")
        p.add_argument("--aad", default="", help="hex")
        p.add_argument("--tag", type=int, default=8)
        g = p.add_mutually_exclusive_group(required=True)
        g.add_argument("--msg", help="text (encrypt)")
        g.add_argument("--hex", help="hex data (ciphertext||tag for decrypt)")
    a = ap.parse_args()
    dev = AesFpga(a.port, a.baud)
    if a.cmd == "selftest":
        sys.exit(0 if selftest(dev) else 1)
    dev.set_key(bytes.fromhex(a.key))
    data = a.msg.encode() if a.msg is not None else bytes.fromhex(a.hex)
    n, aad = bytes.fromhex(a.nonce), bytes.fromhex(a.aad)
    if a.cmd == "encrypt":
        out = dev.ccm_encrypt(n, aad, data, a.tag)
        print("ciphertext||tag:", out.hex())
    else:
        out = dev.ccm_decrypt(n, aad, data, a.tag)
        print("AUTH FAIL - discard" if out is None else f"plaintext: {out!r}")


if __name__ == "__main__":
    main()
