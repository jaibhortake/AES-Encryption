#!/usr/bin/env python3
"""Generate AES-128 test vectors (FIPS-197 + random) and AES-CCM vectors
using the Python `cryptography` package as the reference model."""
import os, random, sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

out = sys.argv[1] if len(sys.argv) > 1 else "."
rnd = random.Random(2026)

def ecb(k, p):
    e = Cipher(algorithms.AES(k), modes.ECB()).encryptor()
    return e.update(p) + e.finalize()

# ---- single-block vectors: key pt ct
v = [(bytes.fromhex("000102030405060708090a0b0c0d0e0f"),
      bytes.fromhex("00112233445566778899aabbccddeeff")),   # FIPS-197 C.1
     (bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c"),
      bytes.fromhex("3243f6a8885a308d313198a2e0370734")),   # FIPS-197 B
     (bytes(16), bytes(16)), (b"\xff" * 16, b"\xff" * 16)]
v += [(rnd.randbytes(16), rnd.randbytes(16)) for _ in range(60)]
with open(os.path.join(out, "ecb_vectors.hex"), "w") as f:
    for k, p in v:
        f.write(f"{k.hex()} {p.hex()} {ecb(k, p).hex()}\n")

# ---- CCM vectors: one record per line
# dec key nonce alen plen tlen  aad payload expected_out expected_tag
stim = []   # flat byte stream for tb_aes_ccm.v

def add_stim(mode, k, n, a, p, t, inp, exp, fail):
    rec = [mode] + list(k) + list(n) + list(len(a).to_bytes(2, "big")) \
        + list(len(p).to_bytes(2, "big")) + [t] \
        + list(len(inp).to_bytes(2, "big")) + list(inp) \
        + list(len(exp).to_bytes(2, "big")) + list(exp) + [fail]
    stim.extend(rec)

def ccm_rec(dec, k, n, a, p, t):
    ct_tag = AESCCM(k, tag_length=t).encrypt(n, p, a or None)
    c, tag = ct_tag[:len(p)], ct_tag[len(p):]
    if dec:
        add_stim(1, k, n, a, p, t, a + c + tag, p, 0)
        bad = bytearray(tag); bad[-1] ^= 1          # tampered tag must fail
        add_stim(1, k, n, a, p, t, a + c + bytes(bad), p, 1)
    else:
        add_stim(0, k, n, a, p, t, a + p, c + tag, 0)
    if dec:   # feed ciphertext+tag, expect plaintext, no tag out
        return f"1 {k.hex()} {n.hex()} {len(a)} {len(p)} {t} {a.hex() or '-'} {(c+tag).hex() or '-'} {p.hex() or '-'}"
    return f"0 {k.hex()} {n.hex()} {len(a)} {len(p)} {t} {a.hex() or '-'} {p.hex() or '-'} {(c+tag).hex()}"

recs = []
# RFC 3610 packet vector #1 shape (8-byte AAD, 23-byte payload) w/ 13-byte nonce
recs.append(ccm_rec(0, bytes.fromhex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf"),
                    bytes.fromhex("00000003020100a0a1a2a3a4a5"),
                    bytes.fromhex("0001020304050607"),
                    bytes.fromhex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e"), 8))
for dec in (0, 1):
    for (al, pl, t) in [(0, 16, 4), (13, 0, 16), (1, 1, 4), (20, 33, 6),
                        (0, 0, 8), (40, 64, 16), (3, 27, 4), (100, 17, 10)]:
        recs.append(ccm_rec(dec, rnd.randbytes(16), rnd.randbytes(13),
                            rnd.randbytes(al), rnd.randbytes(pl), t))
for k, p in v[:4]:                                   # raw ECB through CCM engine
    add_stim(2, k, bytes(13), b"", b"", 4, p, ecb(k, p), 0)
nrec = len(recs) + sum(1 for r in recs if r.startswith("1 ")) + 4
with open(os.path.join(out, "ccm_stim.mem"), "w") as f:
    f.write("\n".join(f"{b:02x}" for b in list(nrec.to_bytes(2, "big")) + stim) + "\n")
with open(os.path.join(out, "ccm_vectors.txt"), "w") as f:
    f.write("\n".join(recs) + "\n")
print(f"wrote {len(v)} ECB and {len(recs)} CCM vectors to {out}")
