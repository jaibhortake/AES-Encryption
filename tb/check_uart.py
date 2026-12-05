#!/usr/bin/env python3
"""Builds uart_stim.mem for tb_uart_top and checks its printed output.
   python3 check_uart.py gen     -> writes uart_stim.mem
   python3 check_uart.py check F -> compares FPGA output in file F"""
import sys
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

key = bytes.fromhex("c0c1c2c3c4c5c6c7c8c9cacbcccdcecf")
blk = bytes.fromhex("00112233445566778899aabbccddeeff")
nonce = bytes.fromhex("00000003020100a0a1a2a3a4a5")
aad = bytes.fromhex("0001020304050607")
pt = bytes.fromhex("08090a0b0c0d0e0f101112131415161718191a1b1c1d1e")
t = 8
ct = AESCCM(key, tag_length=t).encrypt(nonce, pt, aad)
hdr = nonce + len(aad).to_bytes(2, "big") + len(pt).to_bytes(2, "big") + bytes([t])
bad = bytearray(ct); bad[-1] ^= 1
cmds = [b"K" + key, b"S" + bytes.fromhex("12345678"), b"B" + blk,
        b"E" + hdr + aad + pt, b"D" + hdr + aad + ct, b"D" + hdr + aad + bytes(bad)]
e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
expect = b"k" + b"s" + e.update(blk) + ct + b"P" + pt + b"P" + pt + b"F"

if sys.argv[1] == "gen":
    # 9-bit words: bit 8 set = wait for the previous reply before this byte
    words = []
    for i, c in enumerate(cmds):
        words += [(0x100 if i else 0) | c[0]] + list(c[1:])
    data = [len(words) >> 8, len(words) & 255] + words
    open("uart_stim.mem", "w").write("\n".join(f"{b:03x}" for b in data) + "\n")
else:
    got = open(sys.argv[2]).read().split()[-1].strip()
    ok = got == expect.hex()
    print("UART top-level:", "PASS" if ok else f"FAIL\n got {got}\n exp {expect.hex()}")
    sys.exit(0 if ok else 1)
