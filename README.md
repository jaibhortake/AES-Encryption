# AES-Encryption — compact AES-128 + AES-CCM core for low-cost FPGAs

A free, open-source **AES-128** hardware core in plain Verilog-2001 for cheap FPGAs.
It is small enough to compete with paid "tiny" AES IP cores.

- It includes the **AES-CCM authenticated-encryption mode** that IoT radios actually use (Bluetooth LE, IEEE 802.15.4 / Zigbee / Thread).
- It has an **optional low-cost side-channel defence** (randomised byte-order shuffling).

| | |
|---|---|
| Language | Verilog-2001 (works in Xilinx ISE, Vivado, Quartus, Yosys, Icarus) |
| Target boards | Xilinx **Spartan-6** trainer kit (XC6SLX9) and **Digilent Basys 3** (Artix-7), recommended |
| Smallest core | **653 LUTs, 270 flip-flops, 0 BRAM, 0 DSP**, 216 cycles per block (Yosys estimate, Spartan-6) |
| Configurations | 1 / 4 / 16 S-Boxes from **one** source file, plus shuffling on/off |
| Modes | AES-128 single block (ECB primitive), **AES-128-CCM** encrypt + decrypt/verify |
| Verified against | FIPS-197 known-answer vectors, and the Python `cryptography` library (60 random AES blocks, 25 CCM messages incl. tampered tags) |

---

## Contents
1. [The problem we are solving](#1-the-problem-we-are-solving)
2. [How this compares with what is available](#2-how-this-compares-with-what-is-available)
3. [Results](#3-results)
4. [AES in five minutes](#4-aes-in-five-minutes)
5. [Core architecture: how it is made small](#5-core-architecture-how-it-is-made-small)
6. [Side-channel defence: byte-order shuffling](#6-side-channel-defence-byte-order-shuffling)
7. [AES-CCM engine](#7-aes-ccm-engine)
8. [Module interfaces](#8-module-interfaces)
9. [Running it on an FPGA board](#9-running-it-on-an-fpga-board)
10. [Simulation and area reports](#10-simulation-and-area-reports)
11. [Repository layout](#11-repository-layout)
12. [Limitations and honest notes](#12-limitations-and-honest-notes)
13. [Questions people usually ask](#13-questions-people-usually-ask)
14. [References](#14-references)

---

## 1. The problem we are solving

Billions of small devices (sensors, wearables, smart-home nodes, medical patches) send data over low-power radios. These links all use AES:

- **Bluetooth Low Energy** link-layer encryption uses **AES-128-CCM**.
- **IEEE 802.15.4** (the radio under Zigbee, Thread and Matter-over-Thread) uses **AES-128-CCM\***.

Plain AES encrypts one isolated 16-byte block. That mode (ECB) is not safe for real messages: identical blocks give identical ciphertext, and nothing detects tampering. Real systems therefore need a **mode of operation** that both encrypts and **authenticates**. On these radios that mode is **CCM**.

If you are building such a product on a **low-cost FPGA**, the options today are:

| Option | Problem |
|---|---|
| Paid "tiny" AES IP (Helion, CAST, …) | Very small and complete, but **licensed / paid** |
| Free open-source AES cores | Mostly **large** (designed for speed) and **ECB only**: you must design CCM yourself |
| Free cores with modes and side-channel protection (OpenTitan) | Excellent, but built for a full ASIC root-of-trust: **large and complex** to lift into a small FPGA |
| Run AES in software on a microcontroller | Uses CPU time and power. Timing varies with interrupts and caches |

**The gap:** a *free*, *small*, *ready-to-use* AES core with *authenticated encryption (CCM)* and *some* side-channel protection, for cheap FPGAs. This repository fills that gap.

Three design choices make it work:

1. **CCM only ever needs the AES *encrypt* direction**, even when decrypting a message (Section 7). So we need **no inverse cipher** at all: no InvSubBytes, no InvMixColumns, no reverse key schedule. That is roughly half of a full encrypt+decrypt AES that we never build.
2. The core is **byte-serial with a single S-Box shared by the data path and the key schedule**, and it stores no extra copies of the 128-bit state (Section 5).
3. Because the core processes one byte at a time anyway, it can **visit the bytes in a random order at almost zero cost**. That is a known countermeasure against power-analysis attacks (Section 6).

---

## 2. How this compares with what is available

| Core | Licence | Size (vendor-reported) | Speed | Encrypt/Decrypt | Modes | Side-channel |
|---|---|---|---|---|---|---|
| **This repo (1 S-Box)** | **Free / open** | **653 LUTs** on Spartan-6 (Yosys) | 216 cycles/block (≈59 Mb/s @ 100 MHz) | Encrypt (all CCM needs) | **ECB, CCM** | **Shuffling (optional, +104 LUTs)** |
| This repo (16 S-Box) | Free / open | 1,109 LUTs | 23 cycles/block | Encrypt | ECB, CCM | – |
| Helion Tiny AES | Paid | 65 slices on Spartan-6 (≈260 LUTs) | >150 Mb/s | Both, 128/192/256 | ECB (others separate) | – |
| CAST AES-P (Standard) | Paid | 32-bit datapath, compact | 44 cycles/block | Both | ECB, CBC, CFB, OFB, CTR | – |
| secworks/aes | Free (BSD) | ≈2,300–2,600 slices/ALMs | 46 cycles/block | Both | ECB | – |
| OpenCores aes_core | Free | ≈3,400 LUTs (Spartan-IIe) | ≈1 Gb/s | Separate blocks | ECB | – |
| OpenTitan AES | Free (Apache) | Large (ASIC IP) | 12 cycles/block | Both | ECB…CTR, GCM | **First-order masking** |

**Where we stand.** The best paid tiny core is still smaller than ours. Helion has twenty years of hand-placed optimisation behind it, and we do not claim to beat it. What is new here is the combination of features, all free, in one readable Verilog design:

- small enough to sit in the same class as paid tiny cores, and **≈3–4× smaller than the popular free cores**
- **CCM authenticated encryption built in**, with byte-stream interfaces
- **optional shuffling countermeasure**
- **one parameter** (`NUM_SBOX`) that moves along the area/speed curve, with reproducible numbers from free tools

> Note: figures from different vendors use different units and tools (Xilinx *slices* hold 4 LUTs, Intel *ALMs* differ again). Treat cross-vendor comparisons as order-of-magnitude. Our own numbers are all from the same Yosys flow, so they compare like with like.

---

## 3. Results

All numbers come from **Yosys 0.33 `synth_xilinx`** (free tool), flattened, *before* place-and-route. Run `make area` to reproduce them. Spartan-6 (xc6s) and 7-series (xc7) give near-identical LUT counts.

### Core configurations

| Configuration | LUTs | Flip-flops | Cycles / block | Throughput @ 100 MHz* |
|---|---:|---:|---:|---:|
| **1 S-Box** (smallest) | **653** | **270** | 216 | 59 Mb/s |
| 1 S-Box + shuffling | 757 | 319 | 216 | 59 Mb/s |
| 4 S-Box | 833 | 270 | 96 | 133 Mb/s |
| 16 S-Box (fully parallel round) | 1,109 | 269 | 23 | 557 Mb/s |

\*Throughput = 128 bits × f<sub>clk</sub> / cycles. Fmax has to come from the vendor tool after place-and-route (ISE for Spartan-6, Vivado for Basys 3). The critical paths are short (mux → S-Box → mux), so 100 MHz on Artix-7 is a reasonable expectation but **not yet measured**.

### Full designs

| Design | LUTs | Flip-flops | Other | Fits XC6SLX9 (5,720 LUTs)? |
|---|---:|---:|---|---|
| AES-CCM engine (1 S-Box core) | 1,463 | 593 | – | yes (26 %) |
| AES-CCM engine (1 S-Box + shuffling) | 1,561 | 642 | – | yes (27 %) |
| Complete FPGA demo (UART + 32-byte FIFO + CCM + shuffling) | 1,711 | 1,092 | 2 × RAM32M | yes (30 %) |

### Improvement over the first version of this project

| | v1 (first version) | **This version (1 S-Box)** | Change |
|---|---:|---:|---:|
| LUTs (same Yosys flow) | 896 | **653** | −27 % |
| Flip-flops | 791 | **270** | −66 % |
| S-Box instances | 5 (1 datapath + 4 in key schedule) | **1** | −80 % |
| Cycles per block | 307 | **216** | −30 % |
| 4 / 16 S-Box variants | not implemented | **implemented** (one parameter) | |
| Modes | ECB only | **ECB + CCM** | |
| Side-channel option | none | **shuffling** | |

Throughput at the same clock improves by 307 / 216 ≈ **1.42×**, while area drops.

---

## 4. AES in five minutes

AES-128 encrypts a **16-byte block** with a **16-byte key**. The block is viewed as a 4×4 byte matrix called the **state**, filled column by column:

```
 input bytes:  b0 b1 b2 ... b15                state:   b0  b4  b8  b12   <- row 0
                                                        b1  b5  b9  b13   <- row 1
 byte k sits at row (k mod 4), column (k / 4)           b2  b6  b10 b14   <- row 2
                                                        b3  b7  b11 b15   <- row 3
```

Encryption = **AddRoundKey**, then **10 rounds**. Rounds 1–9 apply four steps; round 10 skips MixColumns:

| Step | What it does | Why |
|---|---|---|
| **SubBytes** | Replace every byte through the S-Box (a fixed 256-entry table: inverse in GF(2⁸) + affine map) | The only **non-linear** step ("confusion") |
| **ShiftRows** | Rotate row *r* left by *r* bytes | Spreads bytes across columns |
| **MixColumns** | Multiply each column by a fixed matrix over GF(2⁸) | Spreads bytes within a column ("diffusion") |
| **AddRoundKey** | XOR the state with the round key | Mixes in the secret |

The **key schedule** turns the 16-byte key into 11 round keys. Each new key needs `SubWord(RotWord(w3))` (4 S-Box look-ups), an XOR with a round constant `Rcon`, and a chain of XORs:

```
w0' = w0 ^ SubWord(RotWord(w3)) ^ Rcon      w1' = w1 ^ w0'      w2' = w2 ^ w1'      w3' = w3 ^ w2'
```

Hardware cost is dominated by the **S-Box**: an 8-in/8-out table of about 32 LUT6 on Xilinx. Each round needs 16 look-ups for the state plus 4 for the key. *How many S-Boxes you build is the main area/speed knob.*

---

## 5. Core architecture: how it is made small

File: [`rtl/aes128_core.v`](rtl/aes128_core.v)

```
                 +-------------------------------------------------------------+
   block_in ---->|  round 0 reads block_in                                     |
                 |                                                             |
                 |   st [127:0]  state register  ============================> | block_out
                 |      |   ^                                                  |
                 |      |   |      +-----------+                               |
                 |      +---+----->| byte mux  |-->+                           |
                 |          |      +-----------+   |   +-----------+           |
                 |          |                      +-->|  S-Box    |--+        |
                 |          |      +-----------+   |   | (shared)  |  |        |
                 |          |   +->| w3 byte   |-->+   +-----------+  |        |
                 |          |   |  +-----------+                      |        |
                 |          +---+---------- SubBytes write-back <-----+        |
                 |          |   |                                     |        |
                 |          +---+-- ShiftRows (wiring)                |        |
                 |          |   |                                     |        |
                 |          +---+-- MixColumns (1 column) ^ round-key column   |
                 |              |                                     |        |
   key --------->|   rk [127:0] round-key register <-- w0 ^= S(..)^Rcon <-----+ |
                 |              (expanded on the fly, XOR chain)               |
                 |   FSM: phase (COL/SB/SR), round 0..10, cnt                  |
                 +-------------------------------------------------------------+
```

### 5.1 Area-saving decisions

| Decision | What it saves |
|---|---|
| **One S-Box for everything.** In v1 the key schedule had its own 4 S-Boxes. Now SubWord() borrows the datapath S-Box | 4 S-Boxes (~130 LUTs) |
| **Key schedule runs while the S-Box would be idle.** During MixColumns/AddRoundKey the S-Box is free, so it computes the *next* round key's SubWord bytes then | The extra cycles a shared S-Box would otherwise cost |
| **Round key computed on the fly, in place.** Only the current round key is stored, not all 11 | 1,280 flip-flops of key storage |
| **No duplicate 128-bit registers.** v1 had separate 128-bit registers inside SubBytes, MixColumns (×2) and for the ciphertext. Here every step updates the single state register in place, and `block_out` *is* that register | ~520 flip-flops |
| **One MixColumns unit, one column per cycle** | 3 MixColumns units |
| **ShiftRows is pure wiring** (one register load) | – |
| **Explicit byte multiplexers** (`pick16`) instead of `state[8*i +: 8]` with a variable index, which synthesis tools turn into large barrel shifters | ~700 LUTs (measured during development) |

### 5.2 Schedule (NUM_SBOX = 1)

```
start ─► round 0: COL ×4  (AddRoundKey only;  S-Box: SubWord bytes for round key 1)
         round 1..9:  SB ×16 ─► SR ×1 ─► COL ×4 (MixColumns+ARK; S-Box: next SubWord)
         round 10:    SB ×16 ─► SR ×1 ─► COL ×4 (ARK only)                ─► done
cycles: 1 + 4 + 10 × (16 + 1 + 4) = 215  (+1 for the start cycle = 216 start-to-done)
```

- **SB** (SubBytes): one byte per cycle through the S-Box, written back in place. In its first cycle the key register also finishes the previous key step (`w1..w3` XOR chain).
- **SR** (ShiftRows): one cycle.
- **COL** (MixColumns + AddRoundKey): one column per cycle. The S-Box meanwhile computes `w0[j] ^= S(w3[j+1]) ^ Rcon`. This in-place key update is safe because `w0` is read only by column 0, which is always handled in the first COL cycle.

### 5.3 The `NUM_SBOX` parameter

| NUM_SBOX | SubBytes | Key SubWord | ShiftRows | MixColumns | Cycles |
|---|---|---|---|---|---|
| 1 | 16 cycles, 1 byte each | 4 cycles (overlapped) | 1 cycle | 4 cycles | 216 |
| 4 | 4 cycles, 4 bytes each | 1 cycle (overlapped) | 1 cycle | 4 cycles | 96 |
| 16 | 1 cycle, all bytes | 1 cycle (overlapped) | **fused** into SubBytes write | **all 4 columns in 1 cycle** | 23 |

Everything comes from the same file, so the three points on the area/speed curve are directly comparable.

---

## 6. Side-channel defence: byte-order shuffling

**The threat.** A chip's power use depends slightly on the data it is processing. In a **Differential Power Analysis (DPA / CPA)** attack, the attacker records many power traces while the device encrypts known data. They then correlate the trace at a *fixed clock cycle* with a guess of one key byte (e.g. `S(plaintext[i] ^ key[i])`). The right guess stands out. A plain serial core is easy prey: byte *i* is always processed at exactly the same cycle.

**The countermeasure (hiding by shuffling).** With `SHUFFLE = 1`, every round the 16 SubBytes look-ups happen in a fresh random order. The 4 key-schedule look-ups start at a random byte. The order comes from a random **affine permutation**:

```
position(i) = ((a · i + b) mod 16) XOR m        a odd (8 choices), b and m: 16 each
            → 2,048 different orders, re-drawn every round from a 32-bit LFSR
```

Now the byte an attacker targets appears at any of 16 cycles. Its leakage is spread out, so a first-order attack needs many more traces: roughly **16×** for an attacker who averages over all 16 possible cycles, and up to **~256× (16²)** for a straightforward fixed-cycle attack (standard results for shuffling over 16 positions).

**Cost:** +104 LUTs, +49 flip-flops, **0 extra cycles**. The positions are computed one cycle ahead and registered, so timing is unaffected.

**Honest limits (please read):**
- Shuffling is a *hiding* countermeasure. It raises the cost of an attack but is **not** provable security like masking (as in OpenTitan). Treat it as a cheap barrier, not certification-grade protection.
- The PRNG is an LFSR. Its quality comes from the **seed**: load it through `seed`/`seed_we` from a true random source (an FPGA ring-oscillator TRNG, or the host MCU's RNG). The demo lets the PC send a seed with the `S` command.
- Shuffling does not hide which *round* is running, and does not affect MixColumns/AddRoundKey ordering.

---

## 7. AES-CCM engine

File: [`rtl/aes_ccm.v`](rtl/aes_ccm.v). Standard: NIST SP 800-38C (also RFC 3610).

### 7.1 What CCM does

CCM = **C**TR mode for confidentiality + **C**BC-**M**AC for authenticity. Inputs: key, a **nonce** (number used once), optional **associated data** (AAD: e.g. a packet header that is authenticated but sent in clear), and the payload.

```
 B0   = [flags | nonce(13) | payload length(2)]                  flags = Adata, (M-2)/2, q-1
 MAC: Y0 = E(B0);  Y_i = E(Y_(i-1) XOR B_i)   over  [len(AAD) | AAD | pad] [payload | pad]
      T  = first M bytes of the final Y
 CTR: Ctr_i = [0x01 | nonce | i];   S_i = E(Ctr_i)
      ciphertext block i = payload block i XOR S_i     (i = 1, 2, ...)
      tag U = T XOR first M bytes of S_0
```

Every AES call above is **E(), the forward cipher**. Decryption recomputes the same S_i to undo the XOR, then recomputes the MAC and compares tags. That is why the engine needs only the compact encrypt core.

### 7.2 How the engine runs it (one shared core)

```
encrypt, per 16-byte payload block:   collect P ─► Y = E(Y ^ P)  ─► S = E(Ctr_i) ─► out C = P ^ S
decrypt, per 16-byte payload block:   collect C ─► S = E(Ctr_i)  ─► P = C ^ S (pad zeroed) ─► Y = E(Y ^ P) ─► out P
end:                                  S0 = E(Ctr_0) ─► tag = T ^ S0 ─► send it (enc) / compare it (dec)
```

- Two 128-bit registers (`Y` for the MAC chain, `buff` for the block) plus the core.
- Byte-stream **valid/ready** interfaces, so it connects directly to a UART, SPI or FIFO.
- Tag comparison is **constant-time**: all tag bytes are always consumed and differences are OR-ed together.
- **Parameters fixed to the radio profiles:** 13-byte nonce (q = 2, payload ≤ 65,535 B), AAD < 65,280 B, tag M ∈ {4, 6, 8, 10, 12, 14, 16} chosen at run time. BLE uses a 13-byte nonce and 4-byte MIC. IEEE 802.15.4 uses a 13-byte nonce and M = 4/8/16.
- Cost per 16-byte payload block: 2 AES operations. CCM throughput is therefore about half the raw core throughput (≈30 Mb/s at 100 MHz with the 1-S-Box core). That is far above BLE (1–2 Mb/s) and 802.15.4 (250 kb/s) radio rates.
- `mode = 2` gives raw single-block AES (ECB) for testing.

> **Security note: decryption.** To avoid a 64 KB on-chip buffer, decrypted plaintext is streamed out **before** the tag is checked (standard for streaming hardware). The system **must discard** the output if `auth_fail = 1`.

---

## 8. Module interfaces

### `aes128_core` (single-block AES-128 encrypt)

| Port | Dir | Description |
|---|---|---|
| `clk`, `rst_n` | in | Clock; asynchronous active-low reset |
| `start` | in | 1-cycle pulse while `busy = 0` begins an encryption |
| `key[127:0]` | in | Sampled at `start` |
| `block_in[127:0]` | in | Plaintext; read during the first 4 cycles, so **keep it stable until `done`** |
| `seed[31:0]`, `seed_we` | in | Load the shuffling PRNG (ignored when `SHUFFLE = 0`) |
| `block_out[127:0]` | out | Ciphertext, valid from `done` until the next `start` |
| `busy`, `done` | out | `done` is a 1-cycle pulse |

Parameters: `NUM_SBOX` = 1 / 4 / 16, `SHUFFLE` = 0 / 1. Byte 0 is bits [127:120], same as the FIPS-197 test vectors.

### `aes_ccm`

| Port | Dir | Description |
|---|---|---|
| `start`, `mode[1:0]` | in | 0 = CCM encrypt, 1 = CCM decrypt, 2 = ECB |
| `key`, `nonce[103:0]`, `alen`, `plen`, `tlen[4:0]` | in | Keep stable until `done` |
| `in_valid`, `in_data[7:0]`, `in_ready` | in/out | Input bytes: AAD, then payload (+ tag when decrypting) |
| `out_valid`, `out_data[7:0]`, `out_ready` | out/in | Output bytes: ciphertext + tag (enc), or plaintext (dec) |
| `busy`, `done`, `auth_fail` | out | `auth_fail` valid at `done` (decrypt) |

---

## 9. Running it on an FPGA board

The demo top-level [`rtl/aes_uart_top.v`](rtl/aes_uart_top.v) puts the CCM engine behind a **UART (115200 baud, 8N1)** with a 32-byte receive FIFO. You drive it from a PC with [`host/aes_ccm_host.py`](host/aes_ccm_host.py).

### 9.1 Which board?

| | Spartan-6 trainer kit (XC6SLX9) | **Digilent Basys 3 (XC7A35T)**: recommended |
|---|---|---|
| Tool | Xilinx ISE 14.7 (legacy, last release 2013) | Vivado ML Standard (free, current) |
| USB-UART | Usually needs an external USB-UART adapter | **Built in** (same micro-USB cable as programming) |
| Design uses | ~30 % of LUTs | ~8 % of LUTs |
| Files | `fpga/spartan6/top_spartan6.v` + `.ucf` | `fpga/basys3/top_basys3.v` + `.xdc` (pins filled in) |

Both run the same RTL. The Basys 3 is recommended because it needs no adapter, uses the supported Vivado toolchain, and is common in university labs. The Spartan-6 path keeps the project's original target.

### 9.2 Basys 3 (Vivado)
1. Create an RTL project for part **xc7a35tcpg236-1**.
2. Add all files in `rtl/` plus `fpga/basys3/top_basys3.v` as design sources, and `fpga/basys3/basys3.xdc` as constraints. Set `top_basys3` as top.
3. Run Synthesis → Implementation → Generate Bitstream. Check the timing summary (WNS ≥ 0 at 100 MHz). Program the board.
4. On the PC: `pip install pyserial cryptography`, then
   `python host/aes_ccm_host.py --port COM5 selftest` (Windows) or `--port /dev/ttyUSB1` (Linux).

### 9.3 Spartan-6 trainer kit (ISE 14.7)
1. New project, device **XC6SLX9** (package/speed from your kit manual).
2. Add `rtl/*.v` and `fpga/spartan6/top_spartan6.v`. Set `CLK_HZ` in `top_spartan6.v` to your kit's oscillator (10 MHz per the original project notes, 50 MHz on many kits).
3. Edit `fpga/spartan6/top_spartan6.ucf`: replace every `P??` with the real pin from your kit's manual (clock, a push button, 8 LEDs, and two free I/Os for the UART adapter's TXD/RXD). Fix the clock `PERIOD`.
4. Connect a **3.3 V** USB-UART adapter (CP2102 / FT232 / CH340): adapter **TXD → `uart_rx`**, adapter **RXD → `uart_tx`**, GND → GND.
5. Synthesize → Implement → Generate Programming File → program over JTAG (iMPACT). Run the same `selftest` command.

### 9.4 UART protocol

| Send | Receive | Meaning |
|---|---|---|
| `K` + key[16] | `k` | Load AES key |
| `S` + seed[4] | `s` | Seed the shuffling PRNG |
| `B` + block[16] | 16 bytes | Raw AES-128 block |
| `E` + nonce[13] alen[2] plen[2] tlen[1] + AAD + plaintext | ciphertext + tag + `P` | CCM encrypt |
| `D` + same header + AAD + ciphertext + tag | plaintext + `P` / `F` | CCM decrypt (`F` = tag check failed, discard) |

Send one command, then read its full reply before sending the next. Numbers are big-endian.

**LEDs:** 0 = busy, 1 = last tag check failed, 2 = key loaded, 3 = RX FIFO overrun, 4 = heartbeat (blinks ⇒ clock running).

### 9.5 What a successful hardware test looks like
```
FIPS-197 known-answer tests
  PASS  AES-128 key 00010203...
  PASS  AES-128 key 2b7e1516...
AES-CCM vs Python reference
  PASS  encrypt aad=17 msg=52 tag= 8
  PASS  decrypt
  PASS  tampered tag rejected
  ...
ALL PASS
```
**Troubleshooting:** no reply at all → swap TX/RX wires, check `CLK_HZ` and the COM port, press reset. LED 4 not blinking → clock pin wrong. Garbage bytes → `CLK_HZ` doesn't match the real oscillator.

---

## 10. Simulation and area reports

Tools: **Icarus Verilog**, **Python 3** with `pip install cryptography`, and **Yosys** (only for `make area`). All are free and small.

```bash
make test     # all testbenches below
make core     # aes128_core, 5 configurations x 64 vectors (FIPS-197 + random)
make ccm      # aes_ccm, 5 configurations x 29 records (enc / dec / tampered tag / ECB)
make uart     # whole FPGA design driven through its UART pins
make area     # Yosys LUT / flip-flop estimates for Spartan-6 and 7-series
```

Expected `make test` output ends with lines like:
```
aes128_core NUM_SBOX=1 SHUFFLE=1 : 64 vectors, 0 errors, 216 cycles/block
aes_ccm NUM_SBOX=1 SHUFFLE=1 : 29 records, 0 errors
UART top-level: PASS
```
Reference values come from the Python `cryptography` library (OpenSSL). The same tests run automatically on GitHub Actions on every push (`.github/workflows/ci.yml`).

---

## 11. Repository layout

```
rtl/
  aes_sbox.v         AES S-Box, 256-entry lookup (generated from the GF(2^8) definition)
  aes128_core.v      compact AES-128 encrypt core  (NUM_SBOX, SHUFFLE)
  aes_ccm.v          AES-128-CCM engine (SP 800-38C) + ECB mode, byte-stream I/O
  uart_rx.v          UART receiver (8N1)
  uart_tx.v          UART transmitter (8N1)
  aes_uart_top.v     board-independent demo: UART command protocol + FIFO + CCM
fpga/
  basys3/            top_basys3.v + basys3.xdc       (Digilent Basys 3, recommended)
  spartan6/          top_spartan6.v + .ucf template  (Spartan-6 trainer kit)
host/
  aes_ccm_host.py    PC tool: self-test against Python reference, encrypt/decrypt
tb/
  gen_vectors.py     makes FIPS-197, random ECB and CCM test vectors
  tb_aes128_core.v   core testbench
  tb_aes_ccm.v       CCM testbench (with random output back-pressure)
  tb_uart_top.v      full-system UART testbench (+ check_uart.py)
syn/
  area_report.sh     Yosys area estimates
Makefile             make test / make area
```

---

## 12. Limitations and honest notes

- **Area/Fmax numbers are Yosys pre-place-and-route estimates.** ISE/Vivado post-route numbers will differ somewhat (usually by ±10–20 % on LUTs), and **Fmax has not been measured yet**. Record the vendor-tool numbers here once the board runs.
- **Not yet run on hardware.** Simulation of the full design through its UART pins passes. The board test (Section 9) is the next step.
- **AES-128 only**, encrypt direction only (all CCM needs). AES-192/256 and a standalone decrypt (for ECB/CBC decryption) are not included by design.
- **CCM profile:** 13-byte nonce only. 802.15.4's **CCM\*** "encryption-only, no MIC" (M = 0) option is not supported.
- **Shuffling is hiding, not masking** (see Section 6). Seed it from a real random source. No fault-injection protection.
- The core is not constant-power. Like every unmasked AES, it leaks; shuffling only makes the leak harder to exploit.

**Possible next steps:** measure Fmax and power on the board; add CCM\* (M = 0); add a ring-oscillator TRNG to seed the shuffler; try an 8-bit shift-register datapath (SRL16) to move area toward the paid tiny cores; capture power traces and measure the shuffling benefit with a ChipWhisperer.

---

## 13. Questions people usually ask

**Why not just use ECB? AES is AES.**
ECB leaks patterns (equal blocks → equal ciphertext) and detects no tampering. Real protocols (BLE, Zigbee, TLS) never send ECB on the wire. CCM gives confidentiality *and* integrity.

**How can decryption work without an inverse cipher?**
In CTR mode the ciphertext is `P XOR E(counter)`. To decrypt you compute the same `E(counter)` and XOR again. The MAC is always computed with `E()` too. So the inverse cipher is never used.

**Why does 1 S-Box take 216 cycles and not 160?**
Per round: 16 SubBytes cycles + 1 ShiftRows + 4 MixColumns/AddRoundKey = 21 cycles, × 10 rounds, + 5 for loading and the initial AddRoundKey and 1 start cycle. The 4 key-schedule S-Box look-ups are hidden inside the MixColumns cycles.

**Why is the 4-S-Box version bigger than you'd expect from "4 × S-Box"?**
The S-Boxes are only part of the area. Every lane also needs a byte multiplexer to fetch its byte and write-back logic to the state register. Those grow with the lane count.

**Is shuffling "secure"?**
It is a standard, cheap *hiding* countermeasure that multiplies the number of traces an attacker needs. It is not a proof of security. For certification-level protection you need masking, which costs several times the area.

**Why is the CCM engine bigger than the core?**
It adds two 128-bit registers (MAC chain and data block), the counter/B0 formatting, byte packing/unpacking and padding logic. That is about 800 LUTs on top of the core and is the price of a ready-to-use authenticated mode.

---

## 14. References

1. NIST **FIPS 197**, *Advanced Encryption Standard (AES)*, 2001 (updated 2023).
2. NIST **SP 800-38C**, *Recommendation for Block Cipher Modes of Operation: the CCM Mode for Authentication and Confidentiality*, 2004.
3. D. Whiting, R. Housley, N. Ferguson, **RFC 3610**, *Counter with CBC-MAC (CCM)*, 2003.
4. Bluetooth SIG, *Bluetooth Core Specification*, Vol. 6 Part E: LE link-layer encryption (AES-CCM).
5. IEEE **802.15.4-2020**, security (CCM\*).
6. J. Daemen, V. Rijmen, *The Design of Rijndael*, Springer, 2002.
7. P. Chodowiec, K. Gaj, "Very Compact FPGA Implementation of the AES Algorithm," CHES 2003.
8. S. Mangard, E. Oswald, T. Popp, *Power Analysis Attacks: Revealing the Secrets of Smart Cards*, Springer, 2007 (shuffling and masking countermeasures).
9. C. Herbst, E. Oswald, S. Mangard, "An AES Smart Card Implementation Resistant to Power Analysis Attacks," ACNS 2006 (shuffling + masking).
10. Helion Technology, *Tiny AES core datasheet*; CAST Inc., *AES-P datasheet*; secworks/aes; lowRISC OpenTitan AES documentation, for the comparison in Section 2.
11. NIST **SP 800-232**, *Ascon-Based Lightweight Cryptography Standards for Constrained Devices*, 2025: the lightweight alternative to AES for new designs that don't need AES compatibility.
