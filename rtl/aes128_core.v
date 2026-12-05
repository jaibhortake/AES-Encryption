// =============================================================================
// aes128_core.v  -  Compact, serialised AES-128 encryption core (FIPS-197)
// =============================================================================
//
// One RTL file, three area/speed points, selected by NUM_SBOX:
//
//   NUM_SBOX = 1  : byte-serial. ONE S-Box is shared by SubBytes AND the key
//                   schedule. 215 clock cycles / block. Smallest area.
//   NUM_SBOX = 4  : 4 bytes per cycle.                    95 cycles / block.
//   NUM_SBOX = 16 : whole state per cycle (ShiftRows and MixColumns fused).
//                                                         25 cycles / block.
//
// SHUFFLE = 1 (only meaningful when NUM_SBOX < 16) turns on a low-cost
// side-channel "hiding" countermeasure: every round the 16 SubBytes look-ups
// (and the 4 key-schedule look-ups) are processed in a fresh pseudo-random
// order, so a power trace no longer lines up the same byte at the same clock
// cycle. Costs a few dozen LUTs and zero extra cycles. Feed `seed` from a
// true random source (TRNG) for real deployments - see README.
//
// Interface (single-block, ECB primitive - modes are built on top of it):
//   * Hold `key` and `block_in` stable and pulse `start` for one cycle while
//     `busy` is low. Both are sampled on that clock edge.
//   * `done` pulses for one cycle when the result is ready.
//   * `block_out` is valid from `done` until the next `start` (it is the
//     internal state register itself - no separate 128-bit output register).
//
// Byte order: byte 0 = bits [127:120], as in the FIPS-197 test vectors.
// State byte k sits at row (k % 4), column (k / 4)  (column-major).
//
// Schedule per round r = 1..10:
//   SB  phase : 16/NUM_SBOX cycles  (key-schedule XOR chain done in cycle 0)
//   SR  phase : 1 cycle             (skipped / fused when NUM_SBOX = 16)
//   COL phase : MixColumns (rounds 1-9) + AddRoundKey, one column per cycle
//               (all 4 at once when NUM_SBOX = 16). The idle S-Box(es)
//               compute SubWord() for the NEXT round key at the same time.
// Round 0 is just a COL phase without MixColumns (initial AddRoundKey).
// =============================================================================
module aes128_core #(
    parameter NUM_SBOX = 1,     // 1, 4 or 16
    parameter SHUFFLE  = 0      // 1 = randomised byte order (NUM_SBOX < 16)
)(
    input  wire         clk,
    input  wire         rst_n,      // asynchronous, active-low
    input  wire         start,
    input  wire [127:0] key,
    input  wire [127:0] block_in,
    input  wire [31:0]  seed,       // PRNG seed (only used when SHUFFLE = 1)
    input  wire         seed_we,
    output wire [127:0] block_out,
    output reg          busy,
    output reg          done
);

    // ------------------------------------------------------------------ config
    localparam PAR      = (NUM_SBOX == 16);          // fully parallel datapath
    localparam SB_CYC   = 16 / NUM_SBOX;             // SubBytes cycles / round
    localparam KS_LANES = (NUM_SBOX >= 4) ? 4 : 1;   // S-Boxes used by key sched
    localparam SHUF     = (SHUFFLE != 0) && !PAR;

    localparam [1:0] P_IDLE = 2'd0,
                     P_COL  = 2'd1,
                     P_SB   = 2'd2,
                     P_SR   = 2'd3;

    // ------------------------------------------------------------------ state
    reg [127:0] st;          // AES state (also the output)
    reg [127:0] rk;          // current round key, expanded on the fly
    reg [3:0]   round;       // 0..10
    reg [1:0]   phase;
    reg [3:0]   cnt;         // cycle counter inside a phase

    assign block_out = st;

    // ------------------------------------------------------------- helpers
    function [7:0] xtime(input [7:0] b);
        xtime = {b[6:0], 1'b0} ^ (b[7] ? 8'h1b : 8'h00);
    endfunction

    // MixColumns on one column {s0,s1,s2,s3} (s0 = row 0)
    function [31:0] mixcol(input [31:0] c);
        reg [7:0] s0, s1, s2, s3;
        begin
            s0 = c[31:24]; s1 = c[23:16]; s2 = c[15:8]; s3 = c[7:0];
            mixcol = { xtime(s0) ^ xtime(s1) ^ s1 ^ s2 ^ s3,
                       s0 ^ xtime(s1) ^ xtime(s2) ^ s2 ^ s3,
                       s0 ^ s1 ^ xtime(s2) ^ xtime(s3) ^ s3,
                       xtime(s0) ^ s0 ^ s1 ^ s2 ^ xtime(s3) };
        end
    endfunction

    // ShiftRows: out(r,c) = in(r, c+r mod 4); byte index k = 4c + r
    function [127:0] shiftrows(input [127:0] s);
        integer r, c;
        begin
            for (c = 0; c < 4; c = c + 1)
                for (r = 0; r < 4; r = r + 1)
                    shiftrows[127 - 8*(4*c + r) -: 8] =
                        s[127 - 8*(4*((c + r) % 4) + r) -: 8];
        end
    endfunction

    // Round constant for producing round key i (1..10)
    function [7:0] rcon(input [3:0] i);
        case (i)
            4'd1: rcon = 8'h01;  4'd2: rcon = 8'h02;  4'd3: rcon = 8'h04;
            4'd4: rcon = 8'h08;  4'd5: rcon = 8'h10;  4'd6: rcon = 8'h20;
            4'd7: rcon = 8'h40;  4'd8: rcon = 8'h80;  4'd9: rcon = 8'h1b;
            4'd10: rcon = 8'h36; default: rcon = 8'h00;
        endcase
    endfunction

    // Explicit byte / word multiplexers (constant slices -> clean LUT muxes)
    function [7:0] pick16(input [127:0] v, input [3:0] i);
        case (i)
            4'd0:  pick16 = v[127:120]; 4'd1:  pick16 = v[119:112];
            4'd2:  pick16 = v[111:104]; 4'd3:  pick16 = v[103:96];
            4'd4:  pick16 = v[95:88];   4'd5:  pick16 = v[87:80];
            4'd6:  pick16 = v[79:72];   4'd7:  pick16 = v[71:64];
            4'd8:  pick16 = v[63:56];   4'd9:  pick16 = v[55:48];
            4'd10: pick16 = v[47:40];   4'd11: pick16 = v[39:32];
            4'd12: pick16 = v[31:24];   4'd13: pick16 = v[23:16];
            4'd14: pick16 = v[15:8];    default: pick16 = v[7:0];
        endcase
    endfunction

    function [31:0] pick4w(input [127:0] v, input [1:0] i);
        case (i)
            2'd0: pick4w = v[127:96]; 2'd1: pick4w = v[95:64];
            2'd2: pick4w = v[63:32];  default: pick4w = v[31:0];
        endcase
    endfunction

    // --------------------------------------------- shuffling (hiding) PRNG
    // 32-bit maximal-length LFSR (taps 32,22,2,1), free-running.
    // Per round it supplies a random affine permutation of the 16 byte
    // positions: pos(i) = ((a*i + b) mod 16) XOR m, a odd  -> 2048 orders,
    // plus a random start offset for the 4 key-schedule bytes.
    reg [31:0] lfsr;
    reg [2:0]  sh_a;
    reg [3:0]  sh_b, sh_m;
    reg [1:0]  sh_k;

    generate if (SHUF) begin : g_prng
        always @(posedge clk or negedge rst_n) begin
            if (!rst_n)
                lfsr <= 32'h1;
            else if (seed_we)
                lfsr <= (seed == 32'd0) ? 32'h1 : seed;
            else
                lfsr <= {lfsr[30:0], lfsr[31] ^ lfsr[21] ^ lfsr[1] ^ lfsr[0]};
        end
    end else begin : g_noprng
        always @(posedge clk) lfsr <= 32'd0;   // unused, optimised away
    end endgenerate

    function [3:0] permw(input [2:0] a, input [3:0] b, input [3:0] m,
                         input [3:0] i);
        permw = (({a, 1'b1} * i) + b) ^ m;
    endfunction

    // With shuffling the byte position of each lane is computed one cycle
    // ahead and registered, so the SubBytes muxes see a plain register.
    reg [3:0] pos_r [0:NUM_SBOX-1];

    // ------------------------------------------------------- S-Box lanes
    wire [7:0] sb_out [0:NUM_SBOX-1];
    reg  [7:0] sb_in  [0:NUM_SBOX-1];
    reg  [3:0] sb_pos [0:NUM_SBOX-1];   // state byte handled by each lane (SB)
    reg  [1:0] ks_j   [0:NUM_SBOX-1];   // key word byte handled (COL)

    genvar gl;
    generate for (gl = 0; gl < NUM_SBOX; gl = gl + 1) begin : g_lane
        aes_sbox u_sbox (.in(sb_in[gl]), .out(sb_out[gl]));
    end endgenerate

    integer l;
    always @(*) begin
        for (l = 0; l < NUM_SBOX; l = l + 1) begin
            sb_pos[l] = SHUF ? pos_r[l] : (cnt * NUM_SBOX + l);
            ks_j[l]   = (KS_LANES == 1) ? (sh_k + cnt[1:0]) : l[1:0];
            if (phase == P_COL)
                // SubWord(RotWord(w3)): byte j of w0 uses w3 byte (j+1) mod 4
                sb_in[l] = pick16(rk, {2'b11, ks_j[l] + 2'd1});
            else
                sb_in[l] = pick16(st, sb_pos[l]);
        end
    end

    // ------------------------------------------------------ next-state logic
    reg [127:0] st_n, rk_n;
    reg [127:0] sb_full;
    reg [31:0]  col_in, col_mc;
    reg [31:0]  w0, w1, w2, w3;
    integer k, c, m;

    wire do_mc   = (round != 4'd0) && (round != 4'd10);
    wire do_ks   = (round != 4'd10);                 // next key needed?
    wire last_sb = (cnt == SB_CYC - 1);
    wire last_col= PAR ? 1'b1 : (cnt == 4'd3);

    always @(*) begin
        st_n = st;
        rk_n = rk;
        w0 = rk[127:96]; w1 = rk[95:64]; w2 = rk[63:32]; w3 = rk[31:0];
        sb_full = st;
        col_in = 32'd0; col_mc = 32'd0;

        case (phase)
        // ---------------------------------------------------- SubBytes
        P_SB: begin
            for (k = 0; k < 16; k = k + 1)
                for (m = 0; m < NUM_SBOX; m = m + 1)
                    if (sb_pos[m] == k)
                        sb_full[127 - 8*k -: 8] = sb_out[m];
            // fully parallel: fuse ShiftRows into the same write
            st_n = PAR ? shiftrows(sb_full) : sb_full;
            // finish previous key-schedule step: w1..w3 XOR chain
            if (cnt == 4'd0) begin
                rk_n[95:64] = w1 ^ w0;
                rk_n[63:32] = w2 ^ w1 ^ w0;
                rk_n[31:0]  = w3 ^ w2 ^ w1 ^ w0;
            end
        end
        // ---------------------------------------------------- ShiftRows
        P_SR: st_n = shiftrows(st);
        // ------------------------- MixColumns + AddRoundKey (+ SubWord)
        P_COL: begin
            if (PAR) begin
                for (c = 0; c < 4; c = c + 1) begin
                    col_in = st[127 - 32*c -: 32];
                    col_mc = do_mc ? mixcol(col_in) : col_in;
                    st_n[127 - 32*c -: 32] = col_mc ^ rk[127 - 32*c -: 32];
                end
            end else begin
                // one shared MixColumns unit, column selected by cnt
                col_in = pick4w(st, cnt[1:0]);
                col_mc = (do_mc ? mixcol(col_in) : col_in) ^ pick4w(rk, cnt[1:0]);
                for (c = 0; c < 4; c = c + 1)
                    if (cnt[1:0] == c)
                        st_n[127 - 32*c -: 32] = col_mc;
            end
            // SubWord for the next round key, written into w0 in place.
            // w0 is only read by the column-0 step, which happens in the
            // first COL cycle, before any of these writes take effect.
            if (do_ks && ((KS_LANES == 4) ? (cnt == 4'd0) : 1'b1))
                for (k = 0; k < 4; k = k + 1)
                    for (m = 0; m < KS_LANES; m = m + 1)
                        if (ks_j[m] == k)
                            rk_n[127 - 8*k -: 8] = rk[127 - 8*k -: 8]
                                ^ sb_out[m]
                                ^ ((k == 0) ? rcon(round + 4'd1) : 8'h00);
        end
        default: ;
        endcase
    end

    generate if (SHUF) begin : g_posreg
        integer q;
        always @(posedge clk) begin
            for (q = 0; q < NUM_SBOX; q = q + 1)
                if (phase == P_COL && last_col)        // entering SubBytes
                    pos_r[q] <= permw(lfsr[2:0], lfsr[6:3], lfsr[10:7], q);
                else if (phase == P_SB)
                    pos_r[q] <= permw(sh_a, sh_b, sh_m, (cnt + 4'd1) * NUM_SBOX + q);
        end
    end endgenerate

    // ------------------------------------------------------- control FSM
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            st <= 128'd0;  rk <= 128'd0;
            round <= 4'd0; phase <= P_IDLE; cnt <= 4'd0;
            busy <= 1'b0;  done <= 1'b0;
            sh_a <= 3'd0;  sh_b <= 4'd0; sh_m <= 4'd0; sh_k <= 2'd0;
        end else begin
            done <= 1'b0;
            case (phase)
            P_IDLE: if (start) begin
                st    <= block_in;
                rk    <= key;
                round <= 4'd0;
                cnt   <= 4'd0;
                phase <= P_COL;
                busy  <= 1'b1;
                if (SHUF) sh_k <= lfsr[13:12];
            end
            P_COL: begin
                st <= st_n;  rk <= rk_n;
                if (last_col) begin
                    cnt <= 4'd0;
                    if (round == 4'd10) begin
                        phase <= P_IDLE;
                        busy  <= 1'b0;
                        done  <= 1'b1;
                    end else begin
                        round <= round + 4'd1;
                        phase <= P_SB;
                        if (SHUF) begin           // fresh order every round
                            sh_a <= lfsr[2:0];
                            sh_b <= lfsr[6:3];
                            sh_m <= lfsr[10:7];
                        end
                    end
                end else
                    cnt <= cnt + 4'd1;
            end
            P_SB: begin
                st <= st_n;  rk <= rk_n;
                if (last_sb) begin
                    cnt   <= 4'd0;
                    phase <= PAR ? P_COL : P_SR;
                    if (SHUF) sh_k <= lfsr[13:12];
                end else
                    cnt <= cnt + 4'd1;
            end
            P_SR: begin
                st    <= st_n;
                phase <= P_COL;
            end
            endcase
        end
    end

endmodule
