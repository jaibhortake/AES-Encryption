// =============================================================================
// aes_ccm.v  -  AES-128-CCM authenticated encryption engine (NIST SP 800-38C)
// =============================================================================
//
// CCM = CTR-mode encryption + CBC-MAC authentication. It is the mode used by
// Bluetooth Low Energy link-layer encryption, IEEE 802.15.4 / Zigbee / Thread
// and many other low-power radios. Both halves of CCM only ever run the AES
// block cipher in the FORWARD (encrypt) direction - even when decrypting a
// message - so this engine needs no inverse cipher at all. That is what lets
// it stay small: it wraps one compact aes128_core.
//
// Fixed choices (match BLE and IEEE 802.15.4):
//   * 13-byte nonce  -> q = 2 length bytes -> payload up to 65 535 bytes
//   * AAD length up to 65 279 bytes (2-byte length encoding)
//   * tag length M = 4, 6, 8, 10, 12, 14 or 16 bytes (run-time input)
//
// Modes (`mode` input, sampled at `start`):
//   0 = CCM encrypt : input  AAD || plaintext        -> output ciphertext || tag
//   1 = CCM decrypt : input  AAD || ciphertext || tag -> output plaintext
//                     `auth_fail` is valid when `done` pulses.
//   2 = ECB         : input 16 bytes -> output 16 bytes (raw AES, for tests)
//
// Byte streams use a valid/ready handshake (a byte moves when both are 1).
// `key`, `nonce`, `alen`, `plen`, `tlen` must stay stable until `done`.
//
// SECURITY NOTE (decrypt): plaintext bytes are streamed out BEFORE the tag
// has been checked (no 64 KB buffer on chip). The receiver MUST discard the
// output if `auth_fail` = 1. This is the usual contract for streaming
// hardware CCM engines.
// =============================================================================
module aes_ccm #(
    parameter NUM_SBOX = 1,
    parameter SHUFFLE  = 0
)(
    input  wire         clk,
    input  wire         rst_n,
    // control
    input  wire         start,
    input  wire [1:0]   mode,       // 0 enc, 1 dec, 2 ECB
    input  wire [127:0] key,
    input  wire [103:0] nonce,
    input  wire [15:0]  alen,       // bytes of associated data
    input  wire [15:0]  plen,       // bytes of payload
    input  wire [4:0]   tlen,       // tag bytes: 4,6,...,16
    input  wire [31:0]  seed,       // side-channel shuffling seed
    input  wire         seed_we,
    // input byte stream
    input  wire         in_valid,
    input  wire [7:0]   in_data,
    output wire         in_ready,
    // output byte stream
    output wire         out_valid,
    output wire [7:0]   out_data,
    input  wire         out_ready,
    // status
    output reg          busy,
    output reg          done,
    output reg          auth_fail
);

    // ------------------------------------------------------------ AES core
    reg          core_start;
    reg          op_ctr;                 // 1: encrypt counter block, 0: MAC
    reg  [15:0]  ctr;
    reg  [127:0] Y;                      // CBC-MAC chaining value
    reg  [127:0] buff;                   // block being collected / output
    wire [127:0] core_out;
    wire         core_busy, core_done;

    wire [127:0] ctr_blk = {8'h01, nonce, ctr};          // flags = q-1 = 1
    wire [127:0] core_in = op_ctr ? ctr_blk : (Y ^ buff);

    aes128_core #(.NUM_SBOX(NUM_SBOX), .SHUFFLE(SHUFFLE)) u_core (
        .clk(clk), .rst_n(rst_n), .start(core_start), .key(key),
        .block_in(core_in), .seed(seed), .seed_we(seed_we),
        .block_out(core_out), .busy(core_busy), .done(core_done));

    // ------------------------------------------------------------ helpers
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

    // keep the first n bytes, zero the rest (CCM zero padding)
    function [127:0] keep_bytes(input [127:0] v, input [4:0] n);
        integer i;
        begin
            for (i = 0; i < 16; i = i + 1)
                keep_bytes[127 - 8*i -: 8] = (i < n) ? v[127 - 8*i -: 8] : 8'h00;
        end
    endfunction

    // ------------------------------------------------------------ FSM
    localparam [2:0] S_IDLE    = 3'd0,
                     S_WAIT    = 3'd1,   // AES core running
                     S_COLLECT = 3'd2,   // gathering up to 16 input bytes
                     S_OUT     = 3'd3,   // streaming bytes out
                     S_TAGIN   = 3'd4,   // decrypt: comparing received tag
                     S_S0      = 3'd5,   // launch E(Ctr0) for the tag
                     S_DONE    = 3'd6;

    // what to do when the running AES operation finishes
    localparam [2:0] A_B0       = 3'd0,
                     A_AAD      = 3'd1,
                     A_ECB      = 3'd2,
                     A_PMAC_ENC = 3'd3,
                     A_PCTR_ENC = 3'd4,
                     A_PCTR_DEC = 3'd5,
                     A_PMAC_DEC = 3'd6,
                     A_S0       = 3'd7;

    localparam [1:0] PH_AAD = 2'd0, PH_PAY = 2'd1, PH_ECB = 2'd2;

    reg [2:0]  state, after;
    reg [1:0]  ph;
    reg [1:0]  md;
    reg [4:0]  idx;          // bytes in current block / output index
    reg [4:0]  nblk;         // bytes in current payload block
    reg [4:0]  nout;         // bytes to output
    reg [15:0] rem;          // input bytes still expected in this phase
    reg        is_tag_out;   // the current S_OUT phase is the final tag


    assign in_ready  = ((state == S_COLLECT) && (rem != 16'd0) && (idx != 5'd16))
                     || (state == S_TAGIN);
    assign out_valid = (state == S_OUT);
    assign out_data  = pick16(buff, idx[3:0]);   // all output goes via buff

    wire in_fire  = in_valid && in_ready;
    wire out_fire = out_valid && out_ready;

    wire [2:0]   mprime   = (tlen - 5'd2) >> 1;
    wire [127:0] b0       = {1'b0, (alen != 16'd0), mprime, 3'b001, nonce, plen};

    task launch(input is_ctr, input [2:0] nxt);
        begin
            op_ctr     <= is_ctr;
            core_start <= 1'b1;
            after      <= nxt;
            state      <= S_WAIT;
        end
    endtask

    integer k;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            state <= S_IDLE; after <= A_B0; ph <= PH_AAD;
            md <= 2'd0; idx <= 5'd0; nblk <= 5'd0; nout <= 5'd0;
            rem <= 16'd0; ctr <= 16'd0; Y <= 128'd0; buff <= 128'd0;
            op_ctr <= 1'b0; core_start <= 1'b0; is_tag_out <= 1'b0;
            busy <= 1'b0; done <= 1'b0; auth_fail <= 1'b0;
        end else begin
            core_start <= 1'b0;
            done       <= 1'b0;

            case (state)
            // ----------------------------------------------------------
            S_IDLE: if (start) begin
                busy      <= 1'b1;
                auth_fail <= 1'b0;
                md        <= mode;
                Y         <= 128'd0;
                ctr       <= 16'd1;
                if (mode == 2'd2) begin                   // ECB: 16 bytes in
                    buff <= 128'd0; idx <= 5'd0; rem <= 16'd16;
                    ph   <= PH_ECB; state <= S_COLLECT;
                end else begin                            // CCM: MAC(B0)
                    buff <= b0;
                    launch(1'b0, A_B0);
                end
            end
            // ----------------------------------------------------------
            S_COLLECT: begin
                if (in_fire) begin
                    for (k = 0; k < 16; k = k + 1)
                        if (idx == k) buff[127 - 8*k -: 8] <= in_data;
                    idx <= idx + 5'd1;
                    rem <= rem - 16'd1;
                end else if (idx == 5'd16 || rem == 16'd0) begin
                    // block complete
                    case (ph)
                    PH_AAD: launch(1'b0, A_AAD);
                    PH_ECB: launch(1'b0, A_ECB);
                    default: begin
                        nblk <= idx;
                        if (md == 2'd0) launch(1'b0, A_PMAC_ENC);
                        else            launch(1'b1, A_PCTR_DEC);
                    end
                    endcase
                end
            end
            // ----------------------------------------------------------
            S_WAIT: if (core_done) begin
                case (after)
                A_B0: begin
                    Y <= core_out;
                    if (alen != 16'd0) begin
                        buff  <= {alen, 112'd0};          // 2-byte AAD length
                        idx   <= 5'd2;  rem <= alen;
                        ph    <= PH_AAD; state <= S_COLLECT;
                    end else if (plen != 16'd0) begin
                        buff  <= 128'd0; idx <= 5'd0; rem <= plen;
                        ph    <= PH_PAY; state <= S_COLLECT;
                    end else
                        state <= S_S0;
                end
                A_AAD: begin
                    Y <= core_out;
                    buff <= 128'd0; idx <= 5'd0;
                    if (rem != 16'd0)
                        state <= S_COLLECT;               // more AAD
                    else if (plen != 16'd0) begin
                        rem <= plen; ph <= PH_PAY; state <= S_COLLECT;
                    end else
                        state <= S_S0;
                end
                A_ECB: begin
                    buff <= core_out;
                    nout <= 5'd16; idx <= 5'd0;
                    is_tag_out <= 1'b1; state <= S_OUT;
                end
                // encrypt: MAC the plaintext first, then CTR-encrypt it
                A_PMAC_ENC: begin
                    Y <= core_out;
                    launch(1'b1, A_PCTR_ENC);
                end
                A_PCTR_ENC: begin
                    buff <= buff ^ core_out;              // ciphertext
                    nout <= nblk; idx <= 5'd0;
                    is_tag_out <= 1'b0; state <= S_OUT;
                end
                // decrypt: CTR-decrypt first, then MAC the recovered plaintext
                A_PCTR_DEC: begin
                    buff <= keep_bytes(buff ^ core_out, nblk);
                    launch(1'b0, A_PMAC_DEC);
                end
                A_PMAC_DEC: begin
                    Y <= core_out;
                    nout <= nblk; idx <= 5'd0;
                    is_tag_out <= 1'b0; state <= S_OUT;
                end
                A_S0: begin                               // core_out = S0
                    buff <= Y ^ core_out;                 // tag U = T xor S0
                    idx <= 5'd0;
                    if (md == 2'd0) begin
                        nout <= tlen;
                        is_tag_out <= 1'b1; state <= S_OUT;
                    end else
                        state <= S_TAGIN;
                end
                endcase
            end
            // ----------------------------------------------------------
            S_OUT: if (out_fire) begin
                if (idx + 5'd1 == nout) begin
                    idx <= 5'd0;
                    if (is_tag_out)
                        state <= S_DONE;
                    else begin                            // next payload block
                        ctr  <= ctr + 16'd1;
                        buff <= 128'd0;
                        state <= (rem != 16'd0) ? S_COLLECT : S_S0;
                    end
                end else
                    idx <= idx + 5'd1;
            end
            // ----------------------------------------------------------
            S_S0: begin
                ctr <= 16'd0;                  // Ctr0 is used for the tag
                if (ctr == 16'd0) launch(1'b1, A_S0);
            end
            // ----------------------------------------------------------
            // constant-time compare: always consume all tag bytes
            S_TAGIN: if (in_fire) begin
                if (in_data != pick16(buff, idx[3:0]))
                    auth_fail <= 1'b1;
                if (idx + 5'd1 == tlen)
                    state <= S_DONE;
                else
                    idx <= idx + 5'd1;
            end
            // ----------------------------------------------------------
            S_DONE: begin
                busy  <= 1'b0;
                done  <= 1'b1;
                state <= S_IDLE;
            end
            default: state <= S_IDLE;
            endcase
        end
    end

endmodule
