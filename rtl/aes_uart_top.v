// =============================================================================
// aes_uart_top.v  -  Board-independent FPGA demo: AES-CCM engine over UART
// =============================================================================
// Talk to it from a PC with host/aes_ccm_host.py (115200 baud, 8N1).
//
// Command protocol (all multi-byte numbers big-endian):
//   'K' key[16]                       -> 'k'          load the AES key
//   'S' seed[4]                       -> 's'          seed the shuffling PRNG
//   'B' block[16]                     -> out[16]      raw AES-128 (ECB) block
//   'E' nonce[13] alen[2] plen[2] tlen[1]  aad  plaintext
//                                     -> ciphertext tag 'P'
//   'D' nonce[13] alen[2] plen[2] tlen[1]  aad  ciphertext tag
//                                     -> plaintext ('P' = tag OK | 'F' = fail)
// A 32-byte receive FIFO absorbs input that arrives while the engine is
// sending output, so the host can simply stream the whole command.
//
// LEDs: [0] busy  [1] last auth fail  [2] key loaded  [3] RX overrun
//       [4] heartbeat
// =============================================================================
module aes_uart_top #(
    parameter CLK_HZ   = 100_000_000,
    parameter BAUD     = 115_200,
    parameter NUM_SBOX = 1,
    parameter SHUFFLE  = 1
)(
    input  wire       clk,
    input  wire       rst,          // active-high push button
    input  wire       uart_rx,
    output wire       uart_tx,
    output wire [7:0] led
);
    localparam CPB = (CLK_HZ + BAUD/2) / BAUD;

    // ---------------------------------------------------------------- reset
    reg [3:0] rst_sr = 4'hF;
    always @(posedge clk) rst_sr <= {rst_sr[2:0], rst};
    wire rst_n = ~rst_sr[3];

    // ---------------------------------------------------------------- UART
    wire [7:0] rx_data; wire rx_valid;
    reg        tx_valid; reg [7:0] tx_data; wire tx_ready;
    uart_rx #(.CLKS_PER_BIT(CPB)) u_rx (.clk(clk), .rst_n(rst_n), .rx(uart_rx),
                                        .data(rx_data), .valid(rx_valid));
    uart_tx #(.CLKS_PER_BIT(CPB)) u_tx (.clk(clk), .rst_n(rst_n), .valid(tx_valid),
                                        .data(tx_data), .ready(tx_ready), .tx(uart_tx));

    localparam [2:0] C_CMD = 3'd0, C_ARG = 3'd1, C_RUN = 3'd2, C_STAT = 3'd3;
    reg [2:0] cs;

    // ---------------------------------------------------------------- CCM
    reg  [127:0] key;
    reg  [103:0] nonce;
    reg  [15:0]  alen, plen;
    reg  [4:0]   tlen;
    reg  [1:0]   mode;
    reg  [31:0]  seed;
    reg          seed_we, ccm_start;
    // 32-byte RX FIFO (maps to distributed RAM)
    reg  [7:0]   fifo [0:31];
    reg  [5:0]   wp, rp;
    wire         f_empty = (wp == rp);
    wire         f_full  = (wp[4:0] == rp[4:0]) && (wp[5] != rp[5]);
    wire [7:0]   pend_data = fifo[rp[4:0]];
    wire         pend = !f_empty;
    reg          f_push;  reg [7:0] f_din;
    always @(posedge clk) if (f_push && !f_full) fifo[wp[4:0]] <= f_din;
    wire         in_ready, out_valid, ccm_busy, ccm_done, auth_fail;
    wire [7:0]   out_data;

    aes_ccm #(.NUM_SBOX(NUM_SBOX), .SHUFFLE(SHUFFLE)) u_ccm (
        .clk(clk), .rst_n(rst_n), .start(ccm_start), .mode(mode), .key(key),
        .nonce(nonce), .alen(alen), .plen(plen), .tlen(tlen),
        .seed(seed), .seed_we(seed_we),
        .in_valid(pend && cs == C_RUN), .in_data(pend_data), .in_ready(in_ready),
        .out_valid(out_valid), .out_data(out_data), .out_ready(tx_ready && !tx_valid),
        .busy(ccm_busy), .done(ccm_done), .auth_fail(auth_fail));

    // ---------------------------------------------------------------- FSM
    reg [7:0] cmd;
    reg [5:0] argn;              // argument bytes received
    reg [5:0] argtot;
    reg       key_ok, overrun, last_fail;
    reg [23:0] hb;

    // header layout for E/D: nonce13 alen2 plen2 tlen1 = 18 bytes
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            cs <= C_CMD; cmd <= 0; argn <= 0; argtot <= 0;
            key <= 0; nonce <= 0; alen <= 0; plen <= 0; tlen <= 5'd4; mode <= 0;
            seed <= 0; seed_we <= 0; ccm_start <= 0;
            wp <= 0; rp <= 0; f_push <= 0; f_din <= 0; tx_valid <= 0; tx_data <= 0;
            key_ok <= 0; overrun <= 0; last_fail <= 0; hb <= 0;
        end else begin
            hb <= hb + 1'b1;
            seed_we   <= 1'b0;
            ccm_start <= 1'b0;
            if (tx_valid && tx_ready) tx_valid <= 1'b0;

            // CCM output -> UART TX
            if (out_valid && tx_ready && !tx_valid) begin
                tx_data <= out_data; tx_valid <= 1'b1;
            end
            // FIFO bookkeeping: byte handed to CCM / byte pushed by RX
            // every received byte goes through the FIFO; the command parser
            // (C_CMD / C_ARG) or the CCM engine (C_RUN) pops it
            f_push <= rx_valid;  f_din <= rx_data;
            if (pend && ((cs == C_RUN && in_ready) || cs == C_CMD || cs == C_ARG))
                rp <= rp + 1'b1;
            if (f_push) begin
                if (f_full) overrun <= 1'b1; else wp <= wp + 1'b1;
            end

            case (cs)
            C_CMD: if (pend) begin
                cmd <= pend_data; argn <= 0;
                case (pend_data)
                "K": begin argtot <= 6'd16; cs <= C_ARG; end
                "S": begin argtot <= 6'd4;  cs <= C_ARG; end
                "E", "D": begin argtot <= 6'd18; cs <= C_ARG; end
                "B": begin mode <= 2'd2; ccm_start <= 1'b1; cs <= C_RUN; end
                default: ;                               // ignore unknown bytes
                endcase
            end
            C_ARG: if (pend) begin
                case (cmd)
                "K": key  <= {key[119:0], pend_data};
                "S": seed <= {seed[23:0], pend_data};
                default:                                 // E / D header
                    if (argn < 13)       nonce <= {nonce[95:0], pend_data};
                    else if (argn < 15)  alen  <= {alen[7:0], pend_data};
                    else if (argn < 17)  plen  <= {plen[7:0], pend_data};
                    else                 tlen  <= pend_data[4:0];
                endcase
                argn <= argn + 1'b1;
                if (argn + 1'b1 == argtot) begin
                    case (cmd)
                    "K": begin key_ok <= 1'b1; tx_data <= "k"; tx_valid <= 1'b1; cs <= C_CMD; end
                    "S": begin seed_we <= 1'b1; tx_data <= "s"; tx_valid <= 1'b1; cs <= C_CMD; end
                    default: begin
                        mode <= (cmd == "D") ? 2'd1 : 2'd0;
                        ccm_start <= 1'b1; cs <= C_RUN;
                    end
                    endcase
                end
            end
            C_RUN: begin
                if (ccm_done) begin
                    last_fail <= auth_fail;
                    cs <= (cmd == "B") ? C_CMD : C_STAT;
                end
            end
            C_STAT: if (!tx_valid && tx_ready && !out_valid) begin
                tx_data  <= last_fail ? "F" : "P";
                tx_valid <= 1'b1;
                cs <= C_CMD;
            end
            default: cs <= C_CMD;
            endcase
        end
    end

    assign led = {3'b000, hb[23], overrun, key_ok, last_fail, ccm_busy};
endmodule
