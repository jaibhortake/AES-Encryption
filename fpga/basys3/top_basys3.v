// Digilent Basys 3 (Artix-7 XC7A35T) wrapper - recommended board.
// 100 MHz clock, centre button = reset, USB-UART on the same micro-USB
// cable used for programming (no extra adapter needed).
module top_basys3 (
    input  wire       clk,       // W5, 100 MHz
    input  wire       btnC,      // U18
    input  wire       RsRx,      // B18  (PC -> FPGA)
    output wire       RsTx,      // A18  (FPGA -> PC)
    output wire [7:0] led
);
    aes_uart_top #(.CLK_HZ(100_000_000), .BAUD(115_200),
                   .NUM_SBOX(1), .SHUFFLE(1)) u_top (
        .clk(clk), .rst(btnC), .uart_rx(RsRx), .uart_tx(RsTx), .led(led));
endmodule
