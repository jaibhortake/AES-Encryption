// Spartan-6 (XC6SLX9) trainer-kit wrapper - the board used in the original
// project. Set CLK_HZ to your kit's oscillator (the project report states
// 10 MHz; many kits use 50 MHz). Connect a 3.3 V USB-UART adapter (e.g.
// CP2102 / FT232 / CH340) to two free I/O pins if the kit has no USB-UART.
module top_spartan6 #(
    parameter CLK_HZ = 10_000_000
)(
    input  wire       clk,
    input  wire       rst_btn,   // active-high push button
    input  wire       uart_rx,   // from adapter TXD
    output wire       uart_tx,   // to adapter RXD
    output wire [7:0] led
);
    aes_uart_top #(.CLK_HZ(CLK_HZ), .BAUD(115_200),
                   .NUM_SBOX(1), .SHUFFLE(1)) u_top (
        .clk(clk), .rst(rst_btn), .uart_rx(uart_rx), .uart_tx(uart_tx), .led(led));
endmodule
