// Smoke test of the complete FPGA design over its UART pins.
// Sends the byte stream in uart_stim.mem, prints every byte the FPGA
// transmits back as hex (checked by tb/check_uart.py). A fast baud
// (8 clocks per bit) keeps the simulation short.
`timescale 1ns/1ps
module tb_uart_top;
    localparam CPB = 8;
    reg clk = 0, rst = 1, rx = 1;
    wire tx; wire [7:0] led;
    always #5 clk = ~clk;

    aes_uart_top #(.CLK_HZ(CPB * 115200), .BAUD(115200)) dut (
        .clk(clk), .rst(rst), .uart_rx(rx), .uart_tx(tx), .led(led));

    task send(input [7:0] b);
        integer i;
        begin
            rx = 0; repeat (CPB) @(posedge clk);
            for (i = 0; i < 8; i = i + 1) begin rx = b[i]; repeat (CPB) @(posedge clk); end
            rx = 1; repeat (CPB) @(posedge clk);
        end
    endtask

    // receiver: print bytes from the FPGA
    reg [7:0] rb; integer j;
    initial forever begin
        @(negedge tx);
        repeat (CPB + CPB/2) @(posedge clk);
        for (j = 0; j < 8; j = j + 1) begin rb[j] = tx; repeat (CPB) @(posedge clk); end
        $write("%h", rb);
    end

    reg [8:0] stim [0:4095];
    integer idle;
    integer n, k, gap;
    initial begin
        $readmemh("uart_stim.mem", stim);
        repeat (10) @(posedge clk); rst = 0; repeat (10) @(posedge clk);
        n = {stim[0][7:0], stim[1][7:0]};
        for (k = 2; k < n + 2; k = k + 1) begin
            if (stim[k][8]) begin               // wait until the reply is over
                idle = 0;
                while (idle < 40 * CPB) begin
                    @(posedge clk); idle = tx ? idle + 1 : 0;
                end
            end
            send(stim[k][7:0]);
        end
        repeat (40000) @(posedge clk);
        $write("\n");
        $finish;
    end
endmodule
