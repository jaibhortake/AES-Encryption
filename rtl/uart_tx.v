// 8N1 UART transmitter with valid/ready input handshake.
module uart_tx #(parameter CLKS_PER_BIT = 87)(
    input  wire       clk,
    input  wire       rst_n,
    input  wire       valid,
    input  wire [7:0] data,
    output wire       ready,
    output reg        tx
);
    reg [15:0] cnt;
    reg [3:0]  bitn;                 // 0 = start, 1..8 data, 9 stop
    reg [8:0]  sh;
    reg        busy;
    assign ready = !busy;

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            tx <= 1'b1; cnt <= 0; bitn <= 0; sh <= 9'h1ff; busy <= 1'b0;
        end else if (!busy) begin
            if (valid) begin
                sh <= {data, 1'b0};  // start bit first
                busy <= 1'b1; cnt <= 0; bitn <= 0;
                tx <= 1'b0;
            end
        end else if (cnt == CLKS_PER_BIT - 1) begin
            cnt <= 0;
            if (bitn == 4'd9) busy <= 1'b0;
            else begin
                bitn <= bitn + 1'b1;
                sh   <= {1'b1, sh[8:1]};
                tx   <= (bitn == 4'd8) ? 1'b1 : sh[1];   // data bits, then stop
            end
        end else cnt <= cnt + 1'b1;
    end
endmodule
