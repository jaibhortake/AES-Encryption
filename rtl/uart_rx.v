// 8N1 UART receiver. CLKS_PER_BIT = clock frequency / baud rate.
module uart_rx #(parameter CLKS_PER_BIT = 87)(
    input  wire       clk,
    input  wire       rst_n,
    input  wire       rx,
    output reg  [7:0] data,
    output reg        valid          // one-cycle pulse per received byte
);
    reg [1:0]  sync;                 // 2-flop synchroniser
    reg [15:0] cnt;
    reg [3:0]  bitn;
    reg [1:0]  st;
    localparam IDLE = 2'd0, START = 2'd1, DATA = 2'd2, STOP = 2'd3;
    wire rxs = sync[1];

    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            sync <= 2'b11; cnt <= 0; bitn <= 0; st <= IDLE;
            data <= 8'd0; valid <= 1'b0;
        end else begin
            sync  <= {sync[0], rx};
            valid <= 1'b0;
            case (st)
            IDLE:  if (!rxs) begin cnt <= 0; st <= START; end
            START: if (cnt == CLKS_PER_BIT/2 - 1) begin       // middle of start bit
                       cnt <= 0;
                       st  <= rxs ? IDLE : DATA;               // glitch -> ignore
                       bitn <= 0;
                   end else cnt <= cnt + 1'b1;
            DATA:  if (cnt == CLKS_PER_BIT - 1) begin
                       cnt  <= 0;
                       data <= {rxs, data[7:1]};               // LSB first
                       if (bitn == 4'd7) st <= STOP; else bitn <= bitn + 1'b1;
                   end else cnt <= cnt + 1'b1;
            STOP:  if (cnt == CLKS_PER_BIT - 1) begin
                       cnt <= 0; st <= IDLE;
                       valid <= rxs;                           // framing check
                   end else cnt <= cnt + 1'b1;
            endcase
        end
    end
endmodule
