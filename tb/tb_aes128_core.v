// Self-checking testbench for aes128_core: runs every vector in
// ecb_vectors.hex ("key plaintext ciphertext" per line) and reports cycles.
`timescale 1ns/1ps
module tb_aes128_core;
    parameter NUM_SBOX = 1;
    parameter SHUFFLE  = 0;
    reg clk = 0, rst_n = 0, start = 0, seed_we = 0;
    reg [127:0] key, pt, exp_ct;
    reg [31:0] seed = 32'hC0FFEE01;
    wire [127:0] ct;
    wire busy, done;
    integer fd, n, errors = 0, vecs = 0, cyc;

    always #5 clk = ~clk;

    aes128_core #(.NUM_SBOX(NUM_SBOX), .SHUFFLE(SHUFFLE)) dut (
        .clk(clk), .rst_n(rst_n), .start(start), .key(key), .block_in(pt),
        .seed(seed), .seed_we(seed_we), .block_out(ct), .busy(busy), .done(done));

    initial begin
        repeat (3) @(posedge clk);
        rst_n = 1;
        @(posedge clk); seed_we <= 1; @(posedge clk); seed_we <= 0;
        fd = $fopen("ecb_vectors.hex", "r");
        if (fd == 0) begin $display("cannot open ecb_vectors.hex"); $finish; end
        while (!$feof(fd)) begin
            n = $fscanf(fd, "%h %h %h\n", key, pt, exp_ct);
            if (n == 3) begin
                @(posedge clk); start <= 1;
                @(posedge clk); start <= 0; cyc = 1;
                while (!done) begin @(posedge clk); cyc = cyc + 1; end
                vecs = vecs + 1;
                if (ct !== exp_ct) begin
                    errors = errors + 1;
                    $display("FAIL key=%h pt=%h got=%h exp=%h", key, pt, ct, exp_ct);
                end
            end
        end
        $display("aes128_core NUM_SBOX=%0d SHUFFLE=%0d : %0d vectors, %0d errors, %0d cycles/block",
                 NUM_SBOX, SHUFFLE, vecs, errors, cyc);
        if (errors == 0) $display("PASS"); else $display("FAILED");
        $finish;
    end
endmodule
