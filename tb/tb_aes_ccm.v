// Self-checking testbench for aes_ccm. Reads ccm_stim.mem (made by
// gen_vectors.py from the Python `cryptography` AES-CCM reference) and runs
// every record: CCM encrypt, CCM decrypt (good + tampered tag) and ECB.
// The output side applies random back-pressure.
`timescale 1ns/1ps
module tb_aes_ccm;
    parameter NUM_SBOX = 1;
    parameter SHUFFLE  = 0;
    reg clk = 0, rst_n = 0, start = 0;
    reg [1:0] mode; reg [127:0] key; reg [103:0] nonce;
    reg [15:0] alen, plen; reg [4:0] tlen;
    reg in_valid = 0; reg [7:0] in_data = 0; reg out_ready = 0;
    wire in_ready, out_valid, busy, done, auth_fail; wire [7:0] out_data;

    always #5 clk = ~clk;

    aes_ccm #(.NUM_SBOX(NUM_SBOX), .SHUFFLE(SHUFFLE)) dut (
        .clk(clk), .rst_n(rst_n), .start(start), .mode(mode), .key(key),
        .nonce(nonce), .alen(alen), .plen(plen), .tlen(tlen),
        .seed(32'h5EED1234), .seed_we(1'b0),
        .in_valid(in_valid), .in_data(in_data), .in_ready(in_ready),
        .out_valid(out_valid), .out_data(out_data), .out_ready(out_ready),
        .busy(busy), .done(done), .auth_fail(auth_fail));

    reg [7:0] mem [0:65535];
    integer p, nrec, r, i, nin, nexp, inbase, expbase, expfail;
    integer got, errors = 0;

    function integer rd16(input integer a); rd16 = {mem[a], mem[a+1]}; endfunction

    // random back-pressure on the output
    always @(posedge clk) out_ready <= ($random & 3) != 0;

    // output checker
    always @(posedge clk) if (out_valid && out_ready) begin
        if (got >= nexp || out_data !== mem[expbase + got]) begin
            errors = errors + 1;
            $display("FAIL rec %0d byte %0d: got %h", r, got, out_data);
        end
        got = got + 1;
    end

    initial begin
        $readmemh("ccm_stim.mem", mem);
        repeat (3) @(posedge clk); rst_n = 1;
        nrec = rd16(0); p = 2;
        for (r = 0; r < nrec; r = r + 1) begin
            mode = mem[p]; p = p + 1;
            for (i = 0; i < 16; i = i + 1) key   = {key[119:0],  mem[p+i]}; p = p + 16;
            for (i = 0; i < 13; i = i + 1) nonce = {nonce[95:0], mem[p+i]}; p = p + 13;
            alen = rd16(p); plen = rd16(p+2); tlen = mem[p+4]; p = p + 5;
            nin = rd16(p); inbase = p + 2; p = inbase + nin;
            nexp = rd16(p); expbase = p + 2; p = expbase + nexp;
            expfail = mem[p]; p = p + 1;
            got = 0;
            @(posedge clk); start <= 1; @(posedge clk); start <= 0;
            for (i = 0; i < nin; i = i + 1) begin
                in_valid <= 1; in_data <= mem[inbase + i];
                @(posedge clk); while (!in_ready) @(posedge clk);
            end
            in_valid <= 0;
            while (!done) @(posedge clk);
            if (got != nexp) begin
                errors = errors + 1;
                $display("FAIL rec %0d: %0d of %0d output bytes", r, got, nexp);
            end
            if (mode == 1 && auth_fail !== expfail[0]) begin
                errors = errors + 1;
                $display("FAIL rec %0d: auth_fail=%b expected %0d", r, auth_fail, expfail);
            end
        end
        $display("aes_ccm NUM_SBOX=%0d SHUFFLE=%0d : %0d records, %0d errors",
                 NUM_SBOX, SHUFFLE, nrec, errors);
        if (errors == 0) $display("PASS"); else $display("FAILED");
        $finish;
    end
endmodule
