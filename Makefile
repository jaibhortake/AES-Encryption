# AES-Encryption - simulation and area targets (needs: iverilog, yosys,
# python3 + `pip install cryptography`). Outputs go to build/.
RTL  := rtl/aes_sbox.v rtl/aes128_core.v rtl/aes_ccm.v rtl/uart_rx.v rtl/uart_tx.v rtl/aes_uart_top.v
B    := build
CONFIGS := 1_0 1_1 4_0 4_1 16_0

.PHONY: test vectors core ccm uart area clean
test: core ccm uart

vectors:
	@mkdir -p $(B) && cd $(B) && python3 ../tb/gen_vectors.py . >/dev/null

core: vectors
	@for c in $(CONFIGS); do n=$${c%_*}; s=$${c#*_}; \
	  iverilog -g2005 -o $(B)/core.vvp -P tb_aes128_core.NUM_SBOX=$$n -P tb_aes128_core.SHUFFLE=$$s \
	    tb/tb_aes128_core.v rtl/aes128_core.v rtl/aes_sbox.v && \
	  (cd $(B) && vvp -n core.vvp | grep -E "cycles|PASS|FAIL") || exit 1; done

ccm: vectors
	@for c in $(CONFIGS); do n=$${c%_*}; s=$${c#*_}; \
	  iverilog -g2005 -o $(B)/ccm.vvp -P tb_aes_ccm.NUM_SBOX=$$n -P tb_aes_ccm.SHUFFLE=$$s \
	    tb/tb_aes_ccm.v rtl/aes_ccm.v rtl/aes128_core.v rtl/aes_sbox.v && \
	  (cd $(B) && vvp -n ccm.vvp | grep -E "records|PASS|FAIL") || exit 1; done

uart:
	@mkdir -p $(B) && cd $(B) && python3 ../tb/check_uart.py gen && \
	  iverilog -g2005 -o uart.vvp ../tb/tb_uart_top.v $(addprefix ../,$(RTL)) && \
	  vvp -n uart.vvp | grep -v -e finish -e WARN > uart_out.txt && \
	  python3 ../tb/check_uart.py check uart_out.txt

area:
	@bash syn/area_report.sh 2>&1 | grep -vi warning

clean:
	rm -rf $(B)
