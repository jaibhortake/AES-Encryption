#!/usr/bin/env bash
# Area estimate with Yosys (free, open-source) for Xilinx Spartan-6 (xc6s)
# and 7-series (xc7). Prints LUTs / flip-flops per configuration.
# Usage:  bash syn/area_report.sh            (run from the repository root)
# NOTE: Yosys numbers are estimates; the vendor tool (ISE for Spartan-6,
# Vivado for 7-series) gives the final post-place-and-route figures.
set -e
RTL="rtl/aes_sbox.v rtl/aes128_core.v"
mkdir -p build
count() {  # $1 = stat file
  awk '/LUT[1-6] /{l+=$2} /FD[A-Z]* /{f+=$2} /MUXF[78] /{m+=$2}
       END{printf "%5d LUTs  %4d FFs  %3d MUXF7/8\n", l, f, m}' "$1"
}
run() {  # $1 top  $2 params  $3 family  $4 label  $5 files
  yosys -q -p "read_verilog $5; chparam $2 $1; synth_xilinx -family $3 -top $1 -flatten; tee -q -o build/stat.txt stat" >/dev/null
  printf "%-34s %-5s " "$4" "$3"; count build/stat.txt
}
for fam in xc6s xc7; do
  run aes128_core "-set NUM_SBOX 1  -set SHUFFLE 0" $fam "core 1 S-Box"            "$RTL"
  run aes128_core "-set NUM_SBOX 1  -set SHUFFLE 1" $fam "core 1 S-Box + shuffling" "$RTL"
  run aes128_core "-set NUM_SBOX 4  -set SHUFFLE 0" $fam "core 4 S-Box"            "$RTL"
  run aes128_core "-set NUM_SBOX 16 -set SHUFFLE 0" $fam "core 16 S-Box"           "$RTL"
  if [ -f rtl/aes_ccm.v ]; then
    run aes_ccm "-set NUM_SBOX 1 -set SHUFFLE 1" $fam "CCM engine (1 S-Box + shuffling)" "$RTL rtl/aes_ccm.v"
    run aes_ccm "-set NUM_SBOX 1 -set SHUFFLE 0" $fam "CCM engine (1 S-Box core)" "$RTL rtl/aes_ccm.v"
  fi
done
