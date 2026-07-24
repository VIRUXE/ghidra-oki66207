# ghidra-oki66207

A [Ghidra](https://ghidra-sre.org/) processor module for the **OKI 66201 / 66207 /
66301** (nX-8/200) 16-bit MCU family used in pre-1996 **Honda OBD1 ECUs**.

Disassembles raw ECU ROM images, tracks the word/byte (DD) accumulator mode, and
recovers control flow so you get real cross-references and a function graph.

The SLEIGH spec is **auto-generated** from the authoritative `src/66207.op` opcode
table (the same table that drives the `dasm662` disassembler in
[VIRUXE/asm662](https://github.com/VIRUXE/asm662)), so the two decoders stay in
sync — 2606 constructors, full instruction coverage.

## Install

```sh
# copy the processor module into your Ghidra install
cp -r Ghidra/Processors/OKI66207 "$GHIDRA_INSTALL_DIR/Ghidra/Processors/"

# (re)compile the SLEIGH spec
"$GHIDRA_INSTALL_DIR/support/sleigh" \
  "$GHIDRA_INSTALL_DIR/Ghidra/Processors/OKI66207/data/languages/oki66207.slaspec"
```

Restart Ghidra, import a raw ECU `.bin`, and choose language
**`OKI:66207:LE:16:default`**. Seed disassembly from the interrupt-vector table at
`0x0000` (28 little-endian pointers) — a small headless/GUI script that
disassembles each vector target gets the whole ROM walking.

## Regenerating the spec

```sh
python3 tools/gen_sleigh.py src/66207.op \
  Ghidra/Processors/OKI66207/data/languages/oki66207.slaspec
```

## Design notes

- **DD context** — the word(1)/byte(0) accumulator mode is a tracked SLEIGH
  context variable, because the same opcode changes length by mode (`0x86` is a
  3-byte `ADD` in word mode, a 2-byte `ADDB` in byte mode). `L`/word ops set DD=1,
  `LB`/byte ops set DD=0. VCAL-driven DD changes can't be followed statically
  (same limitation as `dasm662`).
- **Postfix opcodes** — the disambiguating operation byte can follow the operand
  (e.g. `ADC A,N16[X1]` = `B0,NL,NH,92`); modeled with `;`-separated multi-token
  patterns.
- **Mnemonics** — SLEIGH only allows bound operands after the mnemonic, so the
  fixed register/addressing signature is folded into one token (`L_A_DP`,
  `MOV_LRB_imm`) and only the variable operands (immediates, addresses, offsets,
  branch targets) are shown separately.
- **Semantics** — control-flow instructions (J/CAL/SJ/SCAL/Jcc/JBS/JBR/VCAL/RT)
  carry p-code so Ghidra builds a function graph and call/jump xrefs. Data ops
  decode with display + length only; the flags used by conditional branches are
  placeholders. **This module is for disassembly, navigation and xrefs — not
  reliable decompilation.**

## Validation

Cross-checked against `dasm662` on the OEM **P28** ROM: identical decode
address-for-address (DD mode + every branch target); whole-ROM auto-analysis
yields 10,861 instructions / 433 functions / 699 call + 2740 jump refs. See
[`docs/ghidra-validation-p28.md`](docs/ghidra-validation-p28.md).

## Related

- [VIRUXE/asm662](https://github.com/VIRUXE/asm662) — `asm662`/`dasm662`
  assembler & disassembler and the `66207.op` opcode table this module is built from
- [VIRUXE/oki66k-transpiler](https://github.com/VIRUXE/oki66k-transpiler) — Oki 66k
  assembly ↔ C transpiler / lifter

## License

[The Unlicense](LICENSE).
