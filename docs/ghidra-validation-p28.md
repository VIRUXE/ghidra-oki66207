# Ghidra OKI 66207 module — validation against the OEM P28 ROM

Evidence that the generated `data/languages/oki66207.*` Ghidra processor module
correctly disassembles real Honda OBD1 firmware. The reference is the OEM **P28**
ECU ROM (`P28-230`), decoded independently by two tools:

- **`dasm662`** — the repo's C disassembler, driven by `src/66207.op`
- **the Ghidra module** — SLEIGH, generated from the same `src/66207.op`

They agree address-for-address, including the DD word/byte mode and every branch
target — which is what makes Ghidra's xrefs and function graph trustworthy.

> The P28 image used is the standard 32768-byte ROM (all bytes sum to `0x00`
> mod 256 — the Honda OBD1 checksum invariant). The binary itself is not
> committed. `md5(P28_clean.bin) = 0c3d023bbafe66737be7bdc609ac8038`.

## Reproduce

```sh
LANG=Ghidra/Processors/OKI66207/data/languages

# 1. build the module
python3 tools/gen_sleigh.py src/66207.op $LANG/oki66207.slaspec
cp -r Ghidra/Processors/OKI66207 "$GHIDRA/Ghidra/Processors/"
$GHIDRA/support/sleigh "$GHIDRA/Ghidra/Processors/OKI66207/$LANG/oki66207.slaspec" \
  2>/dev/null || $GHIDRA/support/sleigh "$GHIDRA/Ghidra/Processors/OKI66207/data/languages/oki66207.slaspec"

# 2. import + analyze the raw ROM, seeding from the interrupt vector table
$GHIDRA/support/analyzeHeadless /tmp/proj p28 \
  -import P28.bin -processor "OKI:66207:LE:16:default" \
  -preScript Seed.java          # disassembles from the 28 vectors at 0x0000
```

## Whole-ROM result (P28, after auto-analysis)

| metric        | count  |
|---------------|--------|
| instructions  | 10,861 |
| functions     |    433 |
| call refs     |    699 |
| jump refs     |  2,740 |

## Side-by-side: interrupt handler at 0x003C

| addr | Ghidra module (SLEIGH)  | dasm662 reference        |
|------|-------------------------|--------------------------|
| 003c | `CLR_zp 0x4`            | `CLR PSW`                |
| 003f | `MOV_LRB_imm 0x41`     | `MOV LRB, #00041h`       |
| 0042 | `RB_off_7 0x30`        | `RB off(00230h).7`       |
| 0045 | `JEQ 0x004b`           | `JEQ label_004b`         |
| 0047 | `L_A_DP`               | `L A, DP`  (word mode)   |
| 0048 | `ST_A_n_X1 0x84`       | `ST A, 00084h[X1]`       |
| 004b | `MOV_DP_imm 0x9`       | `MOV DP, #00009h`        |
| 004e | `MB_C_zp_1 0x2c`       | `MB C, P4.1`             |
| 0051 | `JGE 0x0081`           | `JGE label_0081`         |
| 0053 | `JRNZ_DP 0x004e`       | `JRNZ DP, label_004e`    |
| 0055 | `J 0x576b`             | `J label_576b`           |

The Ghidra mnemonics fold the fixed register/addressing signature into one token
(`L_A_DP`) and expose only the variable operands, because SLEIGH permits only
bound operands after the mnemonic; the decode, lengths, DD mode and branch
targets are identical to `dasm662`.

## Peripheral registers

Because the module models program and data memory as separate spaces and ships
the SFR symbol map, hardware accesses in the reset path decompile by name:

```c
if ((P4 >> 1 & 1) == 0) goto LAB_RAM_0081;
P2     = 0xff;
TCON0  = TCON0 & 0xfb | 4;
ADSCAN = 0;
ADSEL  = 0;
TCON1  = 0xf0;
SBYCON = SBYCON | 5;
```

(With a single combined space this is not just uglier but wrong — the SFR `TM3`
at data `0x3c` collides with the NMI handler at code `0x3c`.)

## Decompiler output

With full instruction semantics the decompiler recovers idiomatic C. From the
function containing the `LCB A, 06cd2h[X1]` ROM lookup at `0x0507`, Honda's
map-table reads come out as ordinary array indexing:

```c
bVar5 = *pbVar18 & (&DAT_6cd2)[*(char *)((in_LRB >> 5) << 8 | 0x2a)];
if (*(byte *)((in_LRB >> 5) << 8 | 0x33) <= (byte)(&DAT_6cea)[bVar5]) { ... }
for (puVar16 = &DAT_6d08; uRAM00ac < *puVar16; puVar16 = puVar16 + 1) { ... }
```

and from the reset/NMI handler at `0x003c`, the `MOV DP,#9` / `JRNZ` delay loop
and the `CAL` return-address push:

```c
cVar13 = '\t';
do { ...; cVar13 = cVar13 + -1; } while (cVar13 != '\0');   // JRNZ DPL
*in_SSP = 0x60e;                                            // CAL pushes return
```

`DIV` likewise renders as real arithmetic — `CONCAT22(hi,lo) / (uint)divisor`,
i.e. the manual's `(er0,A) ÷ er2`.
