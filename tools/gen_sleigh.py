#!/usr/bin/env python3
"""
Generate a Ghidra SLEIGH .slaspec for the OKI 66201/66207/66301 from the
authoritative 66207.op table (same source the working dasm662 uses).

Encoding model (from opcode.pl):
  - First byte dispatches; later bytes are literal opcode constraints or operands.
  - The disambiguating "operation" byte can appear AFTER an operand
    (e.g. ADC A,N16[X1] = B0,NL,NH,92).  Modeled with ';'-separated multi-token
    patterns.
  - DD = word(1)/byte(0) mode.  Same opcode differs in length by DD (0x86 = 3-byte
    ADD in word mode, 2-byte ADDB in byte mode), so DD is a tracked context var.
        dd '1': match only when DD==1   '0': only when DD==0
        dd 'S': set DD=1 after          'R': set DD=0 after     'U': unaffected
Only control-flow instructions get p-code (for correct xrefs / function graph);
data ops decode with display + length only (empty semantics).
"""
import re, sys, collections

OPFILE = sys.argv[1] if len(sys.argv) > 1 else "src/66207.op"
OUT    = sys.argv[2] if len(sys.argv) > 2 else "/dev/stdout"

records = []  # (instr_text, dd, cond, [opcode items])

def process(instr, dd, cond, opc):
    for pat, rng in ((r"erN'", 4), (r"erN", 4), (r"rN'", 8), (r"rN", 8)):
        m = re.match(r"^(.*)%s(.*)$" % pat, instr)
        if m:
            i0, i1 = m.group(1), m.group(2)
            plus = "\\+N'" if pat.endswith("'") else "\\+N"
            letter = "er" if pat.startswith("er") else "r"
            for j, o in enumerate(opc):
                mm = re.match(r"([0-9A-F]{2})%s($|[^'])" % plus, o + " ")
                if mm and (o.endswith("+N'") == pat.endswith("'")) and \
                   (o[-2:] == "+N" or o[-3:] == "+N'"):
                    base = int(mm.group(1), 16)
                    for i in range(rng):
                        nopc = list(opc); nopc[j] = "%02X" % (base + i)
                        process(f"{i0}{letter}{i}{i1}", dd, cond, nopc)
                    return
    m = re.match(r"^(.*)\.n(.*)$", instr)
    if m:
        i0, i1 = m.group(1), m.group(2)
        for j, o in enumerate(opc):
            mm = re.match(r"([0-9A-F]{2})\+n$", o)
            if mm:
                base = int(mm.group(1), 16)
                for i in range(8):
                    nopc = list(opc); nopc[j] = "%02X" % (base + i)
                    process(f"{i0}.{i}{i1}", dd, cond, nopc)
                return
    records.append((instr.rstrip(), dd, cond, opc))

for ln in open(OPFILE).read().splitlines():
    if ln.startswith(";"):
        continue
    m = re.match(r"^([^-]*)-(.)(.) (.*)$", ln)
    if not m:
        continue
    instr, dd, cond, ops = m.groups()
    process(instr.rstrip(), dd, cond, [x.strip() for x in ops.split(",")])

sys.stderr.write("expanded records: %d\n" % len(records))

# ---------------------------------------------------------------------------
def cond_flag(mnem):
    return {
        "JEQ": "ZF", "JNE": "ZF == 0",
        "JLT": "NF", "JGE": "NF == 0",
        "JGT": "GTF", "JLE": "GTF == 0",
        "JBS": "BTF", "JBR": "BTF == 0",
        "JRNZ": "RNZF",
    }.get(mnem, "CF")

REG_INDIRECT = {"DP": "DP", "X1": "X1", "X2": "X2", "USP": "USP",
                "SSP": "SSP", "LRB": "LRB"}

def indirect_body(rest, call):
    inner = rest.strip()
    m = re.match(r"^\[([A-Za-z0-9]+)\]$", inner)
    kw = "call" if call else "goto"
    if m and m.group(1) in REG_INDIRECT:
        return "%s [%s];" % (kw, REG_INDIRECT[m.group(1)])
    if m and re.match(r"^er[0-3]$", m.group(1)):
        return "%s [%s];" % (kw, m.group(1))
    # complex indirect (through memory) -> generic indirect
    return "local t:2 = 0:2; %s [t];" % kw

OPERAND_RE = re.compile(r"off N'8|off N8|#N16|#N8|N'16|N16|N'8|N8|S8|rel8|addr16")

constructors = []
seen = {}
dupes = 0
skipped = collections.Counter()

for instr, dd, cond, opc in records:
    pat = []
    opsyms = []
    li = 0
    ok = True
    i = 0
    while i < len(opc):
        it = opc[i]
        if re.match(r"^[0-9A-F]{2}$", it):
            pat.append("L%d=0x%s" % (li, it)); li += 1; i += 1
        elif it in ("NL", "N'L"):
            if i + 1 < len(opc) and opc[i + 1] in ("NH", "N'H"):
                pat.append("W%d" % li); opsyms.append(("imm16", "W%d" % li)); li += 1; i += 2
            else:
                ok = False; break
        elif it == "addrl":
            if i + 1 < len(opc) and opc[i + 1] == "addrh":
                pat.append("addr16"); opsyms.append(("addr16", "addr16")); i += 2
            else:
                ok = False; break
        elif it == "rel8":
            pat.append("rel8"); opsyms.append(("rel8", "rel8")); i += 1
        elif it in ("N8", "N'8"):
            pat.append("L%d" % li); opsyms.append(("n8", "L%d" % li)); li += 1; i += 1
        elif it == "S8":
            pat.append("S%d" % li); opsyms.append(("s8", "S%d" % li)); li += 1; i += 1
        else:
            ok = False; break
    if not ok:
        skipped[opc[i]] += 1
        continue

    parts = instr.split(None, 1)
    mnem = parts[0]
    rest = parts[1] if len(parts) > 1 else ""

    # SLEIGH only allows BOUND operands (token fields / subtables) after the
    # mnemonic; bare register names / addressing words are rejected.  So fold the
    # fixed register+addressing signature into a single mnemonic blob, and append
    # only the real value operands (immediates / addresses / offsets / targets).
    TAG = {"off N'8": "off", "off N8": "off", "#N16": "imm", "#N8": "imm",
           "N'16": "n", "N16": "n", "N'8": "zp", "N8": "zp", "S8": "usp",
           "rel8": "", "addr16": ""}
    sig = OPERAND_RE.sub(lambda m: TAG[m.group(0)], rest)
    sig = re.sub(r"[^A-Za-z0-9]+", "_", sig).strip("_")
    blob = mnem if not sig else (mnem + "_" + sig)
    value_ops = [nm for _, nm in opsyms]
    display = blob if not value_ops else (blob + " " + ", ".join(value_ops))

    ctx_pat = "DD=1" if dd == '1' else "DD=0" if dd == '0' else None
    patstr = " ; ".join(pat)
    if ctx_pat and patstr:
        pattern = ctx_pat + " & " + patstr
    elif patstr:
        pattern = patstr
    else:
        pattern = ctx_pat or "epsilon"

    ctxset = ""
    if dd == 'S':
        ctxset = "DD=1; globalset(inst_next,DD);"
    elif dd == 'R':
        ctxset = "DD=0; globalset(inst_next,DD);"

    body = ""
    kinds = [k for k, _ in opsyms]
    if cond == 'J':
        body = "goto rel8;" if 'rel8' in kinds else "goto addr16;" if 'addr16' in kinds else "goto inst_next;"
    elif cond == 'L':
        if 'rel8' in kinds:
            body = "call rel8;"
        elif 'addr16' in kinds:
            body = "call addr16;"
        else:
            body = indirect_body(rest, call=True)
    elif cond == 'C':
        if 'rel8' in kinds:
            body = "if (%s) goto rel8;" % cond_flag(mnem)
    elif cond == 'I':
        if mnem in ("RT", "RTI"):
            body = "SSP = SSP + 2; local ra:2 = *:2 (SSP - 2); return [ra];"
        elif mnem == "J":
            body = indirect_body(rest, call=False)
    elif cond == 'V':
        m = re.search(r"VCAL\s+(\d)", instr)
        if m:
            vaddr = 0x0028 + 2 * int(m.group(1))
            body = "local p:2 = *:2 0x%04x:2; call [p];" % vaddr

    key = pattern
    if key in seen:
        dupes += 1
        continue
    seen[key] = display
    constructors.append((display, pattern, ctxset, body))

sys.stderr.write("constructors: %d  dupes: %d  skipped: %s\n" %
                 (len(constructors), dupes, dict(skipped)))

# ---------------------------------------------------------------------------
HEADER = r'''# OKI 66201/66207/66301 - auto-generated from 66207.op
define endian=little;
define alignment=1;

define space RAM      type=ram_space      size=2 wordsize=1 default;
define space register type=register_space size=2;

define register offset=0x00 size=2 [ A X1 X2 DP USP SSP LRB PSW PC ];
define register offset=0x20 size=2 [ er0 er1 er2 er3 ];
define register offset=0x30 size=1 [ r0 r1 r2 r3 r4 r5 r6 r7 ];
define register offset=0x40 size=1 [ AL AH PSWL PSWH ];
# condition-ish flags (not fully computed; present so control flow has edges)
define register offset=0x50 size=1 [ ZF CF NF GTF BTF RNZF ];

define register offset=0x100 size=4 [ contextreg ];
define context contextreg
  DD=(0,0)
;

# one 8-bit token, many same-width aliases so each byte slot gets a unique name
define token byte8 (8)
  L0=(0,7)  L1=(0,7)  L2=(0,7)  L3=(0,7)  L4=(0,7)  L5=(0,7)  L6=(0,7)
  S0=(0,7) signed  S1=(0,7) signed  S2=(0,7) signed  S3=(0,7) signed
  srel=(0,7) signed
;
define token word16 (16)
  W0=(0,15) W1=(0,15) W2=(0,15) W3=(0,15) W4=(0,15) W5=(0,15) W6=(0,15)
  waddr=(0,15)
;

# jump / call targets
rel8: reloc  is srel   [ reloc = inst_next + srel; ]  { export *:2 reloc; }
addr16: reloc is waddr [ reloc = waddr + 0; ]             { export *:2 reloc; }
'''

with open(OUT, "w") as f:
    f.write(HEADER)
    f.write("\n")
    for display, pattern, ctxset, body in constructors:
        # split mnemonic and operand text for nicer table formatting
        if " " in display:
            mn, ops = display.split(None, 1)
            head = '%s^" "^%s' % ('"%s"' % mn, "")  # not used; keep simple below
        # SLEIGH constructor line
        disp = display.replace('"', '')
        # escape special: SLEIGH display is literal text; operands are symbol names
        if ctxset:
            f.write(":%s is %s [ %s ] { %s }\n" % (disp, pattern, ctxset, body))
        else:
            f.write(":%s is %s { %s }\n" % (disp, pattern, body))
sys.stderr.write("wrote %s\n" % OUT)
