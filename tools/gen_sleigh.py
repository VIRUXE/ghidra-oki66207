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
Data, arithmetic, logic, compare, shift and bit instructions get p-code with
ZF/CF flag effects so the Ghidra decompiler produces readable C. Flag behaviour
and the JC condition codes come from the MSM66201 instruction manual (Chapter 3),
NOT from the transpiler (whose carry polarity is inverted).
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
# JC condition codes, from MSM66201 manual Table 3-35 (CF is BORROW on sub/cmp):
#   EQ:Z=1  NE:Z=0  LT:C=1  GE:C=0  LE:Z=1|C=1  GT:Z=0&C=0
COND = {
    "JEQ": "(ZF != 0)", "JNE": "(ZF == 0)",
    "JLT": "(CF != 0)", "JGE": "(CF == 0)",
    "JGT": "((ZF == 0) & (CF == 0))", "JLE": "((ZF != 0) | (CF != 0))",
}

REG_INDIRECT = {"DP", "X1", "X2", "USP", "SSP", "LRB"}

def indirect_ea(rest):
    """Effective-address varnode for a J/CAL indirect target, or None."""
    inner = rest.strip()
    m = re.match(r"^\[([A-Za-z0-9]+)\]$", inner)
    if m and (m.group(1) in REG_INDIRECT or re.match(r"^er[0-3]$", m.group(1))):
        return m.group(1)
    return None

def indirect_ctl(rest, opsyms, call):
    """Indirect J/CAL: strip one bracket, target = VALUE of the inner operand."""
    inner = strip_bracket(rest)
    if inner is None:
        return ""
    fields = iter([nm for (k, nm) in opsyms if k in ("imm16", "n8", "s8")])
    def pull():
        return next(fields)
    eas = []
    try:
        v = value_of(inner, pull, eas)
    except StopIteration:
        return ""
    if v is None:
        return ""
    kw = "call" if call else "goto"
    push = "*[DATA]:2 SSP = inst_next; SSP = SSP - 2; " if call else ""
    return " ".join(eas + [push + "local _t:2 = %s;" % v, "%s [_t];" % kw])

BITOPS = {"SB", "RB", "MB", "MBR", "TBR", "JBS", "JBR"}
WORDREG = {"A", "X1", "X2", "DP", "USP", "SSP", "LRB", "PSW"}

def width_of(mnem):
    if mnem in BITOPS or mnem == "XNBL":
        return 1
    if mnem == "SUB":
        return 2
    return 1 if mnem.endswith("B") else 2

def base_op(mnem):
    if mnem in ("SUB", "XNBL") or mnem in BITOPS:
        return mnem
    if len(mnem) > 1 and mnem.endswith("B"):
        return mnem[:-1]
    return mnem

def fld_read(f, width):
    if f[0] == "W":
        return f
    if f[0] == "S":
        return "sext(%s:2)" % f if width == 2 else f
    return "zext(%s:2)" % f if width == 2 else f

def piece_expr(piece, pull, width, eas):
    """Return dict(read, lhs, mem, bit) for one operand piece; append EA locals."""
    piece = piece.strip()
    bit = None
    m = re.match(r"^(.*)\.([0-7])$", piece)
    if m:
        piece, bit = m.group(1).strip(), int(m.group(2))
    if piece == "C":
        return dict(read="CF", lhs="CF", mem=False, bit=bit)
    if re.match(r"^(er[0-3]|r[0-7]|PSWH|PSWL)$", piece) or piece in WORDREG:
        reg = piece
        if width == 1 and reg == "A":
            reg = "AL"
        if width == 1 and reg == "PSW":
            reg = "PSWL"
        return dict(read=reg, lhs=reg, mem=False, bit=bit)
    if piece.startswith("#"):
        return dict(read=fld_read(pull(), width), lhs=None, mem=False, bit=bit)
    ea = None
    m = re.match(r"^\[(DP|X1|X2|USP|SSP|LRB|er[0-3])\]$", piece)
    if m:
        ea = m.group(1)
    if ea is None:
        m = re.match(r"^N'?16\[(X1|X2|DP|USP)\]$", piece)
        if m:
            ea = "(%s + %s)" % (pull(), m.group(1))
    if ea is None and re.match(r"^off N'?8$", piece):
        ea = "(((LRB >> 5) << 8) | zext(%s:2))" % pull()
    if ea is None and re.match(r"^S8\[USP\]$", piece):
        ea = "(USP + sext(%s:2))" % pull()
    if ea is None and re.match(r"^N'?8$", piece):
        ea = "zext(%s:2)" % pull()
    # --- ROM-table-reference address forms (LC/LCB/CMPC/CMPCB) ---
    if ea is None and re.match(r"^N'?16$", piece):        # direct 16-bit address
        ea = "%s" % pull()
    if ea is None:                                        # base16 + memory index
        m = re.match(r"^N'?16\[(off N'?8|N'?8)\]$", piece)
        if m:
            inner = m.group(1)                            # N8 byte precedes the imm16
            iea = (("(((LRB >> 5) << 8) | zext(%s:2))" % pull())
                   if inner.startswith("off") else ("zext(%s:2)" % pull()))
            n = len(eas)
            eas.append("local ea%d:2 = %s;" % (n, iea))
            ea = "(%s + *[DATA]:2 ea%d)" % (pull(), n)
    if ea is None:
        return None  # unhandled -> caller emits no semantics
    n = len(eas)
    eas.append("local ea%d:2 = %s;" % (n, ea))
    acc = "*[DATA]:%d ea%d" % (width, n)
    return dict(read=acc, lhs=acc, mem=True, bit=bit)

def value_of(piece, pull, eas):
    """VALUE of an operand (16-bit), used by indirect J/CAL and ROM-ref brackets.
    Registers yield their contents; memory operands yield the word stored there."""
    p = piece_expr(piece.strip(), pull, 2, eas)
    return None if p is None else p["read"]

def strip_bracket(s):
    s = s.strip()
    return s[1:-1].strip() if s.startswith("[") and s.endswith("]") else None

def data_semantics(mnem, rest, opsyms):
    width = width_of(mnem)
    base = base_op(mnem)
    fields = iter([nm for (k, nm) in opsyms if k in ("imm16", "n8", "s8")])
    def pull():
        return next(fields)
    eas = []
    pieces = [p for p in (x.strip() for x in rest.split(",")) if p] if rest else []

    # ---- forms whose operand syntax differs from the plain RAM addressing ----
    try:
        # Indirect CAL: "CAL [X]" -> push return, call the VALUE of X.
        # (the .op table tags these -UN, so they arrive here rather than as -UL)
        if base == "CAL" and len(pieces) == 1:
            inner = strip_bracket(pieces[0])
            if inner is not None:
                v = value_of(inner, pull, eas)
                if v is not None:
                    return " ".join(eas + ["local _t:2 = %s;" % v,
                                           "*[DATA]:2 SSP = inst_next; SSP = SSP - 2;",
                                           "call [_t];"])
            return ""

        # ROM table reference: LC/LCB (load) and CMPC/CMPCB (compare).
        # Address = VALUE of the bracketed operand, or the direct/indexed form.
        if base in ("LC", "CMPC") and len(pieces) == 2:
            inner = strip_bracket(pieces[1])
            if inner is not None:                      # [X] -> ROM[value of X]
                addr = value_of(inner, pull, eas)
            else:                                      # N16 / N16[ptr] -> ROM[ea]
                p = piece_expr(pieces[1], pull, 2, eas)
                addr = None if p is None else "ea%d" % (len(eas) - 1)
            if addr is None:
                return ""
            n = len(eas)
            eas.append("local ra%d:2 = %s;" % (n, addr))
            src = "*:%d ra%d" % (width, n)
            acc = "A" if width == 2 else "AL"
            if base == "LC":
                return " ".join(eas + ["%s = %s;" % (acc, src), "ZF = (%s == 0);" % acc])
            return " ".join(eas + ["CF = (%s < %s);" % (acc, src),
                                   "ZF = (%s == %s);" % (acc, src)])

        # Register-indirect bit addressing: bit index is A[2:0] (manual Table 3-32)
        if base in ("SBR", "RBR", "TBR", "MBR"):
            tgt = pieces[-1] if base != "MBR" else (
                pieces[1] if pieces[0] == "C" else pieces[0])
            o = piece_expr(tgt, pull, 1, eas)
            if o is None:
                return ""
            pre = eas + ["local _sh:1 = AL & 7;", "local _m:1 = 1 << _sh;"]
            if base == "TBR":
                return " ".join(pre + ["ZF = (%s & _m) == 0;" % o["read"]])
            if base == "SBR":
                return " ".join(pre + ["ZF = (%s & _m) == 0;" % o["read"],
                                       "%s = %s | _m;" % (o["lhs"], o["read"])])
            if base == "RBR":
                return " ".join(pre + ["ZF = (%s & _m) == 0;" % o["read"],
                                       "%s = %s & ~_m;" % (o["lhs"], o["read"])])
            if pieces[0] == "C":                       # MBR C, obj  -> C <- obj.bit
                return " ".join(pre + ["CF = (%s & _m) != 0;" % o["read"]])
            return " ".join(pre + [                    # MBR obj, C  -> obj.bit <- C
                "%s = (%s & ~_m) | (CF * _m);" % (o["lhs"], o["read"])])
    except StopIteration:
        return ""

    try:
        parsed = [piece_expr(p, pull, width, eas) for p in pieces]
    except StopIteration:
        return ""
    if any(p is None for p in parsed):
        return ""  # some addressing mode we don't model -> decode only
    hb = width * 8 - 1
    full = (1 << (width * 8)) - 1
    cin = "CF" if width == 1 else "zext(CF)"   # carry-in sized to op width
    S = eas[:]  # statement list starts with EA setups

    def two():
        return len(parsed) == 2

    if base in ("MOV", "L", "LC") and two():
        S.append("%s = %s;" % (parsed[0]["lhs"], parsed[1]["read"]))
    elif base == "ST" and two():
        S.append("%s = %s;" % (parsed[1]["lhs"], parsed[0]["read"]))
    elif base == "ADD" and two():
        d, s = parsed
        S += ["local _r:%d = %s + %s;" % (width, d["read"], s["read"]),
              "CF = carry(%s, %s);" % (d["read"], s["read"])]
        if width == 1:
            S.append("HC = ((%s & 0xf) + (%s & 0xf)) > 0xf;" % (d["read"], s["read"]))
        S += ["%s = _r;" % d["lhs"], "ZF = (_r == 0);"]
    elif base == "ADC" and two():
        d, s = parsed
        S += ["local _ci:%d = %s;" % (width, cin),
              "local _t:%d = %s + %s;" % (width, d["read"], s["read"]),
              "local _r:%d = _t + _ci;" % width,
              "CF = carry(%s, %s) | carry(_t, _ci);" % (d["read"], s["read"])]
        if width == 1:
            S.append("HC = ((%s & 0xf) + (%s & 0xf) + %s) > 0xf;" % (d["read"], s["read"], cin))
        S += ["%s = _r;" % d["lhs"], "ZF = (_r == 0);"]
    elif base == "SUB" and two():
        # CF = borrow: C=1 when dest < src (per manual: JC LT tests C=1)
        d, s = parsed
        S += ["local _r:%d = %s - %s;" % (width, d["read"], s["read"]),
              "CF = (%s < %s);" % (d["read"], s["read"])]
        if width == 1:
            S.append("HC = (%s & 0xf) < (%s & 0xf);" % (d["read"], s["read"]))
        S += ["%s = _r;" % d["lhs"], "ZF = (_r == 0);"]
    elif base == "SBC" and two():
        d, s = parsed
        S += ["local _bin:%d = %s;" % (width, cin),
              "local _r:%d = %s - %s - _bin;" % (width, d["read"], s["read"]),
              "CF = (%s < %s) | ((%s == %s) & (CF != 0));" %
              (d["read"], s["read"], d["read"], s["read"])]
        if width == 1:
            S.append("HC = (%s & 0xf) < (%s & 0xf) + %s;" % (d["read"], s["read"], cin))
        S += ["%s = _r;" % d["lhs"], "ZF = (_r == 0);"]
    elif base in ("AND", "OR", "XOR") and two():
        op = {"AND": "&", "OR": "|", "XOR": "^"}[base]
        d, s = parsed
        S += ["local _r:%d = %s %s %s;" % (width, d["read"], op, s["read"]),
              "%s = _r;" % d["lhs"], "ZF = (_r == 0);"]
    elif base in ("CMP", "CMPC") and two():
        # first - second; CF = borrow (C=1 when a < b), ZF = (a == b)
        a, b = parsed
        S += ["CF = (%s < %s);" % (a["read"], b["read"]),
              "ZF = (%s == %s);" % (a["read"], b["read"])]
    elif base in ("INC", "DEC") and len(parsed) == 1:
        o = parsed[0]
        op = "+" if base == "INC" else "-"
        S += ["local _r:%d = %s %s 1;" % (width, o["read"], op),
              "HC = (%s & 0xf) %s 1 > 0xf;" % (o["read"], op),
              "%s = _r;" % o["lhs"], "ZF = (_r == 0);"]
    elif base == "CLR" and len(parsed) == 1:
        S.append("%s = 0;" % parsed[0]["lhs"])
        if pieces[0].strip() == "A":          # only CLR/CLRB A touch ZF
            S.append("ZF = 1;")
    elif base in ("ROL", "ROR", "SLL", "SRL", "SRA") and len(parsed) == 1:
        o = parsed[0]
        if base == "ROL":
            S += ["local _ci:%d = %s;" % (width, cin),
                  "local _c:1 = ((%s >> %d) & 1) != 0;" % (o["read"], hb),
                  "local _r:%d = (%s << 1) | _ci;" % (width, o["read"]),
                  "CF = _c;"]
        elif base == "ROR":
            S += ["local _ci:%d = %s << %d;" % (width, cin, hb),
                  "local _c:1 = (%s & 1) != 0;" % o["read"],
                  "local _r:%d = (%s >> 1) | _ci;" % (width, o["read"]),
                  "CF = _c;"]
        elif base == "SLL":
            S += ["CF = ((%s >> %d) & 1) != 0;" % (o["read"], hb),
                  "local _r:%d = %s << 1;" % (width, o["read"])]
        elif base == "SRA":  # arithmetic (sign-preserving) right shift
            S += ["CF = (%s & 1) != 0;" % o["read"],
                  "local _r:%d = %s s>> 1;" % (width, o["read"])]
        else:  # SRL logical right shift
            S += ["CF = (%s & 1) != 0;" % o["read"],
                  "local _r:%d = %s >> 1;" % (width, o["read"])]
        S.append("%s = _r;" % o["lhs"])   # shifts/rotates set CF only
    elif base == "SWAP":
        if mnem == "SWAPB":                   # A[7:4] <-> A[3:0]
            S.append("AL = (AL >> 4) | (AL << 4);")
        else:                                 # A[15:8] <-> A[7:0]
            S += ["local _t:1 = AL;", "AL = AH;", "AH = _t;"]
    elif base == "XCHG" and two():
        a, b = parsed
        S += ["local _t:%d = %s;" % (width, a["read"]),
              "%s = %s;" % (a["lhs"], b["read"]), "%s = _t;" % b["lhs"]]
    elif base == "SB" and len(parsed) == 1 and parsed[0]["bit"] is not None:
        # ZF <- (old bit == 0), then set the bit
        o = parsed[0]
        S += ["ZF = ((%s >> %d) & 1) == 0;" % (o["read"], o["bit"]),
              "%s = %s | 0x%x;" % (o["lhs"], o["read"], 1 << o["bit"])]
    elif base == "RB" and len(parsed) == 1 and parsed[0]["bit"] is not None:
        o = parsed[0]
        S += ["ZF = ((%s >> %d) & 1) == 0;" % (o["read"], o["bit"]),
              "%s = %s & 0x%x;" % (o["lhs"], o["read"], full ^ (1 << o["bit"]))]
    elif base in ("MB", "MBR") and two():
        d, s = parsed
        if d["read"] == "CF" and s["bit"] is not None:
            S.append("CF = ((%s >> %d) & 1) != 0;" % (s["read"], s["bit"]))
        elif s["read"] == "CF" and d["bit"] is not None:
            S.append("%s = (%s & 0x%x) | (CF << %d);" %
                     (d["lhs"], d["read"], full ^ (1 << d["bit"]), d["bit"]))
    elif base == "MUL":
        if width == 2:                       # MUL: (er1,A) <- A * er0
            S += ["local _a:4 = zext(A); local _b:4 = zext(er0);",
                  "local _p:4 = _a * _b;",
                  "A = _p(0); er1 = _p(2);", "ZF = (_p == 0);"]
        else:                                # MULB: A <- AL * r0
            S += ["local _a:2 = zext(AL); local _b:2 = zext(r0);",
                  "A = _a * _b;", "ZF = (A == 0);"]
    elif base == "DIV":
        if width == 2:                       # DIV: (er0,A)<-(er0,A)/er2 ; er1<-MOD
            S += ["local _dd:4 = (zext(er0) << 0x10) | zext(A);",
                  "local _dv:4 = zext(er2);",
                  "local _q:4 = _dd / _dv; local _rm:4 = _dd % _dv;",
                  "er0 = _q(2); A = _q(0); er1 = _rm(0);", "ZF = (_q == 0);"]
        else:                                # DIVB: A<-A/r0 ; r1<-A MOD r0
            S += ["local _dv:2 = zext(r0);",
                  "local _q:2 = A / _dv; local _rm:2 = A % _dv;",
                  "A = _q; r1 = _rm(0);", "ZF = (_q == 0);"]
    elif base == "EXTND":                    # A[15:8] <- sign(AL); DD<-1 (via ctxset)
        S.append("A = sext(AL);")
    elif base in ("DAA", "DAS"):             # BCD adjust of AL using HC/CF (manual 3-30)
        sgn = "+" if base == "DAA" else "-"
        S += ["local _hi:1 = ((AL >> 4) >= 10) | (CF != 0);",
              "local _lo:1 = ((AL & 0xf) >= 10) | (HC != 0);",
              "local _adj:1 = 0;",
              "if (_lo == 0) goto <da_hi>;", "_adj = 6;",
              "<da_hi>",
              "if (_hi == 0) goto <da_do>;", "_adj = _adj + 0x60; CF = 1;",
              "<da_do>",
              "AL = AL %s _adj;" % sgn, "HC = 0;"]
    elif base == "XNBL" and two():
        m = parsed[1]
        S += ["local _an:1 = AL & 0xf;",
              "AL = (AL & 0xf0) | (%s & 0xf);" % m["read"],
              "%s = (%s & 0xf0) | _an;" % (m["lhs"], m["read"])]
    elif base == "RC":
        S.append("CF = 0;")
    elif base == "SC":
        S.append("CF = 1;")
    elif base in ("PUSHS", "PUSHU") and len(parsed) == 1:
        sp = "SSP" if base == "PUSHS" else "USP"
        S += ["*[DATA]:2 %s = %s;" % (sp, parsed[0]["read"]), "%s = %s - 2;" % (sp, sp)]
    elif base in ("POPS", "POPU") and len(parsed) == 1:
        sp = "SSP" if base == "POPS" else "USP"
        S += ["%s = %s + 2;" % (sp, sp), "%s = *[DATA]:2 %s;" % (parsed[0]["lhs"], sp)]
    else:
        return ""  # DAA/DAS/MUL/DIV/EXTND/TBR/... : decode only
    return " ".join(S)

def bit_branch_body(mnem, rest, opsyms):
    """JBS/JBR off.n, rel8 -> conditional branch on a memory/register bit."""
    fields = iter([nm for (k, nm) in opsyms if k in ("imm16", "n8", "s8")])
    def pull():
        return next(fields)
    eas = []
    pieces = [p.strip() for p in rest.split(",")]
    try:
        o = piece_expr(pieces[0], pull, 1, eas)
    except StopIteration:
        return ""
    if o is None or o["bit"] is None:
        return ""
    test = "((%s >> %d) & 1)" % (o["read"], o["bit"])
    cmp = "!= 0" if mnem == "JBS" else "== 0"
    return " ".join(eas + ["if (%s %s) goto rel8;" % (test, cmp)])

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
    if cond == 'J':                       # unconditional jump
        body = "goto rel8;" if 'rel8' in kinds else "goto addr16;" if 'addr16' in kinds else "goto inst_next;"
    elif cond == 'L':                     # call: push return on system stack, then call
        if 'rel8' in kinds:
            tgt = "rel8"
        elif 'addr16' in kinds:
            tgt = "addr16"
        else:
            tgt = None
        push = "*[DATA]:2 SSP = inst_next; SSP = SSP - 2; "
        if tgt:
            body = push + "call %s;" % tgt
        else:
            body = indirect_ctl(rest, opsyms, True)
    elif cond == 'C':                     # conditional / bit-test / loop branch
        if mnem in COND:
            body = "if (%s) goto rel8;" % COND[mnem]
        elif mnem in ("JBS", "JBR"):
            body = bit_branch_body(mnem, rest, opsyms)
        elif mnem == "JRNZ":              # DPL <- DPL-1; if DPL != 0 goto
            body = "DPL = DPL - 1; if (DPL != 0) goto rel8;"
    elif cond == 'I':
        if mnem in ("RT", "RTI"):         # pop return address from system stack
            body = "SSP = SSP + 2; local ra:2 = *[DATA]:2 SSP; return [ra];"
        elif mnem == "BRK":               # system reset: PC <- [0x0002] (Table 1-1)
            body = "local rv:2 = *:2 0x0002:2; goto [rv];"
        elif mnem == "J":
            body = indirect_ctl(rest, opsyms, False)
    elif cond == 'V':                     # VCAL n: push return, call via vector table
        m = re.search(r"VCAL\s+(\d)", instr)
        if m:
            vaddr = 0x0028 + 2 * int(m.group(1))
            body = ("*[DATA]:2 SSP = inst_next; SSP = SSP - 2; "
                    "local p:2 = *:2 0x%04x:2; call [p];" % vaddr)
    else:                                 # cond 'N' : data / arithmetic / logic / bit
        body = data_semantics(mnem, rest, opsyms)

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

# The OKI has SEPARATE program and data memory spaces, both based at 0.
#   RAM  = program memory (the loaded ROM image) - code, vectors, ROM tables
#   DATA = data memory    - SFRs, RAM, the stacks
define space RAM      type=ram_space      size=2 wordsize=1 default;
define space DATA     type=ram_space      size=2 wordsize=1;
define space register type=register_space size=2;

define register offset=0x00 size=2 [ A X1 X2 DP USP SSP LRB PSW PC ];
# byte views overlapping the 16-bit registers (little-endian: low byte first)
define register offset=0x00 size=1 [ AL AH ];
define register offset=0x06 size=1 [ DPL DPH ];
define register offset=0x0E size=1 [ PSWL PSWH ];
define register offset=0x20 size=2 [ er0 er1 er2 er3 ];
define register offset=0x30 size=1 [ r0 r1 r2 r3 r4 r5 r6 r7 ];
# PSW flags (per MSM66201 manual): ZF=zero, CF=carry/borrow, HC=half-carry
define register offset=0x50 size=1 [ ZF CF HC ];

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

def constructor_line(display, pattern, ctxset, body):
    disp = display.replace('"', '')
    if ctxset:
        return ":%s is %s [ %s ] { %s }\n" % (disp, pattern, ctxset, body)
    return ":%s is %s { %s }\n" % (disp, pattern, body)

with open(OUT, "w") as f:
    f.write(HEADER)
    f.write("\n")
    for display, pattern, ctxset, body in constructors:
        # split mnemonic and operand text for nicer table formatting
        if " " in display:
            mn, ops = display.split(None, 1)
            head = '%s^" "^%s' % ('"%s"' % mn, "")  # not used; keep simple below
        # escape special: SLEIGH display is literal text; operands are symbol names
        if display == "VCAL_1":
            # The stock P28's vector-1 interpolation service always returns in
            # word mode. Other ROMs can assign a different service to VCAL 1,
            # so only the P28 wrapper defines this context behavior.
            f.write("@if defined(P28_VCAL1_DD)\n")
            f.write(constructor_line(display, pattern,
                                     "DD=1; globalset(inst_next,DD);", body))
            f.write("@else\n")
            f.write(constructor_line(display, pattern, ctxset, body))
            f.write("@endif\n")
        else:
            f.write(constructor_line(display, pattern, ctxset, body))
sys.stderr.write("wrote %s\n" % OUT)
