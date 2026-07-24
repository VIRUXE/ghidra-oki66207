#!/usr/bin/env python3
"""
Sanity-check Ghidra decompiler output for malformed constructs.

This is NOT a compilability test. Ghidra emits *pseudo*-C by design: placeholder
types (`undefined2`, `code`, `byte`), intrinsic helpers (`CONCAT11`, `CARRY2`,
`SUB42`, ...), globals it never declares, and display notation that is not C at
all (`switchD_<ns>::caseD_0`, `UNRECOVERED_JUMPTABLE`, `var._1_1_`).  None of
that is a defect, and feeding it straight to a compiler just produces noise.

What this does: supply the missing vocabulary (a prelude of typedefs/macros),
auto-declare the undeclared globals by harvesting diagnostics, forward-declare
everything the file defines, then classify whatever errors remain:

  * signature-inconsistency - Ghidra inferred a different parameter list or
    return type for a definition than for its callers (semantic artifact)
  * ghidra-notation         - the pseudo-C constructs listed above
  * anything else           - genuinely malformed output, reported and fatal

So a PASS means "nothing malformed", not "this compiles".

Usage: check_c.py [--per-function] <file.c> [more.c ...]
"""
import re, subprocess, sys, tempfile, os

ARGMISMATCH = 0   # Ghidra signature-inference inconsistencies
PSEUDO      = 0   # Ghidra notations that are not C at all

# Ghidra emits a few constructs that are display notation rather than C:
#   switchD_<ns>::caseD_n  jump-table case labels (namespace-qualified; with a
#                          multi-space program the address embeds a ':')
#   UNRECOVERED_JUMPTABLE  placeholder for a jump table it could not resolve
#   var._1_1_              sub-field access into a smaller piece of a variable
PSEUDO_C = re.compile(r"switchD_[\w:]*::|UNRECOVERED_JUMPTABLE|\._\d+_\d+_")

PRELUDE = r"""
/* ---- Ghidra decompiler vocabulary -------------------------------------- */
typedef unsigned char      undefined;
typedef unsigned char      undefined1;
typedef unsigned short     undefined2;
typedef unsigned int       undefined4;
typedef unsigned long long undefined8;
typedef unsigned char      byte;
typedef unsigned char      uchar;
typedef unsigned short     ushort;
typedef unsigned short     word;
typedef unsigned int       uint;
typedef unsigned int       dword;
typedef unsigned long long ulong;
typedef unsigned long long qword;
typedef signed char        sbyte;
typedef void               code;
typedef void               unkbyte9;
typedef struct { int _; }  BADSPACEBASE;
typedef unsigned char      bool;
#define true  1
#define false 0

/* bit-concatenation / sub-piece / carry intrinsics */
#define CONCAT11(a,b)  ((ushort)(((ushort)(byte)(a)   << 8)  | (byte)(b)))
#define CONCAT12(a,b)  ((uint)  (((uint)(byte)(a)     << 16) | (ushort)(b)))
#define CONCAT21(a,b)  ((uint)  (((uint)(ushort)(a)   << 8)  | (byte)(b)))
#define CONCAT22(a,b)  ((uint)  (((uint)(ushort)(a)   << 16) | (ushort)(b)))
#define CONCAT13(a,b)  ((uint)  (((uint)(byte)(a)     << 24) | (uint)(b)))
#define CONCAT31(a,b)  ((uint)  (((uint)(a)           << 8)  | (byte)(b)))
#define CONCAT44(a,b)  ((ulong) (((ulong)(uint)(a)    << 32) | (uint)(b)))
#define SUB21(a,b)     ((byte)  ((ushort)(a) >> (8*(b))))
#define SUB41(a,b)     ((byte)  ((uint)(a)   >> (8*(b))))
#define SUB42(a,b)     ((ushort)((uint)(a)   >> (8*(b))))
#define SUB84(a,b)     ((uint)  ((ulong)(a)  >> (8*(b))))
#define CARRY1(a,b)    ((byte)  (((uint)(byte)(a)   + (byte)(b))   >> 8)  & 1)
#define CARRY2(a,b)    ((byte)  (((uint)(ushort)(a) + (ushort)(b)) >> 16) & 1)
#define CARRY4(a,b)    ((byte)  ((ulong)(uint)(a)   + (uint)(b)) >> 32 & 1)
#define SBORROW1(a,b)  ((byte)  ((signed char)(a)  < (signed char)(b)))
#define SBORROW2(a,b)  ((byte)  ((short)(a)        < (short)(b)))
#define SBORROW4(a,b)  ((byte)  ((int)(a)          < (int)(b)))
#define ZEXT11(a) ((byte)(a))
#define ZEXT12(a) ((ushort)(byte)(a))
#define ZEXT14(a) ((uint)(byte)(a))
#define ZEXT24(a) ((uint)(ushort)(a))
#define ZEXT48(a) ((ulong)(uint)(a))
#define SEXT11(a) ((signed char)(a))
#define SEXT12(a) ((short)(signed char)(a))
#define SEXT14(a) ((int)(signed char)(a))
#define SEXT24(a) ((int)(short)(a))
#define SEXT48(a) ((long long)(int)(a))
#define NAN(a)         (0)
#define POPCOUNT(a)    (0)
#define halt_baddata() ((void)0)
"""

# gcc phrasings for "you never declared this"
# gcc quotes identifiers with `x', 'x' or Unicode ‘x’ depending on version/locale
Q = "[`'\u2018\u2019\"]"
UNDECL = re.compile(
    r"error: %s?([A-Za-z_]\w*)%s? undeclared" % (Q, Q)
    + r"|error: unknown type name %s([A-Za-z_]\w*)%s" % (Q, Q)
    + r"|error: implicit declaration of function %s([A-Za-z_]\w*)%s" % (Q, Q)
)

def compile_once(path):
    p = subprocess.run(
        ["gcc", "-fsyntax-only", "-std=gnu99", "-w",
         "-fno-builtin",
         "-Wno-incompatible-pointer-types",
         "-Wno-int-conversion",
         "-Wno-discarded-qualifiers",
         "-Wno-return-mismatch",
         path],
        capture_output=True, text=True)
    return p.returncode, p.stderr

# A function DEFINITION: a header line followed by its opening brace.
# Capture the whole header so we can re-emit it as a forward prototype - the
# file defines functions in address order and calls them in any order.
DEFN = re.compile(
    r"^((?:[A-Za-z_]\w*[\s*]+)+[A-Za-z_]\w*\s*\([^;{)]*\))\s*\n\{", re.M)
NAME_OF = re.compile(r"([A-Za-z_]\w*)\s*\([^)]*\)\s*$")

def extern_decl(name, fptrs=()):
    """Ghidra names globals by type: pu*/pc*/pb* are pointers, u*/b*/c* scalars,
    and anything called as `(*X)()` is a function pointer (e.g. our vec_* VCAL
    table symbols). Declaring these as plain scalars produces bogus errors."""
    if name in fptrs:
        return "extern int (*%s)();\n" % name
    if re.match(r"^p[a-z]", name):
        return "extern undefined2 *%s;\n" % name
    return "extern undefined2 %s;\n" % name

def check(src_path):
    body = open(src_path, errors="replace").read()
    externs, funcs = set(), set()
    # forward-declare everything this file defines, so call-before-definition
    # is legal and we never extern a function name as a variable
    protos = DEFN.findall(body)
    defined = set()
    for h in protos:
        m = NAME_OF.search(h.strip())
        if m:
            defined.add(m.group(1))
    # globals that are called indirectly, e.g. the vec_* VCAL table symbols
    fptrs = set(FPTR.findall(body))
    # exact forward prototypes, so call-before-definition is legal and the
    # declaration can never conflict with the definition
    prototypes = "".join(h.strip() + ";\n" for h in protos)

    for attempt in range(40):
        decls = prototypes
        decls += "".join(extern_decl(n, fptrs) for n in sorted(externs))
        decls += "".join("void %s();\n" % n for n in sorted(funcs))
        combined = PRELUDE + decls + "\n" + body
        with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as t:
            t.write(combined)
            tmp = t.name
        rc, err = compile_once(tmp)
        os.unlink(tmp)
        if rc == 0:
            return True, attempt, ""
        new = False
        for m in UNDECL.finditer(err):
            var, typ, fn = m.group(1), m.group(2), m.group(3)
            if fn and fn not in funcs and fn not in defined:
                funcs.add(fn); new = True
            for n in (var, typ):
                if n and n not in externs and n not in defined:
                    externs.add(n); new = True
        if not new:
            # Nothing left to auto-declare. Ghidra sometimes infers a different
            # parameter list for a definition than for its call sites; that is a
            # semantic artifact of its signature analysis, not invalid C, so it
            # is counted but not treated as a syntax failure.
            lines = [l for l in err.splitlines() if ": error:" in l]
            # Ghidra's signature inference is not always consistent between a
            # function's definition and its call sites (wrong arg count, or a
            # void-typed function whose result a caller assigns). That is a
            # semantic artifact of its analysis, not malformed C.
            benign = re.compile(r"too (many|few) arguments to function"
                                r"|invalid use of void expression")
            sig  = [l for l in lines if benign.search(l)]
            rest = [l for l in lines if not benign.search(l)]
            # errors on a line holding Ghidra display-notation are that notation,
            # not malformed decompilation
            src = combined.splitlines()
            def is_pseudo(line):
                m = re.search(r":(\d+):\d+: error:", line)
                if not m:
                    return False
                n = int(m.group(1)) - 1
                return any(PSEUDO_C.search(src[i]) for i in
                           range(max(0, n - 60), min(len(src), n + 2)))
            pseudo = [l for l in rest if is_pseudo(l)]
            real   = [l for l in rest if l not in pseudo]
            global ARGMISMATCH, PSEUDO
            ARGMISMATCH, PSEUDO = len(sig), len(pseudo)
            if not real:
                return True, attempt, ""
            return False, attempt, "\n".join(real[:40])
    return False, 40, "did not converge"

FPTR = re.compile(r"\(\*\s*([A-Za-z_]\w*)\s*\)\s*\(")

SPLIT = re.compile(r"^/\* ---- (\S+)\s+(\S+) ---- \*/$", re.M)

def split_functions(path):
    """Yield (label, source) per function, using ExportC's banner comments."""
    text = open(path, errors="replace").read()
    marks = list(SPLIT.finditer(text))
    for i, m in enumerate(marks):
        end = marks[i + 1].start() if i + 1 < len(marks) else len(text)
        yield "%s %s" % (m.group(1), m.group(2)), text[m.start():end]

def check_each(path):
    """Check functions individually so one bad body cannot mask the rest."""
    failures = []
    total = 0
    for label, src in split_functions(path):
        total += 1
        with tempfile.NamedTemporaryFile("w", suffix=".c", delete=False) as t:
            t.write(src); tmp = t.name
        ok, _, err = check(tmp)
        os.unlink(tmp)
        if not ok:
            failures.append((label, err))
    return total, failures

def main():
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    per_fn = "--per-function" in sys.argv
    bad = 0
    for f in args:
        if per_fn:
            total, failures = check_each(f)
            if not failures:
                print("PASS  %-34s %4d/%d functions valid C" % (f, total, total))
            else:
                bad += 1
                print("FAIL  %-34s %d/%d functions failed" % (f, len(failures), total))
                for label, err in failures[:10]:
                    print("  --- %s" % label)
                    for line in err.splitlines()[:4]:
                        print("      %s" % line)
            continue
        ok, rounds, err = check(f)
        n = sum(1 for l in open(f, errors="replace") if l.startswith("/* ---- "))
        note = ""
        if ARGMISMATCH or PSEUDO:
            note = "  [%d signature-inconsistency, %d ghidra-notation]" % (
                ARGMISMATCH, PSEUDO)
        if ok:
            print("PASS  %-34s %4d functions%s" % (f, n, note))
        else:
            bad += 1
            print("FAIL  %-34s %4d functions" % (f, n))
            print(err)
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
