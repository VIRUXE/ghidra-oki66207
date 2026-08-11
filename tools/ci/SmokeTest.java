// CI smoke test: disassemble a synthetic ROM and assert the decoder produced
// the expected instructions, DD tracking/recovery and call references.
// Run via: analyzeHeadless <proj> <name> -import smoke.bin
//            -processor "OKI:66207:LE:16:p28" -postScript SmokeTest.java
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.RefType;

public class SmokeTest extends GhidraScript {
    private int failures = 0;

    private void check(boolean ok, String what) {
        if (ok) {
            println("  ok   - " + what);
        } else {
            println("  FAIL - " + what);
            failures++;
        }
    }

    public void run() throws Exception {
        Address entry = toAddr(0x0038L);
        disassemble(entry);
        createFunction(entry, "smoke_entry");

        // walk the instructions we planted
        Instruction i = getInstructionAt(entry);
        check(i != null, "decoded an instruction at 0x0038");
        if (i == null) { finish(); return; }

        StringBuilder seen = new StringBuilder();
        int n = 0;
        boolean sawCalReference = false;
        while (i != null && n < 16) {
            String mnemonic = i.getMnemonicString();
            seen.append(mnemonic).append(' ');
            for (Reference r : i.getReferencesFrom()) {
                if (mnemonic.equals("CAL") && r.getReferenceType().isCall()) {
                    sawCalReference = true;
                }
            }
            i = i.getNext();
            n++;
        }
        String text = seen.toString();
        println("  decoded: " + text.trim());

        check(text.startsWith("CLR_zp"), "CLR PSW decoded (B5 04 15)");
        check(text.contains("MOV_LRB_imm"), "MOV LRB,#imm decoded (57 41 00)");
        // 0x67 is the 3-byte word load: proves DD word-mode selection works
        check(text.contains("L_A_imm"), "L A,#N16 decoded (67 34 12) - DD word mode");
        // 0x86 must be the 3-byte ADD here (word mode), not the 2-byte ADDB
        check(text.contains("ADD_A_imm"), "ADD A,#N16 decoded (86 01 00) - DD context");
        check(text.contains("VCAL_1"), "VCAL 1 decoded");
        // Stock P28 VCAL 1 returns in word mode, but Ghidra cannot propagate a
        // callee's context change back to its caller. The P28 variant models the
        // return ABI, including bytes that otherwise decode silently in either
        // mode rather than failing as an unresolved constructor.
        check(text.contains("ST_A_er0"), "0x88 decoded as word ST after VCAL 1");
        check(text.contains("SLL_A"), "0x53 decoded as word SLL after VCAL 1");
        check(text.contains("ST_A_off"), "0xd4 decoded as word ST after VCAL 1");
        check(text.contains("CMP_A_zp"), "CMP A,N8 decoded after VCAL 1");
        check(text.contains("SUB_A_DP"), "SUB A,[DP] decoded after neutral MOV");
        check(text.contains("CAL"), "CAL decoded");
        check(text.contains("RT"), "RT decoded (01)");
        check(sawCalReference, "CAL produced a call reference");

        finish();
    }

    private void finish() {
        if (failures == 0) {
            println("SMOKE OK");
        } else {
            println("SMOKE FAILED: " + failures + " check(s)");
        }
    }
}
