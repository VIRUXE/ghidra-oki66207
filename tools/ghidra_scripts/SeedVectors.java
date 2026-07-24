// Seed disassembly from the OKI 66207 reset/interrupt/VCAL vector table.
// The table is 28 little-endian pointers at 0x0000-0x0037 (manual Table 1-1);
// every ROM image starts walking from there.
// Run via: analyzeHeadless <proj> <name> -import rom.bin
//            -processor "OKI:66207:LE:16:default" -preScript SeedVectors.java
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class SeedVectors extends GhidraScript {
    public void run() throws Exception {
        int seeded = 0;
        for (long v = 0; v < 0x38; v += 2) {
            int lo = getByte(toAddr(v)) & 0xff;
            int hi = getByte(toAddr(v + 1)) & 0xff;
            long target = lo | (hi << 8);
            if (target < 0x38 || target >= 0x8000) continue;   // not a code pointer
            Address a = toAddr(target);
            disassemble(a);
            if (getFunctionAt(a) == null) createFunction(a, null);
            seeded++;
        }
        println("seeded " + seeded + " vector entry points");
    }
}
