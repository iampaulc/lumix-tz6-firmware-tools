import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.address.Address;
import java.io.FileWriter;
import java.io.PrintWriter;

public class DecompileTargets extends GhidraScript {
    @Override
    public void run() throws Exception {
        FunctionManager fm = currentProgram.getFunctionManager();
        println("=== GHIDRA ANALYSIS SUMMARY ===");
        println("Program: " + currentProgram.getName());
        println("Total functions discovered: " + fm.getFunctionCount());

        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);

        long[] targetAddrs = new long[] {
            0x77900000L,
            0x77900018L,
            0x77948f93L,
            0x77949027L,
            0x779491efL,
            0x77949225L,
            0x7797b328L
        };

        try (PrintWriter out = new PrintWriter(new FileWriter("C:/Users/paul.chehere/Documents/bin tz6/ghidra_work/decompiled_key_functions.c"))) {
            out.println("// Panasonic Lumix DMC-TZ6 (v1.30) - Decompiled Key Functions");
            out.println("// Total functions in program: " + fm.getFunctionCount());
            out.println();

            for (long addrVal : targetAddrs) {
                Address addr = toAddr(addrVal);
                Function func = fm.getFunctionContaining(addr);
                if (func == null) {
                    out.println("// [NO FUNCTION CONTAINING 0x" + Long.toHexString(addrVal) + "]");
                    continue;
                }
                out.println("// ============================================================");
                out.println("// Target: 0x" + Long.toHexString(addrVal) + " -> Function " + func.getName() + " @ " + func.getEntryPoint());
                out.println("// ============================================================");
                DecompileResults res = decomp.decompileFunction(func, 30, monitor);
                if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
                    out.println(res.getDecompiledFunction().getC());
                } else {
                    out.println("// Decompilation failed for " + func.getName());
                }
                out.println();
            }
        }
        decomp.dispose();
        println("Wrote decompiled_key_functions.c successfully.");
    }
}
