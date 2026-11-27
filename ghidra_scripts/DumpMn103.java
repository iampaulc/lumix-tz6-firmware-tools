import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.listing.*;

public class DumpMn103 extends GhidraScript {
    @Override
    public void run() throws Exception {
        println("=== PROGRAM: " + currentProgram.getName() + " | LANG: " + currentProgram.getLanguageID() + " ===");
        InstructionIterator it = currentProgram.getListing().getInstructions(true);
        int icount = 0;
        while (it.hasNext() && icount < 12) {
            Instruction ins = it.next();
            println("  INS @" + ins.getAddress() + ": " + ins.toString());
            icount++;
        }
        FunctionManager fm = currentProgram.getFunctionManager();
        println("=== FUNCTIONS COUNT: " + fm.getFunctionCount() + " ===");
        DecompInterface ifc = new DecompInterface();
        ifc.openProgram(currentProgram);
        FunctionIterator fit = fm.getFunctions(true);
        int fcount = 0;
        while (fit.hasNext() && fcount < 3) {
            Function f = fit.next();
            DecompileResults res = ifc.decompileFunction(f, 15, monitor);
            println("--- FUNC " + f.getName() + " @" + f.getEntryPoint() + " ---");
            if (res != null && res.getDecompiledFunction() != null) {
                println(res.getDecompiledFunction().getC());
            }
            fcount++;
        }
    }
}
