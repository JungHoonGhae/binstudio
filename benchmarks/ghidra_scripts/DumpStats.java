// Pure Java GhidraScript for Stage B2 (Full Auto-Analysis) summary metrics.
//@category BinStudioBenchmark

import ghidra.app.script.GhidraScript;

public class DumpStats extends GhidraScript {
	@Override
	public void run() throws Exception {
		int funcCount = currentProgram.getFunctionManager().getFunctionCount();
		long insnCount = currentProgram.getListing().getNumInstructions();
		String imageBase = currentProgram.getImageBase().toString();
		println(
			"BINSTUDIO_GHIDRA_STATS functions=" + funcCount +
			" instructions=" + insnCount +
			" image_base=" + imageBase
		);
	}
}
