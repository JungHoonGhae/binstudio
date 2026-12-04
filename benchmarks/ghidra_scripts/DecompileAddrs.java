// Decompiles each address in a list file and writes one `<addr>.c` per function.
// Used by benchmarks/comparison/compare.py after Ghidra's default auto-analysis.
//@category BinStudioBenchmark

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class DecompileAddrs extends GhidraScript {
	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 2) {
			throw new IllegalArgumentException("Expected <address list file> <output dir>");
		}
		List<String> addrs = new ArrayList<>();
		for (String line : Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8)) {
			String t = line.trim();
			if (!t.isEmpty() && !t.startsWith("#")) {
				addrs.add(t);
			}
		}
		Path outDir = Path.of(args[1]);
		Files.createDirectories(outDir);
		// Optional third argument: also write `<addr>.containing.c`, the function Ghidra's own
		// analysis put the address in, when that is a different function. Not used for timing.
		boolean withContaining = args.length > 2 && args[2].equals("with-containing");

		DecompInterface decomp = new DecompInterface();
		try {
			decomp.setOptions(new DecompileOptions());
			decomp.toggleCCode(true);
			decomp.toggleSyntaxTree(false);
			decomp.setSimplificationStyle("decompile");
			if (!decomp.openProgram(currentProgram)) {
				throw new RuntimeException("openProgram failed: " + decomp.getLastMessage());
			}

			long t0 = System.nanoTime();
			int ok = 0;
			for (String hex : addrs) {
				Address addr = toAddr(hex.startsWith("0x") ? hex.substring(2) : hex);
				Function fn = getFunctionAt(addr);
				String status = "function_at_address";
				if (fn == null) {
					Function containing = getFunctionContaining(addr);
					if (containing != null) {
						status = "inside_" + containing.getEntryPoint();
						if (withContaining) {
							DecompileResults outer = decomp.decompileFunction(containing, 120, monitor);
							if (outer != null && outer.decompileCompleted() && outer.getDecompiledFunction() != null) {
								Files.writeString(outDir.resolve(hex + ".containing.c"),
									outer.getDecompiledFunction().getC(), StandardCharsets.UTF_8);
							}
						}
					} else {
						status = "created_by_script";
					}
					// A user would press F here; do the same so every tool decompiles from the same entry.
					new CreateFunctionCmd(addr).applyTo(currentProgram, monitor);
					fn = getFunctionAt(addr);
				}
				String body;
				if (fn == null) {
					body = "/* ghidra: could not create a function at " + hex + " */\n";
					status = "no_function";
				} else {
					DecompileResults res = decomp.decompileFunction(fn, 120, monitor);
					if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
						body = res.getDecompiledFunction().getC();
						ok++;
					} else {
						body = "/* ghidra: decompile failed: " + (res == null ? "null" : res.getErrorMessage()) + " */\n";
						status = status + ";decompile_failed";
					}
				}
				Files.writeString(outDir.resolve(hex + ".c"), body, StandardCharsets.UTF_8);
				println("BINSTUDIO_COMPARE_GHIDRA addr=" + hex + " status=" + status);
			}
			double ms = (System.nanoTime() - t0) / 1_000_000.0;
			println("BINSTUDIO_COMPARE_GHIDRA_DONE ok=" + ok + " total=" + addrs.size() +
				" decompile_ms=" + String.format(java.util.Locale.ROOT, "%.3f", ms));
		} finally {
			decomp.dispose();
		}
	}
}
