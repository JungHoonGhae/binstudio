// Pure Java GhidraScript for Stage B3 (Top-50 Decompile) reusing a single DecompInterface.
//@category BinStudioBenchmark

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileOptions;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSpace;
import ghidra.program.model.listing.Function;

public class BenchTop50 extends GhidraScript {
	@Override
	public void run() throws Exception {
		String[] args = getScriptArgs();
		if (args.length < 1) {
			throw new IllegalArgumentException("Expected path to top50 address list as arg[0]");
		}
		List<String> lines = Files.readAllLines(Path.of(args[0]), StandardCharsets.UTF_8);
		List<String> addrs = new ArrayList<>();
		for (String line : lines) {
			String trimmed = line.trim();
			if (!trimmed.isEmpty() && !trimmed.startsWith("#")) {
				addrs.add(trimmed);
			}
		}

		DecompInterface decomplib = new DecompInterface();
		try {
			DecompileOptions opts = new DecompileOptions();
			decomplib.setOptions(opts);
			decomplib.toggleCCode(true);
			decomplib.toggleSyntaxTree(false);
			decomplib.setSimplificationStyle("decompile");

			long setupStart = System.nanoTime();
			if (!decomplib.openProgram(currentProgram)) {
				throw new RuntimeException(
					"DecompInterface.openProgram failed: " + decomplib.getLastMessage()
				);
			}
			double setupMs = (System.nanoTime() - setupStart) / 1_000_000.0;

			AddressSpace defaultSpace = currentProgram.getAddressFactory().getDefaultAddressSpace();
			int ok = 0;
			int missing = 0;
			long cBytes = 0;

			long loopStart = System.nanoTime();
			for (String hexAddr : addrs) {
				String clean = hexAddr.startsWith("0x") || hexAddr.startsWith("0X")
					? hexAddr.substring(2)
					: hexAddr;
				Address addr = defaultSpace.getAddress(clean);
				if (addr == null) {
					missing++;
					continue;
				}
				Function fn = currentProgram.getFunctionManager().getFunctionAt(addr);
				if (fn == null) {
					fn = currentProgram.getFunctionManager().getFunctionContaining(addr);
				}
				if (fn == null) {
					missing++;
					continue;
				}
				DecompileResults res = decomplib.decompileFunction(fn, 30, monitor);
				if (res != null && res.decompileCompleted() && res.getDecompiledFunction() != null) {
					String c = res.getDecompiledFunction().getC();
					if (c != null) {
						cBytes += c.length();
					}
					ok++;
				}
			}
			double decompileMs = (System.nanoTime() - loopStart) / 1_000_000.0;

			println(
				"BINSTUDIO_GHIDRA_TOP50 ok=" + ok +
				" missing=" + missing +
				" total=" + addrs.size() +
				" c_bytes=" + cBytes +
				" setup_ms=" + String.format(java.util.Locale.ROOT, "%.3f", setupMs) +
				" decompile_ms=" + String.format(java.util.Locale.ROOT, "%.3f", decompileMs)
			);
		} finally {
			decomplib.dispose();
		}
	}
}
