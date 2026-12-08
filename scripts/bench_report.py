"""Pair Go and C# benchmark results by name and write a Markdown report."""
import glob
import json
import os
import platform
import re
import statistics
import subprocess
import sys

TOLERANCE = float(os.environ.get("BENCH_TOLERANCE", "1.05"))

# Benchmarks allowed to be slower than Go, each with the reason. Add an entry
# only for code that no hot path calls and that .NET cannot match, and record
# the same reason in docs/port/divergences.md.
EXCEPTIONS = {
    "AtomicBitops/XorUint64": ".NET has no atomic XOR, so it is a CAS loop; nothing in the Go tree calls XorUint64",
    "AtomicBitops/XorUint32": ".NET has no atomic XOR, so it is a CAS loop; nothing in the Go tree calls XorUint32",
    "Syncevent/WaiterPingPong": "Go hands off between goroutines without a kernel wakeup; .NET threads park in the kernel after a short spin",
}


def go_results(path):
    runs = {}
    allocs = {}
    for line in open(path):
        m = re.match(r"Benchmark(\S+?)(?:-\d+)?\s+\d+\s+([\d.]+) ns/op.*?(\d+) B/op\s+(\d+) allocs/op", line)
        if m:
            runs.setdefault(m[1], []).append(float(m[2]))
            allocs[m[1]] = int(m[3])
    return {k: (statistics.median(v), allocs[k]) for k, v in runs.items()}


def dotnet_results(results_dir):
    out = {}
    for f in glob.glob(os.path.join(results_dir, "*-report-full.json")):
        for b in json.load(open(f))["Benchmarks"]:
            name = b["MethodTitle"].strip("'")
            case = re.search(r"Case=([^&]+)", b.get("Parameters") or "")
            if case:
                name = f"{name}/{case[1]}"
            out[name] = (b["Statistics"]["Median"], b["Memory"]["BytesAllocatedPerOperation"])
    return out


def main(go_path, dotnet_dir, report):
    go = go_results(go_path)
    cs = dotnet_results(dotnet_dir)
    rows, slower = [], []
    for name in sorted(cs):
        if name not in go:
            rows.append(f"| `{name}` | n/a | {cs[name][0]:.1f} | n/a | {cs[name][1]} | no Go twin |")
            continue
        g, c = go[name], cs[name]
        ratio = c[0] / g[0]
        verdict = "faster" if ratio < 0.95 else ("parity" if ratio <= TOLERANCE else "SLOWER")
        if ratio > TOLERANCE:
            if name in EXCEPTIONS:
                verdict = f"slower, accepted: {EXCEPTIONS[name]}"
            else:
                slower.append(name)
        rows.append(f"| `{name}` | {g[0]:.1f} | {c[0]:.1f} | {g[0] / c[0]:.2f}x | {g[1]} / {c[1]} | {verdict} |")
    cpu = subprocess.run(["sh", "-c", "grep -m1 'model name' /proc/cpuinfo | cut -d: -f2"], capture_output=True, text=True).stdout.strip()
    oracle = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "oracle")
    go_ver = subprocess.run(["go", "version"], capture_output=True, text=True, cwd=oracle).stdout.strip()
    dn_ver = subprocess.run([os.environ.get("DOTNET", "dotnet"), "--version"], capture_output=True, text=True).stdout.strip()
    with open(report, "w") as f:
        f.write("# Benchmark Comparison: Go Reference and C# Port\n\n")
        f.write("`scripts/bench-compare.sh` generates this file. Do not edit it by hand.\n\n")
        f.write(f"Host: {cpu or platform.processor()} ({platform.machine()}); {go_ver}; .NET SDK {dn_ver}.\n\n")
        f.write("Times are medians in ns/op. Speedup is Go time divided by C# time. ")
        f.write(f"Allocation is bytes per operation (Go / C#). A ratio above {TOLERANCE:.2f} fails the gate.\n\n")
        f.write("| Benchmark | Go ns/op | C# ns/op | Speedup | Alloc B/op | Verdict |\n")
        f.write("| :--- | ---: | ---: | ---: | :--- | :--- |\n")
        f.write("\n".join(rows) + "\n")
    print(open(report).read())
    if slower:
        print("SLOWER than Go:", ", ".join(slower), file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main(*sys.argv[1:])
