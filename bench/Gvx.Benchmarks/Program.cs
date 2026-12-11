using BenchmarkDotNet.Running;

// Each benchmark has a Go twin in oracle/bench_test.go. The Description (plus
// the Case parameter, when present) equals the Go sub-benchmark name, which
// scripts/bench-compare.sh uses to pair results.
BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
