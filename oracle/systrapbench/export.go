// Package systrapbench holds copies of pure files of
// pkg/sentry/platform/systrap that build only for darwin and windows, so
// that bench_systrap_test.go can measure them on Linux. gen.sh writes the
// *_gen.go files; this file exports what the benchmarks call.
package systrapbench

// DecodeX86 runs decodeX86 and returns the instruction length, or 0.
func DecodeX86(b []byte) int {
	inst, err := decodeX86(b)
	if err != nil {
		return 0
	}
	return inst.Len
}

// ScanAMD64GS runs scanAMD64GS and returns the number of sites.
func ScanAMD64GS(before, page, after []byte, gsMem bool) int {
	return len(scanAMD64GS(before, page, after, gsMem))
}
