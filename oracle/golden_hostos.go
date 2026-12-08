package main

// Golden data for pkg/hostos. Kernel version probing reads uname(2), and
// TotalSystemMemory reads /proc/meminfo; both are host-specific. The vectors
// therefore drive the parsing code with fixed inputs:
//
//	meminfo <hex input> | ok <bytes> | err <message>
//	version <v|-> <major> <minor> <AtLeast> <LessThan> <String>
//	release <hex release> | <String> | err <message>

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"unsafe"

	"z.gfire.dev/gvx/pkg/hostos"
)

//go:linkname hostosParseTotalSystemMemory z.gfire.dev/gvx/pkg/hostos.parseTotalSystemMemory
func hostosParseTotalSystemMemory(r io.Reader) (uint64, error)

// hostosVersion builds a hostos.Version holding v, the unexported field.
func hostosVersion(v string) hostos.Version {
	var ver hostos.Version
	*(*string)(unsafe.Pointer(&ver)) = v
	return ver
}

// hostosRelease repeats the body of hostos.KernelVersion for a given release
// string. semver.IsValid(v) equals Version{v}.AtLeast(0, 0), since an invalid
// version compares below every valid one.
func hostosRelease(release string) (hostos.Version, error) {
	versionRegexp := regexp.MustCompile(`[0-9]+\.[0-9]+(\.[0-9]+)?`)
	version := "v" + string(versionRegexp.Find([]byte(release)))
	if !hostosVersion(version).AtLeast(0, 0) {
		return hostos.Version{}, fmt.Errorf("invalid version found in release %q", release)
	}
	return hostosVersion(version), nil
}

func init() { registerGolden("hostos", goldenHostos) }

func goldenHostos(dir string) error {
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		long := strings.Repeat("x", 65535)
		meminfos := []string{
			"MemTotal:       16318412 kB\nMemFree:          123 kB\n",
			"MemFree: 1 kB\nMemTotal: 42\n",
			"MemTotal: 7 kB",
			"MemTotal: 7 kB\r\n",
			"MemTotal:\t7\tkB\n",
			"MemTotal:\n",
			"MemTotal: 1 2 3\n",
			"MemTotal: 1 MB\n",
			"MemTotal: abc kB\n",
			"MemTotal: -1 kB\n",
			"MemTotal: +1 kB\n",
			"MemTotal: 18446744073709551615\n",
			"MemTotal: 18446744073709551616\n",
			"MemTotal: 18014398509481983 kB\n",
			"MemTotal: 18014398509481984 kB\n",
			"MemTotal: 18446744073709551615 kB\n",
			"MemTotal:7kB\n",
			"MemTotal: 0x10 kB\n",
			" MemTotal: 5 kB\n",
			"memtotal: 5 kB\n",
			"",
			"\n\n",
			"MemTotal: 5 kB\n",
			"MemTotal: 5 kB\n",
			"MemTotal: 5\xffkB\n",
			"MemTotal: \x01 kB\n",
			"MemTotal: 1_000 kB\n",
			long + "\nMemTotal: 3 kB\n",
			long[:65534] + "\nMemTotal: 3 kB\n",
			"MemTotal: 3 kB" + long,
			"X\nMemTotal: 9 kB\nMemTotal: 10 kB\n",
			"MemTotal: 5 KB\n",
			"MemTotal: 5 \"kB\"\n",
		}
		for _, in := range meminfos {
			n, err := hostosParseTotalSystemMemory(strings.NewReader(in))
			if err != nil {
				fmt.Fprintf(w, "meminfo %s | err %s\n", hex.EncodeToString([]byte(in)), err)
			} else {
				fmt.Fprintf(w, "meminfo %s | ok %d\n", hex.EncodeToString([]byte(in)), n)
			}
		}
		versions := []string{"", "v5.4", "v5.4.0", "v5.10.1", "v4.19", "v5.15.200", "v6.0", "v10.0", "v5.3.99", "v0.0", "v99999999999999999999.1"}
		pairs := [][2]int{{0, 0}, {5, 4}, {5, 3}, {5, 5}, {4, 20}, {6, 0}, {5, 10}, {5, 11}, {10, 0}, {9, 99}, {-1, 0}, {5, -1}, {1 << 40, 0}}
		for _, v := range versions {
			ver := hostosVersion(v)
			name := v
			if name == "" {
				name = "-"
			}
			for _, p := range pairs {
				fmt.Fprintf(w, "version %s %d %d %t %t %s\n", name, p[0], p[1], ver.AtLeast(p[0], p[1]), ver.LessThan(p[0], p[1]), ver)
			}
		}
		releases := []string{
			"6.18.44-fc-v1300", "5.15.0-91-generic", "4.4.0", "5.10", "6.1.0-rc1+", "Linux-2.6.32.1.2", "1.2.3.4",
			"abc", "", "5.", ".5", "05.4", "5.04", "5.4.04", "x12.a3.4b", "Darwin 23.4.0", "10.0.22631",
			"5..4", "0.0", "00.1", "1.0x", "99999999999999999999.1",
		}
		for _, rel := range releases {
			ver, err := hostosRelease(rel)
			if err != nil {
				fmt.Fprintf(w, "release %s | err %s\n", hex.EncodeToString([]byte(rel)), err)
			} else {
				fmt.Fprintf(w, "release %s | %s\n", hex.EncodeToString([]byte(rel)), ver)
			}
		}
	})
}
