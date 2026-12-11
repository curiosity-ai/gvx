package main

import (
	"bufio"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"z.gfire.dev/gvx/runsc/mitigate"
)

func init() { registerGolden("mitigate", goldenMitigate) }

// mitigateText renders a mock in /proc/cpuinfo form.
func mitigateText(m mitigate.MockCPU) string {
	var b strings.Builder
	for i := int64(0); i < m.PhysicalCores; i++ {
		for j := int64(0); j < m.Cores; j++ {
			for k := int64(0); k < m.ThreadsPerCore; k++ {
				n := (i*m.Cores+j)*m.ThreadsPerCore + k
				fmt.Fprintf(&b, "processor\t: %d\nvendor_id\t: %s\ncpu family\t: %d\nmodel\t\t: %d\nmodel name\t: %s\n", n, m.VendorID, m.Family, m.Model, m.ModelName)
				fmt.Fprintf(&b, "physical id\t: %d\nsiblings\t: %d\ncore id\t\t: %d\ncpu cores\t: %d\nbugs\t\t: %s\n\n", i, m.ThreadsPerCore*m.Cores, j, m.Cores, m.Bugs)
			}
		}
	}
	return b.String()
}

// mitigateSorted sorts the bugs line of CPU.String, whose order follows Go
// map iteration.
func mitigateSorted(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if rest, ok := strings.CutPrefix(l, "bugs: "); ok {
			f := strings.Split(rest, " ")
			sort.Strings(f)
			lines[i] = "bugs: " + strings.Join(f, " ")
		}
	}
	return strings.Join(lines, "\n")
}

// goldenMitigate parses cpuinfo texts and writes each CPU, vulnerability, and
// the pairwise SimilarTo matrix, or the error.
func goldenMitigate(dir string) error {
	mocks := []mitigate.MockCPU{mitigate.CascadeLake2, mitigate.CascadeLake4, mitigate.Haswell2, mitigate.Haswell2core,
		mitigate.AMD2, mitigate.AMD8, mitigate.Empty}
	texts := []string{}
	for _, m := range mocks {
		texts = append(texts, mitigateText(m))
	}
	texts = append(texts,
		"processor : 0x10\nvendor_id : V\ncpu family : 010\nmodel : 0b11\nphysical id : 1_0\ncore id : -3\nbugs :\n",
		"processor:0\nvendor_id:\ncpu family:1\nmodel:2\nphysical id:3\ncore id:4\nbugs:a  b a\n",
		"processor : 1\nvendor_id : X\ncpu family : 9999999999999999999\nmodel : 1\nphysical id : 0\ncore id : 0\nbugs : x\n",
		"processor : 1\nvendor_id : X\ncpu family : 6\nmodel : 1\nphysical id : 0\nbugs : x\n",
		"processor : 1\nvendor_id : X\ncpu family : abc\n",
		"Processor : 1\n",
		"  processor : 1\nprocessor\n:\n7\nvendor_id : é<\ncpu family : 6\nmodel : 1\nphysical id : 0\ncore id : 0\nbugs : mds\n",
		"processor\t: 5\r\nvendor_id\t: GenuineIntel\r\ncpu family\t: 6\r\nmodel\t: 85\r\nphysical id\t: 0\r\ncore id\t: 0\r\nbugs\t: mds taa\r\n",
	)
	return createText(filepath.Join(dir, "cpusets.txt"), func(w *bufio.Writer) {
		for i, m := range mocks {
			set := m.MakeCPUSet()
			fmt.Fprintf(w, "mock %d %d %d %t %q\n", i, m.NumCPUs(), len(set), set.IsVulnerable(), mitigateSorted(set.String()))
		}
		for _, t := range texts {
			fmt.Fprintf(w, "text %q\n", t)
			set, err := mitigate.NewCPUSet(t)
			if err != nil {
				fmt.Fprintf(w, "err %q\n", err.Error())
				continue
			}
			fmt.Fprintf(w, "set %d %t\n", len(set), set.IsVulnerable())
			for _, c := range set {
				var sim []string
				for _, o := range set {
					sim = append(sim, fmt.Sprint(c.SimilarTo(o)))
				}
				fmt.Fprintf(w, "cpu %t %s %q\n", c.IsVulnerable(), strings.Join(sim, ","), mitigateSorted(c.String()))
			}
		}
	})
}
