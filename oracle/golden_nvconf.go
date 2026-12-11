package main

import (
	"bufio"
	"fmt"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
)

func init() { registerGolden("nvconf", goldenNvconf) }

// goldenNvconf covers capability parsing and printing, driver versions, and
// the IMEX channel count of a params text. Host probing is not covered: the
// default build stubs HostDriverVersion and GetHostSettings reads /proc.
func goldenNvconf(dir string) error {
	return createText(filepath.Join(dir, "nvconf.txt"), func(w *bufio.Writer) {
		fmt.Fprintf(w, "const %d %d %d %d\n", nvconf.ValidCapabilities, nvconf.SupportedDriverCaps, nvconf.AllContainerDriverCaps, nvconf.DefaultDriverCaps)
		for c := 0; c < 1<<11; c += 7 {
			dc := nvconf.DriverCaps(c)
			fmt.Fprintf(w, "caps %d %q %q\n", c, dc.String(), strings.Join(dc.NVIDIAFlags(), " "))
		}
		fmt.Fprintf(w, "caps 0 %q %t\n", "", nvconf.DriverCaps(0).NVIDIAFlags() == nil)
		for _, s := range []string{"", "all", "compute", " compute , utility ", "compute,,video,all", "rdma,profiling,fabric-imex-mgmt",
			"compat32,display,graphics,ngx", "bogus", "compute,Compute", "\tall\n", "compute, video　"} {
			c, all, err := nvconf.DriverCapsFromString(s)
			fmt.Fprintf(w, "parse %q %d %t %q\n", s, c, all, fmt.Sprint(err))
		}
		for _, c := range nvconf.PopularCapabilitySets() {
			fmt.Fprintf(w, "popular %d\n", c)
		}
		vs := []string{"535.104.05", "550.54", "1.2.3.4", "1", "", "a.b", "550.x", "550.54.y", "+5.-3", "-1.2.3",
			"99999999999999999999.1", "9223372036854775807.0.0", "-9223372036854775808.0", "1.9223372036854775808",
			"99999999999999999999x.1", "0x10.1", "5..1", " 5.1", "1_0.1"}
		var parsed []nvconf.DriverVersion
		for _, s := range vs {
			v, err := nvconf.DriverVersionFrom(s)
			fmt.Fprintf(w, "version %q %q %q\n", s, v.String(), fmt.Sprint(err))
			if err == nil {
				parsed = append(parsed, v)
			}
		}
		parsed = append(parsed, nvconf.NewDriverVersion(535, 104, 5), nvconf.NewDriverVersion(535, 104, 6), nvconf.NewDriverVersion(535, 105, 0))
		for i, a := range parsed {
			for j, b := range parsed {
				fmt.Fprintf(w, "cmp %d %d %t %t\n", i, j, a.Equals(b), a.IsGreaterThan(b))
			}
		}
		for _, p := range []string{"", "ImexChannelCount: 2048\n", "Foo: 1\nImexChannelCount: 0", "ImexChannelCount: 99999999999",
			"ImexChannelCount:5", "ImexChannelCount: 7 ImexChannelCount: 9"} {
			s := nvconf.HostSettings{ProcDriverNvidiaParams: p}
			fmt.Fprintf(w, "imex %q %d\n", p, s.IMEXChannelCount())
		}
	})
}
