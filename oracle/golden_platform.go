package main

// Golden data for pkg/sentry/platform (error values, the registry, and
// StaticSeccompInfo) and pkg/pinring (Exists and the no-ring paths). The C#
// replay is tests/Gvx.Tests/PlatformGoldenTests.cs.

import (
	"bufio"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/pinring"
	"z.gfire.dev/gvx/pkg/sentry/platform"
)

func init() { registerGolden("platform", goldenPlatform) }

type hvrPlatformCtor struct{ platform.Constructor }

func goldenPlatform(dir string) error {
	return createText(filepath.Join(dir, "platform.txt"), func(w *bufio.Writer) {
		p := func(format string, v ...any) {
			fmt.Fprintf(w, format, v...)
			w.WriteByte('\n')
		}
		for _, a := range []uint64{0, 1, 0x1000, 0xdeadbeef, 1 << 47, ^uint64(0)} {
			p("segv %x %s", a, platform.SegmentationFault{Addr: hostarch.Addr(a)}.Error())
		}
		p("unavailable %s", platform.AddressSpaceIOUnavailable{}.Error())
		p("signal %s", platform.ErrContextSignal)
		p("interrupt %s", platform.ErrContextInterrupt)
		p("preempted %s", platform.ErrContextCPUPreempted)
		p("sigint %d", platform.SignalInterrupt)
		p("ctxerr nil %t", platform.NewContextError(nil, 5) == nil)
		inner := errors.New("inner failure")
		ce := platform.NewContextError(inner, 14)
		p("ctxerr %s %d %t", ce.Error(), int(ce.Errno), errors.Is(ce, inner))
		io := platform.NewIOContextError(inner)
		p("ioerr %s %d", io.Error(), int(io.Errno))
		// Other oracle imports register real platforms; list only ours.
		for _, n := range []string{"hvr-zeta", "hvr-alpha", "hvr-Mid", "hvr-alpha", "hvr-beta"} {
			platform.Register(n, hvrPlatformCtor{})
		}
		var names []string
		for _, n := range platform.List() {
			if strings.HasPrefix(n, "hvr-") {
				names = append(names, n)
			}
		}
		p("list %s", strings.Join(names, ","))
		for _, n := range []string{"hvr-beta", "hvr-gamma", ""} {
			_, err := platform.Lookup(n)
			p("lookup %q %v", n, err)
		}
		s := platform.StaticSeccompInfo{PlatformName: "hvr", HotSyscalls: []uintptr{0, 1, 202}}
		p("static %s %t %v", s.ConfigKey(), s.Variables() == nil, s.HottestSyscalls())
		for _, fd := range []int{-1, 0, 2, 3, 100} {
			r := &pinring.PinRing{FD: fd}
			p("pinring %d exists=%t", fd, r.Exists())
		}
		var nilRing *pinring.PinRing
		nilRing.Add(1)
		p("pinring nil exists=%t finalize=%v", nilRing.Exists(), nilRing.Finalize())
		low := &pinring.PinRing{FD: 2}
		low.Add(1)
		p("pinring low finalize=%v", low.Finalize())
	})
}
