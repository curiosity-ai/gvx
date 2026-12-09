//go:build ignore

package main

// Emitter for the pkg/sentry/socket/hostinet shadow build
// (oracle/golden_hostinet.go). It runs the real GetSockOpt and SetSockOpt
// of hostinet sockets whose descriptor is /dev/null, so every option that
// passes the checks reaches the host and fails with ENOTSOCK, and sockets
// with no descriptor. It also runs isOversizedPing. Nothing depends on the
// host's network configuration. parse.go writes parse.txt.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/syserr"
)

func errText(err *syserr.Error) string {
	if err == nil {
		return "0"
	}
	return fmt.Sprintf("-%d", int(err.ToLinux()))
}

func main() {
	f, err := os.Create(os.Args[1])
	if err != nil {
		panic(err)
	}
	w := bufio.NewWriter(f)
	null, err := unix.Open("/dev/null", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		panic(err)
	}
	opts := append([]SockOpt(nil), SockOpts...)
	sort.Slice(opts, func(i, j int) bool {
		if opts[i].Level != opts[j].Level {
			return opts[i].Level < opts[j].Level
		}
		return opts[i].Name < opts[j].Name
	})
	type ln struct{ level, name int }
	keys := []ln{{linux.SOL_SOCKET, 9999}, {linux.SOL_IP, 9999}, {linux.SOL_TCP, linux.TCP_ULP}, {linux.SOL_TLS, 1}, {9999, 1}}
	for _, o := range opts {
		keys = append(keys, ln{int(o.Level), int(o.Name)})
	}
	for _, k := range keys {
		size := 0
		if o, ok := sockOptMap0(k.level, k.name); ok {
			size = int(o.Size)
		}
		lens := []int{-1, 0, 1, 4, 8, 16, 100}
		if size > 0 {
			lens = append(lens, size-1, size, size+1)
		}
		for _, fd := range []int{null, -1} {
			s := &Socket{fd: fd, family: linux.AF_INET, stype: linux.SOCK_DGRAM, protocol: linux.IPPROTO_UDP}
			for _, l := range lens {
				v, gerr := s.GetSockOpt(nil, k.level, k.name, 0, l)
				out := errText(gerr)
				if gerr == nil {
					b := make([]byte, v.SizeBytes())
					v.MarshalBytes(b)
					out = fmt.Sprintf("ok %x", b)
				}
				fmt.Fprintf(w, "get %d %d %d %t %s\n", k.level, k.name, l, fd >= 0, out)
			}
			if k.level == linux.SOL_SOCKET && k.name == linux.SO_RCVBUFFORCE {
				// Needs a task for the capability check.
				continue
			}
			for _, l := range lens {
				if l < 0 {
					continue
				}
				serr := s.SetSockOpt(nil, k.level, k.name, make([]byte, l))
				fmt.Fprintf(w, "set %d %d %d %t %s\n", k.level, k.name, l, fd >= 0, errText(serr))
			}
		}
	}
	for _, fam := range []int{linux.AF_INET, linux.AF_INET6} {
		for _, st := range []linux.SockType{linux.SOCK_DGRAM, linux.SOCK_RAW, linux.SOCK_STREAM} {
			for _, proto := range []int{linux.IPPROTO_ICMP, linux.IPPROTO_ICMPV6, linux.IPPROTO_UDP} {
				for _, l := range []int64{0, 0xffff, 0x10000} {
					s := &Socket{family: fam, stype: st, protocol: proto}
					fmt.Fprintf(w, "ping %d %d %d %d %t\n", fam, st, proto, l, s.isOversizedPing(l))
				}
			}
		}
	}
	if err := w.Flush(); err != nil {
		panic(err)
	}
	if err := f.Close(); err != nil {
		panic(err)
	}
	emitParse(filepath.Dir(os.Args[1]))
}

// sockOptMap0 looks up an option in SockOpts.
func sockOptMap0(level, name int) (SockOpt, bool) {
	for _, o := range SockOpts {
		if int(o.Level) == level && int(o.Name) == name {
			return o, true
		}
	}
	return SockOpt{}, false
}
