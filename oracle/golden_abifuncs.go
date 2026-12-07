package main

import (
	"bufio"
	"fmt"
	"math"
	"math/rand/v2"
	"path/filepath"
	"time"

	"z.gfire.dev/gvx/pkg/abi"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/hostarch"
)

func init() { registerGolden("abifuncs", goldenABIFuncs) }

// goldenABIFuncs records hand-written pkg/abi/linux helpers. A string result is
// always the last field so it may contain spaces.
func goldenABIFuncs(dir string) error {
	r := rand.New(rand.NewPCG(11, 12))
	i64 := []int64{0, 1, -1, 999, 1000, 1e9 - 1, 1e9, 1e9 + 1, -1e9, -1e9 - 1, math.MaxInt64, math.MinInt64,
		math.MaxInt64 / int64(1e9), math.MaxInt64/int64(1e9) + 1, math.MaxInt64 - 998, math.MaxInt64 - 999}
	for i := 0; i < 60; i++ {
		i64 = append(i64, int64(r.Uint64()), int64(r.Uint64()>>r.IntN(64)), -int64(r.Uint64()>>r.IntN(64)))
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		// time.go
		for _, n := range i64 {
			ts := linux.NsecToTimespec(n)
			tv := linux.NsecToTimeval(n)
			sx := linux.NsecToStatxTimestamp(n)
			fmt.Fprintf(w, "tn %d %d %d %d %d %d %d %d %d %d\n", n, linux.NsecToTimeT(n), ts.Sec, ts.Nsec, tv.Sec, tv.Usec, sx.Sec, sx.Nsec, linux.ClockTFromDuration(time.Duration(n)), int64(linux.ClockTick))
		}
		for i, s := range i64 {
			ns := i64[(i*7+3)%len(i64)]
			ts := linux.Timespec{Sec: s, Nsec: ns}
			tv := linux.Timeval{Sec: s, Usec: ns}
			sx := linux.StatxTimestamp{Sec: s, Nsec: uint32(ns)}
			its := linux.Itimerspec{Interval: ts, Value: linux.Timespec{Sec: ns, Nsec: s}}
			fmt.Fprintf(w, "ts %d %d %d %d %t %d %d %d %t\n", s, ns, ts.ToNsec(), ts.ToNsecCapped(), ts.Valid(), tv.ToNsecCapped(), sx.ToNsec(), sx.ToNsecCapped(), its.Valid())
		}
		// wait.go
		ws := []uint32{0, 0x7f, 0x80, 0xff, 0xffff, 0x100, 0x8b, 0x857f, 0x3057f, 0x10000, 0x1}
		for i := 0; i < 80; i++ {
			ws = append(ws, r.Uint32(), r.Uint32()&0xffff, r.Uint32()&0xff)
		}
		for _, v := range ws {
			s := linux.WaitStatus(v)
			fmt.Fprintf(w, "ws %d %d %t %t %t %t %t %d %d %d %d %s\n", v, uint32(s.WithCoreDump()), s.Exited(), s.Signaled(), s.CoreDumped(), s.Stopped(), s.Continued(), s.ExitStatus(), s.TerminationSignal(), s.StopSignal(), s.PtraceEvent(), s)
		}
		for i := int32(-3); i < 300; i += 7 {
			fmt.Fprintf(w, "wc %d %d %d %d %d\n", i, uint32(linux.WaitStatusExit(i)), uint32(linux.WaitStatusTerminationSignal(linux.Signal(i))), uint32(linux.WaitStatusStopped(uint32(i))), uint32(linux.WaitStatusContinued()))
		}
		// signal.go
		for s := linux.Signal(-2); s <= 66; s++ {
			fmt.Fprintf(w, "sg %d %t %t %t %d", s, s.IsValid(), s.IsStandard(), s.IsRealtime(), s.Index())
			if s >= 1 {
				fmt.Fprintf(w, " %d", uint64(linux.SignalSetOf(s)))
			}
			fmt.Fprintln(w)
		}
		for i := 0; i < 50; i++ {
			sigs := []linux.Signal{}
			for j := r.IntN(6); j > 0; j-- {
				sigs = append(sigs, linux.Signal(1+r.IntN(64)))
			}
			set := linux.MakeSignalSet(sigs...)
			fmt.Fprintf(w, "ss %d", uint64(set))
			for _, s := range sigs {
				fmt.Fprintf(w, " %d", s)
			}
			fmt.Fprint(w, " :")
			linux.ForEachSignal(set, func(s linux.Signal) { fmt.Fprintf(w, " %d", s) })
			fmt.Fprintln(w)
		}
		for i := 0; i < 40; i++ {
			st := linux.SignalStack{Addr: r.Uint64() >> r.IntN(64), Flags: r.Uint32() & 3, Size: r.Uint64() >> r.IntN(64)}
			sp := []uint64{st.Addr, st.Addr + 1, st.Addr + st.Size, st.Addr + st.Size + 1, r.Uint64()}
			fmt.Fprintf(w, "st %d %d %d %d %t", st.Addr, st.Flags, st.Size, uint64(st.Top()), st.IsEnabled())
			for _, p := range sp {
				fmt.Fprintf(w, " %d %t", p, st.Contains(hostarch.Addr(p)))
			}
			fmt.Fprintln(w)
		}
		for i := 0; i < 20; i++ {
			var si linux.SignalInfo
			si.Code = int32(r.Uint32())
			si.SetPID(int32(r.Uint32()))
			si.SetUID(int32(r.Uint32()))
			si.SetSigval(r.Uint64())
			si.SetArch(r.Uint32())
			code := si.Code
			si.FixSignalCodeForUser()
			fmt.Fprintf(w, "si %d %d %x %d %d %d %d %d %d %d %d %d %d %d %d %d\n", code, si.Code, si.Fields[:], si.PID(), si.UID(), si.Sigval(), si.TimerID(), si.Overrun(), si.Addr(), si.Status(), si.CallAddr(), si.Syscall(), si.Arch(), si.Band(), si.FD(), 0)
		}
		// file.go
		for ft := 0; ft < 12; ft++ {
			fmt.Fprintf(w, "ft %d %d\n", ft, linux.FileTypeToDirentType(uint8(ft)))
		}
		modes := []uint16{0, 0o755, 0o4755, 0o7777, 0o17777, linux.S_IFREG | 0o644, linux.S_IFDIR | 0o1777, linux.S_IFLNK | 0o777, 0o170000, 0o110000}
		for i := 0; i < 60; i++ {
			modes = append(modes, uint16(r.Uint32()))
		}
		for _, m := range modes {
			fm := linux.FileMode(m)
			fmt.Fprintf(w, "fm %d %d %d %d %t %t %d %s\n", m, uint16(fm.Permissions()), uint16(fm.FileType()), uint16(fm.ExtraBits()), fm.IsDir(), fm.IsSpecialFile(), fm.DirentType(), fm)
		}
		for _, v := range []uint64{0, 1, 4, 8, 14, 15, 255, 1 << 40} {
			fmt.Fprintf(w, "dt %d %s\n", v, linux.DirentType.Parse(v))
		}
		// pkg/abi flag.go
		fs := abi.FlagSet{{Flag: 1, Name: "A"}, {Flag: 2, Name: "B"}, {Flag: 6, Name: "BC"}, {Flag: 0x100, Name: "D"}}
		vs := abi.ValueSet{0: "zero", 7: "seven", 1 << 63: "top"}
		for _, v := range []uint64{0, 1, 2, 3, 4, 6, 7, 0x100, 0x101, 0x1ff, 1 << 63, ^uint64(0)} {
			fmt.Fprintf(w, "fs %d %s\n", v, fs.Parse(v))
			fmt.Fprintf(w, "vh %d %s\n", v, vs.Parse(v))
			fmt.Fprintf(w, "vd %d %s\n", v, vs.ParseDecimal(v))
		}
		for _, n := range []string{"zero", "seven", "top", "none", ""} {
			v, ok := vs.ParseName(n)
			fmt.Fprintf(w, "vn %d %t %s\n", v, ok, n)
		}
	})
}
