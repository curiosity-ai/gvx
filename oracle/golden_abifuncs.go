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
		// capability.go
		for c := linux.Capability(-2); c <= linux.CAP_LAST_CAP+2; c++ {
			back, ok := linux.CapabilityFromString(c.String())
			fmt.Fprintf(w, "cp %d %t %d %t %s %s\n", c, c.Ok(), back, ok, c.TrimmedString(), c)
		}
		fmt.Fprintf(w, "ca %d\n", len(linux.AllCapabilities()))
		for i := 0; i < 30; i++ {
			d := linux.VfsNsCapData{VfsCapData: linux.VfsCapData{MagicEtc: []uint32{linux.VFS_CAP_REVISION_2, linux.VFS_CAP_REVISION_3, r.Uint32()}[i%3] | r.Uint32()&1,
				PermittedLo: r.Uint32(), InheritableLo: r.Uint32(), PermittedHi: r.Uint32(), InheritableHi: r.Uint32()}, RootID: r.Uint32()}
			fmt.Fprintf(w, "vc %d %d %d %d %d %d %d %t %x %x", d.MagicEtc, d.PermittedLo, d.InheritableLo, d.PermittedHi, d.InheritableHi, d.RootID, d.Permitted(), d.IsRevision2(), d.VfsCapData.ToString(), d.ToString())
			root := r.Uint32()
			d3 := d
			d3.ConvertToV3(root)
			d2 := d
			d2.ConvertToV2()
			fmt.Fprintf(w, " %d %d %d %d %x\n", root, d3.MagicEtc, d3.RootID, d2.MagicEtc, d2.ToString())
		}
		// tty.go
		for i := 0; i < 60; i++ {
			var t linux.KernelTermios
			t.LocalFlags = r.Uint32()
			t.InputFlags = r.Uint32()
			for j := range t.ControlCharacters {
				t.ControlCharacters[j] = byte(r.IntN(16))
			}
			c := byte(r.IntN(16))
			if i%5 == 0 {
				c = '\n'
			}
			fmt.Fprintf(w, "tt %d %d %x %d %t %t %t %t %t\n", t.LocalFlags, t.InputFlags, t.ControlCharacters[:], c, t.IsTerminating([]byte{c}), t.IsTerminating([]byte{c, c}), t.IsEOF(c), t.LEnabled(linux.IEXTEN), t.IEnabled(t.InputFlags&0xf0))
		}
		for c := byte('A'); c <= 'Z'; c += 5 {
			fmt.Fprintf(w, "cc %d %d\n", c, linux.ControlCharacter(c))
		}
		// ioctl.go, socket.go, sched.go
		for i := 0; i < 40; i++ {
			typ, nr, size := r.Uint32()&0xff, r.Uint32()&0x1ff, r.Uint32()&0x7fff
			req := linux.IOWR(typ, nr, size)
			fmt.Fprintf(w, "io %d %d %d %d %d %d %d %d %d %d\n", typ, nr, size, linux.IO(typ, nr), linux.IOR(typ, nr, size), linux.IOW(typ, nr, size), req, linux.IOC_NR(req), linux.IOC_SIZE(req), linux.TPacketAlign(size))
		}
		for _, p := range []int{0, 1, 8191, 8192, 0x6005, -1, 1 << 20, r.Int(), -r.Int()} {
			cl, data := linux.UnwrapIOPrio(p)
			fmt.Fprintf(w, "pr %d %d %d\n", p, cl, data)
		}
		// seccomp.go
		acts := []linux.BPFAction{0, linux.SECCOMP_RET_KILL_PROCESS, linux.SECCOMP_RET_TRAP, linux.SECCOMP_RET_TRAP | 5, linux.SECCOMP_RET_ERRNO | 1, linux.SECCOMP_RET_TRACE, linux.SECCOMP_RET_TRACE | 0xffff, linux.SECCOMP_RET_LOG, linux.SECCOMP_RET_ALLOW, linux.SECCOMP_RET_USER_NOTIF, 0x12340000}
		for i := 0; i < 20; i++ {
			acts = append(acts, linux.BPFAction(r.Uint32()))
		}
		for _, a := range acts {
			ba := a
			wr := "panic"
			func() {
				defer func() { recover() }()
				wr = fmt.Sprint(uint32(ba.WithReturnCode(0x77)))
			}()
			fmt.Fprintf(w, "sa %d %d %s %s\n", uint32(a), ba.Data(), wr, ba)
		}
		for i := 0; i < 5; i++ {
			sd := linux.SeccompData{Nr: int32(r.Uint32()), Arch: r.Uint32(), InstructionPointer: r.Uint64()}
			for j := range sd.Args {
				sd.Args[j] = r.Uint64() >> r.IntN(64)
			}
			fmt.Fprintf(w, "sd %d %d %d %d %d %d %d %d %d %s\n", sd.Nr, sd.Arch, sd.InstructionPointer, sd.Args[0], sd.Args[1], sd.Args[2], sd.Args[3], sd.Args[4], sd.Args[5], sd)
		}
		// netdevice.go
		for _, n := range []string{"", "eth0", "a-very-long-interface-name", "exactly16chars!!", "lo"} {
			var ifr linux.IFReq
			for j := range ifr.IFName {
				ifr.IFName[j] = 'x'
			}
			ifr.SetName(n)
			fmt.Fprintf(w, "if %x %x %s\n", ifr.IFName[:], ifr.Name(), n)
		}
		sq, cq := linux.PreComputedIOSqRingOffsets(), linux.PreComputedIOCqRingOffsets()
		fmt.Fprintf(w, "ur %v %v\n", sq, cq)
		// xattr.go, msgqueue.go (dynamic marshal types)
		for i := 0; i < 20; i++ {
			src := make([]byte, 4+r.IntN(40))
			for j := range src {
				src[j] = byte(r.Uint32())
			}
			var a linux.PosixACLXattr
			rest := a.UnmarshalBytes(src)
			out := make([]byte, a.SizeBytes())
			a.MarshalBytes(out)
			fmt.Fprintf(w, "acl %x %d %d %d %x\n", src, len(rest), a.Version, len(a.Entries), out)
		}
		for i := 0; i < 10; i++ {
			src := make([]byte, 8+r.IntN(20))
			for j := range src {
				src[j] = byte(r.Uint32())
			}
			b := linux.MsgBuf{Text: make([]byte, r.IntN(24))}
			rest := b.UnmarshalBytes(src)
			out := make([]byte, b.SizeBytes())
			b.MarshalBytes(out)
			fmt.Fprintf(w, "mb %x %d %d %d %x\n", src, len(b.Text), len(rest), b.Type, out)
		}
		// netlink_rdma.go, netlink_netfilter.go, nf_tables.go
		for i := 0; i < 30; i++ {
			h := linux.NetlinkMessageHeader{Type: uint16(r.Uint32())}
			if i < 5 {
				h.Type = uint16(i)
			}
			op := uint16(r.Uint32())
			ma, mi := r.Uint32(), r.Uint32()
			fmt.Fprintf(w, "nl %d %d %d %d %d %s %d %d %d %d %d\n", h.Type, h.RDMANetlinkClient(), h.RDMANetlinkOp(), h.NetFilterSubsysID(), h.NetFilterMsgType(), h.NetFilterMsgType(), op, linux.RDMANetlinkTypeFor(op), ma, mi, linux.HugeEncodeDev(ma, mi))
		}
		for m := 0; m < 40; m++ {
			fmt.Fprintf(w, "nf %d %s\n", m, linux.NfTableMsgType(m))
		}
		// Computed package variables (amd64 values).
		vars := []struct {
			name string
			v    any
		}{
			{"IOEventSize", linux.IOEventSize}, {"BPF_ATTR_SIZE", linux.BPF_ATTR_SIZE}, {"SizeOfEpollEvent", linux.SizeOfEpollEvent},
			{"SizeOfStat", linux.SizeOfStat}, {"SizeOfStatx", linux.SizeOfStatx}, {"MAX_RW_COUNT", linux.MAX_RW_COUNT},
			{"SizeOfFUSEHeaderIn", linux.SizeOfFUSEHeaderIn}, {"SizeOfFUSEHeaderOut", linux.SizeOfFUSEHeaderOut}, {"SizeOfFUSEWriteIn", linux.SizeOfFUSEWriteIn},
			{"SizeOfRobustListHead", linux.SizeOfRobustListHead}, {"SizeOfIFReq", linux.SizeOfIFReq}, {"SizeOfIFConf", linux.SizeOfIFConf},
			{"SizeOfInetAddr", linux.SizeOfInetAddr}, {"SizeOfTCPInfo", linux.SizeOfTCPInfo}, {"SizeOfControlMessageHeader", linux.SizeOfControlMessageHeader},
			{"SizeOfControlMessageCredentials", linux.SizeOfControlMessageCredentials}, {"ICMP6FilterSize", linux.ICMP6FilterSize},
			{"SockAddrInetSize", linux.SockAddrInetSize}, {"SockAddrInet6Size", linux.SockAddrInet6Size}, {"SockAddrLinkSize", linux.SockAddrLinkSize},
			{"TPACKET_HDRLEN", linux.TPACKET_HDRLEN}, {"TPACKET2_HDRLEN", linux.TPACKET2_HDRLEN},
			{"KCOV_INIT_TRACE", linux.KCOV_INIT_TRACE}, {"KCOV_ENABLE", linux.KCOV_ENABLE}, {"KCOV_DISABLE", linux.KCOV_DISABLE},
			{"FICLONE", linux.FICLONE}, {"FICLONERANGE", linux.FICLONERANGE}, {"FIDEDUPERANGE", linux.FIDEDUPERANGE}, {"FUSE_DEV_IOC_CLONE", linux.FUSE_DEV_IOC_CLONE},
			{"TUNSETIFF", linux.TUNSETIFF}, {"TUNSETPERSIST", linux.TUNSETPERSIST}, {"TUNGETIFF", linux.TUNGETIFF},
			{"VFIO_CHECK_EXTENSION", linux.VFIO_CHECK_EXTENSION}, {"VFIO_SET_IOMMU", linux.VFIO_SET_IOMMU}, {"VFIO_GROUP_SET_CONTAINER", linux.VFIO_GROUP_SET_CONTAINER},
			{"VFIO_GROUP_UNSET_CONTAINER", linux.VFIO_GROUP_UNSET_CONTAINER}, {"VFIO_GROUP_GET_DEVICE_FD", linux.VFIO_GROUP_GET_DEVICE_FD},
			{"VFIO_DEVICE_GET_INFO", linux.VFIO_DEVICE_GET_INFO}, {"VFIO_DEVICE_GET_REGION_INFO", linux.VFIO_DEVICE_GET_REGION_INFO},
			{"VFIO_DEVICE_GET_IRQ_INFO", linux.VFIO_DEVICE_GET_IRQ_INFO}, {"VFIO_DEVICE_SET_IRQS", linux.VFIO_DEVICE_SET_IRQS},
			{"VFIO_DEVICE_RESET", linux.VFIO_DEVICE_RESET}, {"VFIO_IOMMU_MAP_DMA", linux.VFIO_IOMMU_MAP_DMA}, {"VFIO_IOMMU_UNMAP_DMA", linux.VFIO_IOMMU_UNMAP_DMA},
		}
		for _, v := range vars {
			fmt.Fprintf(w, "var %s %v\n", v.name, v.v)
		}
		for _, k := range []int32{-1, -2, -3, -5, 0, 7} {
			fmt.Fprintf(w, "vs %d %q\n", k, linux.VerdictStrings[k])
		}
		for k := -1; k < 17; k++ {
			l, ok := linux.InitRLimits[k]
			fmt.Fprintf(w, "rl %d %t %d %d\n", k, ok, l.Cur, l.Max)
		}
		mt, rt := linux.MasterTermios, linux.DefaultReplicaTermios
		fmt.Fprintf(w, "tm %x\n", linux.DefaultControlCharacters[:])
		mb, rb := make([]byte, mt.SizeBytes()), make([]byte, rt.SizeBytes())
		mt.MarshalBytes(mb)
		rt.MarshalBytes(rb)
		fmt.Fprintf(w, "tr %x %x\n", mb, rb)
		// pkg/abi flag.go
		fs := abi.FlagSet{{Flag: 1, Name: "A"}, {Flag: 2, Name: "B"}, {Flag: 6, Name: "BC"}, {Flag: 0x100, Name: "D"}}
		vs := abi.ValueSet{0: "zero", 7: "seven", 1 << 63: "top"}
		for _, v := range []uint64{0, 1, 2, 3, 4, 6, 7, 0x100, 0x101, 0x1ff, 1 << 63, ^uint64(0)} {
			fmt.Fprintf(w, "fs %d %s\n", v, fs.Parse(v))
			fmt.Fprintf(w, "vh %d %s\n", v, vs.Parse(v))
			fmt.Fprintf(w, "vd %d %s\n", v, vs.ParseDecimal(v))
		}
		for _, o := range []abi.OS{abi.Linux, 1, -1, 7} {
			fmt.Fprintf(w, "os %d %s\n", o, o)
		}
		for _, n := range []string{"zero", "seven", "top", "none", ""} {
			v, ok := vs.ParseName(n)
			fmt.Fprintf(w, "vn %d %t %s\n", v, ok, n)
		}
	})
}
