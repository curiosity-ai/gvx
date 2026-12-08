package kernelgolden

// identity.txt changes credentials, restartable sequences, pidfds, and
// namespaces: the setuid and setgid families, capability sets, securebits,
// rseq(2) and old rseq, pidfd_open, pidfd_send_signal, pidfd_getfd,
// CLONE_PIDFD, setns through pidfds, and unshare.

import (
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/kernel/auth"
)

// kernelIdentityGolden writes identity.txt.
func kernelIdentityGolden(t *testing.T, path string) {
	kernelScriptGolden(t, path, false, false, kernelIdentityScript, func(f *kernelFixture) {
		f.identity = true
		f.nsIDs = make(map[any]int)
	})
}

// kernelNSID numbers namespaces in the order the dump first sees them.
func (f *kernelFixture) kernelNSID(ns any) int {
	if id, ok := f.nsIDs[ns]; ok {
		return id
	}
	id := len(f.nsIDs) + 1
	f.nsIDs[ns] = id
	return id
}

func kernelIdentitySyscalls(table map[uintptr]kernel.Syscall) {
	sc := func(name string, fn kernel.SyscallFn) kernel.Syscall { return kernel.Syscall{Name: name, Fn: fn} }
	uid := func(a arch.SyscallArgument) auth.UID { return auth.UID(a.Uint()) }
	gid := func(a arch.SyscallArgument) auth.GID { return auth.GID(a.Uint()) }
	table[105] = sc("setuid", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.SetUID(uid(a[0]))
	})
	table[106] = sc("setgid", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.SetGID(gid(a[0]))
	})
	table[113] = sc("setreuid", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.SetREUID(uid(a[0]), uid(a[1]))
	})
	table[114] = sc("setregid", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.SetREGID(gid(a[0]), gid(a[1]))
	})
	table[117] = sc("setresuid", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.SetRESUID(uid(a[0]), uid(a[1]), uid(a[2]))
	})
	table[119] = sc("setresgid", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.SetRESGID(gid(a[0]), gid(a[1]), gid(a[2]))
	})
	table[122] = sc("setfsuid", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return uintptr(t.SetFSUID(uid(a[0]))), nil, nil
	})
	table[123] = sc("setfsgid", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return uintptr(t.SetFSGID(gid(a[0]))), nil, nil
	})
	table[116] = sc("setgroups", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		gids := make([]auth.GID, a[0].Int())
		for i := range gids {
			gids[i] = gid(a[1+i])
		}
		return 0, nil, t.SetExtraGIDs(gids)
	})
	table[126] = sc("capset", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.SetCapabilitySets(auth.CapabilitySet(a[0].Uint64()), auth.CapabilitySet(a[1].Uint64()), auth.CapabilitySet(a[2].Uint64()))
	})
	table[1010] = sc("keepcaps", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		t.SetKeepCaps(a[0].Int() != 0)
		return 0, nil, nil
	})
	table[1011] = sc("securebits", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.SetSecurebits(a[0].Uint64())
	})
	table[1012] = sc("capbset_drop", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.DropBoundingCapability(linux.Capability(a[0].Int()))
	})
	table[1013] = sc("cap_ambient", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		cp := linux.Capability(a[1].Int())
		switch a[0].Int() {
		case linux.PR_CAP_AMBIENT_IS_SET:
			set, err := t.AmbientCapability(cp)
			if set {
				return 1, nil, err
			}
			return 0, nil, err
		case linux.PR_CAP_AMBIENT_RAISE:
			return 0, nil, t.RaiseAmbientCapability(cp)
		case linux.PR_CAP_AMBIENT_LOWER:
			return 0, nil, t.LowerAmbientCapability(cp)
		default:
			t.ClearAmbientCapabilities()
			return 0, nil, nil
		}
	})
	table[334] = sc("rseq", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		addr := hostarch.Addr(a[0].Pointer())
		if a[2].Int()&linux.RSEQ_FLAG_UNREGISTER != 0 {
			return 0, nil, t.ClearRSeq(addr, a[1].Uint(), a[3].Uint())
		}
		return 0, nil, t.SetRSeq(addr, a[1].Uint(), a[3].Uint())
	})
	table[1014] = sc("oldrseq_crit", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		r := kernel.OldRSeqCriticalRegion{
			CriticalSection: hostarch.AddrRange{Start: hostarch.Addr(a[0].Pointer()), End: hostarch.Addr(a[1].Pointer())},
			Restart:         hostarch.Addr(a[2].Pointer()),
		}
		return 0, nil, t.SetOldRSeqCriticalRegion(r)
	})
	table[1015] = sc("oldrseq_cpu", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.SetOldRSeqCPUAddr(hostarch.Addr(a[0].Pointer()))
	})
	table[434] = sc("pidfd_open", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		f := kernelCur
		flags := a[1].Uint()
		file, err := t.PIDFDOpen(kernel.ThreadID(a[0].Int()), flags&linux.PIDFD_THREAD != 0, flags&linux.PIDFD_NONBLOCK != 0)
		if err != nil {
			return 0, nil, err
		}
		defer file.DecRef(t)
		f.pidfds++
		f.names[file] = fmt.Sprintf("pidfd%d", f.pidfds)
		fd, err := t.NewFDFrom(0, file, kernel.FDFlags{CloseOnExec: true})
		return uintptr(fd), nil, err
	})
	table[424] = sc("pidfd_send_signal", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := t.GetFile(a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		var info *linux.SignalInfo
		if code := a[2].Int(); code != 0 {
			info = &linux.SignalInfo{Signo: a[1].Int(), Code: code}
		}
		return 0, nil, t.PIDFDSendSignal(file, linux.Signal(a[1].Int()), info, a[3].Uint())
	})
	table[438] = sc("pidfd_getfd", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		fd, err := t.PIDFDGetFD(a[0].Int(), a[1].Int(), a[2].Uint())
		return fd, nil, err
	})
	table[308] = sc("setns", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := t.GetFile(a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		return 0, nil, t.Setns(file, a[1].Int())
	})
	table[272] = sc("unshare", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		return 0, nil, t.Unshare(a[0].Int())
	})
	table[1016] = sc("pidfd_info", func(t *kernel.Task, _ uintptr, a arch.SyscallArguments) (uintptr, *kernel.SyscallControl, error) {
		file := t.GetFile(a[0].Int())
		if file == nil {
			return 0, nil, linuxerr.EBADF
		}
		defer file.DecRef(t)
		var parts []string
		parts = append(parts, fmt.Sprintf("ready=%#x", uint64(file.Readiness(0xffffffff))))
		if target, err := kernel.PIDFDTask(file); err == nil {
			parts = append(parts, fmt.Sprintf("task=%d", f_rootTID(target)))
		} else {
			parts = append(parts, fmt.Sprintf("task=%d", -int64(kernel.ExtractErrno(err, -1))))
		}
		if tids, err := kernel.ObservedTIDsForPIDFD(file, t); err == nil {
			parts = append(parts, fmt.Sprintf("tids=%v", tids))
		}
		if tg, nb, err := t.ThreadGroupFromPIDFD(a[0].Int()); err == nil {
			parts = append(parts, fmt.Sprintf("tg=%d nb=%v", kernelCur.k.TaskSet().Root.IDOfThreadGroup(tg), nb))
		} else {
			parts = append(parts, fmt.Sprintf("tg=%d", -int64(kernel.ExtractErrno(err, -1))))
		}
		kernelSetExtra(t, strings.Join(parts, " "))
		return 0, nil, nil
	})
}

func f_rootTID(t *kernel.Task) int32 {
	return int32(kernelCur.k.TaskSet().Root.IDOfTask(t))
}

// kernelAddr parses an address operand: "a+<hex>" is an offset in the
// alternate stack region, which every forked task maps at the same address.
func (f *kernelFixture) kernelAddr(s string) uint64 {
	if rest, ok := strings.CutPrefix(s, "a+"); ok {
		v, err := strconv.ParseUint(rest, 0, 64)
		if err != nil {
			f.t.Fatalf("bad address %q", s)
		}
		return uint64(f.alt) + v
	}
	v, err := strconv.ParseInt(s, 0, 64)
	if err != nil {
		f.t.Fatalf("bad address %q", s)
	}
	return uint64(v)
}

func (f *kernelFixture) identityOp(fs []string, n func(int) uint64) bool {
	tid := func() int { return int(n(1)) }
	addr := func(i int) uint64 { return f.kernelAddr(fs[i]) }
	switch fs[0] {
	case "setuid":
		f.syscall(tid(), 105, n(2))
	case "setgid":
		f.syscall(tid(), 106, n(2))
	case "setreuid":
		f.syscall(tid(), 113, n(2), n(3))
	case "setregid":
		f.syscall(tid(), 114, n(2), n(3))
	case "setresuid":
		f.syscall(tid(), 117, n(2), n(3), n(4))
	case "setresgid":
		f.syscall(tid(), 119, n(2), n(3), n(4))
	case "setfsuid":
		f.syscall(tid(), 122, n(2))
	case "setfsgid":
		f.syscall(tid(), 123, n(2))
	case "setgroups":
		args := []uint64{uint64(len(fs) - 2)}
		for i := 2; i < len(fs); i++ {
			args = append(args, n(i))
		}
		f.syscall(tid(), 116, args...)
	case "capset":
		f.syscall(tid(), 126, n(2), n(3), n(4))
	case "keepcaps":
		f.syscall(tid(), 1010, n(2))
	case "securebits":
		f.syscall(tid(), 1011, n(2))
	case "capbdrop":
		f.syscall(tid(), 1012, n(2))
	case "ambient":
		f.syscall(tid(), 1013, n(2), n(3))
	case "rseq":
		f.syscall(tid(), 334, addr(2), n(3), n(4), n(5))
	case "oldcrit":
		f.syscall(tid(), 1014, addr(2), addr(3), addr(4))
	case "oldcpu":
		f.syscall(tid(), 1015, addr(2))
	case "poke":
		a, v := addr(2), addr(3)
		f.run(tid(), func(t *kernel.Task) {
			var b [8]byte
			binary.LittleEndian.PutUint64(b[:], v)
			if _, err := t.CopyOutBytes(hostarch.Addr(a), b[:]); err != nil {
				f.t.Fatalf("poke: %v", err)
			}
		})
	case "peek":
		a := addr(2)
		f.run(tid(), func(t *kernel.Task) {
			var b [8]byte
			if _, err := t.CopyInBytes(hostarch.Addr(a), b[:]); err != nil {
				f.t.Fatalf("peek: %v", err)
			}
			fmt.Fprintf(f.w, "  peek %#x %#x\n", binary.LittleEndian.Uint32(b[:]), binary.LittleEndian.Uint32(b[4:]))
		})
	case "pidfd":
		f.syscall(tid(), 434, n(2), n(3))
	case "pidfdkill":
		f.syscall(tid(), 424, n(2), n(3), n(4), n(5))
	case "pidfdgetfd":
		f.syscall(tid(), 438, n(2), n(3), n(4))
	case "pidfdinfo":
		f.syscall(tid(), 1016, n(2))
	case "setns":
		f.syscall(tid(), 308, n(2), n(3))
	case "unshare":
		f.syscall(tid(), 272, n(2))
	case "clonepidfd":
		f.syscall(tid(), 56, n(2), 0, addr(3))
	default:
		return f.ptraceOp(fs)
	}
	return true
}

// dumpIdentity prints the credentials and namespaces of a live task.
func (f *kernelFixture) dumpIdentity(t *kernel.Task) {
	c := t.Credentials()
	var groups []string
	for _, g := range c.ExtraKGIDs {
		groups = append(groups, strconv.FormatUint(uint64(g), 10))
	}
	fmt.Fprintf(f.w, " uid=%d/%d/%d/%d gid=%d/%d/%d/%d groups=[%s] caps=%#x/%#x/%#x/%#x/%#x kc=%v nfx=%v",
		c.RealKUID, c.EffectiveKUID, c.SavedKUID, c.FilesystemKUID,
		c.RealKGID, c.EffectiveKGID, c.SavedKGID, c.FilesystemKGID, strings.Join(groups, " "),
		uint64(c.PermittedCaps), uint64(c.InheritableCaps), uint64(c.EffectiveCaps), uint64(c.BoundingCaps), uint64(c.AmbientCaps),
		c.KeepCaps, c.NoSetUIDFixup)
	ns := func(v any, isNil bool) int {
		if isNil {
			return 0
		}
		return f.kernelNSID(v)
	}
	uts, ipc, net, mnt := t.UTSNamespace(), t.IPCNamespace(), t.NetworkNamespace(), t.MountNamespace()
	fmt.Fprintf(f.w, " ns=user:%d,uts:%d,ipc:%d,net:%d,mnt:%d,pid:%d",
		f.kernelNSID(c.UserNamespace), ns(uts, uts == nil), ns(ipc, ipc == nil), ns(net, net == nil),
		ns(mnt, mnt == nil), f.kernelNSID(t.PIDNamespace()))
	if t.MemoryManager() != nil {
		fmt.Fprintf(f.w, " dump=%d", t.MemoryManager().Dumpability())
	}
	fmt.Fprintf(f.w, " pds=%d", t.ParentDeathSignal())
}

// kernelIdentityScript lists the identity, rseq, pidfd, and namespace
// operations. Addresses "a+<hex>" are offsets in the alternate stack region.
var kernelIdentityScript = []string{
	// Unprivileged ID changes.
	"fork 1",
	"setgroups 2 5 6",
	"setfsuid 2 7",
	"setfsgid 2 8",
	"setresgid 2 10 11 12",
	"setresuid 2 100 101 102",
	"setuid 2 0",
	"setuid 2 102",
	"setreuid 2 101 -1",
	"setreuid 2 102 100",
	"setresuid 2 -1 -1 -1",
	"setgid 2 0",
	"setgid 2 12",
	"setregid 2 12 10",
	"setgroups 2 1",
	"setfsuid 2 9",
	"setfsuid 2 102",
	"capset 2 0x0 0x0 0x0",
	"capset 2 0x1 0x0 0x0",
	"securebits 2 0x10",
	"securebits 2 0x0",
	"exitgroup 2 0",
	"wait 1 2 0x0",
	// Capabilities and securebits of a privileged task.
	"fork 1",
	"pdeathsig 3 10",
	"keepcaps 3 1",
	"setresuid 3 5 5 5",
	"setresuid 3 0 0 0",
	"capset 3 0x3000 0x1000 0x1000",
	"capset 3 0x3000 0x3000 0x3000",
	"capset 3 0x3000 0x1000 0x7000",
	"ambient 3 2 12",
	"ambient 3 2 13",
	"ambient 3 1 12",
	"ambient 3 1 64",
	"ambient 3 3 12",
	"ambient 3 2 12",
	"ambient 3 4 0",
	"capbdrop 3 21",
	"capset 3 0x0 0x0 0x0",
	"capbdrop 3 22",
	"securebits 3 0x10",
	"securebits 3 0x100",
	"exitgroup 3 0",
	"wait 1 3 0x0",
	"fork 1",
	"securebits 4 0x4",
	"setresuid 4 7 7 7",
	"setfsuid 4 0",
	"setfsgid 4 3",
	"exitgroup 4 0",
	"wait 1 4 0x0",
	// rseq registration, and aborts of critical sections on signal delivery.
	"fork 1",
	"sigaction 5 10 h 0x0 0x0",
	"rseq 5 a+0x101 32 0 0x53053053",
	"rseq 5 a+0x100 16 0 0x53053053",
	"rseq 5 a+0x100 32 0 0x53053053",
	"peek 5 a+0x100",
	"rseq 5 a+0x100 32 0 0x1",
	"rseq 5 a+0x100 32 0 0x53053053",
	"rseq 5 a+0x200 32 0 0x53053053",
	"rseq 5 a+0x100 32 1 0x1",
	"rseq 5 a+0x200 32 1 0x53053053",
	"rseq 5 a+0x100 32 1 0x53053053",
	"peek 5 a+0x100",
	"rseq 5 a+0x100 32 1 0x53053053",
	"rseq 5 a+0x100 32 0 0x53053053",
	"poke 5 a+0x300 0x0",
	"poke 5 a+0x308 0x400000",
	"poke 5 a+0x310 0x10",
	"poke 5 a+0x318 a+0x408",
	"poke 5 a+0x400 0x5305305300000000",
	"poke 5 a+0x108 a+0x300",
	"tkill 1 5 10",
	"peek 5 a+0x108",
	"sigreturn 5",
	"oldcrit 5 a+0x408 a+0x410 a+0x500",
	"oldcrit 5 a+0x408 a+0x410 a+0x40c",
	"oldcrit 5 a+0x410 a+0x408 a+0x500",
	"oldcrit 5 a+0x408 a+0x410 a+0x500",
	"tkill 1 5 10",
	"sigreturn 5",
	"oldcpu 5 a+0x600",
	"peek 5 a+0x600",
	"oldcrit 5 0x0 0x0 0x0",
	"poke 5 a+0x300 0x1",
	"poke 5 a+0x108 a+0x300",
	"tkill 1 5 10",
	"exitgroup 5 0",
	"wait 1 5 0x0",
	// pidfds.
	"fork 1",
	"sigaction 6 10 h 0x0 0x0",
	"pipe 6",
	"clone 6 0x50f00 1",
	"pidfd 1 6 0x0",
	"pidfd 1 6 0x80",
	"pidfd 1 7 0x0",
	"pidfd 1 7 0x880",
	"pidfd 1 99 0x0",
	"pidfdinfo 1 0",
	"pidfdinfo 1 1",
	"pidfdinfo 1 2",
	"pidfdkill 1 0 10 0 0",
	"sigreturn 6",
	"pidfdkill 1 0 10 -6 0",
	"pidfdkill 1 0 12 0 4",
	"pidfdkill 1 2 17 0 1",
	"pidfdkill 1 0 10 0 7",
	"pidfdgetfd 1 0 1 0",
	"pidfdgetfd 1 0 9 0",
	"pidfdgetfd 1 3 0 0",
	"exit 7 0",
	"pidfdinfo 1 2",
	"exitgroup 6 0",
	"pidfdinfo 1 0",
	"wait 1 6 0x0",
	"pidfdinfo 1 0",
	"pidfdinfo 1 1",
	"pidfdkill 1 0 10 0 0",
	"close 1 0",
	"close 1 1",
	"close 1 2",
	"close 1 3",
	"clonepidfd 1 0x1011 a+0x700",
	"peek 1 a+0x700",
	"pidfdinfo 1 0",
	// Namespaces: unshare, then setns through a pidfd.
	"unshare 8 0x100",
	"unshare 8 0x800",
	"unshare 8 0x2000000",
	"unshare 8 0x10000",
	"unshare 8 0x4000000",
	"unshare 8 0x8000000",
	"unshare 8 0x40000000",
	"unshare 8 0x20000",
	"unshare 8 0x20000000",
	"unshare 8 0x400",
	"unshare 8 0x200",
	"fork 8",
	"setns 1 0 0x4000000",
	"setns 1 0 0x0",
	"setns 1 0 0x2000000",
	"setns 1 0 0x8000000",
	"setns 1 0 0x40000000",
	"setns 1 0 0x20000",
	"setns 1 0 0x20000000",
	"setns 1 0 0x10000000",
	"unshare 8 0x10000000",
	"unshare 8 0x4000000",
	"setuid 8 0",
	"setns 1 0 0x10000000",
	"exitgroup 9 0",
	"wait 8 9 0x0",
	"exitgroup 8 0",
	"wait 1 8 0x0",
	"killall 0",
}
