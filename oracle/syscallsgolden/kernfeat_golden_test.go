package syscallsgolden

// kernfeat.txt pins kernel features that the main scripts cannot reach:
// vsyscall emulation (a fault at a vsyscall address), the kcov state machine
// of pkg/sentry/kernel/kcov.go, VFS mount promises, seccomp without user
// notification, and the pidfd, seccomp, and cgroup fields of procfs.
// tests/Gvx.Tests/KernfeatGoldenTests.cs replays it.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/eventchannel"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/fsimpl/devpts"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	epb "z.gfire.dev/gvx/pkg/sentry/vfs/events_go_proto"
)

// sysFault is a user fault that the next Switch reports.
type sysFault struct {
	addr     uint64
	rdi, rsi uint64
}

// apply sets the registers of a vsyscall call at fl.addr and returns the
// execute fault that the platform reports for it.
func (fl *sysFault) apply(ac *arch.Context64) (*linux.SignalInfo, hostarch.AccessType, error) {
	r := &ac.StateData().Regs
	r.Rax, r.Rdi, r.Rsi, r.Rip = 0x5a5a, fl.rdi, fl.rsi, fl.addr
	info := &linux.SignalInfo{Signo: int32(linux.SIGSEGV), Code: 1}
	info.SetAddr(fl.addr)
	return info, hostarch.Execute, platform.ErrContextSignal
}

// kfEmitter records mount promise block events.
type kfEmitter struct {
	ch chan string
}

func (e *kfEmitter) Emit(msg proto.Message) (bool, error) {
	if m, ok := msg.(*epb.SentryMountPromiseBlockEvent); ok {
		e.ch <- m.GetPath()
	}
	return false, nil
}

func (e *kfEmitter) Close() error { return nil }

var (
	kfEvents     = &kfEmitter{ch: make(chan string, 16)}
	kfEventsOnce sync.Once
)

// kfState is the per-script state of the kernfeat ops.
type kfState struct {
	f     *sysFixture
	kcovs map[string]*kernel.Kcov
}

// kfOp runs one kernfeat line, or a sysFixture line:
//
//	vsys <tid> <addr> <rdi> <rsi> [badsp]   fault at a vsyscall address with a return address
//	                                         pushed; prints the return, then ip and the change of sp
//	kcov <tid> new|init|mmap|enable|disable|clear <name> [args]
//	                                         drive a kernel.Kcov on tid's goroutine; prints the error
//	promise <tid> <path> <ms> <action>       register a mount promise on path; prints the error
//	sysq <tid> <sysno> <args...>             queue a syscall without waiting for it
//	waitevent                                wait for a mount promise block event and print its path
//	lines <tid> <addr> [substr]              print the last return of tid's bytes as quoted lines,
//	                                         only those containing substr if given
//	rdlines <tid> <fd> <addr> [substr]       read fd into addr and print it as lines, without the count
//	rdfields <tid> <fd> <addr> <first> <last> read fd and print fields first to last of its first line
//	enable devpts                            register devpts (other features: the fixture's enable)
func (s *kfState) op(line string) {
	f := s.f
	fs := strings.Fields(line)
	n := func(i int) uint64 {
		v, err := strconv.ParseInt(fs[i], 0, 64)
		if err != nil {
			u, err2 := strconv.ParseUint(fs[i], 0, 64)
			if err2 != nil {
				f.t.Fatalf("bad number %q in %q", fs[i], line)
			}
			return u
		}
		return uint64(v)
	}
	switch fs[0] {
	case "vsys":
		fmt.Fprintf(f.w, "> %s\n", line)
		tid := int(n(1))
		var sp0 uint64
		f.run(tid, func(t *kernel.Task) {
			sp := uint64(t.Arch().Stack()) - 8
			if len(fs) > 5 && fs[5] == "badsp" {
				sp = 8
			} else {
				f.copyOut(tid, sp, []byte{0x00, 0x01, 0x40, 0, 0, 0, 0, 0})
			}
			t.Arch().SetStack(uintptr(sp))
			sp0 = sp
		})
		c := f.plat.ctx(f.task(tid))
		c.mu.Lock()
		c.fault = &sysFault{addr: n(2), rdi: n(3), rsi: n(4)}
		c.mu.Unlock()
		c.Interrupt()
		f.quiesce()
		select {
		case r := <-c.ret:
			if int64(r) > 1<<20 {
				fmt.Fprintf(f.w, "= %d large\n", tid)
			} else {
				fmt.Fprintf(f.w, "= %d %d\n", tid, int64(r))
			}
		default:
		}
		t := f.k.TaskSet().Root.TaskWithID(kernel.ThreadID(tid))
		if t == nil || t.ExitState() != kernel.TaskExitNone {
			fmt.Fprintf(f.w, "exited\n")
			return
		}
		f.run(tid, func(t *kernel.Task) {
			fmt.Fprintf(f.w, "ip=%#x dsp=%d\n", t.Arch().IP(), int64(uint64(t.Arch().Stack())-sp0))
		})
	case "kcov":
		fmt.Fprintf(f.w, "> %s\n", line)
		tid := int(n(1))
		name := fs[3]
		var err error
		f.run(tid, func(t *kernel.Task) {
			kc := s.kcovs[name]
			switch fs[2] {
			case "new":
				s.kcovs[name] = t.Kernel().NewKcov()
			case "init":
				err = kc.InitTrace(n(4))
			case "mmap":
				opts := memmap.MMapOpts{
					Length:   n(4),
					Offset:   n(5),
					Addr:     0x20000000,
					Fixed:    true,
					Unmap:    true,
					Perms:    hostarch.ReadWrite,
					MaxPerms: hostarch.AnyAccess,
				}
				if err = kc.ConfigureMMap(t, &opts); err != nil {
					return
				}
				_, err = t.MemoryManager().MMap(t, opts)
				if opts.MappingIdentity != nil {
					opts.MappingIdentity.DecRef(t)
				}
			case "enable":
				err = kc.EnableTrace(t, uint8(n(4)))
			case "disable":
				err = kc.DisableTrace(t)
			case "clear":
				kc.Clear(t)
			default:
				f.t.Fatalf("bad kcov op %q", line)
			}
		})
		fmt.Fprintf(f.w, "err %d\n", kernel.ExtractErrno(err, -1))
	case "promise":
		fmt.Fprintf(f.w, "> %s\n", line)
		tid := int(n(1))
		f.run(tid, func(t *kernel.Task) {
			root := t.FSContext().RootDirectory()
			defer root.DecRef(t)
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(fs[2])}
			vd, err := t.Kernel().VFS().GetDentryAt(t, t.Credentials(), pop, &vfs.GetDentryOptions{})
			if err != nil {
				fmt.Fprintf(f.w, "err %d\n", kernel.ExtractErrno(err, -1))
				return
			}
			// The promise keeps vd's reference, as its owner would.
			if err := t.Kernel().VFS().RegisterMountPromise(vd, vfs.MountPromiseOptions{
				Timeout:       time.Duration(n(3)) * time.Millisecond,
				TimeoutAction: vfs.MountPromiseTimeoutAction(n(4)),
			}); err != nil {
				vd.DecRef(t)
				fmt.Fprintf(f.w, "error %s\n", strings.ReplaceAll(err.Error(), fmt.Sprintf("%v", vd), "VD"))
				return
			}
			fmt.Fprintf(f.w, "ok\n")
		})
	case "sysq":
		fmt.Fprintf(f.w, "> %s\n", line)
		var args []uint64
		for i := 3; i < len(fs); i++ {
			args = append(args, n(i))
		}
		f.syscall(int(n(1)), n(2), args)
	case "waitevent":
		fmt.Fprintf(f.w, "> %s\n", line)
		select {
		case p := <-kfEvents.ch:
			fmt.Fprintf(f.w, "event %q\n", p)
		case <-time.After(20 * time.Second):
			f.t.Fatalf("no mount promise event")
		}
	case "lines":
		fmt.Fprintf(f.w, "> %s\n", line)
		tid := int(n(1))
		cnt := f.lastRet[tid]
		if cnt < 0 {
			cnt = 0
		}
		s.printLines(tid, n(2), int(cnt), fs[3:])
	case "rdlines":
		// rdlines <tid> <fd> <addr> [substr]: read up to 4096 bytes without
		// printing the count, which may follow the host (VmRSS in status).
		fmt.Fprintf(f.w, "> %s\n", line)
		tid := int(n(1))
		f.syscall(tid, 0, []uint64{n(2), n(3), 4096})
		f.quiesce()
		var cnt int64
		select {
		case r := <-f.plat.ctx(f.task(tid)).ret:
			cnt = int64(r)
		default:
			f.t.Fatalf("no return for %q", line)
		}
		if cnt < 0 {
			fmt.Fprintf(f.w, "err %d\n", -cnt)
			return
		}
		s.printLines(tid, n(3), int(cnt), fs[4:])
	case "enable":
		if fs[1] != "devpts" {
			f.op(line)
			return
		}
		fmt.Fprintf(f.w, "> %s\n", line)
		f.k.VFS().MustRegisterFilesystemType(devpts.Name, &devpts.FilesystemType{}, &vfs.RegisterFilesystemTypeOptions{AllowUserMount: true})
	case "rdfields":
		// rdfields <tid> <fd> <addr> <first> <last>: read up to 4096 bytes and
		// print the space-separated fields first to last (1-based) of the
		// first line, as /proc/[pid]/stat's times follow the host.
		fmt.Fprintf(f.w, "> %s\n", line)
		tid := int(n(1))
		f.syscall(tid, 0, []uint64{n(2), n(3), 4096})
		f.quiesce()
		var cnt int64
		select {
		case r := <-f.plat.ctx(f.task(tid)).ret:
			cnt = int64(r)
		default:
			f.t.Fatalf("no return for %q", line)
		}
		if cnt < 0 {
			fmt.Fprintf(f.w, "err %d\n", -cnt)
			return
		}
		b := f.copyIn(tid, n(3), int(cnt))
		first, _, _ := strings.Cut(string(b), "\n")
		fields := strings.Split(first, " ")
		fmt.Fprintf(f.w, "%q\n", strings.Join(fields[n(4)-1:n(5)], " "))
	default:
		f.op(line)
	}
}

// printLines prints the n bytes at addr as quoted lines, only those that
// contain filter[0] if given.
func (s *kfState) printLines(tid int, addr uint64, n int, filter []string) {
	b := s.f.copyIn(tid, addr, n)
	for _, l := range strings.SplitAfter(string(b), "\n") {
		if l == "" || (len(filter) > 0 && !strings.Contains(l, filter[0])) {
			continue
		}
		fmt.Fprintf(s.f.w, "%q\n", l)
	}
}

// kfScripts lists the kernfeat scenarios. Append new ones at the end.
var kfScripts = []sysScript{
	{"vsyscall", []string{
		// Execution faults at the vsyscall page run gettimeofday, time, and
		// getcpu (task_syscall.go doVsyscall), and return to the caller.
		"sys 1 57",
		"vsys 2 0xffffffffff600000 0 0",
		"vsys 2 0xffffffffff600000 0x10001000 0",
		"vsys 2 0xffffffffff600800 0x10001000 0x10001008",
		"peek 2 0x10001000 12",
		"vsys 2 0xffffffffff600400 0 0",
		"vsys 2 0xffffffffff600400 0x10001000 0",
		// Not an emulated address: SIGSEGV.
		"vsys 2 0xffffffffff600c00 0 0",
		"tasks",
		// time(2) with a bad pointer: EFAULT is a SIGSEGV.
		"sys 1 57",
		"vsys 3 0xffffffffff600400 0x8 0",
		// A stack without a return address: SIGSEGV.
		"sys 1 57",
		"vsys 4 0xffffffffff600000 0 0 badsp",
		"tasks",
		// Seccomp sees vsyscalls with the vsyscall address as ip: time
		// fails with EPERM (denied, no return emulated), getcpu traces
		// without a tracer (ENOSYS, denied), and gettimeofday kills.
		"sys 1 57",
		"poke 5 0x10005100 200000000000000015000001c90000000600000001000500150000013501000006000000" +
			"0000f07f15000001600000000600000000000000060000000000ff7f",
		"u64 5 0x10005000 8 0x10005100",
		"sys 5 317 1 0 0x10005000",
		"vsys 5 0xffffffffff600400 0 0",
		"vsys 5 0xffffffffff600800 0x10001000 0",
		"sys 5 39",
		"vsys 5 0xffffffffff600000 0 0",
		"tasks",
	}},
	{"seccomp-notify", []string{
		// gVisor has no seccomp user notification: the listener flag and
		// the notification operations fail, and SECCOMP_RET_USER_NOTIF is
		// an unknown action, which kills the thread.
		"poke 1 0x10005100 20000000000000001500000127000000060000000000c07f060000000000ff7f",
		"u64 1 0x10005000 4 0x10005100",
		"sys 1 317 1 8 0x10005000",
		"sys 1 317 1 9 0x10005000",
		"sys 1 317 3 0 0x10006000",
		"sys 1 317 2 0 0x10006000",
		"sys 1 16 0 0xc0502100 0x10006000",
		"sys 1 16 0 0xc0182101 0x10006000",
		"sys 1 57",
		"sys 2 317 1 0 0x10005000",
		"sys 2 110",
		"sys 2 39",
		"tasks",
		"sys 1 57",
		"sys 3 157 22 2 0x10005000",
		"sys 3 39",
		"tasks",
	}},
	{"kcov", []string{
		// The kcov state machine (kcov.go) driven as the kcov file's ioctls
		// and mmap would. This build has no coverage data, so the count
		// stays as written.
		"sys 1 57",
		"kcov 2 new a",
		"kcov 2 mmap a 0x4000 0",
		"kcov 2 enable a 0",
		"kcov 2 disable a",
		"kcov 2 init a 1",
		"kcov 2 init a 0xa00001",
		"kcov 2 init a 0x800",
		"kcov 2 enable a 0",
		"kcov 2 mmap a 0x3000 0",
		"kcov 2 mmap a 0x4000 0x1000",
		"kcov 2 mmap a 0x8000 0",
		"kcov 2 mmap a 0x4000 0",
		"kcov 2 enable a 1",
		"kcov 2 enable a 7",
		"u64 2 0x20000000 5",
		"kcov 2 enable a 0",
		"sys 2 39",
		"peek 2 0x20000000 16",
		"kcov 2 mmap a 0x4000 0",
		"kcov 2 init a 0x800",
		"kcov 1 disable a",
		"kcov 1 enable a 0",
		// The mapping's name in /proc/[pid]/maps.
		"str 1 0x10000000 /proc",
		"sys 1 83 0x10000000 0x1ed",
		"str 1 0x10000100 proc",
		"sys 1 165 0x10000100 0x10000000 0x10000100 0 0",
		"str 2 0x10000200 /proc/self/maps",
		"sys 2 2 0x10000200 0 0",
		"sys 2 0 3 0x10002000 4096",
		"lines 2 0x10002000 kcov",
		"kcov 2 disable a",
		"kcov 2 disable a",
		"kcov 2 enable a 0",
		"kcov 2 mmap a 0x4000 0",
		"kcov 2 enable a 0",
		"sys 2 39",
		// The owner's exit releases the kcov but keeps its area.
		"sys 2 60 0",
		"kcov 1 enable a 0",
		"kcov 1 mmap a 0x4000 0",
		"kcov 1 disable a",
		"kcov 1 mmap a 0x4000 0",
		"kcov 1 clear a",
		"kcov 1 enable a 0",
		"kcov 1 mmap a 0x4000 0",
		"kcov 1 enable a 0",
		"sys 1 39",
		"peek 1 0x20000000 8",
		"kcov 1 new b",
		"kcov 1 init b 2",
		"kcov 1 mmap b 0x1000 0",
		"kcov 1 enable b 0",
		"kcov 1 clear b",
		"tasks",
	}},
	{"mount-promise", []string{
		// A promise on a directory blocks walks that start there until a
		// mount covers it (mount_promise.go).
		"str 1 0x10000000 /p1",
		"sys 1 83 0x10000000 0x1ed",
		"str 1 0x10000100 tmpfs",
		"promise 1 /p1 0 0",
		"promise 1 /p1 0 0",
		"promise 1 /nonexistent 0 0",
		"sys 1 57",
		"sys 2 2 0x10000000 0x10000 0",
		"sys 2 5 3 0x10002000",
		"stat 2 0x10002000",
		"str 2 0x10000300 .",
		"sysq 2 262 3 0x10000300 0x10002000 0",
		"waitevent",
		"sys 1 165 0x10000100 0x10000000 0x10000100 0 0",
		"stat 2 0x10002000",
		"sys 2 262 3 0x10000300 0x10002000 0",
		"stat 2 0x10002000",
		// A timeout that returns ETIMEDOUT, with and without a warning.
		"str 1 0x10000400 /p2",
		"str 2 0x10000400 /p2",
		"sys 1 83 0x10000400 0x1ed",
		"promise 1 /p2 30 0",
		"sys 2 2 0x10000400 0x10000 0",
		"sys 2 262 4 0x10000300 0x10002000 0",
		"waitevent",
		"str 1 0x10000500 /p3",
		"str 2 0x10000500 /p3",
		"sys 1 83 0x10000500 0x1ed",
		"promise 1 /p3 30 1",
		"sys 2 2 0x10000500 0x10000 0",
		"sys 2 262 5 0x10000300 0x10002000 0",
		"waitevent",
		// A timeout that warns and keeps waiting.
		"str 1 0x10000600 /p4",
		"str 2 0x10000600 /p4",
		"sys 1 83 0x10000600 0x1ed",
		"promise 1 /p4 20 2",
		"sys 2 2 0x10000600 0x10000 0",
		"sysq 2 262 6 0x10000300 0x10002000 0",
		"waitevent",
		"sys 1 165 0x10000100 0x10000600 0x10000100 0 0",
		"stat 2 0x10002000",
		// An unresolved promise on a mount root shows as a placeholder in
		// /proc/[pid]/mounts and mountinfo.
		"str 1 0x10000700 /p5",
		"sys 1 83 0x10000700 0x1ed",
		"sys 1 165 0x10000100 0x10000700 0x10000100 0 0",
		"promise 1 /p5 0 0",
		"str 1 0x10000800 /proc",
		"sys 1 83 0x10000800 0x1ed",
		"str 1 0x10000900 proc",
		"sys 1 165 0x10000900 0x10000800 0x10000900 0 0",
		"str 1 0x10000a00 /proc/self/mounts",
		"sys 1 2 0x10000a00 0 0",
		"sys 1 0 3 0x10003000 4096",
		"lines 1 0x10003000",
		"str 1 0x10000a00 /proc/self/mountinfo",
		"sys 1 2 0x10000a00 0 0",
		"sys 1 0 4 0x10003000 4096",
		"lines 1 0x10003000",
		"tasks",
	}},
	{"proc-fields", []string{
		// fdinfo of pidfds (Pid and NSpid), the Seccomp and NoNewPrivs
		// lines of status, and /proc/[pid]/cgroup.
		"str 1 0x10000000 /proc",
		"sys 1 83 0x10000000 0x1ed",
		"str 1 0x10000100 proc",
		"sys 1 165 0x10000100 0x10000000 0x10000100 0 0",
		"sys 1 57",
		"sys 1 434 2 0",
		"str 1 0x10000200 /proc/self/fdinfo/3",
		"sys 1 2 0x10000200 0 0",
		"sys 1 0 4 0x10002000 4096",
		"lines 1 0x10002000",
		"str 1 0x10000300 /proc/self/fdinfo/4",
		"sys 1 2 0x10000300 0 0",
		"sys 1 0 5 0x10002000 4096",
		"lines 1 0x10002000",
		// A child in a new PID namespace.
		"sys 1 56 0x20000011 0 0 0 0",
		"sys 1 434 3 0",
		"str 1 0x10000400 /proc/self/fdinfo/6",
		"sys 1 2 0x10000400 0 0",
		"sys 1 0 7 0x10002000 4096",
		"lines 1 0x10002000",
		// The target exits and is reaped.
		"sys 2 60 0",
		"sys 1 61 2 0 0 0",
		"sys 1 2 0x10000200 0 0",
		"sys 1 0 8 0x10002000 4096",
		"lines 1 0x10002000",
		// Seccomp and NoNewPrivs in status.
		"str 1 0x10000500 /proc/self/status",
		"sys 1 2 0x10000500 0 0",
		"rdlines 1 9 0x10002000 Seccomp",
		"poke 1 0x10005100 060000000000ff7f",
		"u64 1 0x10005000 1 0x10005100",
		"sys 1 157 38 1 0 0 0",
		"sys 1 317 1 0 0x10005000",
		"sys 1 2 0x10000500 0 0",
		"rdlines 1 10 0x10002000 Seccomp",
		"sys 1 2 0x10000500 0 0",
		"rdlines 1 11 0x10002000 NoNewPrivs",
		// /proc/[pid]/cgroup before and after a cgroup2 mount.
		"str 1 0x10000600 /proc/self/cgroup",
		"sys 1 2 0x10000600 0 0",
		"sys 1 0 12 0x10002000 4096",
		"lines 1 0x10002000",
		"enable cgroup2",
		"str 1 0x10000700 /cg",
		"sys 1 83 0x10000700 0x1ed",
		"str 1 0x10000800 cgroup2",
		"sys 1 165 0x10000800 0x10000700 0x10000800 0 0",
		"sys 1 2 0x10000600 0 0",
		"sys 1 0 13 0x10002000 4096",
		"lines 1 0x10002000",
		"tasks",
	}},
	{"proc-tty", []string{
		// The tty_nr and tpgid fields of /proc/[pid]/stat follow the
		// controlling terminal (ControllingTTYStat).
		"enable devpts",
		"str 1 0x10000000 /proc",
		"sys 1 83 0x10000000 0x1ed",
		"str 1 0x10000100 proc",
		"sys 1 165 0x10000100 0x10000000 0x10000100 0 0",
		"str 1 0x10000200 /pts",
		"sys 1 83 0x10000200 0x1ed",
		"str 1 0x10000300 devpts",
		"sys 1 165 0x10000300 0x10000200 0x10000300 0 0",
		"str 1 0x10000400 /proc/1/stat",
		"str 1 0x10000500 /proc/2/stat",
		"str 1 0x10000600 /pts/ptmx",
		"str 1 0x10000700 /pts/0",
		"sys 1 57",
		"sys 1 2 0x10000400 0 0",
		"rdfields 1 3 0x10002000 1 8",
		"sys 1 2 0x10000500 0 0",
		"rdfields 1 4 0x10002000 1 8",
		"sys 2 112",
		"sys 2 2 0x10000600 0x102 0",
		"u32 2 0x10003000 0",
		"sys 2 16 3 0x40045431 0x10003000",
		"sys 2 16 3 0x80045430 0x10003000",
		"peek 2 0x10003000 4",
		"sys 2 2 0x10000700 0x102 0",
		"sys 1 2 0x10000500 0 0",
		"rdfields 1 5 0x10002000 1 8",
		"sys 2 16 4 0x540e 0",
		"sys 1 2 0x10000500 0 0",
		"rdfields 1 6 0x10002000 1 8",
		"sys 2 2 0x10000500 0 0",
		"rdfields 2 5 0x10002000 1 8",
		// A new process group in the foreground.
		"sys 2 57",
		"sys 3 109 0 0",
		"u32 2 0x10003000 3",
		"sys 2 16 4 0x5410 0x10003000",
		"sys 1 2 0x10000500 0 0",
		"rdfields 1 7 0x10002000 1 8",
		// TIOCNOTTY drops the terminal.
		"sys 2 16 4 0x5422 0",
		"sys 1 2 0x10000500 0 0",
		"rdfields 1 8 0x10002000 1 8",
		"tasks",
	}},
}

func TestGoldenKernfeat(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_KERNFEAT")
	if dir == "" {
		t.Skip("GVX_GOLDEN_KERNFEAT is not set")
	}
	cpuid.Initialize()
	kfEventsOnce.Do(func() { eventchannel.AddEmitter(kfEvents) })
	if err := writeFile(filepath.Join(dir, "kernfeat.txt"), func(w *bufio.Writer) error {
		for _, sc := range kfScripts {
			fmt.Fprintf(w, "# %s\n", sc.name)
			f := newSysFixture(t, w)
			s := &kfState{f: f, kcovs: make(map[string]*kernel.Kcov)}
			for _, line := range sc.lines {
				s.op(line)
			}
			f.close()
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
