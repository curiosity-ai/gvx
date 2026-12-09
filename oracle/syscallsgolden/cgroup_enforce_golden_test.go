package syscallsgolden

// TestGoldenCgroupEnforce writes cgroupenforce.txt: scripts that set cgroup
// v2 limits (cpu.max, memory.max) through real syscalls and let tasks burn
// CPU or allocate memory, then record throttling, OOM kills, and the cgroup
// files. The scripts run in a testing/synctest bubble, so time advances only
// in "sleep" lines and the CPU meters, budgets, refill timers, and the memory
// enforcer read the bubble's clock. A task idle in the fixture's Switch runs
// application code, so it burns CPU while time advances.

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/fspath"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
	"z.gfire.dev/gvx/pkg/usermem"
)

// cgOp runs one script line of this file, or returns false:
//
//	sleep <ns>            advance the bubble's clock
//	cat <path>            read a file as task 1; each line prints as "| line"
//	wr <path> <text...>   write text to a file as task 1
//	mkdir <path>          make a directory as task 1
//	rmdir <path>          remove a directory as task 1
//	touch <tid> <addr> <n> write n zero bytes at addr as task tid
//	klog                  print the kernel log records as "k <priority> <text>"
//	reportmem <bytes>     set the total memory that sysinfo and meminfo report
func cgOp(f *sysFixture, line string) bool {
	fs := strings.Fields(line)
	num := func(i int) uint64 {
		if strings.HasPrefix(fs[i], "$") {
			return f.vars[fs[i][1:]]
		}
		v, err := strconv.ParseUint(fs[i], 0, 64)
		if err != nil {
			f.t.Fatalf("bad number in %q", line)
		}
		return v
	}
	switch fs[0] {
	case "sleep":
		time.Sleep(time.Duration(num(1)))
		f.quiesce()
	case "cat":
		var out string
		var err error
		f.run(1, func(t *kernel.Task) { out, err = cgReadFile(t, fs[1]) })
		if err != nil {
			fmt.Fprintf(f.w, "err %d\n", kernel.ExtractErrno(err, -1))
			break
		}
		for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			fmt.Fprintf(f.w, "| %s\n", l)
		}
	case "wr":
		text := strings.Join(fs[2:], " ")
		var n int64
		var err error
		f.run(1, func(t *kernel.Task) { n, err = cgWriteFile(t, fs[1], text) })
		if err != nil {
			fmt.Fprintf(f.w, "err %d\n", kernel.ExtractErrno(err, -1))
		} else {
			fmt.Fprintf(f.w, "wrote %d\n", n)
		}
		f.quiesce()
	case "mkdir", "rmdir":
		var err error
		f.run(1, func(t *kernel.Task) {
			root := t.FSContext().RootDirectory()
			defer root.DecRef(t)
			pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(fs[1])}
			if fs[0] == "mkdir" {
				err = t.Kernel().VFS().MkdirAt(t, t.Credentials(), pop, &vfs.MkdirOptions{Mode: 0o755})
			} else {
				err = t.Kernel().VFS().RmdirAt(t, t.Credentials(), pop)
			}
		})
		if err != nil {
			fmt.Fprintf(f.w, "err %d\n", kernel.ExtractErrno(err, -1))
		} else {
			fmt.Fprintln(f.w, "ok")
		}
	case "touch":
		// The task itself writes, so the pages count in its memory cgroup.
		b := make([]byte, num(3))
		var err error
		f.run(int(num(1)), func(t *kernel.Task) {
			_, err = t.MemoryManager().CopyOut(t, hostarch.Addr(num(2)), b, usermem.IOOpts{})
		})
		if err != nil {
			fmt.Fprintln(f.w, "fault")
		}
		f.quiesce()
	case "reportmem":
		f.k.SetReportedMemory(num(1))
	case "klog":
		l := f.k.KernelLog()
		for seq := l.FirstSeq(); seq < l.NextSeq(); seq++ {
			if r, ok := l.Lookup(seq); ok {
				// The resident set of a process varies between runs (the
				// address space layout is random), so it prints as N.
				fmt.Fprintf(f.w, "k %d %s\n", r.Priority(), cgRSS.ReplaceAllString(r.Text, "anon-rss:NkB"))
			}
		}
	default:
		return false
	}
	return true
}

var cgRSS = regexp.MustCompile(`anon-rss:[0-9]+kB`)

func cgOpen(t *kernel.Task, path string, flags uint32) (*vfs.FileDescription, error) {
	root := t.FSContext().RootDirectory()
	defer root.DecRef(t)
	pop := &vfs.PathOperation{Root: root, Start: root, Path: fspath.Parse(path)}
	return t.Kernel().VFS().OpenAt(t, t.Credentials(), pop, &vfs.OpenOptions{Flags: flags})
}

func cgReadFile(t *kernel.Task, path string) (string, error) {
	fd, err := cgOpen(t, path, linux.O_RDONLY)
	if err != nil {
		return "", err
	}
	defer fd.DecRef(t)
	var out []byte
	buf := make([]byte, 4096)
	for {
		n, err := fd.Read(t, usermem.BytesIOSequence(buf), vfs.ReadOptions{})
		out = append(out, buf[:n]...)
		if n == 0 || err != nil {
			break
		}
	}
	return string(out), nil
}

func cgWriteFile(t *kernel.Task, path, text string) (int64, error) {
	fd, err := cgOpen(t, path, linux.O_WRONLY)
	if err != nil {
		return 0, err
	}
	defer fd.DecRef(t)
	return fd.Write(t, usermem.BytesIOSequence([]byte(text)), vfs.WriteOptions{})
}

func cgScript(t *testing.T, w *bufio.Writer, s sysScript) {
	done := false
	defer func() {
		if r := recover(); r != nil {
			// The kernel's CPU clock ticker goroutine never exits, so
			// synctest.Test panics once the script returns.
			if !done || !strings.Contains(fmt.Sprint(r), "main bubble goroutine has exited but blocked goroutines remain") {
				panic(r)
			}
		}
	}()
	synctest.Test(t, func(t *testing.T) {
		f := newSysFixtureOpts(t, w, true)
		for _, line := range s.lines {
			fmt.Fprintf(w, "> %s\n", line)
			if !cgOp(f, line) {
				f.exec(line)
			}
		}
		f.close()
		done = true
	})
}

func TestGoldenCgroupEnforce(t *testing.T) {
	dir := os.Getenv("GVX_GOLDEN_CGROUPENFORCE")
	if dir == "" {
		t.Skip("GVX_GOLDEN_CGROUPENFORCE is not set")
	}
	cpuid.Initialize()
	if err := writeFile(filepath.Join(dir, "cgroupenforce.txt"), func(w *bufio.Writer) error {
		for _, s := range cgScripts {
			fmt.Fprintf(w, "# %s\n", s.name)
			cgScript(t, w, s)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

// cgMount mounts cgroup2 at /cg and enables the cpu and memory controllers
// for the children of the root.
var cgMount = []string{
	"enable cgroup2",
	"str 1 0x10000000 /cg",
	"sys 1 83 0x10000000 0x1ed",
	"str 1 0x10001000 cgroup2",
	"sys 1 165 0x10001000 0x10000000 0x10001000 0 0",
	"wr /cg/cgroup.subtree_control +cpu +memory",
}

// The tick grid of the CPU clock starts at 0. Writes of cpu.max happen 5 ms
// off that grid, so a refill timer never fires at the instant of a tick.
func cgLines(parts ...[]string) []string {
	var out []string
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// cgScripts lists the scenarios. Append new scenarios at the end.
var cgScripts = []sysScript{
	{"cpu-max-throttle", cgLines(cgMount, []string{
		"mkdir /cg/lim",
		"cat /cg/lim/cpu.max",
		"wr /cg/lim/cpu.max 0 100000",
		"wr /cg/lim/cpu.max 500 100000",
		"wr /cg/lim/cpu.max 20000 2000000",
		"sys 1 57",
		"sleep 5000000",
		"wr /cg/lim/cpu.max 20000 100000",
		"cat /cg/lim/cpu.max",
		"wr /cg/lim/cgroup.procs 2",
		"sleep 1000000000",
		"cat /cg/lim/cpu.stat",
		"sleep 333000000",
		"cat /cg/lim/cpu.stat",
		// Lift the limit: the throttle ends at once.
		"wr /cg/lim/cpu.max max",
		"sleep 300000000",
		"cat /cg/lim/cpu.stat",
		"cat /cg/cpu.stat",
	})},
	{"cpu-max-nested", cgLines(cgMount, []string{
		"mkdir /cg/a",
		"wr /cg/a/cgroup.subtree_control +cpu",
		"mkdir /cg/a/b",
		"mkdir /cg/a/c",
		"sys 1 57",
		"sys 1 57",
		"sys 1 57",
		"sleep 5000000",
		"wr /cg/a/cpu.max 50000 100000",
		"wr /cg/a/c/cpu.max 10000 50000",
		"wr /cg/a/b/cgroup.procs 2",
		"wr /cg/a/b/cgroup.procs 3",
		"wr /cg/a/c/cgroup.procs 4",
		"sleep 777000000",
		"cat /cg/a/cpu.stat",
		"cat /cg/a/b/cpu.stat",
		"cat /cg/a/c/cpu.stat",
		// Move a task out of the throttled subtree; it runs at once.
		"wr /cg/cgroup.procs 3",
		"sleep 401000000",
		"cat /cg/a/cpu.stat",
		"cat /cg/a/b/cpu.stat",
		// Disable the cpu controller of a: its children leave the budget.
		"wr /cg/a/cgroup.subtree_control -cpu",
		"sleep 250000000",
		"cat /cg/a/cpu.stat",
		"cat /cg/a/b/cpu.max",
		"wr /cg/cgroup.procs 2",
		"wr /cg/cgroup.procs 4",
		"rmdir /cg/a/c",
		"rmdir /cg/a/b",
		"sleep 100000000",
		"cat /cg/a/cpu.stat",
		"cat /cg/cpu.stat",
	})},
	// Memory limits are written 3 ms off the CPU tick grid, so the checks of
	// the enforcer never fall on a tick.
	{"memory-max-oom", cgLines(cgMount, []string{
		"mkdir /cg/m",
		"sleep 3000000",
		"wr /cg/m/memory.max 1048577",
		"cat /cg/m/memory.max",
		"wr /cg/m/memory.max 1048576",
		"sys 1 57",
		"wr /cg/m/cgroup.procs 2",
		"sysv 2 9 0x40000000 4194304 3 0x32 -1 0",
		"touch 2 $k1 524288",
		"sleep 30000000",
		"cat /cg/m/memory.current",
		"cat /cg/m/memory.events",
		"touch 2 $k1 2097152",
		"sleep 30000000",
		"tasks",
		"cat /cg/m/memory.events",
		"cat /cg/m/memory.events.local",
		"cat /cg/m/memory.current",
		"klog",
		"sleep 100000000",
		"cat /cg/m/memory.events",
	})},
	{"memory-max-nested-group", cgLines(cgMount, []string{
		"mkdir /cg/p",
		"wr /cg/p/cgroup.subtree_control +memory",
		"mkdir /cg/p/c",
		"mkdir /cg/p/d",
		"sys 1 57",
		"sys 1 57",
		"sys 1 57",
		"wr /cg/p/c/cgroup.procs 2",
		"wr /cg/p/c/cgroup.procs 3",
		"wr /cg/p/d/cgroup.procs 4",
		"sysv 2 9 0x40000000 4194304 3 0x32 -1 0",
		"sysv 3 9 0x40000000 4194304 3 0x32 -1 0",
		"sysv 4 9 0x40000000 4194304 3 0x32 -1 0",
		// Task 2 holds far more memory than task 3, so the OOM killer
		// selects it whatever the varying resident sets of the two.
		"touch 2 $k1 3670016",
		"touch 4 $k1 524288",
		"sleep 3000000",
		"wr /cg/p/memory.max 16777216",
		"wr /cg/p/c/memory.oom.group 1",
		"sleep 60000000",
		"cat /cg/p/memory.events",
		"wr /cg/p/memory.max 2097152",
		"sleep 60000000",
		"tasks",
		"cat /cg/p/memory.events",
		"cat /cg/p/memory.events.local",
		"cat /cg/p/c/memory.events",
		"cat /cg/p/c/memory.events.local",
		"cat /cg/p/d/memory.events",
		"klog",
		"wr /cg/p/memory.max max",
		"sleep 60000000",
		"cat /cg/p/memory.events",
	})},
	// sysinfo(2) reports the reported memory as totalram. The script prints
	// uptime, totalram, procs, and mem_unit.
	{"sysinfo", []string{
		"sleep 2500000000",
		"sys 1 57",
		"reportmem 8589934592",
		"sys 1 99 0x10003000",
		"peek 1 0x10003000 8",
		"peek 1 0x10003020 8",
		"peek 1 0x10003050 2",
		"peek 1 0x10003068 4",
		"sys 1 99 0",
	}},
}
