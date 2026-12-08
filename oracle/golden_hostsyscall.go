package main

// Golden data for pkg/hostsyscall and runsc/coretagprime.
//
//	hostsyscall/vectors.txt: <func> <SYSNAME> <args...> | <r1> <errno>
//	    r1 prints as "pid" when it equals the process id, so the file does
//	    not depend on the run.
//	coretagprime/args.txt: <args joined by |> | <isCoreTagsCreate>

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	_ "unsafe" // go:linkname

	"z.gfire.dev/gvx/pkg/hostsyscall"
	_ "z.gfire.dev/gvx/runsc/coretagprime"
)

//go:linkname coretagIsCoreTagsCreate z.gfire.dev/gvx/runsc/coretagprime.isCoreTagsCreate
func coretagIsCoreTagsCreate(args []string) bool

var hostSyscallNumbers = map[string]uintptr{
	"CLOSE":       syscall.SYS_CLOSE,
	"DUP":         syscall.SYS_DUP,
	"WRITE":       syscall.SYS_WRITE,
	"READ":        syscall.SYS_READ,
	"GETPID":      syscall.SYS_GETPID,
	"UNAME":       syscall.SYS_UNAME,
	"SCHED_YIELD": syscall.SYS_SCHED_YIELD,
	"GETRANDOM":   map[string]uintptr{"amd64": 318, "arm64": 278}[runtime.GOARCH],
	"MUNMAP":      syscall.SYS_MUNMAP,
	"PRCTL":       syscall.SYS_PRCTL,
	"BOGUS":       100000,
}

func init() {
	registerGolden("hostsyscall", goldenHostsyscall)
	registerGolden("coretagprime", goldenCoretagprime)
}

func goldenHostsyscall(dir string) error {
	cases := []struct {
		fn   string
		name string
		args []uintptr
	}{
		{"RawSyscall", "GETPID", []uintptr{0, 0, 0}},
		{"RawSyscall6", "GETPID", []uintptr{0, 0, 0, 0, 0, 0}},
		{"RawSyscall", "CLOSE", []uintptr{^uintptr(0), 0, 0}},
		{"RawSyscall", "CLOSE", []uintptr{1 << 30, 0, 0}},
		{"RawSyscallErrno", "CLOSE", []uintptr{^uintptr(0), 0, 0}},
		{"RawSyscallErrno6", "DUP", []uintptr{^uintptr(0), 0, 0, 0, 0, 0}},
		{"RawSyscall", "WRITE", []uintptr{^uintptr(0), 0, 0}},
		{"RawSyscall", "READ", []uintptr{^uintptr(0), 0, 1}},
		{"RawSyscall", "UNAME", []uintptr{1, 0, 0}},
		{"RawSyscall", "SCHED_YIELD", []uintptr{0, 0, 0}},
		{"RawSyscallErrno", "SCHED_YIELD", []uintptr{0, 0, 0}},
		{"RawSyscall", "GETRANDOM", []uintptr{0, 0, 0}},
		{"RawSyscall", "GETRANDOM", []uintptr{0, 0, 0x100}},
		{"RawSyscall", "MUNMAP", []uintptr{1, 4096, 0}},
		{"RawSyscall6", "PRCTL", []uintptr{0x7fffffff, 0, 0, 0, 0, 0}},
		{"RawSyscall", "BOGUS", []uintptr{0, 0, 0}},
		{"RawSyscallErrno6", "BOGUS", []uintptr{1, 2, 3, 4, 5, 6}},
	}
	return createText(filepath.Join(dir, "vectors.txt"), func(w *bufio.Writer) {
		for _, c := range cases {
			nr := hostSyscallNumbers[c.name]
			a := c.args
			var r1 uintptr
			var e syscall.Errno
			switch c.fn {
			case "RawSyscall":
				r1, e = hostsyscall.RawSyscall(nr, a[0], a[1], a[2])
			case "RawSyscall6":
				r1, e = hostsyscall.RawSyscall6(nr, a[0], a[1], a[2], a[3], a[4], a[5])
			case "RawSyscallErrno":
				e = hostsyscall.RawSyscallErrno(nr, a[0], a[1], a[2])
			case "RawSyscallErrno6":
				e = hostsyscall.RawSyscallErrno6(nr, a[0], a[1], a[2], a[3], a[4], a[5])
			}
			r := fmt.Sprint(r1)
			if c.name == "GETPID" && int(r1) == os.Getpid() {
				r = "pid"
			}
			var args []string
			for _, x := range a {
				args = append(args, fmt.Sprint(x))
			}
			fmt.Fprintf(w, "%s %s %s | %s %d\n", c.fn, c.name, strings.Join(args, " "), r, int(e))
		}
	})
}

func goldenCoretagprime(dir string) error {
	cases := [][]string{
		nil,
		{"create"},
		{"--enable-core-tags"},
		{"create", "--enable-core-tags"},
		{"--enable-core-tags=true", "create", "id"},
		{"-enable-core-tags", "--bundle", "x", "create"},
		{"-enable-core-tags=true", "create"},
		{"create", "--enable-core-tags=false"},
		{"create", "--enable-core-tags", "false"},
		{"run", "--enable-core-tags"},
		{"Create", "--enable-core-tags"},
		{"create", "--enable-core-tags=TRUE"},
		{"create", "--enable-core-tags=1"},
		{"create", " --enable-core-tags"},
		{"start", "create", "--enable-core-tags", "create"},
	}
	return createText(filepath.Join(dir, "args.txt"), func(w *bufio.Writer) {
		for _, c := range cases {
			fmt.Fprintf(w, "%s | %t\n", strings.Join(c, "|"), coretagIsCoreTagsCreate(c))
		}
	})
}
