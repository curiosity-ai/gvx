package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("nvproxy", goldenNvproxy) }

// nvproxyShadowHooks is added to the shadow copy of pkg/sentry/devices/
// nvproxy: the host system calls the package makes, which the golden test
// replaces with a scripted host, and accessors for the ABI tables.
const nvproxyShadowHooks = `package nvproxy

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy/nvconf"
	"z.gfire.dev/gvx/pkg/sentry/vfs"
)

var (
	HostSyscall  = unix.Syscall
	HostSyscall6 = unix.Syscall6
	HostOpenat   = unix.Openat
	HostClose    = unix.Close
)

// ForEachDriverForTest calls f on every registered version.
func ForEachDriverForTest(f func(nvconf.DriverVersion)) {
	for v := range abis {
		f(v)
	}
}

// DriverInfoForTest returns whether a version is supported, and its checksums.
func DriverInfoForTest(v nvconf.DriverVersion) (bool, Checksums) {
	e := abis[v]
	return e.supported, e.checksums
}

// FrontendCachedEventsForTest returns the events that fdnotifier cached on a
// frontend file, and whether fd is one.
func FrontendCachedEventsForTest(fd *vfs.FileDescription) (uint64, bool) {
	ffd, ok := fd.Impl().(*frontendFD)
	if !ok {
		return 0, false
	}
	return ffd.cachedEvents.Load(), true
}

func handlerName(fn any) string {
	n := runtime.FuncForPC(reflect.ValueOf(fn).Pointer()).Name()
	n = n[strings.LastIndex(n, "/")+1:]
	return n[strings.Index(n, ".")+1:]
}

// TableForTest returns a version's handler tables as "kind key" =>
// "handler caps".
func TableForTest(v nvconf.DriverVersion) map[string]string {
	abi := abis[v].cons()
	m := make(map[string]string)
	for k, h := range abi.frontendIoctl {
		m[fmt.Sprintf("fe %08x", k)] = fmt.Sprintf("%s %#x", handlerName(h.handler), uint16(h.capSet))
	}
	for k, h := range abi.uvmIoctl {
		m[fmt.Sprintf("uvm %08x", k)] = fmt.Sprintf("%s %#x", handlerName(h.handler), uint16(h.capSet))
	}
	for k, h := range abi.controlCmd {
		m[fmt.Sprintf("ctrl %08x", k)] = fmt.Sprintf("%s %#x", handlerName(h.handler), uint16(h.capSet))
	}
	for k, h := range abi.allocationClass {
		m[fmt.Sprintf("alloc %08x", uint32(k))] = fmt.Sprintf("%s %#x", handlerName(h.handler), uint16(h.capSet))
	}
	return m
}
`

// goldenNvproxy writes tests/golden/nvproxy. It copies the kernel fixture
// and oracle/nvproxygolden into a temporary package, writes a shadow copy of
// pkg/sentry/devices/nvproxy beside it whose host system calls go through
// replaceable functions, and runs the test there.
func goldenNvproxy(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	const tmpName = "nvproxygolden_tmp"
	tmp := filepath.Join(".", tmpName)
	os.RemoveAll(tmp)
	if err := os.MkdirAll(filepath.Join(tmp, "nvproxy"), 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	srcs, err := filepath.Glob("kernelgolden/kernel_*_test.go")
	if err != nil {
		return err
	}
	srcs = append(srcs, "kernelgolden/sock_golden_test.go", "kernelgolden/procfs_golden_test.go", "kernelgolden/lisafs_memfs_copy_test.go", "nvproxygolden/nvproxy_golden_test.go")
	for _, src := range srcs {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		s = strings.Replace(s, "package kernelgolden\n", "package nvproxygolden\n", 1)
		s = strings.ReplaceAll(s, "gvx.oracle/NVPROXYTMP/", "gvx.oracle/"+tmpName+"/")
		if err := os.WriteFile(filepath.Join(tmp, filepath.Base(src)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	if err := writeNvproxyShadow(tmp); err != nil {
		return err
	}
	// Each test runs in its own process: the kernel fixture registers its
	// syscall table, with the test's handlers, once per process.
	tests := []string{"TestGoldenNvproxy", "TestGoldenNvproxySave"}
	// The save golden holds host floating point state (golden_fpuhost.go).
	ok, why, err := fpuHostMatches("nvproxy")
	if err != nil {
		return err
	}
	if ok {
		err = writeFPUHost(dir)
	} else {
		fmt.Fprintf(os.Stderr, "nvproxy: save golden skipped, keeping the committed data: %s\n", why)
		tests = tests[:1]
		err = keepCommitted("nvproxy", dir, "nvproxysave.state", "nvproxysave.reload.state", "nvproxysave.txt", "fpuhost.txt")
	}
	if err != nil {
		return err
	}
	for _, test := range tests {
		cmd := exec.Command("go", "test", "-count=1", "-run", "^"+test+"$", "./"+tmpName)
		// Bound the wait for output pipes a stray grandchild may hold open.
		cmd.WaitDelay = time.Minute
		cmd.Env = append(os.Environ(), "GVX_GOLDEN_NVPROXY="+abs)
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		if err := runNested(cmd); err != nil {
			return err
		}
	}
	return nil
}

// writeNvproxyShadow writes the shadow copy of pkg/sentry/devices/nvproxy
// into tmp/nvproxy: its host system calls go through replaceable functions.
func writeNvproxyShadow(tmp string) error {
	if err := os.MkdirAll(filepath.Join(tmp, "nvproxy"), 0o755); err != nil {
		return err
	}
	pkgDir := "../.references/pkg/sentry/devices/nvproxy"
	files, err := filepath.Glob(filepath.Join(pkgDir, "*.go"))
	if err != nil {
		return err
	}
	repl := strings.NewReplacer(
		`"z.gfire.dev/gvx/internal/xsys/unix"`, `"golang.org/x/sys/unix"`,
		"unix.Syscall6(", "HostSyscall6(",
		"unix.RawSyscall6(", "HostSyscall6(",
		"unix.Syscall(", "HostSyscall(",
		"unix.RawSyscall(", "HostSyscall(",
		"unix.Openat(", "HostOpenat(",
		"unix.Close(", "HostClose(",
	)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		s := repl.Replace(string(b))
		// Keep an import whose only uses were rewritten.
		if strings.Contains(s, `"golang.org/x/sys/unix"`) && strings.Count(s, "unix.") == 0 {
			s += "\nvar _ = unix.EINVAL\n"
		}
		if err := os.WriteFile(filepath.Join(tmp, "nvproxy", filepath.Base(f)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "nvproxy", "zz_hooks.go"), []byte(nvproxyShadowHooks), 0o644); err != nil {
		return err
	}
	return nil
}
