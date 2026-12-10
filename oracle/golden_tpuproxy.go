package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("tpuproxy", goldenTpuproxy) }

// tpuproxyShadowHooks is added to each shadow package of
// pkg/sentry/devices/tpuproxy: the host calls the package makes, which the
// golden test replaces with a scripted host.
const tpuproxyShadowHooks = `package PKG

import (
	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/devutil"
)

var (
	HostSyscall     = unix.RawSyscall
	HostSyscall6    = unix.RawSyscall6
	HostOpenat      = unix.Openat
	HostClose       = unix.Close
	HostPread       = unix.Pread
	HostPwrite      = unix.Pwrite
	HostGoferClient = func(ctx context.Context) *devutil.GoferClient {
		return devutil.GoferClientFromContext(ctx)
	}
	HostGoferOpenAt = func(c *devutil.GoferClient, ctx context.Context, name string, flags uint32) (int, error) {
		return c.OpenAt(ctx, name, flags)
	}
)
`

// goldenTpuproxy writes tests/golden/tpuproxy. It copies the kernel fixture
// and oracle/tpuproxygolden into a temporary package, writes shadow copies of
// the tpuproxy util, accel, and vfio packages beside it whose host calls go
// through replaceable functions, and runs the test there.
func goldenTpuproxy(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	const tmpName = "tpuproxygolden_tmp"
	tmp := filepath.Join(".", tmpName)
	os.RemoveAll(tmp)
	defer os.RemoveAll(tmp)
	srcs, err := filepath.Glob("kernelgolden/kernel_*_test.go")
	if err != nil {
		return err
	}
	srcs = append(srcs, "kernelgolden/sock_golden_test.go", "kernelgolden/procfs_golden_test.go", "kernelgolden/lisafs_memfs_copy_test.go", "tpuproxygolden/tpuproxy_golden_test.go")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return err
	}
	for _, src := range srcs {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		s = strings.Replace(s, "package kernelgolden\n", "package tpuproxygolden\n", 1)
		s = strings.ReplaceAll(s, "gvx.oracle/TPUTMP/", "gvx.oracle/"+tmpName+"/")
		if err := os.WriteFile(filepath.Join(tmp, filepath.Base(src)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	if err := writeTpuproxyShadow(tmp, tmpName); err != nil {
		return err
	}
	// Each test runs in its own process: the kernel fixture registers its
	// syscall table, with the test's handlers, once per process.
	tests := []string{"TestGoldenTpuproxy", "TestGoldenTpuproxySave"}
	// The save golden holds host floating point state (golden_fpuhost.go).
	ok, why, err := fpuHostMatches("tpuproxy")
	if err != nil {
		return err
	}
	if ok {
		err = writeFPUHost(dir)
	} else {
		fmt.Fprintf(os.Stderr, "tpuproxy: save golden skipped, keeping the committed data: %s\n", why)
		tests = tests[:1]
		err = keepCommitted("tpuproxy", dir, "tpuproxysave.state", "tpuproxysave.reload.state", "tpuproxysave.txt", "fpuhost.txt")
	}
	if err != nil {
		return err
	}
	for _, test := range tests {
		cmd := exec.Command("go", "test", "-count=1", "-run", "^"+test+"$", "./"+tmpName)
		// Bound the wait for output pipes a stray grandchild may hold open.
		cmd.WaitDelay = time.Minute
		cmd.Env = append(os.Environ(), "GVX_GOLDEN_TPUPROXY="+abs)
		cmd.Stdout = os.Stderr
		cmd.Stderr = os.Stderr
		if err := runNested(cmd); err != nil {
			return err
		}
	}
	return nil
}

// writeTpuproxyShadow writes shadow copies of the tpuproxy util, accel, and
// vfio packages into tmp/tpuproxy, whose host calls go through replaceable
// functions. tmpName is the import path element of tmp.
func writeTpuproxyShadow(tmp, tmpName string) error {
	repl := strings.NewReplacer(
		`"z.gfire.dev/gvx/internal/xsys/unix"`, `"golang.org/x/sys/unix"`,
		`"z.gfire.dev/gvx/pkg/sentry/devices/tpuproxy/util"`, `"gvx.oracle/`+tmpName+`/tpuproxy/util"`,
		"unix.Syscall6(", "HostSyscall6(",
		"unix.RawSyscall6(", "HostSyscall6(",
		"unix.Syscall(", "HostSyscall(",
		"unix.RawSyscall(", "HostSyscall(",
		"unix.Openat(", "HostOpenat(",
		"unix.Close(", "HostClose(",
		"unix.Pread(", "HostPread(",
		"unix.Pwrite(", "HostPwrite(",
		"devutil.GoferClientFromContext(", "HostGoferClient(",
		"devClient.OpenAt(", "HostGoferOpenAt(devClient, ",
	)
	for _, pkg := range []string{"util", "accel", "vfio"} {
		out := filepath.Join(tmp, "tpuproxy", pkg)
		if err := os.MkdirAll(out, 0o755); err != nil {
			return err
		}
		files, err := filepath.Glob(filepath.Join("../.references/pkg/sentry/devices/tpuproxy", pkg, "*.go"))
		if err != nil {
			return err
		}
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			s := buildLine.ReplaceAllString(repl.Replace(string(b)), "")
			// Keep imports whose only uses were rewritten.
			if strings.Contains(s, `"golang.org/x/sys/unix"`) {
				s += "\nvar _ = unix.EINVAL\n"
			}
			if strings.Contains(s, `"z.gfire.dev/gvx/pkg/devutil"`) {
				s += "\nvar _ = devutil.GoferClientFromContext\n"
			}
			if err := os.WriteFile(filepath.Join(out, filepath.Base(f)), []byte(s), 0o644); err != nil {
				return err
			}
		}
		if err := os.WriteFile(filepath.Join(out, "zz_hooks.go"), []byte(strings.Replace(tpuproxyShadowHooks, "PKG", pkg, 1)), 0o644); err != nil {
			return err
		}
	}
	return nil
}
