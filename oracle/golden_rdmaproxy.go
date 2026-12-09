package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("rdmaproxy", goldenRdmaproxy) }

// rdmaproxyShadowHooks is added to the shadow copy of
// pkg/sentry/devices/rdmaproxy: the host calls the package makes, which the
// golden test replaces with a scripted host, and a schema lookup for its
// request formatter.
const rdmaproxyShadowHooks = `package PKG

import (
	"golang.org/x/sys/unix"

	"z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/devutil"
)

var (
	HostSyscall     = unix.RawSyscall
	HostSyscall6    = unix.RawSyscall6
	HostClose       = unix.Close
	HostGoferClient = func(ctx context.Context) *devutil.GoferClient {
		return devutil.GoferClientFromContext(ctx)
	}
	HostGoferOpenAt = func(c *devutil.GoferClient, ctx context.Context, name string, flags uint32) (int, error) {
		return c.OpenAt(ctx, name, flags)
	}
)

// AttrTypeForTest returns the schema type of an attribute.
func AttrTypeForTest(object, method, attr uint16) (AttrType, bool) {
	s := lookupSchema(object, method)
	if s == nil {
		return 0, false
	}
	t, ok := s.Attrs[attr]
	return t, ok
}
`

// goldenRdmaproxy writes tests/golden/rdmaproxy. It copies the kernel
// fixture and oracle/rdmaproxygolden into a temporary package, writes shadow
// copies of rdmaproxy and its vendor plug-ins beside it, whose host calls go
// through replaceable functions, and runs the test there.
func goldenRdmaproxy(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	const tmpName = "rdmaproxygolden_tmp"
	tmp := filepath.Join(".", tmpName)
	os.RemoveAll(tmp)
	defer os.RemoveAll(tmp)
	srcs, err := filepath.Glob("kernelgolden/kernel_*_test.go")
	if err != nil {
		return err
	}
	srcs = append(srcs, "kernelgolden/sock_golden_test.go", "kernelgolden/procfs_golden_test.go", "kernelgolden/lisafs_memfs_copy_test.go", "rdmaproxygolden/rdmaproxy_golden_test.go")
	if err := os.MkdirAll(tmp, 0o755); err != nil {
		return err
	}
	for _, src := range srcs {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		s = strings.Replace(s, "package kernelgolden\n", "package rdmaproxygolden\n", 1)
		s = strings.ReplaceAll(s, "gvx.oracle/RDMATMP/", "gvx.oracle/"+tmpName+"/")
		if err := os.WriteFile(filepath.Join(tmp, filepath.Base(src)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	repl := strings.NewReplacer(
		`"z.gfire.dev/gvx/internal/xsys/unix"`, `"golang.org/x/sys/unix"`,
		`"z.gfire.dev/gvx/pkg/sentry/devices/rdmaproxy"`, `"gvx.oracle/`+tmpName+`/rdmaproxy"`,
		"unix.Syscall6(", "HostSyscall6(",
		"unix.RawSyscall6(", "HostSyscall6(",
		"unix.Syscall(", "HostSyscall(",
		"unix.RawSyscall(", "HostSyscall(",
		"unix.Close(", "HostClose(",
		"devutil.GoferClientFromContext(", "HostGoferClient(",
		"devClient.OpenAt(", "HostGoferOpenAt(devClient, ",
	)
	for _, pkg := range []string{"", "cxproxy", "efaproxy", "genericproxy"} {
		out := filepath.Join(tmp, "rdmaproxy", pkg)
		if err := os.MkdirAll(out, 0o755); err != nil {
			return err
		}
		files, err := filepath.Glob(filepath.Join("../.references/pkg/sentry/devices/rdmaproxy", pkg, "*.go"))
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
			src := string(b)
			if pkg == "" {
				src = repl.Replace(src)
			} else {
				src = strings.ReplaceAll(src, `"z.gfire.dev/gvx/pkg/sentry/devices/rdmaproxy"`, `"gvx.oracle/`+tmpName+`/rdmaproxy"`)
			}
			s := buildLine.ReplaceAllString(src, "")
			// Keep imports whose only uses were rewritten.
			if pkg == "" && strings.Contains(s, `"golang.org/x/sys/unix"`) {
				s += "\nvar _ = unix.EINVAL\n"
			}
			if pkg == "" && strings.Contains(s, `"z.gfire.dev/gvx/pkg/devutil"`) {
				s += "\nvar _ = devutil.GoferClientFromContext\n"
			}
			if err := os.WriteFile(filepath.Join(out, filepath.Base(f)), []byte(s), 0o644); err != nil {
				return err
			}
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "rdmaproxy", "zz_hooks.go"), []byte(strings.Replace(rdmaproxyShadowHooks, "PKG", "rdmaproxy", 1)), 0o644); err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenRdmaproxy$", "./"+tmpName)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_RDMAPROXY="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
