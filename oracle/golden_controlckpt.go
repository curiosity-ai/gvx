package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

func init() { registerGolden("controlckpt", goldenControlCkpt) }

// controlCkptHooks is added to the shadow copy of pkg/sentry/control: it
// exports preSave, which Save runs before it saves the kernel.
const controlCkptHooks = `package control

import (
	"z.gfire.dev/gvx/pkg/sentry/control/controlapi"
	"z.gfire.dev/gvx/pkg/sentry/kernel"
	"z.gfire.dev/gvx/pkg/sentry/state"
)

// PreSaveForTest runs preSave.
func PreSaveForTest(k *kernel.Kernel, o *state.SaveOpts, execOpts *controlapi.SaveRestoreExecOpts) error {
	return preSave(k, o, execOpts)
}
`

// goldenControlCkpt writes tests/golden/controlckpt. It copies the kernel
// fixture and oracle/controlckptgolden into a temporary package, writes
// shadow copies of nvproxy and the tpuproxy packages whose host calls go
// through replaceable functions, and a shadow copy of pkg/sentry/control
// that imports them, then runs the test there.
func goldenControlCkpt(dir string) error {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	const tmpName = "controlckptgolden_tmp"
	tmp := filepath.Join(".", tmpName)
	os.RemoveAll(tmp)
	if err := os.MkdirAll(filepath.Join(tmp, "control"), 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	srcs, err := filepath.Glob("kernelgolden/kernel_*_test.go")
	if err != nil {
		return err
	}
	srcs = append(srcs, "kernelgolden/sock_golden_test.go", "kernelgolden/procfs_golden_test.go", "kernelgolden/lisafs_memfs_copy_test.go", "controlckptgolden/controlckpt_golden_test.go")
	for _, src := range srcs {
		b, err := os.ReadFile(src)
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		s = strings.Replace(s, "package kernelgolden\n", "package controlckptgolden\n", 1)
		s = strings.ReplaceAll(s, "gvx.oracle/CKPTTMP/", "gvx.oracle/"+tmpName+"/")
		if err := os.WriteFile(filepath.Join(tmp, filepath.Base(src)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	if err := writeNvproxyShadow(tmp); err != nil {
		return err
	}
	if err := writeTpuproxyShadow(tmp, tmpName); err != nil {
		return err
	}
	files, err := filepath.Glob("../.references/pkg/sentry/control/*.go")
	if err != nil {
		return err
	}
	repl := strings.NewReplacer(
		`"z.gfire.dev/gvx/internal/xsys/unix"`, `"golang.org/x/sys/unix"`,
		`"z.gfire.dev/gvx/pkg/sentry/devices/nvproxy"`, `"gvx.oracle/`+tmpName+`/nvproxy"`,
		`"z.gfire.dev/gvx/pkg/sentry/devices/tpuproxy/vfio"`, `"gvx.oracle/`+tmpName+`/tpuproxy/vfio"`,
	)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(repl.Replace(string(b)), "")
		if err := os.WriteFile(filepath.Join(tmp, "control", filepath.Base(f)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(tmp, "control", "zz_hooks.go"), []byte(controlCkptHooks), 0o644); err != nil {
		return err
	}
	cmd := exec.Command("go", "test", "-count=1", "-run", "^TestGoldenControlCkpt$", "./"+tmpName)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Env = append(os.Environ(), "GVX_GOLDEN_CONTROLCKPT="+abs)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return runNested(cmd)
}
