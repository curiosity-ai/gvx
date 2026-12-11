package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

func init() { register("hostlockdown", hostlockdownStep) }

// hostlockdownStep runs the pkg/hostlockdown emitter for this host
// (oracle/lockdownhost/hostemit_win.go or hostemit_mac.go) and records its
// JSON lines. Other hosts write an empty file; their lockdown is checked by
// the Linux oracle and the Linux child-process tests.
func hostlockdownStep(w *bufio.Writer) error {
	var emitter string
	switch runtime.GOOS {
	case "windows":
		emitter = "hostemit_win.go"
	case "darwin":
		emitter = "hostemit_mac.go"
	default:
		return nil
	}
	tmp, err := os.MkdirTemp("", "hostgolden_lockdown_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	out := filepath.Join(tmp, "out.jsonl")
	if err := runModuleShadow("pkg/hostlockdown", "hostlockdown", "lockdownhost", emitter, "z.gfire.dev/gvx/hostgoldenlockdown", out); err != nil {
		return err
	}
	return copyFileTo(w, out)
}

// runModuleShadow copies the non-test sources of .references/<src> (Go and
// assembly) with their build constraints kept and the package renamed to
// main, adds oracle/<emitDir>/<emitter> without its first build line, and
// runs the result as a temporary module whose path sits under
// z.gfire.dev/gvx, so the copy may import the tree's internal/ packages.
func runModuleShadow(src, pkg, emitDir, emitter, module, out string) error {
	return runModuleShadowFiles(src, pkg, []string{filepath.Join(emitDir, emitter)}, module, out)
}

// runModuleShadowFiles is runModuleShadow with several files of oracle/,
// each named by its path below oracle/ and copied without its first build
// line.
func runModuleShadowFiles(src, pkg string, emitters []string, module, out string) error {
	return runModuleShadowPick(src, pkg, nil, emitters, module, out)
}

// runModuleShadowPick is runModuleShadowFiles that copies only the package
// files named in pick when pick is not nil.
func runModuleShadowPick(src, pkg string, pick map[string]bool, emitters []string, module, out string) error {
	return runModuleShadowRewrite(src, pkg, pick, nil, emitters, module, out)
}

// runModuleShadowRewrite is runModuleShadowPick that also applies rewrite,
// a map from a package file name to exact source edits (old text to new
// text). Each old text must occur in the file exactly once.
func runModuleShadowRewrite(src, pkg string, pick map[string]bool, rewrite map[string]map[string]string, emitters []string, module, out string) error {
	od, err := oracleDir()
	if err != nil {
		return err
	}
	refs, err := filepath.Abs(filepath.Join(od, "..", ".references"))
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(od, "hostmodshadow_tmp_")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	mod, err := os.ReadFile(filepath.Join(od, "go.mod"))
	if err != nil {
		return err
	}
	m := strings.Replace(string(mod), "module gvx.oracle\n", "module "+module+"\n", 1)
	m = strings.Replace(m, "=> ../.references", "=> "+filepath.ToSlash(refs), 1)
	if err := os.WriteFile(filepath.Join(tmp, "go.mod"), []byte(m), 0o644); err != nil {
		return err
	}
	sum, err := os.ReadFile(filepath.Join(od, "go.sum"))
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(tmp, "go.sum"), sum, 0o644); err != nil {
		return err
	}
	entries, err := os.ReadDir(filepath.Join(refs, src))
	if err != nil {
		return err
	}
	applied := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		goFile := strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go")
		if !goFile && !strings.HasSuffix(name, ".s") {
			continue
		}
		if pick != nil && !pick[name] {
			continue
		}
		b, err := os.ReadFile(filepath.Join(refs, src, name))
		if err != nil {
			return err
		}
		if goFile {
			s := "\n" + string(b)
			clause := "\npackage " + pkg + "\n"
			if !strings.Contains(s, clause) {
				return fmt.Errorf("%s: no package clause", name)
			}
			b = []byte(strings.Replace(s, clause, "\npackage main\n", 1)[1:])
		}
		for from, to := range rewrite[name] {
			if n := strings.Count(string(b), from); n != 1 {
				return fmt.Errorf("%s: rewrite text occurs %d times: %q", name, n, from)
			}
			b = []byte(strings.Replace(string(b), from, to, 1))
			applied[name+"\x00"+from] = true
		}
		if err := os.WriteFile(filepath.Join(tmp, name), b, 0o644); err != nil {
			return err
		}
	}
	for name, edits := range rewrite {
		for from := range edits {
			if !applied[name+"\x00"+from] {
				return fmt.Errorf("%s: rewrite not applied (file not copied): %q", name, from)
			}
		}
	}
	for _, emitter := range emitters {
		b, err := os.ReadFile(filepath.Join(od, emitter))
		if err != nil {
			return err
		}
		s := buildLine.ReplaceAllString(string(b), "")
		if err := os.WriteFile(filepath.Join(tmp, "zz_"+filepath.Base(emitter)), []byte(s), 0o644); err != nil {
			return err
		}
	}
	abs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	cmd := exec.Command("go", "run", ".", abs)
	// Bound the wait for output pipes a stray grandchild may hold open.
	cmd.WaitDelay = time.Minute
	cmd.Dir = tmp
	var stderr bytes.Buffer
	cmd.Stdout = os.Stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil && !(errors.Is(err, exec.ErrWaitDelay) && cmd.ProcessState.Success()) {
		return fmt.Errorf("%v: %s", err, stderr.String())
	}
	return nil
}
