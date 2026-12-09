package main

// Golden step bwrape2e: whole-system cases of runsc's bubblewrap
// personality (runsc/cmd/alias/bwrap with sandboxexec/sandbox). Each case is
// one `runsc bwrap ...` step of the sandbox harness (golden_sandboxe2e.go):
// bwrap writes a bundle, starts the sandbox with `runsc run --detach`, runs
// the command with `runsc exec`, and deletes the sandbox. The cases bind the
// host's root read-only and run host programs, so they need sh and
// coreutils. tests/Gvx.Tests/SandboxE2ETests.cs replays them with the C#
// runsc. Every runsc process runs in a private mount namespace (the step
// starts the outer runsc through unshare, and bwrap's runsc children
// inherit it).

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func init() { registerGolden("bwrape2e", goldenBwrapE2E) }

func bwrapE2ECases() []e2eCase {
	var cs []e2eCase
	add := func(name string, requires []string, args ...string) {
		cs = append(cs, e2eCase{
			Name: name, Platform: "systrap", Network: "none",
			Spec:     e2eHostSpec(`{"type":"network"}`, "true"),
			HostRoot: true, Requires: requires, Rules: []e2eRule{e2eHexRule},
			Steps: []e2eStep{{Args: append([]string{"bwrap"}, args...)}},
		})
	}
	sh := []string{"sh"}
	add("bwrap-shell", sh, "--ro-bind", "/", "/", "--tmpfs", "/tmp", "--setenv", "FOO", "bar", "--unsetenv", "TZ",
		"--chdir", "/tmp", "--hostname", "bwhost", "/bin/sh", "-c",
		`echo "cwd=$(pwd) foo=$FOO tz=${TZ-unset}"; echo data > /tmp/f; cat /tmp/f; cat /proc/sys/kernel/hostname; exit 5`)
	add("bwrap-binds", []string{"sh", "stat", "ls"}, "--ro-bind", "/", "/", "--bind", "$BUNDLE", "/b", "--tmpfs", "/scratch",
		"--perms", "0700", "--dir", "/scratch/d", "--proc", "/proc", "--dev", "/dev", "/bin/sh", "-c",
		`echo "cwd=$(pwd)"; ls /b; echo x > /b/new && cat /b/new; stat -c %a /scratch/d; ls /dev/null /dev/zero; test -r /proc/self/status && echo proc-ok; echo done`)
	add("bwrap-unshare", []string{"sh", "cat"}, "--ro-bind", "/", "/", "--unshare-pid", "--unshare-ipc", "--unshare-uts",
		"--unshare-cgroup", "--die-with-parent", "--new-session", "--unshare-net", "/bin/sh", "-c",
		`for f in /proc/self/ns/*; do echo "${f##*/}"; done; test -r /proc/net/dev && echo netdev-ok; echo ok`)
	add("bwrap-argv0-clearenv", sh, "--ro-bind", "/", "/", "--clearenv", "--setenv", "A", "1", "--argv0", "myname",
		"/bin/sh", "-c", `echo "$0 A=$A TZ=${TZ-unset} PATH=${PATH-unset}"`)
	add("bwrap-userns", []string{"sh", "id"}, "--ro-bind", "/", "/", "--unshare-user", "--uid", "1000", "--gid", "1000",
		"/bin/sh", "-c", `id -u; id -g`)
	add("bwrap-as-pid-1", sh, "--ro-bind", "/", "/", "--as-pid-1", "/bin/sh", "-c", `echo "pid=$$"`)
	add("bwrap-uid-error", nil, "--uid", "5", "/bin/true")
	add("bwrap-missing-source", nil, "--bind", "/nonexistent-gvx", "/x", "/bin/true")
	return cs
}

func goldenBwrapE2E(dir string) error {
	keep := func(reason string) error {
		fmt.Fprintf(os.Stderr, "bwrape2e: skipped, keeping the committed data: %s\n", reason)
		return copyDir(filepath.Join("..", "tests", "golden", "bwrape2e"), dir)
	}
	if reason := e2eHostBlocker(); reason != "" {
		return keep(reason)
	}
	for _, p := range []string{"sh", "stat", "ls", "cat", "id"} {
		if _, err := exec.LookPath(p); err != nil {
			return keep("the cases need " + p + " on the host")
		}
	}
	tmp, err := os.MkdirTemp("", "bwrape2e_")
	if err != nil {
		return err
	}
	defer e2eRemoveAll(tmp)
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	kit := filepath.Join(tmp, "kit")
	if err := buildSandboxE2EKit(kit); err != nil {
		return err
	}
	runsc := filepath.Join(kit, "go", "runsc")
	out, err := os.Create(filepath.Join(dir, "cases.jsonl"))
	if err != nil {
		return err
	}
	w := bufio.NewWriter(out)
	for _, c := range bwrapE2ECases() {
		first := c
		if err := e2eRun(&first, runsc, kit, tmp); err != nil {
			out.Close()
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		second := c
		if err := e2eRun(&second, runsc, kit, tmp); err != nil {
			out.Close()
			return fmt.Errorf("%s: %w", c.Name, err)
		}
		if a, b := e2eResults(first), e2eResults(second); a != b {
			out.Close()
			return fmt.Errorf("%s: two runs differ:\n%s\n%s", c.Name, a, b)
		}
		b, err := json.Marshal(first)
		if err != nil {
			out.Close()
			return err
		}
		w.Write(b)
		w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}
